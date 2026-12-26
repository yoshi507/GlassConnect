package com.yoshi507.glassconnect

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.media.AudioManager
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.widget.Toast
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.provider.Telephony
import android.telephony.SmsManager
import android.view.KeyEvent
import androidx.core.app.NotificationCompat
import androidx.documentfile.provider.DocumentFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * Foreground service: LAN discovery, encrypted pairing/transport and all
 * feature handlers. Only paired devices (6-digit code confirmed by the
 * user) can use features; every handler checks its per-feature toggle.
 * The persistent notification is the visible indicator; Stop revokes all.
 */
class NetService : Service() {
    companion object {
        @Volatile var instance: NetService? = null
        const val PORT = 1717
        const val MULTICAST = "239.255.42.99"
        const val ACTION_STOP = "com.yoshi507.glassconnect.STOP"
        // Ring state lives in the companion, not an instance: if the
        // service is recreated while ringing, the new instance must still
        // be able to stop the Ringtone the old one started (the old code
        // held it per-instance, so "Stop phone ringing" could do nothing).
        @Volatile private var sharedRingtone: android.media.Ringtone? = null
        @Volatile private var sharedRinging = false
        @Volatile private var ringGeneration = 0
        /** Background streams/announces: suppressed sends are log-only. */
        private val STREAM_TYPES = setOf("screen_frame", "file_chunk",
            "file_progress", "media", "battery", "battery_alert",
            "capabilities", "command_list", "connectivity", "notification",
            "notification_dismiss", "sms_received", "action_result")
        fun start(context: Context) {
            androidx.core.content.ContextCompat.startForegroundService(
                context, Intent(context, NetService::class.java))
        }
    }

    lateinit var store: Store
    private val pool = Executors.newCachedThreadPool()
    @Volatile private var running = false
    private var serverSocket: ServerSocket? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    class Conn(
        val peerId: String, val name: String, val type: String, val pubkey: String,
        val pairingCode: String, val trust: String, val addr: String,
        val socket: Socket, val out: DataOutputStream, val send: Crypto.Half,
        val initiator: Boolean,
        @Volatile var state: PairState,
        /** Async (main-thread caller) send failures: type + plain reason.
         *  Without this they were log-only and buttons looked dead. */
        val onFailure: (String, String) -> Unit = { _, _ -> },
    ) {
        /** Mutual pairing only — local trust alone is never "paired". */
        val paired: Boolean get() = state == PairState.PAIRED
        /** Encrypt+write must be atomic: the peer expects counters in
         *  strict order, so two threads encrypting (counter n, n+1) and
         *  writing out of order desyncs the session ("decrypt failed"). */
        private val sendLock = Any()
        /** User-intent messages held until pairing completes. */
        val queue = ArrayDeque<JSONObject>()
        /** Announce-state received pre-pair (latest per type), replayed
         *  on accept — mirrors Rust PairingGate. */
        val prePair = LinkedHashMap<String, JSONObject>()
        @Volatile var sentPairRequest = false
        @Volatile var prePairSurfaced = false
        @Volatile var superseded = false
        /** Inbound messages processed in wire order, off the read loop. */
        val inbox = Executors.newSingleThreadExecutor { r ->
            Thread(r, "glass-inbox").apply { isDaemon = true }
        }
        /** Outbound queue for main-thread callers (UI buttons): socket
         *  writes on the Android main thread throw
         *  NetworkOnMainThreadException (null message) — that silently
         *  broke every phone-UI action (Ping etc.) and pair-accept. */
        private val outbox = Executors.newSingleThreadExecutor { r ->
            Thread(r, "glass-outbox").apply { isDaemon = true }
        }
        fun sendMsg(json: JSONObject) {
            if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
                outbox.execute {
                    try { sendMsgBlocking(json) } catch (e: Exception) {
                        onFailure(json.optString("type"),
                            e.message ?: e.javaClass.simpleName)
                    }
                }
                return
            }
            sendMsgBlocking(json)
        }
        private fun sendMsgBlocking(json: JSONObject) {
            synchronized(sendLock) {
                val wire = send.encrypt(json.toString().toByteArray(Charsets.UTF_8))
                Crypto.writeFrame(out, wire)
            }
        }
    }
    private val conns = ConcurrentHashMap<String, Conn>()
    /** Addrs with an outbound attempt in flight (connect dedupe). */
    private val connecting = ConcurrentHashMap.newKeySet<String>()
    /** Per-addr failure streak + last attempt, for reconnect backoff. */
    private val failures = ConcurrentHashMap<String, Int>()
    private val lastAttempt = ConcurrentHashMap<String, Long>()
    private val discovered = ConcurrentHashMap<String, DeviceUi>()
    private val incomingFiles = ConcurrentHashMap<String, Incoming>()
    private val outgoingFiles = ConcurrentHashMap<String, Outgoing>()
    class Incoming(val name: String, val size: Long, val mime: String) {
        val chunks = sortedMapOf<Long, ByteArray>(); var received = 0L
    }
    class Outgoing(val peer: String, val uri: Uri, val name: String, val size: Long)
    @Volatile private var screenShare: ScreenShare? = null
    @Volatile private var screenPeer: String? = null
    /** Peer whose desktop picture we asked for / are receiving. */
    @Volatile private var viewingPeer: String? = null
    @Volatile private var viewingSinceMs = 0L
    @Volatile private var lastDesktopFrameMs = 0L
    @Volatile private var stallWarned = false
    /** In-flight frames right after Stop viewing must not resurrect it. */
    @Volatile private var viewingStoppedMs = 0L
    /** Bumped to invalidate scheduled watchdog checks. */
    @Volatile private var screenWatchGen = 0
    /** Discrete actions (lock, screen_start) awaiting the peer's ack. */
    private val pendingAcks = PendingAcks()
    @Volatile private var pointerX = 0.5f; @Volatile private var pointerY = 0.5f
    /** Toast/log throttling for acks and send failures (see AckGate). */
    private val ackGate = AckGate()
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var lastToast: Toast? = null
    @Volatile private var lastClipboardSent = ""
    @Volatile private var lastBatteryAlert = 100

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        store = Store(this)
        createChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEverything()
            stopSelf()
            return START_NOT_STICKY
        }
        // connectedDevice ONLY here. Claiming mediaProjection before the
        // user grants capture consent throws SecurityException on
        // Android 14+ (project_media is granted by that dialog), which
        // is why phone-screen sharing never started: the fallback below
        // it also failed and the service ran without the type capture
        // requires. startPhoneShare promotes to mediaProjection after
        // consent, before getMediaProjection; stopPhoneShare demotes.
        if (!startForegroundWith(connectedDeviceType(),
                "Listening for your paired devices on Wi-Fi")) {
            AppState.log("foreground service could not start — " +
                "GlassConnect may be stopped by Android in the background")
        }
        if (!running) {
            running = true
            AppState.update { it.copy(running = true) }
            startServer(); startDiscovery(); startPeriodic()
            AppState.log("GlassConnect listening on TCP/UDP $PORT as ${store.deviceName}")
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopEverything()
        if (instance === this) instance = null
        super.onDestroy()
    }

    fun stopEverything() {
        running = false
        screenWatchGen++
        pendingAcks.clear()
        val share = screenShare; screenShare = null; screenPeer = null
        share?.stop(); stopRinging()
        viewingPeer = null; viewingSinceMs = 0; lastDesktopFrameMs = 0
        conns.values.forEach { try { it.socket.close() } catch (_: Exception) {} }
        conns.clear()
        try { serverSocket?.close() } catch (_: Exception) {}
        try { multicastLock?.release() } catch (_: Exception) {}
        AppState.update { it.copy(running = false, viewingDesktop = false,
            sharingPhone = false, pendingScreenPeer = null,
            screenBitmap = null, screenStatus = "") }
        refreshDevices()
    }

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.createNotificationChannel(NotificationChannel("glass", "GlassConnect",
            NotificationManager.IMPORTANCE_LOW).apply { description = "Paired-device connection" })
        nm?.createNotificationChannel(NotificationChannel("glass-alerts", "GlassConnect alerts",
            NotificationManager.IMPORTANCE_HIGH).apply { description = "Pairing, ping and screen requests" })
    }
    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1,
            Intent(this, NetService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, "glass")
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle("GlassConnect")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(0, "Stop", stop)
            .build()
    }
    fun alertNotification(title: String, text: String) {
        val open = PendingIntent.getActivity(this, 2,
            Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(this, "glass-alerts")
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle(title).setContentText(text)
            .setContentIntent(open).setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH).build()
        try { getSystemService(NotificationManager::class.java)?.notify((title + text).hashCode(), n) }
        catch (_: Exception) {}
    }
    private fun updateNotification(text: String) {
        try { getSystemService(NotificationManager::class.java)?.notify(1, buildNotification(text)) }
        catch (_: Exception) {}
    }

    private fun connectedDeviceType(): Int =
        if (Build.VERSION.SDK_INT >= 29)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0

    private fun mediaProjectionType(): Int =
        if (Build.VERSION.SDK_INT >= 29)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION else 0

    /**
     * (Re)enter the foreground with exactly [types]. Synchronous: on
     * return the type bits are committed, which MediaProjection
     * requires before getMediaProjection() is called. Returns false
     * (and logs the plain reason) instead of throwing into callers.
     */
    private fun startForegroundWith(types: Int, text: String): Boolean = try {
        if (Build.VERSION.SDK_INT >= 29)
            startForeground(1, buildNotification(text), types)
        else startForeground(1, buildNotification(text))
        true
    } catch (e: Exception) {
        AppState.log("foreground start failed: ${e.message ?: e.javaClass.simpleName}")
        false
    }

    /**
     * Visible feedback for every user action. Always posted to the main
     * thread (handlers run on inbox/outbox threads); the previous toast is
     * cancelled so "Sent — waiting…" is replaced by the ack toast instead
     * of queueing behind it.
     */
    fun toast(text: String, long: Boolean = false) {
        mainHandler.post {
            try {
                lastToast?.cancel()
                lastToast = Toast.makeText(applicationContext, text,
                    if (long) Toast.LENGTH_LONG else Toast.LENGTH_SHORT)
                    .also { it.show() }
            } catch (_: Exception) {}
        }
    }

    /** Toast only if the gate allows it (repeat/stream failures throttled). */
    private fun toastGated(result: ActionResult) {
        if (ackGate.decide(result, SystemClock.uptimeMillis()).toast)
            toast(result.format(), long = !result.ok)
    }

    /**
     * Send an action_result ack back to the peer that asked. Discrete
     * actions always ack ok/fail with a plain reason; pointer-stream
     * successes stay silent and repeated stream failures are throttled.
     * Never acks an action_result itself (that would ping-pong forever).
     */
    private fun ack(conn: Conn, action: String, outcome: Outcome) {
        if (action == "action_result") return
        val result = ActionResult(action, outcome.ok, outcome.message)
        if (!ackGate.shouldSendAck(result, SystemClock.uptimeMillis())) return
        if (!outcome.ok) AppState.log("✗ $action: ${outcome.message}")
        sendTo(conn, ActionResult.build(action, outcome.ok, outcome.message))
    }
    private fun ack(conn: Conn, action: String, ok: Boolean, message: String) =
        ack(conn, action, Outcome(ok, message))

    /** Feature-toggle check that acks + toasts instead of silently returning. */
    private fun featureOn(conn: Conn, action: String, feature: String): Boolean {
        if (store.toggle(feature)) return true
        val label = Store.FEATURES.firstOrNull { it.first == feature }?.second ?: feature
        val outcome = Outcome.featureOff(label)
        ack(conn, action, outcome)
        toastGated(ActionResult(action, false, outcome.message))
        return false
    }

    // ------------------------------------------------------------ discovery
    private fun announceJson(): String = JSONObject()
        .put("glass", 1).put("id", store.deviceId).put("name", store.deviceName)
        .put("type", "phone").put("port", PORT).put("pubkey", store.publicB64).toString()

    private fun startDiscovery() {
        try {
            val wifi = applicationContext.getSystemService(WifiManager::class.java)
            multicastLock = wifi?.createMulticastLock("glassconnect")?.apply {
                setReferenceCounted(false); acquire()
            }
        } catch (_: Exception) {}
        thread(name = "glass-discovery", isDaemon = true) {
            var sock: MulticastSocket? = null
            try {
                sock = MulticastSocket(PORT)
                sock.broadcast = true
                sock.soTimeout = 600
                try { sock.joinGroup(InetSocketAddress(InetAddress.getByName(MULTICAST), PORT), null) }
                catch (_: Exception) {}
                var lastAnnounce = 0L
                val buf = ByteArray(4096)
                while (running) {
                    val now = System.currentTimeMillis()
                    if (now - lastAnnounce >= 5000) {
                        lastAnnounce = now
                        val payload = announceJson().toByteArray()
                        for (dest in listOf(MULTICAST, "255.255.255.255")) {
                            try {
                                sock.send(DatagramPacket(payload, payload.size,
                                    InetAddress.getByName(dest), PORT))
                            } catch (_: Exception) {}
                        }
                    }
                    try {
                        val packet = DatagramPacket(buf, buf.size)
                        sock.receive(packet)
                        val o = JSONObject(String(packet.data, 0, packet.length, Charsets.UTF_8))
                        if (o.optInt("glass") == 1 && o.optString("id") != store.deviceId) {
                            val id = o.getString("id")
                            val addr = "${packet.address.hostAddress}:${o.optInt("port", PORT)}"
                            val existing = discovered[id]
                            discovered[id] = DeviceUi(id, o.optString("name", "Device"),
                                o.optString("type", "desktop"), addr,
                                connected = conns.containsKey(id),
                                paired = conns[id]?.paired ?: false,
                                trusted = store.trusted().containsKey(id),
                                trust = trustOf(id, o.optString("pubkey")),
                                pairingCode = conns[id]?.pairingCode ?: "",
                                battery = existing?.battery ?: "",
                                capabilities = existing?.capabilities ?: emptyList(),
                                commandNames = existing?.commandNames ?: emptyList(),
                                connectivity = existing?.connectivity ?: "")
                            refreshDevices()
                        }
                    } catch (_: java.net.SocketTimeoutException) {
                    } catch (e: Exception) {
                        if (running) Thread.sleep(500)
                    }
                }
            } catch (e: Exception) {
                AppState.log("discovery failed: ${e.message} (direct IP still works)")
            } finally { try { sock?.close() } catch (_: Exception) {} }
        }
    }

    private fun trustOf(id: String, pubkey: String): String {
        val t = store.trusted()[id] ?: return "unknown"
        return if (t.pubkey == pubkey) "trusted" else "pubkey_changed"
    }

    private fun uiStateOf(c: Conn?): String = when (c?.state) {
        PairState.PAIRED -> "paired"
        PairState.AWAITING_PEER_ACCEPT -> "awaiting_peer"
        PairState.AWAITING_LOCAL_ACCEPT -> "awaiting_local"
        PairState.AWAITING_PAIR_REQUEST -> "connecting"
        PairState.REJECTED -> "rejected"
        null -> "online"
    }

    private fun refreshDevices() {
        val trustedIds = store.trusted().keys
        val list = discovered.values.map { d ->
            val c = conns[d.id]
            d.copy(connected = c != null, paired = c?.paired ?: false,
                trusted = d.id in trustedIds,
                state = if (c != null) uiStateOf(c)
                        else if (d.id in trustedIds) "offline" else "online",
                pairingCode = if (c != null && !c.paired) c.pairingCode else "",
                trust = c?.trust ?: d.trust,
                // Stale feature data must not outlive the paired session.
                battery = if (c?.paired == true) d.battery else "",
                capabilities = if (c?.paired == true) d.capabilities else emptyList(),
                commandNames = if (c?.paired == true) d.commandNames else emptyList(),
                connectivity = if (c?.paired == true) d.connectivity else "")
        }.sortedBy { it.name.lowercase() }
        // Include connected peers not currently discovered.
        val extra = conns.values.filter { c -> list.none { it.id == c.peerId } }.map { c ->
            DeviceUi(c.peerId, c.name, c.type, c.addr, connected = true, paired = c.paired,
                trusted = c.peerId in trustedIds, trust = c.trust,
                state = uiStateOf(c),
                pairingCode = if (c.paired) "" else c.pairingCode)
        }
        AppState.update { st ->
            st.copy(devices = (list + extra).sortedBy { it.name.lowercase() },
                selectedId = st.selectedId ?: (list + extra).firstOrNull()?.id)
        }
    }

    // ------------------------------------------------------------ transport
    private fun startServer() {
        thread(name = "glass-server", isDaemon = true) {
            try {
                serverSocket = ServerSocket(PORT)
                while (running) {
                    val socket = try { serverSocket!!.accept() } catch (e: Exception) { break }
                    pool.execute { handleSocket(socket, initiator = false) }
                }
            } catch (e: Exception) {
                if (running) AppState.log("TCP listen $PORT failed: ${e.message}")
            }
        }
    }

    fun connect(addr: String) {
        val target = addr.trim()
        // Dedupe: already connected to (or connecting to) this peer/addr.
        val known = discovered.values.firstOrNull { it.addr == target }
        if (known != null && conns.containsKey(known.id)) {
            AppState.log("already connected to ${known.name}"); return
        }
        if (!connecting.add(target)) { AppState.log("connection to $target already in progress"); return }
        // Backoff: repeated failures/rejections must not become a spam loop.
        val waitMs = maxOf(Pairing.backoffMs(failures[target] ?: 0), 2_000L) -
            (System.currentTimeMillis() - (lastAttempt[target] ?: 0L))
        if (waitMs > 0) {
            connecting.remove(target)
            AppState.log("waiting ${waitMs / 1000 + 1}s before retrying $target (backoff)")
            return
        }
        lastAttempt[target] = System.currentTimeMillis()
        pool.execute {
            try {
                val parts = target.split(":")
                val host = parts[0]; val port = parts.getOrNull(1)?.toIntOrNull() ?: PORT
                val socket = Socket()
                socket.connect(InetSocketAddress(host, port), 8000)
                handleSocket(socket, initiator = true, dialAddr = target)
            } catch (e: Exception) {
                failures[target] = (failures[target] ?: 0) + 1
                AppState.log("connect $target failed: ${e.message}")
            } finally {
                connecting.remove(target)
            }
        }
    }
    fun disconnect(peerId: String) {
        conns.remove(peerId)?.let {
            synchronized(it.queue) { it.queue.clear() }
            try { it.socket.close() } catch (_: Exception) {}
        }
        if (screenPeer == peerId) stopPhoneShare(notifyPeer = false)
        if (viewingPeer == peerId) {
            viewingPeer = null; viewingSinceMs = 0; lastDesktopFrameMs = 0
            screenWatchGen++
            AppState.update { it.copy(viewingDesktop = false, screenBitmap = null,
                screenStatus = "") }
        }
        AppState.update { if (it.pendingPairId == peerId) it.copy(pendingPairId = null) else it }
        refreshDevices()
    }

    private fun handleSocket(socket: Socket, initiator: Boolean, dialAddr: String? = null) {
        var peerId: String? = null
        var conn: Conn? = null
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = 10_000 // handshake must not hang half-open
            val inp = DataInputStream(socket.getInputStream())
            val out = DataOutputStream(socket.getOutputStream())
            val myNonce = Crypto.randomBytes(16)
            val hello = JSONObject()
                .put("type", if (initiator) "hello" else "hello_ack")
                .put("id", store.deviceId).put("name", store.deviceName)
                .put("device_type", "phone").put("pubkey", store.publicB64)
                .put("nonce", Crypto.b64(myNonce)).put("pairing", initiator)
            val peerHello: JSONObject
            if (initiator) {
                Crypto.writeFrame(out, hello.toString().toByteArray())
                peerHello = JSONObject(String(Crypto.readFrame(inp), Charsets.UTF_8))
                require(peerHello.optString("type") == "hello_ack") { "expected hello_ack" }
            } else {
                peerHello = JSONObject(String(Crypto.readFrame(inp), Charsets.UTF_8))
                require(peerHello.optString("type") == "hello") { "expected hello" }
                Crypto.writeFrame(out, hello.toString().toByteArray())
            }
            socket.soTimeout = 0
            peerId = peerHello.getString("id")
            require(peerId != store.deviceId) { "peer presented our own id" }
            val peerPub = Crypto.unb64(peerHello.getString("pubkey"))
            val peerNonce = Crypto.unb64(peerHello.getString("nonce"))
            require(peerPub.size == 32 && peerNonce.size == 16) { "bad peer key/nonce" }
            val shared = Crypto.x25519(store.secret, peerPub)
            // Session key + direction tags exactly as PROTOCOL.md / Rust:
            // salt = nonce_initiator || nonce_responder, initiator sends
            // direction 0, responder direction 1, counters from 0.
            val key = if (initiator) Crypto.deriveSessionKey(shared, myNonce, peerNonce)
                      else Crypto.deriveSessionKey(shared, peerNonce, myNonce)
            val code = Crypto.pairingCode(key)
            val trust = trustOf(peerId, peerHello.getString("pubkey"))
            val c = Conn(peerId, peerHello.optString("name", "Device"),
                peerHello.optString("device_type", "desktop"),
                peerHello.getString("pubkey"), code, trust,
                socket.remoteSocketAddress.toString(), socket, out,
                Crypto.Half(key, if (initiator) 0 else 1),
                initiator = initiator,
                state = if (initiator) PairState.AWAITING_PEER_ACCEPT
                        else PairState.AWAITING_PAIR_REQUEST,
                onFailure = { type, reason ->
                    AppState.log("send $type failed: $reason")
                    toastGated(ActionResult(type, false, "send failed: $reason"))
                })
            conn = c
            // Single-connection dedupe: if we already have a live socket to
            // this peer (simultaneous connect both ways), both ends keep
            // the one initiated by the smaller device id, close the other.
            val existing = conns.putIfAbsent(peerId, c)
            if (existing != null && !existing.socket.isClosed) {
                if (Pairing.keepNewConnection(store.deviceId, peerId, existing.initiator, initiator)) {
                    existing.superseded = true
                    conns[peerId] = c
                    try { existing.socket.close() } catch (_: Exception) {}
                    AppState.log("replaced duplicate connection to ${c.name}")
                } else {
                    c.superseded = true
                    try { socket.close() } catch (_: Exception) {}
                    return
                }
            }
            discovered.putIfAbsent(peerId, DeviceUi(peerId, c.name, c.type, c.addr))
            AppState.update { it.copy(selectedId = it.selectedId ?: peerId) }
            refreshDevices()
            AppState.log("connected to ${c.name} — pairing code $code" +
                if (trust == "trusted") " (trusted key, confirming pairing)" else " (not paired yet)")
            if (trust == "pubkey_changed") {
                AppState.log("WARNING: ${c.name} presented a DIFFERENT key than trusted — re-pair only if you expect this")
                alertNotification("GlassConnect key changed", "${c.name} presented a different key. Check before pairing.")
            }
            updateNotification("Connected to ${c.name} (pairing)")
            if (trust != "trusted" || initiator) {
                // Either side asks exactly once per connection when not
                // paired locally (asymmetric trust: the trusting peer
                // never asks, so the other side must). Initiator also
                // re-confirms a trusted key; a peer that still trusts us
                // auto-accepts, one that unpaired us shows its dialog
                // instead of silently rejecting an announce burst.
                c.sentPairRequest = true
                c.state = PairState.AWAITING_PEER_ACCEPT
                c.sendMsg(msg("pair_request", "name" to store.deviceName))
                AppState.log("pairing code $code — accept on ${c.name} or here if it matches")
                refreshDevices()
            }
            val recv = Crypto.Half(key, if (initiator) 1 else 0)
            while (running && !socket.isClosed) {
                val wire = Crypto.readFrame(inp)
                val plain = try {
                    recv.decrypt(wire)
                } catch (e: Exception) {
                    // Counter desync / auth failure: this session cannot
                    // resync. Close once; backoff stops a reconnect loop.
                    AppState.log("decrypt/auth failed from ${c.name} (${e.message}) — closing session")
                    dialAddr?.let { failures[it] = (failures[it] ?: 0) + 1 }
                    break
                }
                val json = JSONObject(String(plain, Charsets.UTF_8))
                val type = json.optString("type")
                when (Pairing.inbound(c.state, type, trust == "trusted")) {
                    Pairing.Inbound.QUEUE_ANNOUNCE, Pairing.Inbound.DROP -> {
                        // Pre-pair feature traffic: never disconnect, never
                        // deliver, never log per message. Hold announce
                        // state for replay; surface the accept dialog —
                        // the peer probably already trusts us.
                        if (type in Pairing.ANNOUNCE_STATE) {
                            synchronized(c.prePair) { c.prePair[type] = json }
                        }
                        if (!c.prePairSurfaced) {
                            c.prePairSurfaced = true
                            c.state = PairState.AWAITING_LOCAL_ACCEPT
                            AppState.update { it.copy(pendingPairId = c.peerId,
                                selectedId = c.peerId) }
                            AppState.log("${c.name} sent $type before pairing — it may " +
                                "already trust this phone. Check code ${c.pairingCode} " +
                                "matches and accept to pair.")
                            alertNotification("GlassConnect pairing",
                                "${c.name} wants to pair. Code ${c.pairingCode} — " +
                                "open GlassConnect to accept only if it matches.")
                            refreshDevices()
                        }
                        continue
                    }
                    Pairing.Inbound.CONFIRM_THEN_PROCESS -> {
                        // Trusted peer already sending features = it trusts
                        // us too (announce-first behaviour).
                        confirmPaired(c, "peer confirmed pairing")
                    }
                    Pairing.Inbound.PROCESS -> {}
                }
                // Wire-order processing: pair_accept must land before the
                // feature messages that follow it.
                c.inbox.execute { handleMessage(c, json) }
            }
        } catch (e: Exception) {
            if (running && conn?.superseded != true) {
                AppState.log("connection ${peerId ?: ""} ended: ${e.message}")
                dialAddr?.let { failures[it] = (failures[it] ?: 0) + 1 }
            }
        } finally {
            conn?.let { c ->
                c.inbox.shutdown()
                synchronized(c.queue) { c.queue.clear() }
                // Only remove if WE are still the registered connection —
                // a superseded socket must not evict its replacement.
                if (conns.remove(c.peerId, c)) {
                    if (screenPeer == c.peerId) stopPhoneShare(notifyPeer = false)
                    if (viewingPeer == c.peerId) {
                        viewingPeer = null; viewingSinceMs = 0; lastDesktopFrameMs = 0
                        screenWatchGen++
                        AppState.update { it.copy(viewingDesktop = false,
                            screenBitmap = null, screenStatus = "") }
                    }
                    AppState.update {
                        if (it.pendingPairId == c.peerId) it.copy(pendingPairId = null) else it
                    }
                }
            }
            try { socket.close() } catch (_: Exception) {}
            refreshDevices()
            if (conns.isEmpty()) updateNotification("Listening for your paired devices on Wi-Fi")
        }
    }

    /**
     * Enter PAIRED (mutual) exactly once: announce self, then flush queued
     * user-intent messages. Callers send pair_accept BEFORE this when they
     * are the accepting side, so the peer unblocks before our features.
     */
    private fun confirmPaired(conn: Conn, reason: String) {
        synchronized(conn) {
            if (conn.paired) return
            conn.state = PairState.PAIRED
        }
        // Remember trust + clear reconnect backoff for this peer.
        val trusted = store.trusted()
        if (trusted[conn.peerId]?.pubkey != conn.pubkey) {
            trusted[conn.peerId] = Trusted(conn.peerId, conn.name, conn.type, conn.pubkey)
            store.saveTrusted(trusted)
        }
        discovered.values.firstOrNull { it.id == conn.peerId }?.let { failures.remove(it.addr) }
        AppState.update { if (it.pendingPairId == conn.peerId) it.copy(pendingPairId = null) else it }
        AppState.log("paired with ${conn.name} ($reason)")
        updateNotification("Connected to ${conn.name}")
        announceSelf(conn)
        val queued = synchronized(conn.queue) {
            val q = conn.queue.toList(); conn.queue.clear(); q
        }
        queued.forEach { sendTo(conn, it) }
        if (queued.isNotEmpty()) AppState.log("sent ${queued.size} queued message(s) to ${conn.name}")
        val replay = synchronized(conn.prePair) {
            val r = conn.prePair.values.toList(); conn.prePair.clear(); r
        }
        replay.forEach { handleMessage(conn, it) }
        refreshDevices()
    }

    fun send(peerId: String, json: JSONObject): Boolean {
        val conn = conns[peerId] ?: run {
            AppState.log("not connected — ${json.optString("type")} not sent")
            toastGated(ActionResult(json.optString("type"), false,
                "not connected — not sent"))
            return false
        }
        return sendTo(conn, json)
    }

    /**
     * UI button send with immediate feedback: "Sent — waiting for
     * desktop…" on the wire, a plain reason toast if it cannot go out.
     * The desktop's action_result ack toast then replaces the Sent toast.
     */
    fun sendWithFeedback(peerId: String, json: JSONObject, label: String): Boolean {
        val conn = conns[peerId] ?: run {
            AppState.log("not connected — $label not sent")
            toast("✗ $label: not connected — not sent", long = true)
            return false
        }
        val wasPaired = conn.paired
        val ok = sendTo(conn, json, userLabel = label)
        if (ok && wasPaired) {
            AppState.log("sent $label to ${conn.name} — waiting for desktop…")
            toast("Sent $label — waiting for desktop…")
            // Lock / view-screen must not hang on "waiting…" forever if
            // the desktop never acks (old version, hung job, dead link).
            val type = json.optString("type")
            if (type == "lock" || type == "screen_start") {
                pendingAcks.register(type, label, conn.name,
                    SystemClock.elapsedRealtime())
                mainHandler.postDelayed({ reportExpiredAcks() }, 8_500)
            }
        }
        return ok
    }

    private fun reportExpiredAcks() {
        for (p in pendingAcks.expired(SystemClock.elapsedRealtime())) {
            val reason = "no reply from ${p.peerName} in 8s — it may be on an " +
                "old GlassConnect version, or the connection dropped"
            AppState.log("✗ ${p.label}: $reason")
            toast("✗ ${p.label}: $reason", long = true)
            if (p.action == "screen_start" && lastDesktopFrameMs == 0L) {
                viewingPeer = null; viewingSinceMs = 0; screenWatchGen++
                AppState.update { it.copy(viewingDesktop = false,
                    screenStatus = "✗ No picture from ${p.peerName}: $reason") }
            }
        }
    }

    /**
     * Central outgoing gate — EVERY feature message goes through here.
     * Before mutual pairing: pair_* sends, ephemeral status is suppressed
     * (re-announced once paired), user-intent actions queue and flush on
     * pair_accept. Nothing feature-shaped reaches an unpaired peer.
     */
    private fun sendTo(conn: Conn, json: JSONObject, userLabel: String? = null): Boolean {
        val type = json.optString("type")
        return when (Pairing.gate(conn.state, type)) {
            Pairing.Gate.SEND -> try { conn.sendMsg(json); true } catch (e: Exception) {
                val reason = e.message ?: e.javaClass.simpleName
                AppState.log("send $type failed: $reason")
                // Async main-thread failures toast via Conn.onFailure; this
                // covers synchronous ones. Internal traffic stays log-only.
                if (userLabel != null) toast("✗ $userLabel: send failed: $reason", long = true)
                false
            }
            Pairing.Gate.QUEUE -> {
                synchronized(conn.queue) {
                    if (conn.queue.size >= 32) conn.queue.removeFirst()
                    conn.queue.addLast(json)
                }
                AppState.log("$type queued — will send once pairing with ${conn.name} completes")
                toastGated(ActionResult(userLabel ?: type, false,
                    "queued — will send once pairing with ${conn.name} completes"))
                true
            }
            Pairing.Gate.SUPPRESS -> {
                // Ephemeral action while unpaired/rejected: previously a
                // silent no-op (clipboard/mousepad looked dead).
                if (conn.state == PairState.REJECTED)
                    AppState.log("$type not sent — pairing was rejected")
                else AppState.log("$type not sent — not paired with ${conn.name} yet")
                // Stream/announce traffic stays log-only; user actions toast.
                if (type !in STREAM_TYPES) toastGated(ActionResult(userLabel ?: type, false,
                    if (conn.state == PairState.REJECTED)
                        "pairing was rejected — not sent"
                    else "not paired yet — not sent"))
                false
            }
        }
    }

    private fun announceSelf(conn: Conn) {
        if (!conn.paired) return // never announce to an unpaired peer
        val features = Store.FEATURES.map { it.first }.filter { store.toggle(it) }
        sendTo(conn, msg("capabilities", "features" to JSONArray(features)))
        sendTo(conn, msg("command_list", "names" to JSONArray(store.commands().map { it.name })))
        battery()?.let { (level, charging) ->
            sendTo(conn, msg("battery", "level" to level, "charging" to charging))
        }
        sendTo(conn, msg("connectivity", "signal" to -1, "network" to networkName()))
        mediaStatus()?.let { sendTo(conn, it) }
    }
    fun announceAll() { conns.values.filter { it.paired }.forEach { announceSelf(it) } }

    // ------------------------------------------------------------ pairing
    /** Local user accepted the code dialog. */
    fun pairAccept(peerId: String) {
        val conn = conns[peerId] ?: return
        if (conn.paired || conn.state != PairState.AWAITING_LOCAL_ACCEPT) return
        // pair_accept first (allowed unpaired), then features may flow.
        try { conn.sendMsg(msg("pair_accept")) } catch (e: Exception) {
            AppState.log("pair_accept send failed: ${e.message}"); return
        }
        confirmPaired(conn, "you accepted the matching code")
    }
    fun pairReject(peerId: String) {
        conns[peerId]?.let {
            it.state = PairState.REJECTED
            try { it.sendMsg(msg("pair_reject")) } catch (_: Exception) {}
        }
        AppState.update { it.copy(pendingPairId = null) }
        AppState.log("pairing rejected")
        disconnect(peerId)
    }
    fun unpair(peerId: String) {
        val trusted = store.trusted(); trusted.remove(peerId); store.saveTrusted(trusted)
        conns[peerId]?.state = PairState.REJECTED
        AppState.log("unpaired — that device must pair again with a matching code")
        disconnect(peerId); refreshDevices()
    }

    // ------------------------------------------------------------ helpers
    fun battery(): Pair<Int, Boolean>? {
        val i = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return null
        val level = i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = i.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
        val status = i.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        if (level < 0 || scale <= 0) return null
        return (level * 100 / scale) to
            (status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL)
    }
    private fun networkName(): String {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return "unknown"
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return "offline"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile data"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> "Connected"
        }
    }
    private fun hasPerm(perm: String) =
        checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED

    fun clipboardText(): String? {
        val cm = getSystemService(ClipboardManager::class.java) ?: return null
        return try { cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() } catch (_: Exception) { null }
    }
    fun setClipboard(text: String): Boolean {
        val cm = getSystemService(ClipboardManager::class.java) ?: return false
        return try {
            cm.setPrimaryClip(ClipData.newPlainText("GlassConnect", text))
            lastClipboardSent = text
            AppState.update { it.copy(lastClipboard = text) }
            true
        } catch (e: Exception) { AppState.log("clipboard set failed: ${e.message}"); false }
    }

    private fun startPeriodic() {
        thread(name = "glass-periodic", isDaemon = true) {
            var tick = 0
            while (running) {
                Thread.sleep(5000); tick++
                if (!running) break
                // Clipboard: Android blocks background reads for most apps;
                // this works while GlassConnect is foreground / IME, and the
                // UI has an explicit Send clipboard button as the reliable path.
                if (store.toggle("clipboard")) {
                    val text = clipboardText()
                    if (!text.isNullOrEmpty() && text != lastClipboardSent) {
                        lastClipboardSent = text
                        conns.values.filter { it.paired }.forEach {
                            sendTo(it, msg("clipboard", "text" to text))
                        }
                    }
                }
                if (tick % 6 == 0) {
                    battery()?.let { (level, charging) ->
                        conns.values.filter { it.paired }.forEach {
                            sendTo(it, msg("battery", "level" to level, "charging" to charging))
                            if (level <= 15 && !charging && lastBatteryAlert > 15) {
                                sendTo(it, msg("battery_alert", "level" to level))
                            }
                        }
                        lastBatteryAlert = level
                    }
                    mediaStatus()?.let { m ->
                        conns.values.filter { it.paired }.forEach { sendTo(it, m) }
                    }
                }
            }
        }
    }

    private fun mediaStatus(): JSONObject? {
        val am = getSystemService(AudioManager::class.java) ?: return null
        val volume = try {
            val max = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
            if (max > 0) am.getStreamVolume(AudioManager.STREAM_MUSIC) * 100 / max else -1
        } catch (_: Exception) { -1 }
        // Real session metadata needs the notification listener; use it when granted.
        var title = ""; var artist = ""; var playing = am.isMusicActive
        try {
            val listener = GlassNotificationListener.instance
            if (listener != null) {
                val mm = getSystemService(android.media.session.MediaSessionManager::class.java)
                val sessions = mm?.getActiveSessions(
                    android.content.ComponentName(this, GlassNotificationListener::class.java))
                val s = sessions?.firstOrNull()
                val md = s?.metadata
                if (md != null) {
                    title = md.getString(android.media.MediaMetadata.METADATA_KEY_TITLE) ?: ""
                    artist = md.getString(android.media.MediaMetadata.METADATA_KEY_ARTIST) ?: ""
                }
                playing = s?.playbackState?.state == android.media.session.PlaybackState.STATE_PLAYING || playing
            }
        } catch (_: Exception) {}
        return msg("media", "title" to title, "artist" to artist,
            "playing" to playing, "volume" to volume)
    }
    private fun mediaControl(action: String, value: Int): Outcome {
        val am = getSystemService(AudioManager::class.java)
            ?: return Outcome.fail("audio service unavailable on phone")
        val outcome = try {
            when (action) {
                "play_pause" -> if (dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE))
                    Outcome.ok("play/pause sent to phone media") else
                    Outcome.fail("could not dispatch play/pause on phone")
                "next" -> if (dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT))
                    Outcome.ok("next track sent to phone media") else
                    Outcome.fail("could not dispatch next on phone")
                "prev" -> if (dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PREVIOUS))
                    Outcome.ok("previous track sent to phone media") else
                    Outcome.fail("could not dispatch previous on phone")
                "volume_up" -> { am.adjustStreamVolume(AudioManager.STREAM_MUSIC,
                    AudioManager.ADJUST_RAISE, 0); Outcome.ok("phone volume up") }
                "volume_down" -> { am.adjustStreamVolume(AudioManager.STREAM_MUSIC,
                    AudioManager.ADJUST_LOWER, 0); Outcome.ok("phone volume down") }
                "set_volume" -> {
                    val max = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
                    am.setStreamVolume(AudioManager.STREAM_MUSIC,
                        (value.coerceIn(0, 100) * max / 100), 0)
                    Outcome.ok("phone volume set to ${value.coerceIn(0, 100)}%")
                }
                else -> Outcome.fail("unknown media action '$action'")
            }
        } catch (e: Exception) {
            Outcome.fail("media $action failed: ${e.message ?: e.javaClass.simpleName}")
        }
        if (outcome.ok) mediaStatus()?.let { m ->
            conns.values.filter { it.paired }.forEach { sendTo(it, m) } }
        return outcome
    }
    private fun dispatchMediaKey(code: Int): Boolean {
        val am = getSystemService(AudioManager::class.java) ?: return false
        am.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, code))
        am.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_UP, code))
        return true
    }

    fun forwardNotification(sbn: android.service.notification.StatusBarNotification) {
        if (!store.toggle("notifications")) return
        val label = try {
            packageManager.getApplicationLabel(
                packageManager.getApplicationInfo(sbn.packageName, 0)).toString()
        } catch (_: Exception) { sbn.packageName }
        val json = notificationJson(sbn, label)
        conns.values.filter { it.paired }.forEach { sendTo(it, json) }
    }
    fun forwardNotificationDismissed(key: String) {
        if (!store.toggle("notifications")) return
        conns.values.filter { it.paired }.forEach {
            sendTo(it, msg("notification_dismiss", "id" to key))
        }
    }
    fun onSmsReceived(address: String, body: String, date: Long) {
        if (!store.toggle("sms")) return
        AppState.update { it.copy(sms = listOf(SmsUi(address, body, date)) + it.sms) }
        conns.values.filter { it.paired }.forEach {
            sendTo(it, msg("sms_received", "address" to address, "body" to body, "date" to date))
        }
    }

    private fun ring(ring: Boolean): Outcome {
        if (!ring) {
            val was = stopRinging()
            return Outcome.ok(if (was) "phone ringing stopped"
                              else "phone was not ringing")
        }
        stopRinging()
        val generation = synchronized(NetService::class.java) {
            sharedRinging = true; ++ringGeneration
        }
        val outcome = try {
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                ?: return Outcome.fail("no alarm/ringtone sound set on phone")
                    .also { synchronized(NetService::class.java) { sharedRinging = false } }
            val rt = RingtoneManager.getRingtone(applicationContext, uri)
                ?: return Outcome.fail("could not load ringtone on phone")
                    .also { synchronized(NetService::class.java) { sharedRinging = false } }
            synchronized(NetService::class.java) { sharedRingtone = rt }
            if (Build.VERSION.SDK_INT >= 28) rt.isLooping = true
            rt.play()
            try {
                getSystemService(android.os.Vibrator::class.java)?.vibrate(
                    android.os.VibrationEffect.createWaveform(
                        longArrayOf(0, 500, 300, 500), 0))
            } catch (_: Exception) {}
            AppState.log("phone ringing (ringtone playing=${rt.isPlaying})")
            Outcome.ok("phone is ringing")
        } catch (e: Exception) {
            synchronized(NetService::class.java) { sharedRinging = false }
            AppState.log("ring failed: ${e.message}")
            Outcome.fail("ring failed: ${e.message ?: e.javaClass.simpleName}")
        }
        if (outcome.ok) {
            alertNotification("Find my phone",
                "Your paired desktop is ringing this phone. Open GlassConnect to stop.")
            // Auto-stop after 60s — generation check so an old timer can
            // never cut a newer ring short.
            thread(isDaemon = true) {
                Thread.sleep(60_000)
                if (ringGeneration == generation && sharedRinging) stopRinging()
            }
        }
        return outcome
    }

    /**
     * Actually stop the ringtone + vibration, whichever service instance
     * started it. Returns true if something was ringing. Also clears the
     * "Find my phone" alert so the phone visibly settles.
     */
    fun stopRinging(): Boolean {
        val (wasRinging, rt) = synchronized(NetService::class.java) {
            val was = sharedRinging || sharedRingtone != null
            val current = sharedRingtone
            sharedRinging = false
            sharedRingtone = null
            ringGeneration++
            was to current
        }
        try { rt?.stop() } catch (_: Exception) {}
        try { getSystemService(android.os.Vibrator::class.java)?.cancel() } catch (_: Exception) {}
        try {
            getSystemService(NotificationManager::class.java)?.cancel(
                ("Find my phone" +
                    "Your paired desktop is ringing this phone. Open GlassConnect to stop.")
                    .hashCode())
        } catch (_: Exception) {}
        if (wasRinging) AppState.log("phone ringing stopped")
        return wasRinging
    }

    // ------------------------------------------------------------ files
    fun sendFile(peerId: String, uri: Uri, feedback: Boolean = false): Outcome {
        var name = "file"; var size = 0L; var mime = contentResolver.getType(uri) ?: "application/octet-stream"
        try {
            contentResolver.query(uri, null, null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (ni >= 0) name = c.getString(ni) ?: name
                    if (si >= 0) size = c.getLong(si)
                }
            }
        } catch (_: Exception) {}
        val tid = UUID.randomUUID().toString()
        outgoingFiles[tid] = Outgoing(peerId, uri, name, size)
        val offer = msg("file_offer", "transfer_id" to tid, "name" to name,
            "size" to size, "mime" to mime)
        val sent = if (feedback) sendWithFeedback(peerId, offer, "file $name")
                   else send(peerId, offer)
        return if (sent) {
            AppState.log("offered file $name ($size bytes) — waiting for desktop to accept")
            Outcome.ok("offered file $name — waiting for desktop to accept")
        } else {
            outgoingFiles.remove(tid)
            if (feedback) toast("✗ file $name: offer not sent", long = true)
            Outcome.fail("file offer for $name not sent")
        }
    }
    private fun streamOutgoing(conn: Conn, out: Outgoing, tid: String) {
        pool.execute {
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                var seq = 0L; var total = 0L
                contentResolver.openInputStream(out.uri)?.use { input ->
                    val buf = ByteArray(256 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        val chunk = buf.copyOf(n)
                        digest.update(chunk); total += n
                        sendTo(conn, msg("file_chunk", "transfer_id" to tid, "seq" to seq++,
                            "data_b64" to Crypto.b64(chunk)))
                    }
                } ?: throw IllegalStateException("cannot open file")
                val sha = digest.digest().joinToString("") { "%02x".format(it) }
                sendTo(conn, msg("file_done", "transfer_id" to tid, "sha256" to sha))
                AppState.log("sent ${out.name} ($total bytes)")
                toast("✓ file: sent ${out.name} ($total bytes)")
            } catch (e: Exception) {
                AppState.log("file send failed: ${e.message}")
                toast("✗ file: send failed: ${e.message ?: e.javaClass.simpleName}",
                    long = true)
            }
        }
    }
    private fun saveReceived(inc: Incoming, sha: String): Outcome {
        val data = java.io.ByteArrayOutputStream()
        for ((i, entry) in inc.chunks.entries.withIndex()) {
            if (entry.key != i.toLong())
                return Outcome.fail("file transfer missing chunk $i — discarded")
            data.write(entry.value)
        }
        val bytes = data.toByteArray()
        if (sha.isNotEmpty() && Crypto.sha256Hex(bytes) != sha.lowercase())
            return Outcome.fail("file failed SHA-256 verification — discarded")
        val safeName = File(inc.name).name.ifEmpty { "received-file" }
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                    put(MediaStore.Downloads.MIME_TYPE, inc.mime)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/GlassConnect")
                }
                val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("MediaStore insert failed")
                contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
            } else {
                val dir = File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "GlassConnect")
                dir.mkdirs()
                var dest = File(dir, safeName); var n = 1
                while (dest.exists()) dest = File(dir, "$safeName.${n++}")
                dest.writeBytes(bytes)
            }
            AppState.log("file saved to Downloads/GlassConnect/$safeName")
            alertNotification("File received", safeName)
            toast("✓ file: saved to Downloads/GlassConnect/$safeName")
            return Outcome.ok("file saved to Downloads/GlassConnect/$safeName")
        } catch (e: Exception) {
            AppState.log("save file failed: ${e.message}")
            toast("✗ file: save failed: ${e.message ?: e.javaClass.simpleName}", long = true)
            return Outcome.fail("save file failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    /** Shared-folder browsing: only the folder the user picked (SAF tree). */
    private fun sharedRoot(): DocumentFile? {
        val uriStr = store.sharedFolderUri
        if (uriStr.isEmpty()) return null
        return try { DocumentFile.fromTreeUri(this, Uri.parse(uriStr)) } catch (_: Exception) { null }
    }
    private fun resolveShared(path: String): DocumentFile? {
        var cur = sharedRoot() ?: return null
        if (path.isBlank() || path == "/") return cur
        for (part in path.split('/').filter { it.isNotEmpty() && it != "." }) {
            if (part == "..") return null
            cur = cur.listFiles().firstOrNull { it.name == part } ?: return null
        }
        return cur
    }
    private fun serveFilesList(conn: Conn, path: String): Outcome {
        val dir = resolveShared(path)
        val entries = JSONArray()
        val outcome = when {
            sharedRoot() == null -> {
                AppState.log("files_list: no shared folder chosen in GlassConnect (sent empty list)")
                Outcome.fail("no shared folder chosen on phone — pick one in Setup")
            }
            dir == null -> Outcome.fail("path '$path' not in phone's shared folder")
            !dir.isDirectory -> Outcome.fail("'$path' is not a folder on phone")
            else -> {
                dir.listFiles().sortedWith(compareByDescending<DocumentFile> { it.isDirectory }
                    .thenBy { it.name?.lowercase() }).forEach { f ->
                    entries.put(JSONObject().put("name", f.name ?: "")
                        .put("is_dir", f.isDirectory).put("size", if (f.isFile) f.length() else 0))
                }
                Outcome.ok("listed ${entries.length()} item(s) from phone shared folder")
            }
        }
        sendTo(conn, msg("files_list", "path" to path, "entries" to entries))
        return outcome
    }

    // ------------------------------------------------------------ screen
    /**
     * Consent granted in MainActivity. Order matters on Android 14/15:
     * promote to a mediaProjection foreground service FIRST (only legal
     * now that consent exists), then getMediaProjection inside
     * ScreenShare.start. Every failure demotes, toasts, and acks the
     * desktop with the plain reason — never a silent dead button.
     */
    fun startPhoneShare(resultCode: Int, data: Intent) {
        val peer = screenPeer ?: AppState.flow.value.selectedId
        val conn = peer?.let { conns[it] }
        if (conn == null || !conn.paired) {
            AppState.log("pair/connect first, then share screen")
            toast("✗ screen share: pair/connect first", long = true)
            AppState.update { it.copy(pendingScreenPeer = null, screenStatus = "") }
            return
        }
        screenPeer = peer
        val quality = AppState.flow.value.pendingScreenQuality
        if (!startForegroundWith(mediaProjectionType(),
                "Sharing this phone's screen to ${conn.name} — open GlassConnect to stop")) {
            val reason = "Android would not start the screen-sharing " +
                "foreground service — approve again from the desktop's View button"
            AppState.log("✗ screen share: $reason")
            toast("✗ screen share: $reason", long = true)
            ack(conn, "screen_start", false, reason)
            AppState.update { it.copy(pendingScreenPeer = null, screenStatus = "") }
            screenPeer = null
            return
        }
        lateinit var share: ScreenShare
        share = ScreenShare(this,
            sendFrame = { seq, w, h, jpeg ->
                sendTo(conn, msg("screen_frame", "seq" to seq, "width" to w, "height" to h,
                    "jpeg_b64" to Crypto.b64(jpeg)))
            },
            onStopped = { reason -> onPhoneShareStopped(share, conn, reason) })
        screenShare = share
        val error = share.start(resultCode, data, 1600, quality)
        if (error == null) {
            AppState.update { it.copy(pendingScreenPeer = null) }
            toast("✓ screen share: sharing phone screen to ${conn.name}")
            ack(conn, "screen_start", true,
                "sharing phone screen ${share.width}x${share.height}")
            // Capture can "start" yet produce nothing (single-app pick of
            // a closed app, secure surface). Say so instead of leaving a
            // frozen/blank picture on the desktop.
            mainHandler.postDelayed({
                if (screenShare === share && share.running.get() &&
                    share.framesSent.get() == 0L) {
                    val reason = "phone screen capture produced no picture in 6s — " +
                        "if Android asked, choose Entire screen, then try again"
                    AppState.log("✗ screen share: $reason")
                    toast("✗ screen share: $reason", long = true)
                    ack(conn, "screen_start", false, reason)
                    stopPhoneShare(notifyPeer = true)
                }
            }, 6_000)
        } else {
            AppState.log("✗ screen share: $error")
            toast("✗ screen share: $error", long = true)
            ack(conn, "screen_start", false, error)
            stopPhoneShare(notifyPeer = false)
        }
    }

    /** Projection stopped under us (system chip, screen lock, dead link). */
    private fun onPhoneShareStopped(share: ScreenShare, conn: Conn, reason: String) {
        if (screenShare !== share) return // owner-initiated stop already ran
        screenShare = null; screenPeer = null
        startForegroundWith(connectedDeviceType(),
            "Listening for your paired devices on Wi-Fi")
        AppState.update { it.copy(pendingScreenPeer = null, sharingPhone = false,
            screenStatus = if (it.viewingDesktop) it.screenStatus else "") }
        AppState.log("screen share stopped: $reason")
        toast("✗ screen share: $reason", long = true)
        // Tell the desktop to drop the stale picture / viewing state.
        if (conns[conn.peerId] === conn && conn.paired)
            sendTo(conn, msg("screen_stop"))
    }

    /** User declined/ignored the request: the desktop must hear about it
     *  instead of waiting on a picture that will never come. */
    fun declinePhoneShare(reason: String) {
        val conn = screenPeer?.let { conns[it] }
        AppState.log("screen sharing declined: $reason")
        toast("Screen sharing declined — $reason")
        if (conn != null && conn.paired)
            ack(conn, "screen_start", false, "screen sharing declined on phone ($reason)")
        screenPeer = null
        AppState.update { it.copy(pendingScreenPeer = null,
            screenStatus = if (it.viewingDesktop) it.screenStatus else "") }
    }

    fun stopPhoneShare(notifyPeer: Boolean = true) {
        val share = screenShare; screenShare = null
        val peer = screenPeer; screenPeer = null
        share?.stop()
        // Drop the mediaProjection type: it is only legal while a
        // consented capture session is live, and the next session needs
        // a fresh consent dialog anyway.
        if (running) startForegroundWith(connectedDeviceType(),
            "Listening for your paired devices on Wi-Fi")
        AppState.update { it.copy(pendingScreenPeer = null, sharingPhone = false) }
        if (notifyPeer && share != null) {
            peer?.let { conns[it] }?.takeIf { it.paired }
                ?.let { sendTo(it, msg("screen_stop")) }
        }
    }

    fun viewDesktop(peerId: String, start: Boolean): Boolean {
        return if (start) {
            val ok = sendWithFeedback(peerId,
                msg("screen_start", "width" to 1280, "height" to 720, "quality" to 65),
                "view desktop screen")
            if (ok) {
                viewingPeer = peerId
                viewingSinceMs = SystemClock.elapsedRealtime()
                lastDesktopFrameMs = 0; stallWarned = false
                AppState.update { it.copy(viewingDesktop = true,
                    screenStatus = "Waiting for desktop screen frames…") }
                scheduleFrameWatchdog()
            }
            ok
        } else {
            val ok = sendWithFeedback(peerId, msg("screen_stop"), "stop viewing")
            viewingPeer = null; viewingSinceMs = 0; lastDesktopFrameMs = 0
            viewingStoppedMs = SystemClock.elapsedRealtime()
            screenWatchGen++
            pendingAcks.cancel("screen_start")
            AppState.update { it.copy(viewingDesktop = false, screenBitmap = null,
                screenStatus = "") }
            ok
        }
    }

    /** No-frames timeout + stall warning while viewing the desktop. */
    private fun scheduleFrameWatchdog() {
        val gen = ++screenWatchGen
        mainHandler.postDelayed({ frameWatchdogTick(gen) }, 2_000)
    }

    private fun frameWatchdogTick(gen: Int) {
        if (gen != screenWatchGen || viewingPeer == null) return
        val peerName = viewingPeer?.let { conns[it]?.name } ?: "desktop"
        when (frameWatch(SystemClock.elapsedRealtime(),
                viewingSinceMs, lastDesktopFrameMs)) {
            FrameWatch.NO_FRAMES -> {
                val reason = "no picture from $peerName after 8s — check " +
                    "\"Share this desktop's screen\" is on in its Settings, " +
                    "then tap View desktop screen again"
                AppState.log("✗ view desktop screen: $reason")
                toast("✗ view desktop screen: $reason", long = true)
                viewingPeer?.let { conns[it] }?.takeIf { it.paired }
                    ?.let { sendTo(it, msg("screen_stop")) }
                viewingPeer = null; viewingSinceMs = 0
                pendingAcks.cancel("screen_start")
                AppState.update { it.copy(viewingDesktop = false,
                    screenStatus = "✗ $reason") }
            }
            FrameWatch.STALLED -> {
                if (!stallWarned) {
                    stallWarned = true
                    val reason = "desktop picture stalled — no new frame " +
                        "from $peerName for 10s (last picture kept)"
                    AppState.log("✗ view desktop screen: $reason")
                    toast("✗ view desktop screen: $reason", long = true)
                    AppState.update { it.copy(screenStatus = "✗ $reason") }
                }
                mainHandler.postDelayed({ frameWatchdogTick(gen) }, 2_000)
            }
            FrameWatch.OK -> mainHandler.postDelayed({ frameWatchdogTick(gen) }, 2_000)
        }
    }

    // ------------------------------------------------------------ incoming
    private fun handleMessage(conn: Conn, json: JSONObject) {
        if (conn.superseded || conns[conn.peerId] !== conn) return // stale duplicate
        val type = json.optString("type")
        fun on(feature: String) = store.toggle(feature)
        when (type) {
            "pair_request" -> {
                when {
                    conn.paired -> {
                        // Idempotent re-confirm (asymmetric trust heal):
                        // peer asks again because it never saved trust.
                        try { conn.sendMsg(msg("pair_accept")) } catch (_: Exception) {}
                        announceSelf(conn)
                    }
                    conn.trust == "trusted" -> {
                        // Known key, already user-approved once: auto-accept
                        // so trusted reconnects need no dialog either side.
                        try { conn.sendMsg(msg("pair_accept")) } catch (_: Exception) {}
                        confirmPaired(conn, "trusted device reconnected")
                    }
                    else -> {
                        conn.state = PairState.AWAITING_LOCAL_ACCEPT
                        AppState.update { it.copy(pendingPairId = conn.peerId, selectedId = conn.peerId) }
                        AppState.log("pair request from ${json.optString("name", conn.name)} — code ${conn.pairingCode}")
                        alertNotification("GlassConnect pairing",
                            "${conn.name} wants to pair. Code ${conn.pairingCode} — open GlassConnect to accept only if it matches.")
                        refreshDevices()
                    }
                }
            }
            "pair_accept" -> {
                // Only meaningful as the answer to OUR pair_request; an
                // unsolicited accept must never create trust.
                when {
                    conn.paired -> announceSelf(conn) // idempotent re-confirm
                    conn.sentPairRequest -> confirmPaired(conn, "${conn.name} accepted")
                    else -> AppState.log("ignored unsolicited pair_accept from ${conn.name}")
                }
            }
            "pair_reject" -> {
                conn.state = PairState.REJECTED
                synchronized(conn.queue) { conn.queue.clear() }
                AppState.log("pairing rejected by ${conn.name} — not retrying automatically")
                discovered.values.firstOrNull { it.id == conn.peerId }?.let {
                    failures[it.addr] = (failures[it.addr] ?: 0) + 1
                    lastAttempt[it.addr] = System.currentTimeMillis()
                }
                refreshDevices()
                disconnect(conn.peerId)
            }
            "action_result" -> {
                // Desktop ack for something we sent: toast + log, throttled
                // for pointer-stream/repeat results. Never ack an ack.
                val result = ActionResult.parse(json)
                pendingAcks.acked(result.action)
                val decision = ackGate.decide(result, SystemClock.uptimeMillis())
                if (decision.log) AppState.log(result.format())
                if (decision.toast) toast(result.format(), long = !result.ok)
                // A refused view-desktop must clear the waiting state, or
                // the Screen tab sits on "Waiting for frames…" forever.
                if (result.action == "screen_start" && viewingPeer == conn.peerId) {
                    if (!result.ok && lastDesktopFrameMs == 0L) {
                        viewingPeer = null; viewingSinceMs = 0
                        lastDesktopFrameMs = 0; screenWatchGen++
                        AppState.update { it.copy(viewingDesktop = false,
                            screenBitmap = null,
                            screenStatus = "✗ ${conn.name} will not share its " +
                                "screen: ${result.message}") }
                    } else if (lastDesktopFrameMs == 0L) {
                        AppState.update { it.copy(screenStatus =
                            "${conn.name} is sharing — waiting for the first picture…") }
                    }
                }
            }
            "ping" -> {
                AppState.log("ping from ${conn.name}: ${json.optString("msg")}")
                sendTo(conn, msg("pong"))
                ack(conn, "ping", true, "pong from phone")
                alertNotification("GlassConnect ping", json.optString("msg"))
                toast("Ping from ${conn.name}: ${json.optString("msg")}")
                try { ToneGenerator(AudioManager.STREAM_NOTIFICATION, 60)
                    .startTone(ToneGenerator.TONE_PROP_BEEP, 200) } catch (_: Exception) {}
            }
            "pong" -> {
                AppState.log("✓ pong received from ${conn.name}")
                toast("✓ pong from ${conn.name}")
            }
            "battery" -> {
                val d = discovered[conn.peerId]
                if (d != null) discovered[conn.peerId] = d.copy(
                    battery = "${json.optInt("level")}%${if (json.optBoolean("charging")) " charging" else ""}")
                refreshDevices()
            }
            "battery_alert" -> alertNotification("${conn.name} battery low", "${json.optInt("level")}%")
            "notification" -> {
                if (!on("notifications")) return
                val actions = mutableListOf<String>()
                json.optJSONArray("actions")?.let { a -> for (i in 0 until a.length()) actions.add(a.optString(i)) }
                val notif = NotifUi(conn.peerId, json.optString("id"), json.optString("app"),
                    json.optString("title"), json.optString("text"), actions)
                AppState.update { it.copy(notifications =
                    (listOf(notif) + it.notifications.filter { n -> n.id != notif.id }).take(50)) }
                alertNotification("${notif.app}: ${notif.title}", notif.text)
            }
            "notification_action" -> {
                if (!featureOn(conn, "notification_action", "notifications")) return
                val listener = GlassNotificationListener.instance
                val outcome = when {
                    listener == null -> Outcome.fail(
                        "notification sync listener is off on phone — enable it in Setup")
                    listener.runAction(json.optString("id"),
                        json.optInt("action_index"), json.optString("text")) ->
                        Outcome.ok("notification action run on phone")
                    else -> Outcome.fail(
                        "notification action could not run (expired, or reply text missing)")
                }
                AppState.log(outcome.message)
                if (!outcome.ok) toast("✗ notification_action: ${outcome.message}", long = true)
                ack(conn, "notification_action", outcome)
            }
            "notification_dismiss" -> {
                if (!featureOn(conn, "notification_dismiss", "notifications")) return
                val listener = GlassNotificationListener.instance
                listener?.dismiss(json.optString("id"))
                AppState.update { it.copy(notifications =
                    it.notifications.filter { n -> n.id != json.optString("id") }) }
                ack(conn, "notification_dismiss",
                    if (listener != null) Outcome.ok("notification dismissed on phone")
                    else Outcome.fail("notification sync listener is off on phone — enable it in Setup"))
            }
            "clipboard" -> {
                if (!featureOn(conn, "clipboard", "clipboard")) return
                val text = json.optString("text")
                val outcome = when {
                    text.isEmpty() -> Outcome.fail("empty clipboard text received")
                    setClipboard(text) -> Outcome.ok("clipboard set on phone")
                    else -> Outcome.fail("could not set phone clipboard")
                }
                if (outcome.ok) {
                    AppState.log("clipboard received from ${conn.name}")
                    toast("✓ clipboard: received from ${conn.name}")
                } else toast("✗ clipboard: ${outcome.message}", long = true)
                ack(conn, "clipboard", outcome)
            }
            "share_text" -> {
                if (!featureOn(conn, "share_text", "share")) return
                val text = json.optString("text")
                val outcome = when {
                    text.isEmpty() -> Outcome.fail("empty shared text received")
                    setClipboard(text) -> Outcome.ok("shared text copied on phone")
                    else -> Outcome.fail("could not copy shared text on phone")
                }
                if (outcome.ok) {
                    alertNotification("Shared text (copied)", text)
                    AppState.log("shared text: $text")
                    toast("✓ share_text: copied on phone")
                } else toast("✗ share_text: ${outcome.message}", long = true)
                ack(conn, "share_text", outcome)
            }
            "share_url" -> {
                if (!featureOn(conn, "share_url", "share")) return
                val url = json.optString("url")
                val outcome = when {
                    !(url.startsWith("http://") || url.startsWith("https://")) ->
                        Outcome.fail("shared URL rejected (not http/https)")
                    else -> try {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        Outcome.ok("opened URL on phone")
                    } catch (e: Exception) {
                        Outcome.fail("open URL failed: ${e.message ?: e.javaClass.simpleName}")
                    }
                }
                AppState.log("share_url: ${outcome.message}")
                toast("${if (outcome.ok) "✓" else "✗"} share_url: ${outcome.message}",
                    long = !outcome.ok)
                ack(conn, "share_url", outcome)
            }
            "file_offer" -> {
                val tid = json.optString("transfer_id")
                if (!on("files")) {
                    sendTo(conn, msg("file_reject", "transfer_id" to tid))
                    ack(conn, "file_offer", Outcome.featureOff("File transfer & browsing"))
                    toastGated(ActionResult("file_offer", false,
                        "file transfer is off on this phone — turn it on in Setup"))
                    return
                }
                incomingFiles[tid] = Incoming(json.optString("name"), json.optLong("size"),
                    json.optString("mime", "application/octet-stream"))
                AppState.log("receiving file ${json.optString("name")} (${json.optLong("size")} bytes)")
                toast("Receiving file ${json.optString("name")} from ${conn.name}…")
                sendTo(conn, msg("file_accept", "transfer_id" to tid))
                ack(conn, "file_offer", true,
                    "receiving file ${json.optString("name")} on phone")
            }
            "file_accept" -> {
                val tid = json.optString("transfer_id")
                val out = outgoingFiles.remove(tid)
                if (out != null) {
                    AppState.log("${conn.name} accepted file ${out.name} — sending")
                    toast("✓ file: ${conn.name} accepted ${out.name} — sending…")
                    streamOutgoing(conn, out, tid)
                } else {
                    AppState.log("file_accept for unknown transfer from ${conn.name}")
                    toast("✗ file: desktop accepted an unknown transfer", long = true)
                }
            }
            "file_reject" -> {
                val out = outgoingFiles.remove(json.optString("transfer_id"))
                AppState.log("${conn.name} rejected file offer${out?.let { " (${it.name})" } ?: ""}")
                toast("✗ file: ${conn.name} rejected ${out?.name ?: "the file offer"}",
                    long = true)
            }
            "file_chunk" -> {
                val tid = json.optString("transfer_id")
                val inc = incomingFiles[tid] ?: run {
                    ack(conn, "file_chunk", false, "chunk for unknown file transfer on phone")
                    return
                }
                try {
                    val data = Crypto.unb64(json.optString("data_b64"))
                    val seq = json.optLong("seq")
                    if (!inc.chunks.containsKey(seq)) inc.received += data.size
                    inc.chunks[seq] = data
                    if (inc.received == inc.size || inc.received % (1024 * 1024) < 256 * 1024) {
                        sendTo(conn, msg("file_progress", "transfer_id" to tid, "received" to inc.received))
                    }
                } catch (e: Exception) {
                    AppState.log("file chunk error: ${e.message}")
                    ack(conn, "file_chunk", false,
                        "file chunk error: ${e.message ?: e.javaClass.simpleName}")
                }
            }
            "file_done" -> {
                val inc = incomingFiles.remove(json.optString("transfer_id"))
                if (inc == null) {
                    ack(conn, "file_done", false, "unknown file transfer on phone")
                    return
                }
                ack(conn, "file_done", saveReceived(inc, json.optString("sha256")))
            }
            "file_progress" -> AppState.log("${conn.name} received ${json.optLong("received")} bytes")
            "sms_list_request" -> {
                if (!on("sms")) {
                    sendTo(conn, msg("sms_list", "threads" to JSONArray()))
                    ack(conn, "sms_list_request", Outcome.featureOff("SMS view/send"))
                    return
                }
                val (threads, outcome) = smsThreads()
                sendTo(conn, msg("sms_list", "threads" to threads))
                ack(conn, "sms_list_request", outcome)
            }
            "sms_list" -> {
                val list = mutableListOf<SmsUi>()
                json.optJSONArray("threads")?.let { a ->
                    for (i in 0 until a.length()) {
                        val o = a.optJSONObject(i) ?: continue
                        list.add(SmsUi(o.optString("address"), o.optString("body"), o.optLong("date")))
                    }
                }
                AppState.update { it.copy(sms = list) }
                AppState.log("received ${list.size} SMS threads")
            }
            "sms_send" -> {
                if (!featureOn(conn, "sms_send", "sms")) return
                val outcome = sendSms(json.optString("address"), json.optString("body"))
                toast("${if (outcome.ok) "✓" else "✗"} sms_send: ${outcome.message}",
                    long = !outcome.ok)
                ack(conn, "sms_send", outcome)
            }
            "sms_received" -> {
                if (!on("sms")) return
                alertNotification("SMS from ${json.optString("address")}", json.optString("body"))
                AppState.update { it.copy(sms = listOf(SmsUi(json.optString("address"),
                    json.optString("body"), json.optLong("date"))) + it.sms) }
            }
            "telephony" -> {
                alertNotification("Call ${json.optString("event")}",
                    "${json.optString("name")} ${json.optString("number")}")
                AppState.log("telephony ${json.optString("event")}: ${json.optString("name")} ${json.optString("number")}")
            }
            "media" -> AppState.update { it.copy(media =
                "${json.optString("title")} — ${json.optString("artist")} " +
                "(${if (json.optBoolean("playing")) "playing" else "paused"}" +
                (if (json.optInt("volume", -1) >= 0) ", volume ${json.optInt("volume")}" else "") + ")") }
            "media_control" -> {
                val action = json.optString("action")
                if (!featureOn(conn, "media_control", "media")) return
                val outcome = mediaControl(action, json.optInt("value"))
                AppState.log("media_control $action: ${outcome.message}")
                if (!outcome.ok) toast("✗ media_control: ${outcome.message}", long = true)
                ack(conn, "media_control", outcome)
            }
            "remote_input" -> {
                val kind = json.optString("kind")
                // mouse_move acks are stream-gated inside ack().
                if (!featureOn(conn, "remote_input:$kind", "remote_input")) return
                val outcome = applyRemoteInput(json)
                if (!outcome.ok) toastGated(
                    ActionResult("remote_input:$kind", false, outcome.message))
                ack(conn, "remote_input:$kind", outcome)
            }
            "presentation" -> {
                if (!featureOn(conn, "presentation", "presentation")) return
                val outcome = applyPresentation(json.optString("action"))
                AppState.log("presentation ${json.optString("action")}: ${outcome.message}")
                if (!outcome.ok) toast("✗ presentation: ${outcome.message}", long = true)
                ack(conn, "presentation", outcome)
            }
            "find_phone" -> {
                if (!featureOn(conn, "find_phone", "find")) return
                val wantRing = json.optBoolean("ring", true)
                val outcome = ring(wantRing)
                AppState.log("find-my-phone ${if (wantRing) "ring" else "stop"} " +
                    "from ${conn.name}: ${outcome.message}")
                toast("${if (outcome.ok) "✓" else "✗"} find_phone: ${outcome.message}" +
                    if (wantRing && outcome.ok) " — tap Stop phone ringing to stop" else "",
                    long = !outcome.ok)
                ack(conn, "find_phone", outcome)
            }
            "run_command" -> {
                if (!featureOn(conn, "run_command", "run_commands")) return
                val outcome = runAllowlisted(json.optString("name"))
                toast("${if (outcome.ok) "✓" else "✗"} run_command: ${outcome.message}",
                    long = !outcome.ok)
                ack(conn, "run_command", outcome)
            }
            "command_list" -> {
                val names = mutableListOf<String>()
                json.optJSONArray("names")?.let { a -> for (i in 0 until a.length()) names.add(a.optString(i)) }
                discovered[conn.peerId]?.let { discovered[conn.peerId] = it.copy(commandNames = names) }
                refreshDevices()
            }
            "lock" -> {
                if (!featureOn(conn, "lock", "lock_remote")) return
                val svc = GlassAccessibilityService.instance
                val outcome = when {
                    svc == null -> Outcome.fail(
                        "remote-control accessibility is off on phone — enable it in Setup")
                    svc.lock() -> Outcome.ok("phone locked")
                    else -> Outcome.fail("phone refused the lock action")
                }
                AppState.log("lock from ${conn.name}: ${outcome.message}")
                // Success locks the screen (toast would be invisible);
                // failure must be visible on the phone too.
                if (!outcome.ok) toast("✗ lock: ${outcome.message}", long = true)
                ack(conn, "lock", outcome)
            }
            "connectivity" -> {
                discovered[conn.peerId]?.let {
                    discovered[conn.peerId] = it.copy(connectivity = json.optString("network"))
                }
                refreshDevices()
            }
            "files_list_request" -> {
                if (!on("files")) {
                    sendTo(conn, msg("files_list", "path" to json.optString("path"),
                        "entries" to JSONArray()))
                    ack(conn, "files_list_request",
                        Outcome.featureOff("File transfer & browsing"))
                    return
                }
                ack(conn, "files_list_request",
                    serveFilesList(conn, json.optString("path")))
            }
            "files_list" -> {
                val entries = mutableListOf<FileEntryUi>()
                json.optJSONArray("entries")?.let { a ->
                    for (i in 0 until a.length()) {
                        val o = a.optJSONObject(i) ?: continue
                        entries.add(FileEntryUi(o.optString("name"), o.optBoolean("is_dir"), o.optLong("size")))
                    }
                }
                AppState.update { it.copy(remotePath = json.optString("path"), remoteEntries = entries) }
            }
            "files_download" -> {
                if (!featureOn(conn, "files_download", "files")) return
                val file = resolveShared(json.optString("path"))
                if (file == null || !file.isFile) {
                    val outcome = Outcome.fail(
                        if (sharedRoot() == null)
                            "no shared folder chosen on phone — pick one in Setup"
                        else "file not in phone's shared folder")
                    AppState.log("files_download rejected: ${outcome.message}")
                    toast("✗ files_download: ${outcome.message}", long = true)
                    ack(conn, "files_download", outcome)
                    return
                }
                ack(conn, "files_download", sendFile(conn.peerId, file.uri))
            }
            "screen_start" -> {
                if (!featureOn(conn, "screen_start", "screen_view")) return
                val share = screenShare
                when {
                    share != null && share.running.get() && screenPeer == conn.peerId ->
                        ack(conn, "screen_start", true,
                            "already sharing phone screen ${share.width}x${share.height}")
                    share != null && share.running.get() ->
                        ack(conn, "screen_start", false,
                            "phone screen is already being shared to another device")
                    else -> {
                        screenPeer = conn.peerId
                        AppState.update { it.copy(pendingScreenPeer = conn.peerId,
                            pendingScreenQuality = json.optInt("quality", 70),
                            screenStatus = "${conn.name} wants to view this phone's screen — approve in GlassConnect") }
                        alertNotification("Screen view request",
                            "${conn.name} wants to view/control this phone. Open GlassConnect to approve or ignore.")
                        AppState.log("${conn.name} requested phone screen — waiting for your approval")
                        toast("${conn.name} wants to view this phone's screen — approve in GlassConnect",
                            long = true)
                        ack(conn, "screen_start", true,
                            "waiting for approval on phone to share its screen")
                    }
                }
            }
            "screen_stop" -> {
                // Peer stopped viewing us and/or stopped sharing to us.
                // Never echo screen_stop back (that would ping-pong).
                val wasSharing = screenShare?.running?.get() == true
                val wasViewing = viewingPeer == conn.peerId
                if (screenPeer == conn.peerId) stopPhoneShare(notifyPeer = false)
                if (wasViewing) {
                    viewingPeer = null; viewingSinceMs = 0; lastDesktopFrameMs = 0
                    viewingStoppedMs = SystemClock.elapsedRealtime()
                    screenWatchGen++
                }
                AppState.update { it.copy(
                    viewingDesktop = if (wasViewing) false else it.viewingDesktop,
                    screenBitmap = if (wasViewing) null else it.screenBitmap,
                    screenStatus = "") }
                AppState.log("screen stopped by ${conn.name}")
                toast("✓ screen_stop: screen sharing stopped")
                ack(conn, "screen_stop", true, when {
                    wasSharing && wasViewing -> "phone screen sharing and desktop viewing stopped"
                    wasSharing -> "phone screen sharing stopped"
                    wasViewing -> "desktop viewing stopped on phone"
                    else -> "no screen sharing was active on phone"
                })
            }
            "screen_frame" -> {
                if (!on("screen_share")) {
                    // Frames arriving while the toggle is off used to be
                    // dropped silently — the user just saw no picture.
                    val label = Store.FEATURES.firstOrNull { it.first == "screen_share" }
                        ?.second ?: "screen_share"
                    val reason = "$label is off on this phone — turn it on in Setup"
                    toastGated(ActionResult("screen_frame", false, reason))
                    AppState.update { it.copy(screenStatus = "✗ $reason") }
                    return
                }
                // In-flight frames just after Stop viewing must not
                // resurrect the picture; a desktop pushing its screen
                // unprompted (Share this desktop) still works after that.
                if (viewingPeer == null && viewingStoppedMs > 0 &&
                    SystemClock.elapsedRealtime() - viewingStoppedMs < 2_000) return
                try {
                    val jpeg = Crypto.unb64(json.optString("jpeg_b64"))
                    val bmp = if (jpeg.isEmpty()) null
                        else BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size)
                    if (bmp == null) {
                        val reason = "desktop sent a picture this phone " +
                            "could not decode (${jpeg.size} bytes)"
                        AppState.log("bad screen frame: $reason")
                        toastGated(ActionResult("screen_frame", false, reason))
                        if (lastDesktopFrameMs == 0L) AppState.update {
                            it.copy(screenStatus = "✗ $reason") }
                    } else {
                        val firstFrame = lastDesktopFrameMs == 0L
                        lastDesktopFrameMs = SystemClock.elapsedRealtime()
                        stallWarned = false
                        if (viewingPeer == null) {
                            // Desktop pushed its screen unprompted.
                            viewingPeer = conn.peerId
                            viewingSinceMs = lastDesktopFrameMs
                            scheduleFrameWatchdog()
                        }
                        if (firstFrame) pendingAcks.acked("screen_start")
                        AppState.update { it.copy(screenBitmap = bmp,
                            screenSeq = json.optLong("seq"), viewingDesktop = true,
                            screenStatus = "Desktop screen ${json.optInt("width")}x${json.optInt("height")} — tap/drag to control") }
                    }
                } catch (e: Exception) {
                    val reason = "bad desktop picture: ${e.message ?: e.javaClass.simpleName}"
                    AppState.log(reason)
                    toastGated(ActionResult("screen_frame", false, reason))
                }
            }
            "screen_input" -> {
                val kind = json.optString("kind")
                if (!featureOn(conn, "screen_input:$kind", "screen_view")) return
                val outcome = applyScreenInput(json)
                if (!outcome.ok) toastGated(
                    ActionResult("screen_input:$kind", false, outcome.message))
                ack(conn, "screen_input:$kind", outcome)
            }
            "settings_sync" -> {
                AppState.log("peer settings_sync received (not auto-applied)")
                ack(conn, "settings_sync", false,
                    "settings sync is not auto-applied on phone")
            }
            "capabilities" -> {
                val features = mutableListOf<String>()
                json.optJSONArray("features")?.let { a -> for (i in 0 until a.length()) features.add(a.optString(i)) }
                discovered[conn.peerId]?.let { discovered[conn.peerId] = it.copy(capabilities = features) }
                refreshDevices()
            }
            else -> {
                AppState.log("unknown message type $type from ${conn.name}")
                ack(conn, type.ifBlank { "unknown" }, false,
                    "unknown message type '$type' on phone")
            }
        }
    }

    private fun smsThreads(): Pair<JSONArray, Outcome> {
        val out = JSONArray()
        if (!hasPerm(android.Manifest.permission.READ_SMS)) {
            AppState.log("SMS list requested but READ_SMS not granted — grant it in Setup")
            return out to Outcome.fail(
                "READ_SMS not granted on phone — grant it in Setup")
        }
        try {
            contentResolver.query(Telephony.Sms.Inbox.CONTENT_URI,
                arrayOf(Telephony.Sms._ID, Telephony.Sms.ADDRESS, Telephony.Sms.BODY,
                    Telephony.Sms.DATE, Telephony.Sms.READ),
                null, null, Telephony.Sms.DATE + " DESC")?.use { c ->
                var count = 0
                while (c.moveToNext() && count < 50) {
                    out.put(JSONObject()
                        .put("id", c.getString(0) ?: "")
                        .put("address", c.getString(1) ?: "")
                        .put("body", c.getString(2) ?: "")
                        .put("date", c.getLong(3))
                        .put("read", c.getInt(4) != 0))
                    count++
                }
            }
            return out to Outcome.ok("sent ${out.length()} SMS thread(s) from phone")
        } catch (e: Exception) {
            AppState.log("SMS read failed: ${e.message}")
            return out to Outcome.fail(
                "SMS read failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }
    fun sendSms(address: String, body: String): Outcome {
        if (address.isBlank() || body.isBlank()) {
            AppState.log("SMS needs address + message")
            return Outcome.fail("SMS needs an address and a message")
        }
        if (!hasPerm(android.Manifest.permission.SEND_SMS)) {
            AppState.log("SMS send blocked — SEND_SMS not granted (Setup screen)")
            return Outcome.fail("SEND_SMS not granted on phone — grant it in Setup")
        }
        return try {
            @Suppress("DEPRECATION")
            val sms = if (Build.VERSION.SDK_INT >= 31) getSystemService(SmsManager::class.java)
                      else SmsManager.getDefault()
            val parts = sms.divideMessage(body)
            if (parts.size > 1) sms.sendMultipartTextMessage(address, null, parts, null, null)
            else sms.sendTextMessage(address, null, body, null, null)
            AppState.log("SMS sent to $address")
            Outcome.ok("SMS sent from phone to $address")
        } catch (e: Exception) {
            AppState.log("SMS send failed: ${e.message}")
            Outcome.fail("SMS send failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun displaySize(): Pair<Float, Float> {
        val wm = getSystemService(android.view.WindowManager::class.java)
        val metrics = android.util.DisplayMetrics()
        @Suppress("DEPRECATION") wm?.defaultDisplay?.getRealMetrics(metrics)
        return metrics.widthPixels.toFloat().coerceAtLeast(1f) to
            metrics.heightPixels.toFloat().coerceAtLeast(1f)
    }
    private val accessibilityOff = Outcome.fail(
        "remote-control accessibility is off on phone — enable it in Setup")

    private fun applyScreenInput(json: JSONObject): Outcome {
        val svc = GlassAccessibilityService.instance ?: run {
            AppState.log("screen input ignored — remote-control accessibility is off")
            return accessibilityOff
        }
        val (w, h) = displaySize()
        fun px(v: Double, max: Float) = if (v <= 1.0) (v * max).toFloat() else v.toFloat()
        val kind = json.optString("kind")
        val done = when (kind) {
            "tap" -> svc.tap(px(json.optDouble("x"), w), px(json.optDouble("y"), h))
            "swipe" -> svc.swipe(px(json.optDouble("x"), w), px(json.optDouble("y"), h),
                px(json.optDouble("x2"), w), px(json.optDouble("y2"), h))
            "back" -> svc.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
            "home" -> svc.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_HOME)
            "recents" -> svc.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_RECENTS)
            "text" -> svc.typeText(json.optString("text"))
            "key" -> svc.key(json.optString("key"))
            else -> return Outcome.fail("unknown screen_input kind '$kind'")
        }
        return when {
            done -> Outcome.ok("screen $kind done on phone")
            kind == "text" || kind == "key" -> Outcome.fail(
                "type failed — tap a text field on the phone first")
            else -> Outcome.fail("phone refused screen $kind")
        }
    }
    private fun applyRemoteInput(json: JSONObject): Outcome {
        val kind = json.optString("kind")
        // Even mouse_move fails without accessibility: the virtual pointer
        // is invisible and the following click would silently do nothing,
        // so ack the real reason (throttled for move streams in ack()).
        val svc = GlassAccessibilityService.instance
        if (svc == null) {
            AppState.log("remote input ignored — remote-control accessibility is off")
            return accessibilityOff
        }
        val (w, h) = displaySize()
        return when (kind) {
            "mouse_move" -> {
                pointerX = (pointerX + (json.optDouble("dx") / w).toFloat()).coerceIn(0f, 1f)
                pointerY = (pointerY + (json.optDouble("dy") / h).toFloat()).coerceIn(0f, 1f)
                if (json.optDouble("x") != 0.0 || json.optDouble("y") != 0.0) {
                    pointerX = json.optDouble("x").toFloat().coerceIn(0f, 1f)
                    pointerY = json.optDouble("y").toFloat().coerceIn(0f, 1f)
                }
                Outcome.ok("pointer moved on phone")
            }
            "mouse_click" -> if (svc!!.tap(pointerX * w, pointerY * h))
                Outcome.ok("clicked on phone") else Outcome.fail("phone refused the click")
            "scroll" -> {
                val dy = json.optDouble("dy").toFloat()
                if (svc!!.swipe(w / 2, h / 2, w / 2, (h / 2 - dy * 4).coerceIn(0f, h)))
                    Outcome.ok("scrolled on phone") else Outcome.fail("phone refused scroll")
            }
            "text" -> if (svc!!.typeText(json.optString("text")))
                Outcome.ok("typed on phone")
                else Outcome.fail("type failed — tap a text field on the phone first")
            "key" -> if (svc!!.key(json.optString("key")))
                Outcome.ok("key '${json.optString("key")}' done on phone")
                else Outcome.fail("key '${json.optString("key")}' failed — tap a text field on the phone first")
            else -> Outcome.fail("unknown remote_input kind '$kind'")
        }
    }
    private fun applyPresentation(action: String): Outcome {
        val svc = GlassAccessibilityService.instance
        return when (action) {
            "next", "start" -> {
                val done = svc?.key(" ") ?: dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT)
                if (done) Outcome.ok("presentation next on phone")
                else Outcome.fail("presentation next failed on phone")
            }
            "prev" -> {
                val done = svc?.global(
                    android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
                    ?: dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PREVIOUS)
                if (done) Outcome.ok("presentation prev on phone")
                else Outcome.fail("presentation prev failed on phone")
            }
            "blank" -> when {
                svc == null -> accessibilityOff
                svc.lock() -> Outcome.ok("phone screen blanked (locked)")
                else -> Outcome.fail("phone refused to blank/lock")
            }
            "stop" -> when {
                svc == null -> accessibilityOff
                svc.global(android.accessibilityservice.AccessibilityService
                    .GLOBAL_ACTION_BACK) -> Outcome.ok("presentation stopped on phone")
                else -> Outcome.fail("presentation stop failed on phone")
            }
            else -> Outcome.fail("unknown presentation action '$action'")
        }
    }
    /** Allowlist actions are built-ins chosen by the user — never shell. */
    private fun runAllowlisted(name: String): Outcome {
        val cmd = store.commands().firstOrNull { it.name == name }
            ?: return Outcome.fail("'$name' is not in the phone's allowlist")
                .also { AppState.log("run_command '$name' rejected — not in your allowlist") }
        AppState.log("running allowlisted action '$name' (${cmd.action})")
        val outcome = when (cmd.action) {
            "ring" -> ring(true)
            "stop_ring" -> Outcome.ok(
                if (stopRinging()) "phone ringing stopped" else "phone was not ringing")
            "lock" -> {
                val svc = GlassAccessibilityService.instance
                when {
                    svc == null -> accessibilityOff
                    svc.lock() -> Outcome.ok("phone locked")
                    else -> Outcome.fail("phone refused the lock action")
                }
            }
            "flashlight_on", "flashlight_off" -> setFlashlight(cmd.action == "flashlight_on")
            "media_play_pause" -> mediaControl("play_pause", 0)
            "volume_up" -> mediaControl("volume_up", 0)
            "volume_down" -> mediaControl("volume_down", 0)
            "open_glassconnect" -> try {
                startActivity(Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                Outcome.ok("GlassConnect opened on phone")
            } catch (e: Exception) {
                Outcome.fail("open GlassConnect failed: ${e.message ?: e.javaClass.simpleName}")
            }
            else -> {
                if (cmd.action.startsWith("launch:")) {
                    val pkg = cmd.action.removePrefix("launch:")
                    val launch = packageManager.getLaunchIntentForPackage(pkg)
                    if (launch != null) try {
                        startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        Outcome.ok("opened $pkg on phone")
                    } catch (e: Exception) {
                        Outcome.fail("open $pkg failed: ${e.message ?: e.javaClass.simpleName}")
                    } else Outcome.fail("app $pkg not installed on phone")
                } else Outcome.fail("unknown allowlist action '${cmd.action}'")
            }
        }
        return if (outcome.ok) Outcome.ok("ran '$name' on phone: ${outcome.message}")
               else Outcome.fail("'$name' failed: ${outcome.message}")
    }
    private fun setFlashlight(on: Boolean): Outcome {
        return try {
            val cm = getSystemService(android.hardware.camera2.CameraManager::class.java)
                ?: return Outcome.fail("camera service unavailable on phone")
            val id = cm.cameraIdList.firstOrNull { camId ->
                cm.getCameraCharacteristics(camId)
                    .get(android.hardware.camera2.CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            } ?: return Outcome.fail("no flashlight found on phone")
            cm.setTorchMode(id, on)
            Outcome.ok("flashlight ${if (on) "on" else "off"}")
        } catch (e: Exception) {
            AppState.log("flashlight failed: ${e.message}")
            Outcome.fail("flashlight failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }
}
