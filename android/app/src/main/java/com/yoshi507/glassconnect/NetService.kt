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
import android.os.IBinder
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
        @Volatile var paired: Boolean,
    ) {
        fun sendMsg(json: JSONObject) {
            val wire = send.encrypt(json.toString().toByteArray(Charsets.UTF_8))
            Crypto.writeFrame(out, wire)
        }
    }
    private val conns = ConcurrentHashMap<String, Conn>()
    private val discovered = ConcurrentHashMap<String, DeviceUi>()
    private val incomingFiles = ConcurrentHashMap<String, Incoming>()
    private val outgoingFiles = ConcurrentHashMap<String, Outgoing>()
    class Incoming(val name: String, val size: Long, val mime: String) {
        val chunks = sortedMapOf<Long, ByteArray>(); var received = 0L
    }
    class Outgoing(val peer: String, val uri: Uri, val name: String, val size: Long)
    @Volatile private var screenShare: ScreenShare? = null
    @Volatile private var screenPeer: String? = null
    @Volatile private var pointerX = 0.5f; @Volatile private var pointerY = 0.5f
    @Volatile private var ringing = false
    private var ringtone: android.media.Ringtone? = null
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
        val notif = buildNotification("Listening for your paired devices on Wi-Fi")
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(1, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
            } else startForeground(1, notif)
        } catch (e: Exception) {
            try { startForeground(1, notif) } catch (_: Exception) {}
            AppState.log("foreground start note: ${e.message}")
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
        screenShare?.stop(); stopRinging()
        conns.values.forEach { try { it.socket.close() } catch (_: Exception) {} }
        conns.clear()
        try { serverSocket?.close() } catch (_: Exception) {}
        try { multicastLock?.release() } catch (_: Exception) {}
        AppState.update { it.copy(running = false, viewingDesktop = false, sharingPhone = false) }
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
                                paired = conns[id]?.paired ?: store.trusted().containsKey(id),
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

    private fun refreshDevices() {
        val list = discovered.values.map { d ->
            val c = conns[d.id]
            d.copy(connected = c != null, paired = c?.paired ?: store.trusted().containsKey(d.id),
                pairingCode = c?.pairingCode ?: d.pairingCode,
                trust = c?.trust ?: d.trust)
        }.sortedBy { it.name.lowercase() }
        // Include connected/trusted peers not currently discovered.
        val extra = conns.values.filter { c -> list.none { it.id == c.peerId } }.map { c ->
            DeviceUi(c.peerId, c.name, c.type, c.addr, connected = true, paired = c.paired,
                trust = c.trust, pairingCode = c.pairingCode)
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
        pool.execute {
            try {
                val parts = addr.trim().split(":")
                val host = parts[0]; val port = parts.getOrNull(1)?.toIntOrNull() ?: PORT
                val socket = Socket()
                socket.connect(InetSocketAddress(host, port), 8000)
                handleSocket(socket, initiator = true)
            } catch (e: Exception) {
                AppState.log("connect $addr failed: ${e.message}")
            }
        }
    }
    fun disconnect(peerId: String) {
        conns.remove(peerId)?.let { try { it.socket.close() } catch (_: Exception) {} }
        if (screenPeer == peerId) { screenShare?.stop(); screenPeer = null }
        refreshDevices()
    }

    private fun handleSocket(socket: Socket, initiator: Boolean) {
        var peerId: String? = null
        try {
            socket.tcpNoDelay = true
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
            peerId = peerHello.getString("id")
            val peerPub = Crypto.unb64(peerHello.getString("pubkey"))
            val peerNonce = Crypto.unb64(peerHello.getString("nonce"))
            require(peerPub.size == 32 && peerNonce.size == 16) { "bad peer key/nonce" }
            val shared = Crypto.x25519(store.secret, peerPub)
            val key = if (initiator) Crypto.deriveSessionKey(shared, myNonce, peerNonce)
                      else Crypto.deriveSessionKey(shared, peerNonce, myNonce)
            val code = Crypto.pairingCode(key)
            val trust = trustOf(peerId, peerHello.getString("pubkey"))
            val conn = Conn(peerId, peerHello.optString("name", "Device"),
                peerHello.optString("device_type", "desktop"),
                peerHello.getString("pubkey"), code, trust,
                socket.remoteSocketAddress.toString(), socket, out,
                Crypto.Half(key, if (initiator) 0 else 1),
                paired = trust == "trusted")
            conns[peerId] = conn
            discovered.putIfAbsent(peerId, DeviceUi(peerId, conn.name, conn.type, conn.addr))
            AppState.update { it.copy(selectedId = it.selectedId ?: peerId) }
            refreshDevices()
            AppState.log("connected to ${conn.name} — ${if (conn.paired) "trusted" else "not paired yet, code $code"}")
            if (trust == "pubkey_changed") {
                AppState.log("WARNING: ${conn.name} presented a DIFFERENT key than trusted — re-pair only if you expect this")
                alertNotification("GlassConnect key changed", "${conn.name} presented a different key. Check before pairing.")
            }
            updateNotification("Connected to ${conn.name}${if (conn.paired) "" else " (pairing)"}")
            if (conn.paired) announceSelf(conn)
            else if (initiator) {
                conn.sendMsg(msg("pair_request", "name" to store.deviceName))
                AppState.log("pairing code $code — accept on ${conn.name} if it matches")
            }
            val recv = Crypto.Half(key, if (initiator) 1 else 0)
            while (running && !socket.isClosed) {
                val wire = Crypto.readFrame(inp)
                val plain = recv.decrypt(wire)
                val json = JSONObject(String(plain, Charsets.UTF_8))
                val type = json.optString("type")
                if (!conn.paired && type !in listOf("pair_request", "pair_accept", "pair_reject")) {
                    AppState.log("rejected $type from unpaired peer ${conn.name}")
                    continue
                }
                if (type == "pair_accept") conn.paired = true
                pool.execute { handleMessage(conn, json) }
            }
        } catch (e: Exception) {
            if (running) AppState.log("connection ${peerId ?: ""} ended: ${e.message}")
        } finally {
            peerId?.let { id ->
                conns.remove(id)
                if (screenPeer == id) { screenShare?.stop(); screenPeer = null }
                AppState.update { if (it.pendingPairId == id) it.copy(pendingPairId = null) else it }
            }
            try { socket.close() } catch (_: Exception) {}
            refreshDevices()
            updateNotification("Listening for your paired devices on Wi-Fi")
        }
    }

    fun send(peerId: String, json: JSONObject): Boolean {
        val conn = conns[peerId] ?: run { AppState.log("not connected"); return false }
        if (!conn.paired && json.optString("type") !in listOf("pair_request", "pair_accept", "pair_reject")) {
            AppState.log("pair first — message not sent"); return false
        }
        return try { conn.sendMsg(json); true } catch (e: Exception) {
            AppState.log("send failed: ${e.message}"); false
        }
    }
    private fun sendTo(conn: Conn, json: JSONObject) {
        try { conn.sendMsg(json) } catch (e: Exception) { AppState.log("send failed: ${e.message}") }
    }

    private fun announceSelf(conn: Conn) {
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
    fun pairAccept(peerId: String) {
        val conn = conns[peerId] ?: return
        val trusted = store.trusted()
        trusted[peerId] = Trusted(peerId, conn.name, conn.type, conn.pubkey)
        store.saveTrusted(trusted)
        conn.paired = true
        sendTo(conn, msg("pair_accept"))
        AppState.update { it.copy(pendingPairId = null) }
        AppState.log("paired with ${conn.name}")
        announceSelf(conn); refreshDevices()
    }
    fun pairReject(peerId: String) {
        conns[peerId]?.let { sendTo(it, msg("pair_reject")) }
        AppState.update { it.copy(pendingPairId = null) }
        AppState.log("pairing rejected")
        disconnect(peerId)
    }
    fun unpair(peerId: String) {
        val trusted = store.trusted(); trusted.remove(peerId); store.saveTrusted(trusted)
        conns[peerId]?.paired = false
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
    private fun mediaControl(action: String, value: Int) {
        val am = getSystemService(AudioManager::class.java) ?: return
        when (action) {
            "play_pause" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE)
            "next" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT)
            "prev" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PREVIOUS)
            "volume_up" -> am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_RAISE, 0)
            "volume_down" -> am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_LOWER, 0)
            "set_volume" -> {
                val max = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
                am.setStreamVolume(AudioManager.STREAM_MUSIC, (value.coerceIn(0, 100) * max / 100), 0)
            }
            else -> AppState.log("unknown media action $action")
        }
        mediaStatus()?.let { m -> conns.values.filter { it.paired }.forEach { sendTo(it, m) } }
    }
    private fun dispatchMediaKey(code: Int) {
        val am = getSystemService(AudioManager::class.java) ?: return
        am.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, code))
        am.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_UP, code))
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

    private fun ring(ring: Boolean) {
        if (!ring) { stopRinging(); return }
        stopRinging()
        ringing = true
        try {
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            ringtone = RingtoneManager.getRingtone(this, uri)?.apply {
                if (Build.VERSION.SDK_INT >= 28) isLooping = true
                play()
            }
            val vibrator = getSystemService(android.os.Vibrator::class.java)
            vibrator?.vibrate(android.os.VibrationEffect.createWaveform(longArrayOf(0, 500, 300, 500), 0))
        } catch (e: Exception) { AppState.log("ring failed: ${e.message}") }
        alertNotification("Find my phone", "Your paired desktop is ringing this phone. Open GlassConnect to stop.")
        thread(isDaemon = true) { Thread.sleep(60_000); if (ringing) stopRinging() }
    }
    fun stopRinging() {
        ringing = false
        try { ringtone?.stop() } catch (_: Exception) {}
        ringtone = null
        try { getSystemService(android.os.Vibrator::class.java)?.cancel() } catch (_: Exception) {}
    }

    // ------------------------------------------------------------ files
    fun sendFile(peerId: String, uri: Uri) {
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
        if (send(peerId, msg("file_offer", "transfer_id" to tid, "name" to name,
                "size" to size, "mime" to mime))) {
            AppState.log("offered file $name ($size bytes)")
        } else outgoingFiles.remove(tid)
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
            } catch (e: Exception) { AppState.log("file send failed: ${e.message}") }
        }
    }
    private fun saveReceived(inc: Incoming, sha: String) {
        val data = java.io.ByteArrayOutputStream()
        for ((i, entry) in inc.chunks.entries.withIndex()) {
            if (entry.key != i.toLong()) { AppState.log("file transfer missing chunk $i"); return }
            data.write(entry.value)
        }
        val bytes = data.toByteArray()
        if (sha.isNotEmpty() && Crypto.sha256Hex(bytes) != sha.lowercase()) {
            AppState.log("file transfer failed SHA-256 verification — discarded"); return
        }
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
        } catch (e: Exception) { AppState.log("save file failed: ${e.message}") }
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
    private fun serveFilesList(conn: Conn, path: String) {
        val dir = resolveShared(path)
        val entries = JSONArray()
        if (dir == null) {
            AppState.log("files_list: no shared folder chosen in GlassConnect (sent empty list)")
        } else {
            dir.listFiles().sortedWith(compareByDescending<DocumentFile> { it.isDirectory }
                .thenBy { it.name?.lowercase() }).forEach { f ->
                entries.put(JSONObject().put("name", f.name ?: "")
                    .put("is_dir", f.isDirectory).put("size", if (f.isFile) f.length() else 0))
            }
        }
        sendTo(conn, msg("files_list", "path" to path, "entries" to entries))
    }

    // ------------------------------------------------------------ screen
    fun startPhoneShare(resultCode: Int, data: Intent) {
        val peer = screenPeer ?: AppState.flow.value.selectedId
        val conn = peer?.let { conns[it] }
        if (conn == null || !conn.paired) { AppState.log("pair/connect first, then share screen"); return }
        screenPeer = peer
        val quality = AppState.flow.value.pendingScreenQuality
        val share = ScreenShare(this) { seq, w, h, jpeg ->
            sendTo(conn, msg("screen_frame", "seq" to seq, "width" to w, "height" to h,
                "jpeg_b64" to Crypto.b64(jpeg)))
        }
        screenShare = share
        if (share.start(resultCode, data, 1280, quality)) {
            updateNotification("Sharing this phone's screen to ${conn.name} — tap to stop")
            AppState.update { it.copy(pendingScreenPeer = null) }
        } else {
            AppState.log("screen sharing did not start (consent declined?)")
        }
    }
    fun stopPhoneShare() {
        screenShare?.stop(); screenShare = null
        AppState.update { it.copy(pendingScreenPeer = null) }
        updateNotification("Listening for your paired devices on Wi-Fi")
    }
    fun viewDesktop(peerId: String, start: Boolean) {
        if (start) {
            if (send(peerId, msg("screen_start", "width" to 1280, "height" to 720, "quality" to 65))) {
                AppState.update { it.copy(viewingDesktop = true,
                    screenStatus = "Waiting for desktop screen frames…") }
            }
        } else {
            send(peerId, msg("screen_stop"))
            AppState.update { it.copy(viewingDesktop = false, screenBitmap = null, screenStatus = "") }
        }
    }

    // ------------------------------------------------------------ incoming
    private fun handleMessage(conn: Conn, json: JSONObject) {
        val type = json.optString("type")
        fun on(feature: String) = store.toggle(feature)
        when (type) {
            "pair_request" -> {
                AppState.update { it.copy(pendingPairId = conn.peerId, selectedId = conn.peerId) }
                AppState.log("pair request from ${json.optString("name", conn.name)} — code ${conn.pairingCode}")
                alertNotification("GlassConnect pairing",
                    "${conn.name} wants to pair. Code ${conn.pairingCode} — open GlassConnect to accept only if it matches.")
            }
            "pair_accept" -> {
                val trusted = store.trusted()
                trusted[conn.peerId] = Trusted(conn.peerId, conn.name, conn.type, conn.pubkey)
                store.saveTrusted(trusted)
                conn.paired = true
                AppState.log("paired with ${conn.name}")
                announceSelf(conn); refreshDevices()
            }
            "pair_reject" -> AppState.log("pairing rejected by ${conn.name}")
            "ping" -> {
                AppState.log("ping: ${json.optString("msg")}")
                sendTo(conn, msg("pong"))
                alertNotification("GlassConnect ping", json.optString("msg"))
                try { ToneGenerator(AudioManager.STREAM_NOTIFICATION, 60)
                    .startTone(ToneGenerator.TONE_PROP_BEEP, 200) } catch (_: Exception) {}
            }
            "pong" -> AppState.log("pong received from ${conn.name}")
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
                if (!on("notifications")) return
                val ok = GlassNotificationListener.instance?.runAction(
                    json.optString("id"), json.optInt("action_index"), json.optString("text")) ?: false
                AppState.log(if (ok) "notification action run" else
                    "notification action could not run (listener off, expired, or reply text missing)")
            }
            "notification_dismiss" -> {
                if (!on("notifications")) return
                GlassNotificationListener.instance?.dismiss(json.optString("id"))
                AppState.update { it.copy(notifications =
                    it.notifications.filter { n -> n.id != json.optString("id") }) }
            }
            "clipboard" -> {
                if (!on("clipboard")) return
                if (setClipboard(json.optString("text"))) AppState.log("clipboard received from ${conn.name}")
            }
            "share_text" -> {
                if (!on("share")) return
                setClipboard(json.optString("text"))
                alertNotification("Shared text (copied)", json.optString("text"))
                AppState.log("shared text: ${json.optString("text")}")
            }
            "share_url" -> {
                if (!on("share")) return
                val url = json.optString("url")
                if (url.startsWith("http://") || url.startsWith("https://")) {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    } catch (e: Exception) { AppState.log("open URL failed: ${e.message}") }
                } else AppState.log("shared URL rejected (not http/https): $url")
            }
            "file_offer" -> {
                val tid = json.optString("transfer_id")
                if (!on("files")) { sendTo(conn, msg("file_reject", "transfer_id" to tid)); return }
                incomingFiles[tid] = Incoming(json.optString("name"), json.optLong("size"),
                    json.optString("mime", "application/octet-stream"))
                AppState.log("receiving file ${json.optString("name")} (${json.optLong("size")} bytes)")
                sendTo(conn, msg("file_accept", "transfer_id" to tid))
            }
            "file_accept" -> {
                val tid = json.optString("transfer_id")
                outgoingFiles.remove(tid)?.let { streamOutgoing(conn, it, tid) }
            }
            "file_reject" -> {
                outgoingFiles.remove(json.optString("transfer_id"))
                AppState.log("${conn.name} rejected file offer")
            }
            "file_chunk" -> {
                val tid = json.optString("transfer_id")
                val inc = incomingFiles[tid] ?: return
                try {
                    val data = Crypto.unb64(json.optString("data_b64"))
                    val seq = json.optLong("seq")
                    if (!inc.chunks.containsKey(seq)) inc.received += data.size
                    inc.chunks[seq] = data
                    if (inc.received == inc.size || inc.received % (1024 * 1024) < 256 * 1024) {
                        sendTo(conn, msg("file_progress", "transfer_id" to tid, "received" to inc.received))
                    }
                } catch (e: Exception) { AppState.log("file chunk error: ${e.message}") }
            }
            "file_done" -> {
                val inc = incomingFiles.remove(json.optString("transfer_id")) ?: return
                saveReceived(inc, json.optString("sha256"))
            }
            "file_progress" -> AppState.log("${conn.name} received ${json.optLong("received")} bytes")
            "sms_list_request" -> {
                if (!on("sms")) { sendTo(conn, msg("sms_list", "threads" to JSONArray())); return }
                sendTo(conn, msg("sms_list", "threads" to smsThreads()))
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
                if (!on("sms")) return
                sendSms(json.optString("address"), json.optString("body"))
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
                if (!on("media")) return
                mediaControl(json.optString("action"), json.optInt("value"))
            }
            "remote_input" -> {
                if (!on("remote_input")) return
                applyRemoteInput(json)
            }
            "presentation" -> {
                if (!on("presentation")) return
                applyPresentation(json.optString("action"))
            }
            "find_phone" -> {
                if (!on("find")) return
                ring(json.optBoolean("ring", true))
                AppState.log("find-my-phone ${if (json.optBoolean("ring", true)) "ring" else "stop"} from ${conn.name}")
            }
            "run_command" -> {
                if (!on("run_commands")) { AppState.log("run_command blocked (feature off)"); return }
                runAllowlisted(json.optString("name"))
            }
            "command_list" -> {
                val names = mutableListOf<String>()
                json.optJSONArray("names")?.let { a -> for (i in 0 until a.length()) names.add(a.optString(i)) }
                discovered[conn.peerId]?.let { discovered[conn.peerId] = it.copy(commandNames = names) }
                refreshDevices()
            }
            "lock" -> {
                if (!on("lock_remote")) return
                val svc = GlassAccessibilityService.instance
                if (svc != null) { svc.lock(); AppState.log("phone locked by ${conn.name}") }
                else AppState.log("lock requested but remote-control accessibility is off — enable it in Permissions")
            }
            "connectivity" -> {
                discovered[conn.peerId]?.let {
                    discovered[conn.peerId] = it.copy(connectivity = json.optString("network"))
                }
                refreshDevices()
            }
            "files_list_request" -> {
                if (!on("files")) return
                serveFilesList(conn, json.optString("path"))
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
                if (!on("files")) return
                val file = resolveShared(json.optString("path"))
                if (file == null || !file.isFile) {
                    AppState.log("files_download rejected: not in your shared folder"); return
                }
                sendFile(conn.peerId, file.uri)
            }
            "screen_start" -> {
                if (!on("screen_view")) {
                    AppState.log("screen_start rejected (screen viewing off in Settings)"); return
                }
                screenPeer = conn.peerId
                AppState.update { it.copy(pendingScreenPeer = conn.peerId,
                    pendingScreenQuality = json.optInt("quality", 70),
                    screenStatus = "${conn.name} wants to view this phone's screen — approve in GlassConnect") }
                alertNotification("Screen view request",
                    "${conn.name} wants to view/control this phone. Open GlassConnect to approve or ignore.")
                AppState.log("${conn.name} requested phone screen — waiting for your approval")
            }
            "screen_stop" -> {
                stopPhoneShare()
                AppState.update { it.copy(viewingDesktop = false, screenBitmap = null, screenStatus = "") }
                AppState.log("screen stopped by ${conn.name}")
            }
            "screen_frame" -> {
                if (!on("screen_share")) return
                try {
                    val jpeg = Crypto.unb64(json.optString("jpeg_b64"))
                    val bmp = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size)
                    if (bmp != null) AppState.update { it.copy(screenBitmap = bmp,
                        screenSeq = json.optLong("seq"), viewingDesktop = true,
                        screenStatus = "Desktop screen ${json.optInt("width")}x${json.optInt("height")} — tap/drag to control") }
                } catch (e: Exception) { AppState.log("bad screen frame: ${e.message}") }
            }
            "screen_input" -> {
                if (!on("screen_view")) return
                applyScreenInput(json)
            }
            "settings_sync" -> AppState.log("peer settings_sync received (not auto-applied)")
            "capabilities" -> {
                val features = mutableListOf<String>()
                json.optJSONArray("features")?.let { a -> for (i in 0 until a.length()) features.add(a.optString(i)) }
                discovered[conn.peerId]?.let { discovered[conn.peerId] = it.copy(capabilities = features) }
                refreshDevices()
            }
            else -> AppState.log("unknown message type $type from ${conn.name}")
        }
    }

    private fun smsThreads(): JSONArray {
        val out = JSONArray()
        if (!hasPerm(android.Manifest.permission.READ_SMS)) {
            AppState.log("SMS list requested but READ_SMS not granted — grant it in Permissions")
            return out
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
        } catch (e: Exception) { AppState.log("SMS read failed: ${e.message}") }
        return out
    }
    fun sendSms(address: String, body: String) {
        if (address.isBlank() || body.isBlank()) { AppState.log("SMS needs address + message"); return }
        if (!hasPerm(android.Manifest.permission.SEND_SMS)) {
            AppState.log("SMS send blocked — SEND_SMS not granted (Permissions screen)"); return
        }
        try {
            @Suppress("DEPRECATION")
            val sms = if (Build.VERSION.SDK_INT >= 31) getSystemService(SmsManager::class.java)
                      else SmsManager.getDefault()
            val parts = sms.divideMessage(body)
            if (parts.size > 1) sms.sendMultipartTextMessage(address, null, parts, null, null)
            else sms.sendTextMessage(address, null, body, null, null)
            AppState.log("SMS sent to $address")
        } catch (e: Exception) { AppState.log("SMS send failed: ${e.message}") }
    }

    private fun displaySize(): Pair<Float, Float> {
        val wm = getSystemService(android.view.WindowManager::class.java)
        val metrics = android.util.DisplayMetrics()
        @Suppress("DEPRECATION") wm?.defaultDisplay?.getRealMetrics(metrics)
        return metrics.widthPixels.toFloat().coerceAtLeast(1f) to
            metrics.heightPixels.toFloat().coerceAtLeast(1f)
    }
    private fun applyScreenInput(json: JSONObject) {
        val svc = GlassAccessibilityService.instance
        if (svc == null) {
            AppState.log("screen input ignored — remote-control accessibility is off"); return
        }
        val (w, h) = displaySize()
        fun px(v: Double, max: Float) = if (v <= 1.0) (v * max).toFloat() else v.toFloat()
        when (json.optString("kind")) {
            "tap" -> svc.tap(px(json.optDouble("x"), w), px(json.optDouble("y"), h))
            "swipe" -> svc.swipe(px(json.optDouble("x"), w), px(json.optDouble("y"), h),
                px(json.optDouble("x2"), w), px(json.optDouble("y2"), h))
            "back" -> svc.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
            "home" -> svc.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_HOME)
            "recents" -> svc.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_RECENTS)
            "text" -> if (!svc.typeText(json.optString("text")))
                AppState.log("type failed — tap a text field on the phone first")
            "key" -> svc.key(json.optString("key"))
            else -> AppState.log("unknown screen_input ${json.optString("kind")}")
        }
    }
    private fun applyRemoteInput(json: JSONObject) {
        val svc = GlassAccessibilityService.instance
        if (svc == null) {
            AppState.log("remote input ignored — remote-control accessibility is off"); return
        }
        val (w, h) = displaySize()
        when (json.optString("kind")) {
            "mouse_move" -> {
                pointerX = (pointerX + (json.optDouble("dx") / w).toFloat()).coerceIn(0f, 1f)
                pointerY = (pointerY + (json.optDouble("dy") / h).toFloat()).coerceIn(0f, 1f)
                if (json.optDouble("x") != 0.0 || json.optDouble("y") != 0.0) {
                    pointerX = json.optDouble("x").toFloat().coerceIn(0f, 1f)
                    pointerY = json.optDouble("y").toFloat().coerceIn(0f, 1f)
                }
            }
            "mouse_click" -> svc.tap(pointerX * w, pointerY * h)
            "scroll" -> {
                val dy = json.optDouble("dy").toFloat()
                svc.swipe(w / 2, h / 2, w / 2, (h / 2 - dy * 4).coerceIn(0f, h))
            }
            "text" -> if (!svc.typeText(json.optString("text")))
                AppState.log("type failed — tap a text field on the phone first")
            "key" -> svc.key(json.optString("key"))
            else -> AppState.log("unknown remote_input ${json.optString("kind")}")
        }
    }
    private fun applyPresentation(action: String) {
        val svc = GlassAccessibilityService.instance
        when (action) {
            "next", "start" -> svc?.key(" ") ?: dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT)
            "prev" -> svc?.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
                ?: dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PREVIOUS)
            "blank" -> svc?.lock()
            "stop" -> svc?.global(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
            else -> AppState.log("unknown presentation action $action")
        }
    }
    /** Allowlist actions are built-ins chosen by the user — never shell. */
    private fun runAllowlisted(name: String) {
        val cmd = store.commands().firstOrNull { it.name == name }
        if (cmd == null) { AppState.log("run_command '$name' rejected — not in your allowlist"); return }
        AppState.log("running allowlisted action '$name' (${cmd.action})")
        when (cmd.action) {
            "ring" -> ring(true)
            "stop_ring" -> stopRinging()
            "lock" -> GlassAccessibilityService.instance?.lock()
                ?: AppState.log("lock needs remote-control accessibility on")
            "flashlight_on", "flashlight_off" -> setFlashlight(cmd.action == "flashlight_on")
            "media_play_pause" -> mediaControl("play_pause", 0)
            "volume_up" -> mediaControl("volume_up", 0)
            "volume_down" -> mediaControl("volume_down", 0)
            "open_glassconnect" -> startActivity(Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            else -> {
                if (cmd.action.startsWith("launch:")) {
                    val pkg = cmd.action.removePrefix("launch:")
                    val launch = packageManager.getLaunchIntentForPackage(pkg)
                    if (launch != null) startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    else AppState.log("app $pkg not installed")
                } else AppState.log("unknown allowlist action ${cmd.action}")
            }
        }
    }
    private fun setFlashlight(on: Boolean) {
        try {
            val cm = getSystemService(android.hardware.camera2.CameraManager::class.java)
            val id = cm?.cameraIdList?.firstOrNull { camId ->
                cm.getCameraCharacteristics(camId)
                    .get(android.hardware.camera2.CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            } ?: run { AppState.log("no flashlight found"); return }
            cm.setTorchMode(id, on)
        } catch (e: Exception) { AppState.log("flashlight failed: ${e.message}") }
    }
}
