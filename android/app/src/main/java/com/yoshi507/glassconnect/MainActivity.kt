package com.yoshi507.glassconnect

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        NetService.start(this)
        handleShareIntent(intent)
        setContent { GlassApp() }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleShareIntent(intent)
    }
    private fun handleShareIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)
        val stream: Uri? = if (Build.VERSION.SDK_INT >= 33)
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
        // Wait briefly for the service, then send to the selected paired peer.
        Thread {
            repeat(20) { if (NetService.instance != null) return@repeat; Thread.sleep(250) }
            val svc = NetService.instance ?: return@Thread
            val peer = AppState.flow.value.selectedId ?: return@Thread
            when {
                stream != null -> svc.sendFile(peer, stream)
                !text.isNullOrEmpty() && (text.startsWith("http://") || text.startsWith("https://")) ->
                    svc.send(peer, msg("share_url", "url" to text))
                !text.isNullOrEmpty() -> svc.send(peer, msg("share_text", "text" to text))
            }
        }.start()
    }
}

@Composable
fun GlassApp() {
    val context = LocalContext.current
    val store = remember { Store(context) }
    val state by AppState.flow.collectAsState()
    var tab by remember { mutableStateOf(0) }
    val svc = NetService.instance
    val selected = state.devices.firstOrNull { it.id == state.selectedId }

    MaterialTheme(colorScheme = darkColorScheme(
        primary = Color(0xFF60A5FA), background = Color(0xFF0B1220),
        surface = Color(0xFF131C2E), onBackground = Color(0xFFE5EDF7),
        onSurface = Color(0xFFE5EDF7))) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.fillMaxSize().padding(16.dp)) {
                Text("GlassConnect", fontSize = 26.sp, fontWeight = FontWeight.Bold)
                Text("Your phone ↔ your computers. LAN only, encrypted, paired devices only.",
                    fontSize = 13.sp, color = Color(0xFF9FB3C8))
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxWidth()) {
                    listOf("Devices", "Controls", "Screen", "More", "Setup").forEachIndexed { i, label ->
                        FilterChip(selected = tab == i, onClick = { tab = i },
                            label = { Text(label, fontSize = 12.sp) })
                    }
                }
                Spacer(Modifier.height(10.dp))
                // Pairing request banner — code must match on both devices.
                state.pendingPairId?.let { pid ->
                    val dev = state.devices.firstOrNull { it.id == pid }
                    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF3B2F0B)),
                        modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text("Pair with ${dev?.name ?: "device"}?", fontWeight = FontWeight.Bold)
                            Text("Code: ${dev?.pairingCode ?: ""} — accept only if the same code " +
                                "shows on that device. Paired devices can use the features you leave on.")
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { svc?.pairAccept(pid) }) { Text("Codes match — pair") }
                                OutlinedButton(onClick = { svc?.pairReject(pid) }) { Text("Reject") }
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }
                if (state.pendingScreenPeer != null && !state.sharingPhone) {
                    ScreenConsentCard()
                    Spacer(Modifier.height(10.dp))
                }
                Box(Modifier.weight(1f)) {
                    when (tab) {
                        0 -> DevicesTab(state, store)
                        1 -> ControlsTab(state, selected)
                        2 -> ScreenTab(state, selected)
                        3 -> MoreTab(state, selected)
                        else -> SetupTab(state, store)
                    }
                }
            }
        }
    }
}

@Composable
fun ScreenConsentCard() {
    val context = LocalContext.current
    val launcher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK && result.data != null) {
            NetService.instance?.startPhoneShare(result.resultCode, result.data!!)
        } else {
            AppState.log("screen sharing declined")
            AppState.update { it.copy(pendingScreenPeer = null, screenStatus = "") }
        }
    }
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF3B2F0B)),
        modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text("Share this phone's screen?", fontWeight = FontWeight.Bold)
            Text("Your paired desktop asked to view/control this phone. Android will ask " +
                "you to confirm. A notification shows while sharing; stop any time here.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    val mgr = context.getSystemService(MediaProjectionManager::class.java)
                    launcher.launch(mgr.createScreenCaptureIntent())
                }) { Text("Approve…") }
                OutlinedButton(onClick = {
                    AppState.update { it.copy(pendingScreenPeer = null, screenStatus = "") }
                }) { Text("Ignore") }
            }
        }
    }
}

@Composable
fun DevicesTab(state: UiState, store: Store) {
    val context = LocalContext.current
    var directIp by remember { mutableStateOf("") }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (state.running) {
                OutlinedButton(onClick = {
                    NetService.instance?.stopEverything()
                    context.stopService(Intent(context, NetService::class.java))
                }) { Text("Stop service") }
            } else {
                Button(onClick = { NetService.start(context) }) { Text("Start service") }
            }
            Text(if (state.running) "Listening on Wi-Fi (port 1717)" else "Service stopped",
                modifier = Modifier.padding(top = 10.dp), fontSize = 13.sp)
        }
        Spacer(Modifier.height(8.dp))
        if (state.devices.isEmpty()) {
            Text("No devices found yet. Open GlassConnect on your computer on the same " +
                "Wi-Fi, or connect by IP below. Discovery can take a few seconds.")
        }
        state.devices.forEach { dev ->
            Card(Modifier.fillMaxWidth().padding(vertical = 4.dp),
                colors = CardDefaults.cardColors(
                    containerColor = if (dev.id == state.selectedId) Color(0xFF1D3557)
                                     else MaterialTheme.colorScheme.surface)) {
                Column(Modifier.padding(12.dp)) {
                    Text("${dev.name} (${dev.type})", fontWeight = FontWeight.Bold)
                    Text(buildString {
                        append(dev.addr)
                        if (dev.connected) append(" · connected")
                        if (dev.paired) append(" · paired")
                        if (dev.trust == "pubkey_changed") append(" · ⚠ KEY CHANGED")
                        if (dev.battery.isNotEmpty()) append(" · battery ${dev.battery}")
                        if (dev.connectivity.isNotEmpty()) append(" · ${dev.connectivity}")
                    }, fontSize = 13.sp)
                    if (dev.capabilities.isNotEmpty())
                        Text("features: ${dev.capabilities.joinToString(", ")}", fontSize = 12.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = {
                            AppState.update { it.copy(selectedId = dev.id) }
                        }) { Text("Select") }
                        if (!dev.connected) {
                            Button(onClick = { NetService.instance?.connect(dev.addr) }) {
                                Text(if (dev.paired) "Connect" else "Connect & pair")
                            }
                        } else {
                            OutlinedButton(onClick = { NetService.instance?.disconnect(dev.id) }) {
                                Text("Disconnect")
                            }
                        }
                        if (dev.paired || store.trusted().containsKey(dev.id)) {
                            OutlinedButton(onClick = { NetService.instance?.unpair(dev.id) }) {
                                Text("Unpair")
                            }
                        }
                    }
                    if (dev.connected && !dev.paired) {
                        Text("Pairing code: ${dev.pairingCode} — accept on the other device " +
                            "only if it matches.", fontSize = 13.sp)
                    }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Text("Direct IP (if discovery is blocked)", fontWeight = FontWeight.Bold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(directIp, { directIp = it }, label = { Text("192.168.1.10:1717") },
                modifier = Modifier.weight(1f), singleLine = true)
            Button(onClick = { if (directIp.isNotBlank()) NetService.instance?.connect(directIp) },
                modifier = Modifier.padding(top = 8.dp)) { Text("Connect") }
        }
        Spacer(Modifier.height(12.dp))
        Text("Log", fontWeight = FontWeight.Bold)
        state.log.take(30).forEach { Text(it, fontSize = 12.sp, color = Color(0xFF9FB3C8)) }
    }
}

@Composable
fun NeedPeer(selected: DeviceUi?): Boolean {
    if (selected == null || !selected.connected || !selected.paired) {
        Text("Connect and pair a device first (Devices tab). " +
            "Pairing shows a 6-digit code on both devices — accept only if they match.")
        return true
    }
    return false
}

@Composable
fun ControlsTab(state: UiState, selected: DeviceUi?) {
    val svc = NetService.instance
    var shareText by remember { mutableStateOf("") }
    var shareUrl by remember { mutableStateOf("") }
    var typeText by remember { mutableStateOf("") }
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()) { uri ->
        if (uri != null && selected != null) svc?.sendFile(selected.id, uri)
    }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        if (NeedPeer(selected)) return@Column
        val peer = selected!!.id
        Text(selected.name, fontWeight = FontWeight.Bold, fontSize = 18.sp)
        if (state.media.isNotEmpty()) Text("Media: ${state.media}", fontSize = 13.sp)
        Spacer(Modifier.height(8.dp))
        FlowButtons(listOf(
            "Ping" to { svc?.send(peer, msg("ping", "msg" to "hello from phone")) },
            "Find desktop" to { svc?.send(peer, msg("find_phone", "ring" to true)) },
            "Stop ringing" to { svc?.send(peer, msg("find_phone", "ring" to false)) },
            "Lock desktop" to { svc?.send(peer, msg("lock")) },
            "Send clipboard" to {
                val t = svc?.clipboardText()
                if (t.isNullOrEmpty()) AppState.log("clipboard is empty")
                else svc?.send(peer, msg("clipboard", "text" to t))
            },
            "Send file…" to { filePicker.launch("*/*") },
            "Stop phone ringing" to { svc?.stopRinging() },
        ))
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(shareText, { shareText = it }, label = { Text("Share text") },
            modifier = Modifier.fillMaxWidth(), singleLine = true)
        Button(onClick = { svc?.send(peer, msg("share_text", "text" to shareText)) }) { Text("Send text") }
        OutlinedTextField(shareUrl, { shareUrl = it }, label = { Text("Share URL (opens on desktop)") },
            modifier = Modifier.fillMaxWidth(), singleLine = true)
        Button(onClick = { svc?.send(peer, msg("share_url", "url" to shareUrl)) }) { Text("Send URL") }
        Spacer(Modifier.height(10.dp))
        Text("Desktop media", fontWeight = FontWeight.Bold)
        FlowButtons(listOf(
            "⏮ Prev" to { svc?.send(peer, msg("media_control", "action" to "prev", "value" to 0)) },
            "⏯ Play/Pause" to { svc?.send(peer, msg("media_control", "action" to "play_pause", "value" to 0)) },
            "⏭ Next" to { svc?.send(peer, msg("media_control", "action" to "next", "value" to 0)) },
            "Vol −" to { svc?.send(peer, msg("media_control", "action" to "volume_down", "value" to 0)) },
            "Vol +" to { svc?.send(peer, msg("media_control", "action" to "volume_up", "value" to 0)) },
        ))
        Spacer(Modifier.height(10.dp))
        Text("Mousepad (drag to move desktop pointer, tap to click)", fontWeight = FontWeight.Bold)
        Box(Modifier.fillMaxWidth().height(170.dp).background(Color(0xFF1E293B))
            .pointerInput(peer) {
                detectDragGestures { change, drag ->
                    change.consume()
                    svc?.send(peer, msg("remote_input", "kind" to "mouse_move",
                        "x" to 0.0, "y" to 0.0, "dx" to drag.x * 2.0, "dy" to drag.y * 2.0,
                        "button" to "", "key" to "", "text" to ""))
                }
            }
            .pointerInput(peer) {
                detectTapGestures {
                    svc?.send(peer, msg("remote_input", "kind" to "mouse_click",
                        "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                        "button" to "left", "key" to "", "text" to ""))
                }
            })
        OutlinedTextField(typeText, { typeText = it }, label = { Text("Type on desktop") },
            modifier = Modifier.fillMaxWidth(), singleLine = true)
        FlowButtons(listOf(
            "Type" to { svc?.send(peer, msg("remote_input", "kind" to "text",
                "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                "button" to "", "key" to "", "text" to typeText)) },
            "Enter" to { svc?.send(peer, msg("remote_input", "kind" to "key",
                "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                "button" to "", "key" to "enter", "text" to "")) },
            "Backspace" to { svc?.send(peer, msg("remote_input", "kind" to "key",
                "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                "button" to "", "key" to "backspace", "text" to "")) },
        ))
        Spacer(Modifier.height(10.dp))
        Text("Presentation remote", fontWeight = FontWeight.Bold)
        FlowButtons(listOf("Start", "Prev", "Next", "Blank", "Stop").map { label ->
            label to { svc?.send(peer, msg("presentation", "action" to label.lowercase())) }
        })
        if (selected.commandNames.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Text("Run on desktop (its allowlist)", fontWeight = FontWeight.Bold)
            FlowButtons(selected.commandNames.map { name ->
                name to { svc?.send(peer, msg("run_command", "name" to name)) }
            })
        }
        if (state.notifications.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Text("Notifications from desktop", fontWeight = FontWeight.Bold)
            state.notifications.forEach { n ->
                Text("${n.app} — ${n.title}: ${n.text}", fontSize = 13.sp)
            }
        }
    }
}

@Composable
fun FlowButtons(items: List<Pair<String, () -> Unit>>) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        items.chunked(3).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                row.forEach { (label, action) ->
                    OutlinedButton(onClick = action) { Text(label, fontSize = 12.sp) }
                }
            }
        }
    }
}

@Composable
fun ScreenTab(state: UiState, selected: DeviceUi?) {
    val svc = NetService.instance
    var typeText by remember { mutableStateOf("") }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        if (NeedPeer(selected)) return@Column
        val peer = selected!!.id
        Text("Desktop screen on this phone", fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text("Tap/drag the picture to control the desktop. The desktop must allow " +
            "screen sharing in its Settings.", fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!state.viewingDesktop) {
                Button(onClick = { svc?.viewDesktop(peer, true) }) { Text("View desktop screen") }
            } else {
                OutlinedButton(onClick = { svc?.viewDesktop(peer, false) }) { Text("Stop viewing") }
            }
        }
        if (state.screenStatus.isNotEmpty()) Text(state.screenStatus, fontSize = 13.sp)
        state.screenBitmap?.let { bmp ->
            var dragStart by remember { mutableStateOf<androidx.compose.ui.geometry.Offset?>(null) }
            Image(bmp.asImageBitmap(), contentDescription = "Desktop screen",
                modifier = Modifier.fillMaxWidth()
                    .aspectRatio(bmp.width.toFloat() / bmp.height.toFloat())
                    .pointerInput(peer) {
                        detectTapGestures { offset ->
                            svc?.send(peer, msg("screen_input", "kind" to "tap",
                                "x" to (offset.x / size.width).toDouble(),
                                "y" to (offset.y / size.height).toDouble(),
                                "x2" to 0.0, "y2" to 0.0, "text" to "", "key" to ""))
                        }
                    }
                    .pointerInput(peer) {
                        detectDragGestures(
                            onDragStart = { dragStart = it },
                            onDragEnd = {
                                // swipe sent as tap-drag on desktop side (mouse move)
                                dragStart = null
                            },
                            onDrag = { change, _ ->
                                change.consume()
                                svc?.send(peer, msg("screen_input", "kind" to "swipe",
                                    "x" to (change.position.x / size.width).toDouble(),
                                    "y" to (change.position.y / size.height).toDouble(),
                                    "x2" to 0.0, "y2" to 0.0, "text" to "", "key" to ""))
                            })
                    })
            Text("frame #${state.screenSeq}", fontSize = 12.sp)
            OutlinedTextField(typeText, { typeText = it }, label = { Text("Type on desktop") },
                modifier = Modifier.fillMaxWidth(), singleLine = true)
            FlowButtons(listOf(
                "Type" to { svc?.send(peer, msg("screen_input", "kind" to "text",
                    "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0, "text" to typeText, "key" to "")) },
                "Enter" to { svc?.send(peer, msg("screen_input", "kind" to "key",
                    "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0, "text" to "", "key" to "enter")) },
                "Esc" to { svc?.send(peer, msg("screen_input", "kind" to "back",
                    "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0, "text" to "", "key" to "")) },
            ))
        }
        Spacer(Modifier.height(16.dp))
        Text("This phone's screen on desktop", fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text("Start from the desktop's “View phone screen” button, then approve here " +
            "and in Android's system dialog. Control from desktop needs the " +
            "remote-control accessibility service (Setup tab).", fontSize = 13.sp)
        if (state.sharingPhone) {
            Text("● Sharing now — the desktop can see this screen.", color = Color(0xFFFCA5A5))
            Button(onClick = { svc?.stopPhoneShare() }) { Text("Stop sharing") }
        } else if (state.pendingScreenPeer == null) {
            Text("Not sharing.", fontSize = 13.sp)
        }
    }
}

@Composable
fun MoreTab(state: UiState, selected: DeviceUi?) {
    val svc = NetService.instance
    var smsAddress by remember { mutableStateOf("") }
    var smsBody by remember { mutableStateOf("") }
    var path by remember { mutableStateOf(state.remotePath) }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        if (NeedPeer(selected)) return@Column
        val peer = selected!!.id
        Text("Desktop files", fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text("Browses only the folder shared on the desktop. Downloads land in " +
            "Downloads/GlassConnect.", fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(path, { path = it }, label = { Text("Path (blank = shared root)") },
                modifier = Modifier.weight(1f), singleLine = true)
            Button(onClick = { svc?.send(peer, msg("files_list_request", "path" to path)) },
                modifier = Modifier.padding(top = 8.dp)) { Text("List") }
        }
        if (state.remotePath.isNotEmpty() && state.remotePath != "/") {
            OutlinedButton(onClick = {
                val parent = state.remotePath.trimEnd('/').substringBeforeLast('/', "")
                path = parent
                svc?.send(peer, msg("files_list_request", "path" to parent))
            }) { Text("⬆ Up") }
        }
        state.remoteEntries.forEach { e ->
            Row(Modifier.fillMaxWidth().padding(vertical = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${if (e.isDir) "📁" else "📄"} ${e.name}" +
                    if (!e.isDir) " (${e.size} B)" else "", fontSize = 13.sp,
                    modifier = Modifier.weight(1f))
                if (e.isDir) OutlinedButton(onClick = {
                    val full = joinPath(state.remotePath, e.name); path = full
                    svc?.send(peer, msg("files_list_request", "path" to full))
                }) { Text("Open") }
                else OutlinedButton(onClick = {
                    svc?.send(peer, msg("files_download", "path" to joinPath(state.remotePath, e.name)))
                }) { Text("Download") }
            }
        }
        Spacer(Modifier.height(16.dp))
        Text("SMS (this phone)", fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text("Desktop can read/send SMS through this phone only if you grant SMS " +
            "permissions in Setup and leave the SMS toggle on.", fontSize = 13.sp)
        OutlinedTextField(smsAddress, { smsAddress = it }, label = { Text("To (number)") },
            modifier = Modifier.fillMaxWidth(), singleLine = true)
        OutlinedTextField(smsBody, { smsBody = it }, label = { Text("Message") },
            modifier = Modifier.fillMaxWidth(), singleLine = true)
        Button(onClick = { svc?.sendSms(smsAddress, smsBody) }) { Text("Send SMS from this phone") }
        state.sms.take(20).forEach { Text("${it.address} — ${it.body}", fontSize = 13.sp) }
    }
}
fun joinPath(base: String, name: String): String =
    if (base.isEmpty() || base.endsWith("/")) base + name else "$base/$name"

@Composable
fun SetupTab(state: UiState, store: Store) {
    val context = LocalContext.current
    var refresh by remember { mutableStateOf(0) }
    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()) { refresh++ }
    fun granted(perm: String) = context.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED
    val folderPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            try {
                context.contentResolver.takePersistableUriPermission(uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } catch (_: Exception) {}
            store.sharedFolderUri = uri.toString()
            store.sharedFolderName = uri.lastPathSegment ?: "Shared folder"
            refresh++
            AppState.log("shared folder set: ${store.sharedFolderName}")
        }
    }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        Text("Permissions — each is optional and only for its feature",
            fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text("GlassConnect only talks to devices you paired (matching 6-digit code) " +
            "on your local network. No cloud, no account, no ads. Revoke any of " +
            "these any time in Android Settings; unpairing revokes a device.",
            fontSize = 13.sp)
        Spacer(Modifier.height(8.dp))
        key(refresh) {
            PermRow("Notifications (ping/pairing alerts)",
                if (Build.VERSION.SDK_INT >= 33) granted(Manifest.permission.POST_NOTIFICATIONS) else true) {
                if (Build.VERSION.SDK_INT >= 33)
                    permLauncher.launch(arrayOf(Manifest.permission.POST_NOTIFICATIONS))
            }
            PermRow("Notification sync (forward phone notifications to desktop)",
                GlassNotificationListener.instance != null) {
                context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
            PermRow("Remote control accessibility (desktop taps/types/locks phone)",
                GlassAccessibilityService.instance != null) {
                context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
            PermRow("Read SMS (desktop SMS list)",
                granted(Manifest.permission.READ_SMS)) {
                permLauncher.launch(arrayOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS))
            }
            PermRow("Send SMS (desktop sends via phone)",
                granted(Manifest.permission.SEND_SMS)) {
                permLauncher.launch(arrayOf(Manifest.permission.SEND_SMS))
            }
            PermRow("Phone state (call notifications)",
                granted(Manifest.permission.READ_PHONE_STATE)) {
                permLauncher.launch(arrayOf(Manifest.permission.READ_PHONE_STATE))
            }
        }
        Text("Screen sharing asks in Android's own dialog each time a paired " +
            "desktop requests it — there is no always-on screen access.",
            fontSize = 13.sp)
        Spacer(Modifier.height(14.dp))
        Text("Feature toggles (incoming from paired devices)",
            fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Store.FEATURES.forEach { (keyName, label) ->
            var on by remember(keyName, refresh) { mutableStateOf(store.toggle(keyName)) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(label, fontSize = 13.sp, modifier = Modifier.weight(1f).padding(top = 12.dp))
                Switch(checked = on, onCheckedChange = {
                    on = it; store.setToggle(keyName, it); NetService.instance?.announceAll()
                })
            }
        }
        Spacer(Modifier.height(14.dp))
        Text("Shared folder (desktop can browse/download only this)",
            fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text(if (store.sharedFolderUri.isEmpty()) "None chosen — file browsing serves nothing."
             else "Sharing: ${store.sharedFolderName}", fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { folderPicker.launch(null) }) { Text("Choose folder…") }
            if (store.sharedFolderUri.isNotEmpty()) OutlinedButton(onClick = {
                store.sharedFolderUri = ""; store.sharedFolderName = ""; refresh++
            }) { Text("Stop sharing") }
        }
        Spacer(Modifier.height(14.dp))
        AllowlistEditor(store) { refresh++ }
        Spacer(Modifier.height(14.dp))
        var deviceName by remember { mutableStateOf(store.deviceName) }
        OutlinedTextField(deviceName, { deviceName = it }, label = { Text("This phone's name") },
            modifier = Modifier.fillMaxWidth(), singleLine = true)
        Button(onClick = {
            store.deviceName = deviceName.ifBlank { store.deviceName }
            AppState.log("name saved — restart service to re-announce")
        }) { Text("Save name") }
        var autostart by remember { mutableStateOf(store.autostart) }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Start on boot", modifier = Modifier.padding(top = 12.dp))
            Switch(checked = autostart, onCheckedChange = { autostart = it; store.autostart = it })
        }
        Spacer(Modifier.height(10.dp))
        Text("Diagnostics", fontWeight = FontWeight.Bold)
        Text("GlassConnect 0.2.0 · id ${store.deviceId.take(8)}… · " +
            "trusted ${store.trusted().size} · connected ${state.devices.count { it.connected }}",
            fontSize = 12.sp)
        state.log.take(15).forEach { Text(it, fontSize = 12.sp, color = Color(0xFF9FB3C8)) }
    }
}

@Composable
fun PermRow(label: String, granted: Boolean, onRequest: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween) {
        Text("${if (granted) "✓" else "○"} $label", fontSize = 13.sp,
            modifier = Modifier.weight(1f).padding(top = 10.dp))
        if (!granted) OutlinedButton(onClick = onRequest) { Text("Grant…") }
    }
}

@Composable
fun AllowlistEditor(store: Store, onChanged: () -> Unit) {
    var name by remember { mutableStateOf("") }
    var action by remember { mutableStateOf("ring") }
    val actions = listOf("ring", "stop_ring", "lock", "flashlight_on", "flashlight_off",
        "media_play_pause", "volume_up", "volume_down", "open_glassconnect")
    Text("Allowlisted actions (the ONLY things a paired desktop can run here)",
        fontWeight = FontWeight.Bold, fontSize = 17.sp)
    Text("Built-in actions only — no shell commands. Or action launch:<package> " +
        "to open an app.", fontSize = 13.sp)
    store.commands().forEach { cmd ->
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("${cmd.name} → ${cmd.action}", fontSize = 13.sp,
                modifier = Modifier.weight(1f).padding(top = 10.dp))
            OutlinedButton(onClick = {
                store.saveCommands(store.commands().filter { it.name != cmd.name })
                NetService.instance?.announceAll(); onChanged()
            }) { Text("Remove") }
        }
    }
    OutlinedTextField(name, { name = it }, label = { Text("Name (e.g. Ring phone)") },
        modifier = Modifier.fillMaxWidth(), singleLine = true)
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier.fillMaxWidth()) {
        actions.take(3).forEach { a ->
            FilterChip(selected = action == a, onClick = { action = a },
                label = { Text(a, fontSize = 11.sp) })
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier.fillMaxWidth()) {
        actions.drop(3).take(3).forEach { a ->
            FilterChip(selected = action == a, onClick = { action = a },
                label = { Text(a, fontSize = 11.sp) })
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier.fillMaxWidth()) {
        actions.drop(6).forEach { a ->
            FilterChip(selected = action == a, onClick = { action = a },
                label = { Text(a, fontSize = 11.sp) })
        }
    }
    Button(onClick = {
        if (name.isNotBlank()) {
            store.saveCommands(store.commands().filter { it.name != name.trim() } +
                AllowCmd(name.trim(), action))
            name = ""
            NetService.instance?.announceAll(); onChanged()
        }
    }) { Text("Add action") }
}
