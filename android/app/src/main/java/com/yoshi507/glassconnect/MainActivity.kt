package com.yoshi507.glassconnect

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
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
        Thread {
            repeat(20) { if (NetService.instance != null) return@repeat; Thread.sleep(250) }
            val svc = NetService.instance
            val peer = AppState.flow.value.selectedId
            if (svc == null || peer == null) {
                AppState.log("share not sent — no paired device selected")
                runOnUiThread {
                    Toast.makeText(this,
                        "✗ share: no paired device selected — not sent",
                        Toast.LENGTH_LONG).show()
                }
                return@Thread
            }
            when {
                stream != null -> svc.sendFile(peer, stream, feedback = true)
                !text.isNullOrEmpty() && (text.startsWith("http://") || text.startsWith("https://")) ->
                    svc.sendWithFeedback(peer, msg("share_url", "url" to text), "share URL")
                !text.isNullOrEmpty() ->
                    svc.sendWithFeedback(peer, msg("share_text", "text" to text), "share text")
                else -> svc.toast("✗ share: nothing to share", long = true)
            }
        }.start()
    }
}

/** Immediate UI feedback when there is no service to toast through. */
fun toastUi(context: android.content.Context, text: String, long: Boolean = false) {
    Toast.makeText(context, text,
        if (long) Toast.LENGTH_LONG else Toast.LENGTH_SHORT).show()
}

// ------------------------------------------------------------------ theme
private val Bg = Color(0xFF0B1220)
private val CardBg = Color(0xFF131C2E)
private val CardSelected = Color(0xFF1D3557)
private val Ink = Color(0xFFE5EDF7)
private val Muted = Color(0xFF9FB3C8)
private val Accent = Color(0xFF60A5FA)
private val Green = Color(0xFF4ADE80)
private val Amber = Color(0xFFFBBF24)
private val Red = Color(0xFFF87171)
private val AmberCard = Color(0xFF3B2F0B)

@Composable
fun GlassApp() {
    val context = LocalContext.current
    val store = remember { Store(context) }
    val state by AppState.flow.collectAsState()
    var tab by rememberSaveable { mutableStateOf(0) }
    val selected = state.devices.firstOrNull { it.id == state.selectedId }
    val version = remember {
        try { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
        catch (_: Exception) { null } ?: "0.2.4"
    }
    val tabs = listOf("Devices" to "◉", "Controls" to "✦", "Screen" to "▣",
        "More" to "☰", "Setup" to "⚙")

    MaterialTheme(colorScheme = darkColorScheme(
        primary = Accent, background = Bg, surface = CardBg,
        onBackground = Ink, onSurface = Ink, onPrimary = Color(0xFF08111F))) {
        Surface(Modifier.fillMaxSize(), color = Bg) {
            Column(Modifier.fillMaxSize()) {
                // Header — status-bar safe, never under the clock/icons.
                Row(
                    Modifier.fillMaxWidth().statusBarsPadding()
                        .padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("GlassConnect", fontSize = 24.sp, fontWeight = FontWeight.Bold,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("Phone ↔ your computers · LAN only · encrypted",
                            fontSize = 12.sp, color = Muted, maxLines = 1,
                            overflow = TextOverflow.Ellipsis)
                    }
                    Spacer(Modifier.size(8.dp))
                    Box(Modifier.clip(RoundedCornerShape(50))
                        .background(CardSelected)
                        .border(1.dp, Accent.copy(alpha = 0.5f), RoundedCornerShape(50))
                        .padding(horizontal = 10.dp, vertical = 4.dp)) {
                        Text("v$version", fontSize = 12.sp, color = Accent,
                            fontWeight = FontWeight.Bold, maxLines = 1)
                    }
                }
                Box(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 16.dp)) {
                    when (tab) {
                        0 -> DevicesTab(state, store)
                        1 -> ControlsTab(state, selected) { tab = 0 }
                        2 -> ScreenTab(state, selected) { tab = 0 }
                        3 -> MoreTab(state, selected) { tab = 0 }
                        else -> SetupTab(state, store)
                    }
                }
                NavigationBar(containerColor = CardBg,
                    modifier = Modifier.navigationBarsPadding()) {
                    tabs.forEachIndexed { i, (label, glyph) ->
                        NavigationBarItem(
                            selected = tab == i, onClick = { tab = i },
                            icon = { Text(glyph, fontSize = 18.sp, maxLines = 1) },
                            label = { Text(label, fontSize = 11.sp, maxLines = 1) },
                            alwaysShowLabel = true,
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Accent, selectedTextColor = Accent,
                                unselectedIconColor = Muted, unselectedTextColor = Muted,
                                indicatorColor = CardSelected))
                    }
                }
            }
        }
        // Prominent pairing dialog — code must match on both devices.
        state.pendingPairId?.let { pid ->
            val dev = state.devices.firstOrNull { it.id == pid }
            AlertDialog(
                onDismissRequest = { /* must choose accept or reject */ },
                containerColor = CardBg,
                title = { Text("Pair with ${dev?.name ?: "device"}?",
                    fontWeight = FontWeight.Bold) },
                text = {
                    Column {
                        Text("Check this code matches the one on ${dev?.name ?: "the other device"}:",
                            color = Muted, fontSize = 14.sp)
                        Spacer(Modifier.height(10.dp))
                        Text(dev?.pairingCode?.toCharArray()?.joinToString(" ") ?: "",
                            fontSize = 40.sp, fontWeight = FontWeight.Bold, color = Amber,
                            textAlign = TextAlign.Center, maxLines = 1,
                            modifier = Modifier.fillMaxWidth())
                        Spacer(Modifier.height(10.dp))
                        if (dev?.trust == "pubkey_changed") {
                            Text("⚠ This device's key CHANGED since you trusted it. " +
                                "Only accept if you reinstalled/reset it yourself.",
                                color = Red, fontSize = 14.sp)
                            Spacer(Modifier.height(6.dp))
                        }
                        Text("Paired devices can use the features you leave on in Setup.",
                            color = Muted, fontSize = 13.sp)
                    }
                },
                confirmButton = {
                    Button(onClick = { NetService.instance?.pairAccept(pid) },
                        modifier = Modifier.heightIn(min = 48.dp)) {
                        Text("Codes match — pair")
                    }
                },
                dismissButton = {
                    OutlinedButton(onClick = { NetService.instance?.pairReject(pid) },
                        modifier = Modifier.heightIn(min = 48.dp)) { Text("Reject") }
                })
        }
    }
}

// ------------------------------------------------------------------ shared UI
@Composable
fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth().padding(vertical = 6.dp),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = CardBg)) {
        Column(Modifier.padding(14.dp)) {
            Text(title, fontWeight = FontWeight.Bold, fontSize = 16.sp)
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
fun StatusPill(dev: DeviceUi) {
    val (dot, label) = when {
        dev.trust == "pubkey_changed" && dev.connected -> Red to "Key changed"
        dev.paired -> Green to "Paired"
        dev.state == "awaiting_peer" -> Amber to "Waiting for accept"
        dev.state == "awaiting_local" -> Amber to "Check code"
        dev.state == "connecting" -> Amber to "Connecting"
        dev.state == "rejected" -> Red to "Rejected"
        dev.connected -> Amber to "Not paired"
        dev.trusted -> Muted to "Trusted · offline"
        else -> Muted to "Online · not paired"
    }
    Row(Modifier.clip(RoundedCornerShape(50)).background(Bg)
        .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(8.dp).clip(CircleShape).background(dot))
        Spacer(Modifier.size(6.dp))
        Text(label, fontSize = 12.sp, color = Ink, maxLines = 1)
    }
}

/** Why actions are disabled, with a route back to Devices. True = paired. */
@Composable
fun PairedGate(selected: DeviceUi?, goDevices: () -> Unit): Boolean {
    if (selected != null && selected.paired) return true
    Card(Modifier.fillMaxWidth().padding(vertical = 6.dp),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = AmberCard)) {
        Column(Modifier.padding(14.dp)) {
            Text(when {
                selected == null -> "No device selected"
                selected.state == "awaiting_peer" ->
                    "Pairing with ${selected.name} — code ${selected.pairingCode}"
                selected.connected -> "${selected.name} isn't paired yet"
                else -> "${selected.name} is offline"
            }, fontWeight = FontWeight.Bold, fontSize = 16.sp)
            Spacer(Modifier.height(4.dp))
            Text(when {
                selected?.state == "awaiting_peer" ->
                    "Accept on ${selected.name} only if the same 6-digit code shows there. " +
                    "Controls unlock once pairing is accepted on both sides."
                selected?.connected == true ->
                    "Controls unlock once pairing is accepted on both sides " +
                    "(matching 6-digit code)."
                else -> "Connect and pair a device first. Pairing shows a 6-digit code " +
                    "on both devices — accept only if they match."
            }, fontSize = 13.sp, color = Ink)
            Spacer(Modifier.height(10.dp))
            Button(onClick = goDevices, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text("Go to Devices")
            }
        }
    }
    return false
}

data class ActionItem(val label: String, val enabled: Boolean = true,
                      val action: () -> Unit)

/**
 * Fixed 2-column action grid. Every cell gets equal weight and a minimum
 * height, labels wrap to at most 2 lines — text can never squeeze into
 * vertical single letters like the old 3-across chip row.
 */
@Composable
fun ActionGrid(items: List<ActionItem>) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()) {
                row.forEach { item ->
                    OutlinedButton(onClick = item.action, enabled = item.enabled,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f).heightIn(min = 52.dp)) {
                        Text(item.label, fontSize = 14.sp, textAlign = TextAlign.Center,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
                if (row.size == 1) Spacer(Modifier.weight(1f))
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
            // Consent is single-use and the mediaProjection foreground
            // service must be promoted before it is consumed — both
            // happen inside startPhoneShare, in that order.
            val svc = NetService.instance
            if (svc == null) {
                AppState.log("screen share approved but service is not running")
                toastUi(context, "✗ screen share: GlassConnect service is not " +
                    "running — start it, then ask from the desktop again", long = true)
                AppState.update { it.copy(pendingScreenPeer = null, screenStatus = "") }
            } else svc.startPhoneShare(result.resultCode, result.data!!)
        } else {
            // Tell the desktop instead of leaving it waiting for a picture.
            val svc = NetService.instance
            if (svc != null) svc.declinePhoneShare("declined in the Android dialog")
            else {
                AppState.log("screen sharing declined")
                AppState.update { it.copy(pendingScreenPeer = null, screenStatus = "") }
            }
        }
    }
    Card(Modifier.fillMaxWidth().padding(vertical = 6.dp),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = AmberCard)) {
        Column(Modifier.padding(14.dp)) {
            Text("Share this phone's screen?", fontWeight = FontWeight.Bold, fontSize = 16.sp)
            Spacer(Modifier.height(4.dp))
            Text("Your paired desktop asked to view/control this phone. Android will " +
                "ask you to confirm. A notification shows while sharing; stop any time.",
                fontSize = 13.sp)
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()) {
                Button(onClick = {
                    try {
                        val mgr = context.getSystemService(MediaProjectionManager::class.java)
                            ?: throw IllegalStateException("no screen-capture service")
                        launcher.launch(mgr.createScreenCaptureIntent())
                    } catch (e: Exception) {
                        AppState.log("screen consent dialog failed: ${e.message}")
                        toastUi(context, "✗ screen share: Android would not show " +
                            "the capture dialog (${e.message ?: e.javaClass.simpleName})",
                            long = true)
                        NetService.instance?.declinePhoneShare(
                            "Android would not show the capture dialog")
                    }
                }, modifier = Modifier.weight(1f).heightIn(min = 48.dp)) { Text("Approve…") }
                OutlinedButton(onClick = {
                    val svc = NetService.instance
                    if (svc != null) svc.declinePhoneShare("ignored on the phone")
                    else AppState.update { it.copy(pendingScreenPeer = null,
                        screenStatus = "") }
                }, modifier = Modifier.weight(1f).heightIn(min = 48.dp)) { Text("Ignore") }
            }
        }
    }
}

// ------------------------------------------------------------------ Devices
@Composable
fun DevicesTab(state: UiState, store: Store) {
    val context = LocalContext.current
    var directIp by rememberSaveable { mutableStateOf("") }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(vertical = 8.dp)) {
        if (state.pendingScreenPeer != null && !state.sharingPhone) ScreenConsentCard()
        SectionCard(if (state.running) "Listening on Wi-Fi · port 1717" else "Service stopped") {
            Text(if (state.running)
                "Devices on the same Wi-Fi appear below. Nothing is sent to a device " +
                "until pairing is accepted on both sides."
                else "Start the service to discover and pair devices.",
                fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(10.dp))
            if (state.running) {
                OutlinedButton(onClick = {
                    NetService.instance?.stopEverything()
                    context.stopService(Intent(context, NetService::class.java))
                }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("Stop service")
                }
            } else {
                Button(onClick = { NetService.start(context) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("Start service")
                }
            }
        }
        if (state.devices.isEmpty()) {
            SectionCard("No devices found yet") {
                Text("Open GlassConnect on your computer on the same Wi-Fi — " +
                    "discovery can take a few seconds — or connect by IP below.",
                    fontSize = 13.sp, color = Muted)
            }
        }
        state.devices.forEach { dev ->
            Card(Modifier.fillMaxWidth().padding(vertical = 6.dp),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor =
                    if (dev.id == state.selectedId) CardSelected else CardBg)) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.weight(1f)) {
                            Text(dev.name, fontWeight = FontWeight.Bold, fontSize = 17.sp,
                                maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text("${dev.type} · ${dev.addr}", fontSize = 12.sp, color = Muted,
                                maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Spacer(Modifier.size(8.dp))
                        StatusPill(dev)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(dev.statusLabel, fontSize = 13.sp,
                        color = if (dev.paired) Green else Amber)
                    if (dev.paired && (dev.battery.isNotEmpty() || dev.connectivity.isNotEmpty())) {
                        Text(listOfNotNull(
                            dev.battery.takeIf { it.isNotEmpty() }?.let { "Battery $it" },
                            dev.connectivity.takeIf { it.isNotEmpty() },
                        ).joinToString(" · "), fontSize = 13.sp, color = Muted)
                    }
                    if (dev.connected && !dev.paired && dev.pairingCode.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text("Pairing code  ${dev.pairingCode}", fontSize = 20.sp,
                            fontWeight = FontWeight.Bold, color = Amber, maxLines = 1)
                        Text(if (dev.state == "awaiting_peer")
                            "Accept on ${dev.name} only if it shows the same code."
                            else "Accept here only if ${dev.name} shows the same code.",
                            fontSize = 12.sp, color = Muted)
                    }
                    Spacer(Modifier.height(10.dp))
                    ActionGrid(listOfNotNull(
                        if (!dev.connected) ActionItem(
                            if (dev.trusted) "Connect" else "Connect & pair") {
                            AppState.update { it.copy(selectedId = dev.id) }
                            NetService.instance?.connect(dev.addr)
                        } else ActionItem("Disconnect") {
                            NetService.instance?.disconnect(dev.id)
                        },
                        if (dev.id != state.selectedId) ActionItem("Select") {
                            AppState.update { it.copy(selectedId = dev.id) }
                        } else null,
                        if (dev.trusted) ActionItem("Unpair") {
                            NetService.instance?.unpair(dev.id)
                        } else null,
                    ))
                }
            }
        }
        SectionCard("Direct IP (if discovery is blocked)") {
            OutlinedTextField(directIp, { directIp = it },
                label = { Text("192.168.1.10:1717") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Button(onClick = { if (directIp.isNotBlank()) NetService.instance?.connect(directIp) },
                enabled = directIp.isNotBlank(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Connect") }
        }
        if (state.log.isNotEmpty()) {
            SectionCard("Log") {
                state.log.take(20).forEach {
                    Text(it, fontSize = 12.sp, color = Muted,
                        fontFamily = FontFamily.Monospace)
                }
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

// ------------------------------------------------------------------ Controls
@Composable
fun ControlsTab(state: UiState, selected: DeviceUi?, goDevices: () -> Unit) {
    val svc = NetService.instance
    val context = LocalContext.current
    var shareText by rememberSaveable { mutableStateOf("") }
    var shareUrl by rememberSaveable { mutableStateOf("") }
    var typeText by rememberSaveable { mutableStateOf("") }
    val peer = selected?.id ?: ""
    val enabled = selected?.paired == true
    // Every discrete button: "Sent — waiting for desktop…" now, then the
    // desktop's action_result ack toast. No silent no-ops.
    fun act(label: String, json: org.json.JSONObject) {
        val s = NetService.instance
        if (s == null) toastUi(context,
            "✗ $label: GlassConnect service is not running", long = true)
        else s.sendWithFeedback(peer, json, label)
    }
    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()) { uri ->
        when {
            uri == null -> toastUi(context, "✗ file: no file chosen")
            selected == null -> toastUi(context,
                "✗ file: no device selected — not sent", long = true)
            svc == null -> toastUi(context,
                "✗ file: GlassConnect service is not running", long = true)
            else -> svc.sendFile(selected.id, uri, feedback = true)
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(vertical = 8.dp)) {
        if (state.pendingScreenPeer != null && !state.sharingPhone) ScreenConsentCard()
        val paired = PairedGate(selected, goDevices)
        SectionCard(selected?.let { "Controls — ${it.name}" } ?: "Controls") {
            if (state.media.isNotEmpty() && paired)
                Text("Media: ${state.media}", fontSize = 13.sp, color = Muted)
            ActionGrid(listOf(
                ActionItem("Ping", enabled) {
                    act("ping", msg("ping", "msg" to "hello from phone")) },
                ActionItem("Find desktop", enabled) {
                    act("find desktop", msg("find_phone", "ring" to true)) },
                ActionItem("Stop desktop ringing", enabled) {
                    act("stop desktop ringing", msg("find_phone", "ring" to false)) },
                ActionItem("Lock desktop", enabled) { act("lock desktop", msg("lock")) },
                ActionItem("Send clipboard", enabled) {
                    val t = svc?.clipboardText()
                    when {
                        svc == null -> toastUi(context,
                            "✗ clipboard: GlassConnect service is not running", long = true)
                        t.isNullOrEmpty() -> {
                            AppState.log("clipboard is empty — nothing sent")
                            toastUi(context, "✗ clipboard: phone clipboard is empty",
                                long = true)
                        }
                        else -> act("clipboard", msg("clipboard", "text" to t))
                    }
                },
                ActionItem("Send file…", enabled) { filePicker.launch("*/*") },
                ActionItem("Stop phone ringing") {
                    val s = NetService.instance
                    when {
                        s == null -> toastUi(context,
                            "✗ stop phone ringing: service is not running", long = true)
                        s.stopRinging() -> toastUi(context, "✓ Phone ringing stopped")
                        else -> toastUi(context, "Phone wasn't ringing")
                    }
                },
            ))
        }
        SectionCard("Share to desktop") {
            OutlinedTextField(shareText, { shareText = it }, label = { Text("Share text") },
                enabled = enabled, singleLine = true, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Button(onClick = { act("share text", msg("share_text", "text" to shareText)) },
                enabled = enabled && shareText.isNotBlank(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Send text") }
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(shareUrl, { shareUrl = it },
                label = { Text("Share URL (opens on desktop)") },
                enabled = enabled, singleLine = true, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Button(onClick = { act("share URL", msg("share_url", "url" to shareUrl)) },
                enabled = enabled && shareUrl.isNotBlank(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Send URL") }
        }
        SectionCard("Desktop media") {
            ActionGrid(listOf(
                ActionItem("⏮ Prev", enabled) { act("media prev", msg("media_control",
                    "action" to "prev", "value" to 0)) },
                ActionItem("⏯ Play / Pause", enabled) { act("media play/pause",
                    msg("media_control", "action" to "play_pause", "value" to 0)) },
                ActionItem("⏭ Next", enabled) { act("media next", msg("media_control",
                    "action" to "next", "value" to 0)) },
                ActionItem("Volume −", enabled) { act("volume down", msg("media_control",
                    "action" to "volume_down", "value" to 0)) },
                ActionItem("Volume +", enabled) { act("volume up", msg("media_control",
                    "action" to "volume_up", "value" to 0)) },
            ))
        }
        SectionCard("Mousepad") {
            Text(if (enabled) "Drag to move the desktop pointer, tap to click."
                 else "Pair a device to use the mousepad.",
                fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(8.dp))
            // Coalesce drag samples to ~30 mouse_move/s (accumulating
            // dx/dy) instead of an encrypted frame per touch sample;
            // flush the remainder on drag end so no movement is lost.
            val dragCoalescer = remember(peer) { DragCoalescer() }
            fun sendMove(dx: Double, dy: Double) {
                NetService.instance?.send(peer, msg("remote_input",
                    "kind" to "mouse_move", "x" to 0.0, "y" to 0.0,
                    "dx" to dx * 2.0, "dy" to dy * 2.0,
                    "button" to "", "key" to "", "text" to ""))
            }
            Box(Modifier.fillMaxWidth().height(180.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(Color(0xFF1E293B))
                .alpha(if (enabled) 1f else 0.4f)
                .then(if (!enabled) Modifier else Modifier
                    .pointerInput(peer) {
                        detectDragGestures(
                            onDragEnd = {
                                dragCoalescer.flush(SystemClock.uptimeMillis())
                                    ?.let { (dx, dy) -> sendMove(dx, dy) }
                            },
                            onDragCancel = {
                                dragCoalescer.flush(SystemClock.uptimeMillis())
                                    ?.let { (dx, dy) -> sendMove(dx, dy) }
                            },
                        ) { change, drag ->
                            change.consume()
                            dragCoalescer.add(drag.x.toDouble(), drag.y.toDouble(),
                                SystemClock.uptimeMillis())
                                ?.let { (dx, dy) -> sendMove(dx, dy) }
                        }
                    }
                    .pointerInput(peer) {
                        detectTapGestures {
                            // Flush any pending move first so the click
                            // lands where the pointer actually is.
                            dragCoalescer.flush(SystemClock.uptimeMillis())
                                ?.let { (dx, dy) -> sendMove(dx, dy) }
                            NetService.instance?.send(peer, msg("remote_input",
                                "kind" to "mouse_click",
                                "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                                "button" to "left", "key" to "", "text" to ""))
                                ?: toastUi(context,
                                    "✗ mousepad click: service is not running",
                                    long = true)
                        }
                    }))
            Spacer(Modifier.height(10.dp))
            OutlinedTextField(typeText, { typeText = it }, label = { Text("Type on desktop") },
                enabled = enabled, singleLine = true, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            ActionGrid(listOf(
                ActionItem("Type", enabled && typeText.isNotEmpty()) {
                    act("type on desktop", msg("remote_input", "kind" to "text",
                        "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                        "button" to "", "key" to "", "text" to typeText)) },
                ActionItem("Enter", enabled) {
                    act("enter key", msg("remote_input", "kind" to "key",
                        "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                        "button" to "", "key" to "enter", "text" to "")) },
                ActionItem("Backspace", enabled) {
                    act("backspace key", msg("remote_input", "kind" to "key",
                        "x" to 0.0, "y" to 0.0, "dx" to 0.0, "dy" to 0.0,
                        "button" to "", "key" to "backspace", "text" to "")) },
            ))
        }
        SectionCard("Presentation remote") {
            ActionGrid(listOf("Start", "Prev", "Next", "Blank", "Stop").map { label ->
                ActionItem(label, enabled) {
                    act("presentation ${label.lowercase()}",
                        msg("presentation", "action" to label.lowercase())) }
            })
        }
        if (paired && selected != null && selected.commandNames.isNotEmpty()) {
            SectionCard("Run on desktop (its allowlist)") {
                ActionGrid(selected.commandNames.map { name ->
                    ActionItem(name, enabled) {
                        act("run $name", msg("run_command", "name" to name)) }
                })
            }
        }
        if (state.notifications.isNotEmpty()) {
            SectionCard("Notifications from desktop") {
                state.notifications.forEach { n ->
                    Text("${n.app} — ${n.title}: ${n.text}", fontSize = 13.sp,
                        modifier = Modifier.padding(vertical = 2.dp))
                }
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

// ------------------------------------------------------------------ Screen
@Composable
fun ScreenTab(state: UiState, selected: DeviceUi?, goDevices: () -> Unit) {
    val svc = NetService.instance
    val context = LocalContext.current
    var typeText by rememberSaveable { mutableStateOf("") }
    val peer = selected?.id ?: ""
    val enabled = selected?.paired == true
    fun act(label: String, json: org.json.JSONObject) {
        val s = NetService.instance
        if (s == null) toastUi(context,
            "✗ $label: GlassConnect service is not running", long = true)
        else s.sendWithFeedback(peer, json, label)
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(vertical = 8.dp)) {
        if (state.pendingScreenPeer != null && !state.sharingPhone) ScreenConsentCard()
        PairedGate(selected, goDevices)
        SectionCard("Desktop screen on this phone") {
            Text("Tap/drag the picture to control the desktop. The desktop must " +
                "allow screen sharing in its Settings.", fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(10.dp))
            if (!state.viewingDesktop) {
                Button(onClick = {
                    if (svc == null) toastUi(context,
                        "✗ view desktop screen: service is not running", long = true)
                    else svc.viewDesktop(peer, true)
                }, enabled = enabled,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("View desktop screen")
                }
            } else {
                OutlinedButton(onClick = {
                    if (svc == null) toastUi(context,
                        "✗ stop viewing: service is not running", long = true)
                    else svc.viewDesktop(peer, false)
                },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("Stop viewing")
                }
            }
            if (state.screenStatus.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text(state.screenStatus, fontSize = 13.sp)
            }
            val bmp = state.screenBitmap
            if (bmp == null) {
                Spacer(Modifier.height(10.dp))
                Box(Modifier.fillMaxWidth().height(180.dp)
                    .clip(RoundedCornerShape(12.dp)).background(Color(0xFF1E293B)),
                    contentAlignment = Alignment.Center) {
                    Text(if (enabled) "No desktop picture yet" else "Pair a device first",
                        color = Muted, fontSize = 13.sp)
                }
            } else {
                Spacer(Modifier.height(10.dp))
                // ONE gesture handler: the old separate tap+drag detectors
                // both fired, so ending a drag also clicked, and drag
                // samples flooded the link unthrottled. Tap = short press
                // with little movement; drag = throttled swipe (desktop
                // treats swipe x/y as pointer-move-to).
                Image(bmp.asImageBitmap(), contentDescription = "Desktop screen",
                    modifier = Modifier.fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .aspectRatio(bmp.width.toFloat() / bmp.height.toFloat())
                        .pointerInput(peer) {
                            fun sendInput(kind: String, x: Float, y: Float) {
                                val svcNow = NetService.instance
                                if (svcNow == null) toastUi(context,
                                    "✗ desktop control: service is not running",
                                    long = true)
                                else svcNow.send(peer, msg("screen_input",
                                    "kind" to kind,
                                    "x" to (x / size.width).toDouble().coerceIn(0.0, 1.0),
                                    "y" to (y / size.height).toDouble().coerceIn(0.0, 1.0),
                                    "x2" to 0.0, "y2" to 0.0, "text" to "", "key" to ""))
                            }
                            awaitPointerEventScope {
                                var downX = 0f; var downY = 0f; var downMs = 0L
                                var dragging = false; var lastSwipeMs = 0L
                                while (true) {
                                    val event = awaitPointerEvent()
                                    val change = event.changes.firstOrNull() ?: continue
                                    val now = SystemClock.uptimeMillis()
                                    when {
                                        change.pressed && !change.previousPressed -> {
                                            downX = change.position.x
                                            downY = change.position.y
                                            downMs = now; dragging = false
                                            change.consume()
                                        }
                                        change.pressed && change.previousPressed -> {
                                            val dx = change.position.x - downX
                                            val dy = change.position.y - downY
                                            if (dx * dx + dy * dy > 24f * 24f) dragging = true
                                            if (dragging && now - lastSwipeMs >= 50) {
                                                lastSwipeMs = now
                                                sendInput("swipe", change.position.x,
                                                    change.position.y)
                                            }
                                            if (dragging) change.consume()
                                        }
                                        !change.pressed && change.previousPressed -> {
                                            if (dragging) {
                                                // Land the pointer where the
                                                // finger actually stopped.
                                                sendInput("swipe", change.position.x,
                                                    change.position.y)
                                            } else if (now - downMs < 600) {
                                                sendInput("tap", change.position.x,
                                                    change.position.y)
                                            }
                                            dragging = false
                                            change.consume()
                                        }
                                    }
                                }
                            }
                        })
                Text("frame #${state.screenSeq}", fontSize = 12.sp, color = Muted)
            }
            if (state.viewingDesktop) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(typeText, { typeText = it },
                    label = { Text("Type on desktop") }, singleLine = true,
                    modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                ActionGrid(listOf(
                    ActionItem("Type", enabled && typeText.isNotEmpty()) {
                        act("type on desktop", msg("screen_input", "kind" to "text",
                            "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0,
                            "text" to typeText, "key" to "")) },
                    ActionItem("Enter", enabled) {
                        act("enter key", msg("screen_input", "kind" to "key",
                            "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0,
                            "text" to "", "key" to "enter")) },
                    ActionItem("Backspace", enabled) {
                        act("backspace key", msg("screen_input", "kind" to "key",
                            "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0,
                            "text" to "", "key" to "backspace")) },
                    ActionItem("Esc", enabled) {
                        act("esc/back", msg("screen_input", "kind" to "back",
                            "x" to 0.0, "y" to 0.0, "x2" to 0.0, "y2" to 0.0,
                            "text" to "", "key" to "")) },
                ))
            }
        }
        SectionCard("This phone's screen on desktop") {
            Text("Start from the desktop's “View phone screen” button, then approve " +
                "here and in Android's system dialog. Control from desktop needs the " +
                "remote-control accessibility service (Setup tab).",
                fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(8.dp))
            if (state.sharingPhone) {
                Text("● Sharing now — the desktop can see this screen.", color = Red)
                Spacer(Modifier.height(8.dp))
                Button(onClick = {
                    if (svc == null) toastUi(context,
                        "✗ stop sharing: service is not running", long = true)
                    else { svc.stopPhoneShare(); toastUi(context, "✓ Phone screen sharing stopped") }
                },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("Stop sharing")
                }
            } else if (state.pendingScreenPeer == null) {
                Text("Not sharing.", fontSize = 13.sp, color = Muted)
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

// ------------------------------------------------------------------ More
@Composable
fun MoreTab(state: UiState, selected: DeviceUi?, goDevices: () -> Unit) {
    val svc = NetService.instance
    val context = LocalContext.current
    var smsAddress by rememberSaveable { mutableStateOf("") }
    var smsBody by rememberSaveable { mutableStateOf("") }
    var path by rememberSaveable { mutableStateOf("") }
    val peer = selected?.id ?: ""
    val enabled = selected?.paired == true
    fun act(label: String, json: org.json.JSONObject) {
        val s = NetService.instance
        if (s == null) toastUi(context,
            "✗ $label: GlassConnect service is not running", long = true)
        else s.sendWithFeedback(peer, json, label)
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(vertical = 8.dp)) {
        PairedGate(selected, goDevices)
        SectionCard("Desktop files") {
            Text("Browses only the folder shared on the desktop. Downloads land " +
                "in Downloads/GlassConnect.", fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(path, { path = it },
                label = { Text("Path (blank = shared root)") }, enabled = enabled,
                singleLine = true, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            ActionGrid(listOf(
                ActionItem("List files", enabled) {
                    act("list desktop files", msg("files_list_request", "path" to path)) },
                ActionItem("⬆ Up", enabled && state.remotePath.isNotEmpty() &&
                    state.remotePath != "/") {
                    val parent = state.remotePath.trimEnd('/').substringBeforeLast('/', "")
                    path = parent
                    act("list desktop files", msg("files_list_request", "path" to parent)) },
            ))
            if (enabled && state.remoteEntries.isEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text("No listing yet — tap List files.", fontSize = 13.sp, color = Muted)
            }
            state.remoteEntries.forEach { e ->
                Row(Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("${if (e.isDir) "📁" else "📄"} ${e.name}" +
                        if (!e.isDir) " (${e.size} B)" else "",
                        fontSize = 13.sp, modifier = Modifier.weight(1f),
                        maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.size(8.dp))
                    if (e.isDir) OutlinedButton(onClick = {
                        val full = joinPath(state.remotePath, e.name); path = full
                        act("open folder", msg("files_list_request", "path" to full))
                    }, enabled = enabled, modifier = Modifier.heightIn(min = 44.dp)) {
                        Text("Open")
                    } else OutlinedButton(onClick = {
                        act("download ${e.name}", msg("files_download",
                            "path" to joinPath(state.remotePath, e.name)))
                    }, enabled = enabled, modifier = Modifier.heightIn(min = 44.dp)) {
                        Text("Download")
                    }
                }
            }
        }
        SectionCard("SMS (this phone)") {
            Text("Desktop can read/send SMS through this phone only if you grant " +
                "SMS permissions in Setup and leave the SMS toggle on.",
                fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(smsAddress, { smsAddress = it },
                label = { Text("To (number)") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(smsBody, { smsBody = it }, label = { Text("Message") },
                singleLine = true, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Button(onClick = {
                val s = NetService.instance
                if (s == null) toastUi(context,
                    "✗ SMS: GlassConnect service is not running", long = true)
                else {
                    val outcome = s.sendSms(smsAddress, smsBody)
                    toastUi(context,
                        "${if (outcome.ok) "✓" else "✗"} sms: ${outcome.message}",
                        long = !outcome.ok)
                }
            },
                enabled = smsAddress.isNotBlank() && smsBody.isNotBlank(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text("Send SMS from this phone")
            }
            if (state.sms.isEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text("No SMS shown yet.", fontSize = 13.sp, color = Muted)
            }
            state.sms.take(20).forEach {
                Text("${it.address} — ${it.body}", fontSize = 13.sp,
                    modifier = Modifier.padding(vertical = 2.dp))
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}
fun joinPath(base: String, name: String): String =
    if (base.isEmpty() || base.endsWith("/")) base + name else "$base/$name"

// ------------------------------------------------------------------ Setup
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
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(vertical = 8.dp)) {
        SectionCard("Permissions — each optional, only for its feature") {
            Text("GlassConnect only talks to devices you paired (matching 6-digit " +
                "code) on your local network. No cloud, no account, no ads. Revoke " +
                "any of these any time in Android Settings; unpairing revokes a device.",
                fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(8.dp))
            key(refresh) {
                PermRow("Notifications (ping/pairing alerts)",
                    if (Build.VERSION.SDK_INT >= 33) granted(Manifest.permission.POST_NOTIFICATIONS) else true) {
                    if (Build.VERSION.SDK_INT >= 33)
                        permLauncher.launch(arrayOf(Manifest.permission.POST_NOTIFICATIONS))
                }
                PermRow("Notification sync (forward phone notifications)",
                    GlassNotificationListener.instance != null) {
                    context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                }
                PermRow("Remote control accessibility (desktop taps/types/locks)",
                    GlassAccessibilityService.instance != null) {
                    context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                }
                PermRow("Read SMS (desktop SMS list)", granted(Manifest.permission.READ_SMS)) {
                    permLauncher.launch(arrayOf(Manifest.permission.READ_SMS,
                        Manifest.permission.RECEIVE_SMS))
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
            Spacer(Modifier.height(6.dp))
            Text("Screen sharing asks in Android's own dialog each time a paired " +
                "desktop requests it — there is no always-on screen access.",
                fontSize = 13.sp, color = Muted)
        }
        SectionCard("Feature toggles (incoming from paired devices)") {
            Store.FEATURES.forEach { (keyName, label) ->
                var on by remember(keyName, refresh) { mutableStateOf(store.toggle(keyName)) }
                Row(Modifier.fillMaxWidth().padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(label, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    Spacer(Modifier.size(8.dp))
                    Switch(checked = on, onCheckedChange = {
                        on = it; store.setToggle(keyName, it)
                        NetService.instance?.announceAll()
                    })
                }
            }
        }
        SectionCard("Shared folder") {
            Text(if (store.sharedFolderUri.isEmpty())
                "None chosen — file browsing serves nothing. Desktop can browse/" +
                "download only the folder you pick."
                else "Sharing: ${store.sharedFolderName}",
                fontSize = 13.sp, color = Muted)
            Spacer(Modifier.height(10.dp))
            ActionGrid(listOfNotNull(
                ActionItem("Choose folder…") { folderPicker.launch(null) },
                if (store.sharedFolderUri.isNotEmpty()) ActionItem("Stop sharing") {
                    store.sharedFolderUri = ""; store.sharedFolderName = ""; refresh++
                } else null,
            ))
        }
        SectionCard("Allowlisted actions") {
            AllowlistEditor(store) { refresh++ }
        }
        SectionCard("This phone") {
            var deviceName by remember { mutableStateOf(store.deviceName) }
            OutlinedTextField(deviceName, { deviceName = it },
                label = { Text("This phone's name") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Button(onClick = {
                store.deviceName = deviceName.ifBlank { store.deviceName }
                AppState.log("name saved — restart service to re-announce")
            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Save name") }
            Spacer(Modifier.height(8.dp))
            var autostart by remember { mutableStateOf(store.autostart) }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Start on boot", modifier = Modifier.weight(1f))
                Switch(checked = autostart, onCheckedChange = {
                    autostart = it; store.autostart = it
                })
            }
        }
        SectionCard("Diagnostics") {
            val version = remember {
                try { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
                catch (_: Exception) { null } ?: "0.2.4"
            }
            Text("GlassConnect v$version · id ${store.deviceId.take(8)}… · " +
                "trusted ${store.trusted().size} · " +
                "paired ${state.devices.count { it.paired }} · " +
                "connected ${state.devices.count { it.connected }}",
                fontSize = 12.sp, color = Muted)
            Spacer(Modifier.height(6.dp))
            if (state.log.isEmpty()) Text("No log entries yet.", fontSize = 12.sp, color = Muted)
            state.log.take(15).forEach {
                Text(it, fontSize = 12.sp, color = Muted, fontFamily = FontFamily.Monospace)
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
fun PermRow(label: String, granted: Boolean, onRequest: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(if (granted) "✓" else "○", color = if (granted) Green else Muted,
            fontSize = 16.sp)
        Spacer(Modifier.size(8.dp))
        Text(label, fontSize = 13.sp, modifier = Modifier.weight(1f))
        if (!granted) {
            Spacer(Modifier.size(8.dp))
            OutlinedButton(onClick = onRequest, modifier = Modifier.heightIn(min = 44.dp)) {
                Text("Grant…", maxLines = 1)
            }
        }
    }
}

@Composable
fun AllowlistEditor(store: Store, onChanged: () -> Unit) {
    var name by remember { mutableStateOf("") }
    var action by remember { mutableStateOf("ring") }
    val actions = listOf("ring", "stop_ring", "lock", "flashlight_on", "flashlight_off",
        "media_play_pause", "volume_up", "volume_down", "open_glassconnect")
    Text("The ONLY things a paired desktop can run here. Built-in actions only — " +
        "no shell commands. Or action launch:<package> to open an app.",
        fontSize = 13.sp, color = Muted)
    Spacer(Modifier.height(8.dp))
    if (store.commands().isEmpty())
        Text("No allowlisted actions yet.", fontSize = 13.sp, color = Muted)
    store.commands().forEach { cmd ->
        Row(Modifier.fillMaxWidth().padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Text("${cmd.name} → ${cmd.action}", fontSize = 13.sp,
                modifier = Modifier.weight(1f), maxLines = 2,
                overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.size(8.dp))
            OutlinedButton(onClick = {
                store.saveCommands(store.commands().filter { it.name != cmd.name })
                NetService.instance?.announceAll(); onChanged()
            }, modifier = Modifier.heightIn(min = 44.dp)) { Text("Remove", maxLines = 1) }
        }
    }
    Spacer(Modifier.height(8.dp))
    OutlinedTextField(name, { name = it }, label = { Text("Name (e.g. Ring phone)") },
        singleLine = true, modifier = Modifier.fillMaxWidth())
    Spacer(Modifier.height(8.dp))
    // 2-column selectable grid — wraps cleanly at any width/font scale.
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        actions.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()) {
                row.forEach { a ->
                    val selectedAction = action == a
                    OutlinedButton(onClick = { action = a },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = if (selectedAction) CardSelected else Color.Transparent,
                            contentColor = if (selectedAction) Accent else Ink),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp)) {
                        Text(a, fontSize = 13.sp, textAlign = TextAlign.Center,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
    Spacer(Modifier.height(10.dp))
    Button(onClick = {
        if (name.isNotBlank()) {
            store.saveCommands(store.commands().filter { it.name != name.trim() } +
                AllowCmd(name.trim(), action))
            name = ""
            NetService.instance?.announceAll(); onChanged()
        }
    }, enabled = name.isNotBlank(),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Add action") }
}
