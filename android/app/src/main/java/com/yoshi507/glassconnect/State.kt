package com.yoshi507.glassconnect

import android.graphics.Bitmap
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject

data class DeviceUi(
    val id: String, val name: String, val type: String, val addr: String,
    val connected: Boolean = false, val paired: Boolean = false,
    val trust: String = "unknown", // trusted|unknown|pubkey_changed
    val pairingCode: String = "", val battery: String = "",
    val capabilities: List<String> = emptyList(),
    val commandNames: List<String> = emptyList(),
    val connectivity: String = "",
)
data class NotifUi(val peer: String, val id: String, val app: String, val title: String,
                   val text: String, val actions: List<String>)
data class SmsUi(val address: String, val body: String, val date: Long)
data class FileEntryUi(val name: String, val isDir: Boolean, val size: Long)

data class UiState(
    val running: Boolean = false,
    val devices: List<DeviceUi> = emptyList(),
    val selectedId: String? = null,
    val pendingPairId: String? = null,
    val log: List<String> = emptyList(),
    val notifications: List<NotifUi> = emptyList(),
    val sms: List<SmsUi> = emptyList(),
    val media: String = "",
    val remotePath: String = "",
    val remoteEntries: List<FileEntryUi> = emptyList(),
    val screenBitmap: Bitmap? = null,
    val screenSeq: Long = 0,
    val viewingDesktop: Boolean = false,
    val sharingPhone: Boolean = false,
    val screenStatus: String = "",
    val lastClipboard: String = "",
    val pendingScreenPeer: String? = null,
    val pendingScreenQuality: Int = 70,
)

object AppState {
    val flow = MutableStateFlow(UiState())
    @Synchronized fun update(f: (UiState) -> UiState) { flow.value = f(flow.value) }
    fun log(msg: String) = update { it.copy(log = (listOf(msg) + it.log).take(120)) }
}

/** JSON message helpers (protocol v1). */
fun msg(type: String, vararg fields: Pair<String, Any>): JSONObject {
    val o = JSONObject().put("type", type)
    fields.forEach { (k, v) -> o.put(k, v) }
    return o
}
