package com.yoshi507.glassconnect

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.RemoteInput
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.graphics.Path
import android.os.Build
import android.os.Bundle
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject

/**
 * Remote-control accessibility service. User must enable it in Android
 * Settings themselves; it only acts on messages from paired devices while
 * the remote_input/screen_view toggles are on. No event content is read
 * beyond finding the focused editable field for typing.
 */
class GlassAccessibilityService : AccessibilityService() {
    companion object { @Volatile var instance: GlassAccessibilityService? = null }
    override fun onServiceConnected() { instance = this; AppState.log("remote-control accessibility service on") }
    override fun onDestroy() { if (instance === this) instance = null; super.onDestroy() }
    override fun onAccessibilityEvent(event: AccessibilityEvent?) {}
    override fun onInterrupt() {}

    private fun gesture(path: Path, durationMs: Long): Boolean {
        val stroke = GestureDescription.StrokeDescription(path, 0, durationMs.coerceIn(10, 2000))
        return dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }
    fun tap(x: Float, y: Float): Boolean {
        val p = Path().apply { moveTo(x, y) }
        return gesture(p, 60)
    }
    fun swipe(x: Float, y: Float, x2: Float, y2: Float): Boolean {
        val p = Path().apply { moveTo(x, y); lineTo(x2, y2) }
        return gesture(p, 280)
    }
    fun global(action: Int): Boolean = performGlobalAction(action)
    fun lock(): Boolean =
        Build.VERSION.SDK_INT >= 28 && performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN)

    private fun focusedEditable(): AccessibilityNodeInfo? {
        val root = rootInActiveWindow ?: return null
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (focused != null && focused.isEditable) return focused
        fun search(node: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
            if (node == null) return null
            if (node.isEditable && node.isFocused) return node
            for (i in 0 until node.childCount) search(node.getChild(i))?.let { return it }
            return null
        }
        return search(root)
    }
    fun typeText(text: String): Boolean {
        val node = focusedEditable() ?: return false
        val current = node.text?.toString() ?: ""
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, current + text)
        }
        return node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }
    fun key(name: String): Boolean = when (name.lowercase()) {
        "back", "escape", "esc" -> performGlobalAction(GLOBAL_ACTION_BACK)
        "home" -> performGlobalAction(GLOBAL_ACTION_HOME)
        "recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
        "notifications" -> performGlobalAction(GLOBAL_ACTION_NOTIFICATIONS)
        "enter", "return" -> typeText("\n")
        "backspace", "delete" -> {
            val node = focusedEditable()
            if (node == null) false else {
                val current = node.text?.toString() ?: ""
                val args = Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        current.dropLast(1))
                }
                node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
            }
        }
        "space" -> typeText(" ")
        else -> if (name.length == 1) typeText(name) else false
    }
}

/**
 * Notification sync. User grants notification access in Android Settings;
 * forwards other apps' notifications to paired devices only, and runs
 * actions/dismiss/reply when the paired desktop asks.
 */
class GlassNotificationListener : NotificationListenerService() {
    companion object {
        @Volatile var instance: GlassNotificationListener? = null
        val active = mutableMapOf<String, StatusBarNotification>()
    }
    override fun onListenerConnected() { instance = this; AppState.log("notification sync listener on") }
    override fun onListenerDisconnected() { if (instance === this) instance = null }
    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn ?: return
        if (sbn.packageName == packageName) return
        active[sbn.key] = sbn
        NetService.instance?.forwardNotification(sbn)
    }
    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        sbn ?: return
        active.remove(sbn.key)
        NetService.instance?.forwardNotificationDismissed(sbn.key)
    }
    fun runAction(key: String, index: Int, replyText: String): Boolean {
        val sbn = active[key] ?: getActiveNotifications()?.firstOrNull { it.key == key } ?: return false
        val actions = sbn.notification.actions ?: return false
        val action = actions.getOrNull(index) ?: return false
        return try {
            val remoteInputs = action.remoteInputs
            if (!remoteInputs.isNullOrEmpty()) {
                if (replyText.isEmpty()) {
                    AppState.log("notification reply needs text — desktop sent none")
                    return false
                }
                val intent = Intent()
                val bundle = Bundle()
                remoteInputs.forEach { bundle.putCharSequence(it.resultKey, replyText) }
                RemoteInput.addResultsToIntent(remoteInputs, intent, bundle)
                action.actionIntent.send(this, 0, intent)
            } else {
                action.actionIntent.send()
            }
            true
        } catch (e: Exception) {
            AppState.log("notification action failed: ${e.message}"); false
        }
    }
    fun dismiss(key: String) { try { cancelNotification(key) } catch (_: Exception) {} }
}

class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        for (m in messages) {
            NetService.instance?.onSmsReceived(m.originatingAddress ?: "", m.messageBody ?: "",
                m.timestampMillis)
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (Store(context).autostart) {
            ContextCompat.startForegroundService(context, Intent(context, NetService::class.java))
        }
    }
}

/** Build the wire JSON for a forwarded phone notification. */
fun notificationJson(sbn: StatusBarNotification, appLabel: String): JSONObject {
    val n = sbn.notification
    val extras = n.extras
    val title = extras.getCharSequence("android.title")?.toString() ?: ""
    val text = (extras.getCharSequence("android.bigText")
        ?: extras.getCharSequence("android.text"))?.toString() ?: ""
    val actions = JSONArray()
    n.actions?.forEach { actions.put(it.title?.toString() ?: "") }
    return msg("notification", "id" to sbn.key, "app" to appLabel,
        "title" to title, "text" to text, "actions" to actions)
}
