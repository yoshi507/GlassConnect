package com.yoshi507.glassconnect

import org.json.JSONObject

/**
 * action_result acks (protocol: {type:"action_result", action, ok, message}).
 *
 * Every discrete action either side attempts gets one ack back with a plain
 * reason, so a button press never appears to do nothing: the sender toasts
 * and logs "✓/✗ action: message". High-frequency streams (mouse_move,
 * screen swipe) are the exception — acking/toasting every sample would flood
 * both sides, so their successes are silent and repeated failures are
 * throttled by [AckGate].
 */
data class ActionResult(val action: String, val ok: Boolean, val message: String) {
    /** "✓ lock: desktop locked" / "✗ lock: accessibility is off". */
    fun format(): String {
        val mark = if (ok) "✓" else "✗"
        val act = action.ifBlank { "action" }
        return if (message.isBlank()) "$mark $act" else "$mark $act: $message"
    }

    /** Pointer-stream samples: success needs no toast/ack, failure does. */
    val highFrequency: Boolean get() = isHighFrequency(action)

    companion object {
        fun isHighFrequency(action: String): Boolean {
            val a = action.lowercase()
            return "mouse_move" in a || "mousemove" in a || a.endsWith(":move") ||
                "swipe" in a || "screen_frame" in a || "file_chunk" in a
        }

        fun parse(json: JSONObject): ActionResult = ActionResult(
            action = json.optString("action").ifBlank { "action" },
            ok = json.optBoolean("ok", false),
            message = json.optString("message"),
        )

        fun build(action: String, ok: Boolean, message: String): JSONObject =
            msg("action_result", "action" to action, "ok" to ok, "message" to message)
    }
}

/** Outcome of handling an incoming action on this phone. */
data class Outcome(val ok: Boolean, val message: String) {
    companion object {
        fun ok(message: String) = Outcome(true, message)
        fun fail(message: String) = Outcome(false, message)
        fun featureOff(label: String) =
            Outcome(false, "$label is off on this phone — turn it on in Setup")
    }
}

/**
 * Decides whether an ack (incoming, for toast/log) or an outgoing failure
 * ack is worth surfacing now. Identical repeats inside [minIntervalMs] are
 * suppressed; high-frequency successes never toast and log at most once per
 * [highFreqLogIntervalMs]. Pure logic — clock is passed in for tests.
 */
class AckGate(
    private val minIntervalMs: Long = 2_500,
    private val highFreqLogIntervalMs: Long = 5_000,
) {
    private val lastToast = HashMap<String, Long>()
    private val lastLog = HashMap<String, Long>()

    data class Decision(val toast: Boolean, val log: Boolean)

    @Synchronized
    fun decide(result: ActionResult, nowMs: Long): Decision {
        val key = "${result.action}|${result.ok}|${result.message}"
        val toast = when {
            result.highFrequency && result.ok -> false
            nowMs - (lastToast[key] ?: Long.MIN_VALUE / 2) < minIntervalMs -> false
            else -> { lastToast[key] = nowMs; true }
        }
        val logInterval = if (result.highFrequency && result.ok)
            highFreqLogIntervalMs else minIntervalMs
        val log = when {
            // Discrete results always log; only stream/repeat noise throttles.
            !result.highFrequency && toast -> { lastLog[key] = nowMs; true }
            nowMs - (lastLog[key] ?: Long.MIN_VALUE / 2) < logInterval -> false
            else -> { lastLog[key] = nowMs; true }
        }
        return Decision(toast, log)
    }

    /** Should an outgoing ack be sent for [result] right now? Discrete
     *  actions always ack; stream successes never do, stream failures ack
     *  at most once per interval so a dead accessibility service does not
     *  turn a drag into an ack flood. */
    @Synchronized
    fun shouldSendAck(result: ActionResult, nowMs: Long): Boolean {
        if (!result.highFrequency) return true
        if (result.ok) return false
        val key = "send|${result.action}|${result.message}"
        if (nowMs - (lastToast[key] ?: Long.MIN_VALUE / 2) < minIntervalMs) return false
        lastToast[key] = nowMs
        return true
    }
}

/**
 * Mousepad drag coalescing: accumulate dx/dy and emit at most one
 * mouse_move per [intervalMs] (~30/s at 33ms) instead of one encrypted
 * frame per touch sample. [flush] emits the trailing remainder on drag
 * end so the pointer still lands where the finger stopped.
 */
class DragCoalescer(private val intervalMs: Long = 33) {
    private var accX = 0.0
    private var accY = 0.0
    private var lastEmitMs: Long? = null

    /** Add a sample; returns the (dx, dy) to send now, or null to hold. */
    @Synchronized
    fun add(dx: Double, dy: Double, nowMs: Long): Pair<Double, Double>? {
        accX += dx; accY += dy
        val last = lastEmitMs
        if (last != null && nowMs - last < intervalMs) return null
        return emit(nowMs)
    }

    /** Emit whatever is accumulated (drag end/cancel), or null if empty. */
    @Synchronized
    fun flush(nowMs: Long): Pair<Double, Double>? {
        if (accX == 0.0 && accY == 0.0) return null
        return emit(nowMs)
    }

    @Synchronized
    fun reset() { accX = 0.0; accY = 0.0; lastEmitMs = null }

    private fun emit(nowMs: Long): Pair<Double, Double>? {
        if (accX == 0.0 && accY == 0.0) return null
        val out = accX to accY
        accX = 0.0; accY = 0.0; lastEmitMs = nowMs
        return out
    }
}

/**
 * Outstanding discrete actions waiting for the peer's action_result ack
 * (lock desktop, view desktop screen). Without this, a desktop that
 * never acks — old version, hung control job, dropped connection —
 * left the phone on "Sent — waiting for desktop…" forever, which reads
 * exactly like the button doing nothing. The owner polls [expired]
 * after [timeoutMs] and toasts a plain "no reply" reason. Pure logic —
 * clock is passed in for tests.
 */
class PendingAcks(private val timeoutMs: Long = 8_000) {
    data class Pending(val action: String, val label: String,
                       val peerName: String, val sentMs: Long)

    private val pending = HashMap<String, Pending>()

    /** Register (or replace) the wait for [action]'s ack. */
    @Synchronized
    fun register(action: String, label: String, peerName: String, nowMs: Long) {
        pending[action] = Pending(action, label, peerName, nowMs)
    }

    /** The ack arrived: stop waiting. Returns what was pending, if any. */
    @Synchronized
    fun acked(action: String): Pending? = pending.remove(action)

    @Synchronized
    fun cancel(action: String) { pending.remove(action) }

    @Synchronized
    fun clear() { pending.clear() }

    /** Waits older than the timeout, removed so each reports once. */
    @Synchronized
    fun expired(nowMs: Long): List<Pending> {
        val due = pending.values.filter { nowMs - it.sentMs >= timeoutMs }
        due.forEach { pending.remove(it.action) }
        return due
    }

    @Synchronized
    fun isPending(action: String): Boolean = pending.containsKey(action)
}
