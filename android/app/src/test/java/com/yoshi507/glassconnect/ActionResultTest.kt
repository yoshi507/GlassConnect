package com.yoshi507.glassconnect

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** action_result ack parsing/dispatch + mousepad coalescing (pure logic). */
class ActionResultTest {

    @Test fun parseAndFormatOkAndFail() {
        val ok = ActionResult.parse(JSONObject(
            """{"type":"action_result","action":"lock","ok":true,"message":"desktop locked"}"""))
        assertEquals("lock", ok.action)
        assertTrue(ok.ok)
        assertEquals("✓ lock: desktop locked", ok.format())

        val fail = ActionResult.parse(JSONObject(
            """{"type":"action_result","action":"clipboard","ok":false,"message":"clipboard sync is off"}"""))
        assertFalse(fail.ok)
        assertEquals("✗ clipboard: clipboard sync is off", fail.format())
    }

    @Test fun parseDefaultsAreSafe() {
        // Missing fields must not crash and must read as a failure with a
        // usable label, never as a silent success.
        val r = ActionResult.parse(JSONObject("""{"type":"action_result"}"""))
        assertEquals("action", r.action)
        assertFalse(r.ok)
        assertEquals("✗ action", r.format())
    }

    @Test fun buildRoundTrips() {
        val wire = ActionResult.build("find_phone", false, "ring is off on phone")
        assertEquals("action_result", wire.getString("type"))
        val back = ActionResult.parse(wire)
        assertEquals(ActionResult("find_phone", false, "ring is off on phone"), back)
    }

    @Test fun featureOffOutcomeNamesTheFix() {
        val o = Outcome.featureOff("Clipboard sync")
        assertFalse(o.ok)
        assertTrue(o.message.contains("Clipboard sync"))
        assertTrue(o.message.contains("Setup"))
    }

    @Test fun discreteAcksAlwaysToastAndLog() {
        val gate = AckGate()
        val d = gate.decide(ActionResult("lock", true, "desktop locked"), 1_000)
        assertTrue(d.toast)
        assertTrue(d.log)
        val f = gate.decide(ActionResult("lock", false, "accessibility off"), 1_100)
        assertTrue(f.toast)
        assertTrue(f.log)
    }

    @Test fun identicalRepeatAcksAreThrottled() {
        val gate = AckGate(minIntervalMs = 2_500)
        val r = ActionResult("media_control", false, "media is off")
        assertTrue(gate.decide(r, 0).toast)
        assertFalse(gate.decide(r, 500).toast)
        assertFalse(gate.decide(r, 2_499).toast)
        assertTrue(gate.decide(r, 2_500).toast)
        // A different message is a different result: not throttled.
        assertTrue(gate.decide(
            ActionResult("media_control", true, "volume up"), 2_600).toast)
    }

    @Test fun pointerStreamSuccessNeverToastsFailureThrottles() {
        val gate = AckGate(minIntervalMs = 2_500)
        val moveOk = ActionResult("remote_input:mouse_move", true, "pointer moved")
        assertFalse(gate.decide(moveOk, 0).toast)
        assertFalse(gate.decide(moveOk, 33).toast)
        val moveFail = ActionResult("remote_input:mouse_move", false, "accessibility off")
        assertTrue(gate.decide(moveFail, 100).toast)
        assertFalse(gate.decide(moveFail, 133).toast)
        assertTrue(gate.decide(moveFail, 2_700).toast)
        // Click/type acks are discrete and do toast.
        assertTrue(gate.decide(
            ActionResult("remote_input:mouse_click", true, "clicked"), 2_800).toast)
        assertTrue(gate.decide(
            ActionResult("remote_input:text", false, "no text field"), 2_900).toast)
    }

    @Test fun outgoingAckGate() {
        val gate = AckGate(minIntervalMs = 2_500)
        // Discrete: always ack, ok or fail.
        assertTrue(gate.shouldSendAck(ActionResult("lock", true, "locked"), 0))
        assertTrue(gate.shouldSendAck(ActionResult("lock", false, "off"), 10))
        // Stream success: never ack (would flood the desktop at 30/s).
        assertFalse(gate.shouldSendAck(
            ActionResult("remote_input:mouse_move", true, "moved"), 20))
        assertFalse(gate.shouldSendAck(
            ActionResult("screen_input:swipe", true, "swiped"), 30))
        // Stream failure: ack once, then throttle repeats.
        val fail = ActionResult("remote_input:mouse_move", false, "accessibility off")
        assertTrue(gate.shouldSendAck(fail, 100))
        assertFalse(gate.shouldSendAck(fail, 133))
        assertTrue(gate.shouldSendAck(fail, 2_700))
    }

    @Test fun ackIsEphemeralUntilPaired() {
        // Acks send when paired, are suppressed (never queued stale) before.
        assertEquals(Pairing.Gate.SEND,
            Pairing.gate(PairState.PAIRED, "action_result"))
        assertEquals(Pairing.Gate.SUPPRESS,
            Pairing.gate(PairState.AWAITING_PEER_ACCEPT, "action_result"))
        assertEquals(Pairing.Gate.SUPPRESS,
            Pairing.gate(PairState.REJECTED, "action_result"))
    }

    @Test fun dragCoalescerAccumulatesAndThrottles() {
        val c = DragCoalescer(intervalMs = 33)
        // First sample emits immediately.
        assertEquals(1.0 to 2.0, c.add(1.0, 2.0, 1_000))
        // Samples inside the interval accumulate, no emit.
        assertNull(c.add(3.0, 0.0, 1_010))
        assertNull(c.add(0.0, 4.0, 1_020))
        // Next sample after the interval emits the accumulated total.
        assertEquals(4.0 to 4.0, c.add(1.0, 0.0, 1_033))
        // Trailing remainder flushes on drag end, then nothing left.
        assertNull(c.add(5.0, 5.0, 1_040))
        assertEquals(5.0 to 5.0, c.flush(1_045))
        assertNull(c.flush(1_050))
    }

    @Test fun dragCoalescerRateIsAbout30PerSecond() {
        val c = DragCoalescer(intervalMs = 33)
        var emits = 0
        var totalX = 0.0
        // 120 touch samples over ~1s (every 8ms).
        for (i in 0 until 120) {
            c.add(1.0, 0.0, 1_000L + i * 8)?.let { emits++; totalX += it.first }
        }
        c.flush(2_000)?.let { emits++; totalX += it.first }
        assertTrue("emits=$emits", emits in 25..35)
        // No movement lost to coalescing.
        assertEquals(120.0, totalX, 0.001)
    }

    @Test fun dragCoalescerReset() {
        val c = DragCoalescer()
        c.add(1.0, 1.0, 0)
        assertNull(c.add(2.0, 2.0, 10))
        c.reset()
        assertNull(c.flush(20))
        assertEquals(3.0 to 3.0, c.add(3.0, 3.0, 25))
    }
}
