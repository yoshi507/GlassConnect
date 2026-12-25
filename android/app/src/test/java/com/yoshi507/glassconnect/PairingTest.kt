package com.yoshi507.glassconnect

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pairing gating: no feature message leaves before mutual pairing. */
class PairingTest {
    private val featureTypes = listOf(
        "media", "connectivity", "battery", "command_list", "capabilities",
        "clipboard", "ping", "share_text", "file_offer", "media_control",
        "run_command", "screen_start", "lock", "find_phone", "sms_send",
    )

    @Test fun nothingFeatureShapedSendsBeforePairing() {
        for (state in PairState.values()) {
            if (state == PairState.PAIRED) continue
            for (type in featureTypes) {
                assertTrue("$type must not SEND in $state",
                    Pairing.gate(state, type) != Pairing.Gate.SEND)
            }
        }
    }

    @Test fun ephemeralSuppressedUserIntentQueued() {
        val s = PairState.AWAITING_PEER_ACCEPT
        for (type in listOf("media", "connectivity", "battery", "command_list",
                "capabilities", "clipboard", "screen_frame", "remote_input")) {
            assertEquals(type, Pairing.Gate.SUPPRESS, Pairing.gate(s, type))
        }
        for (type in listOf("ping", "share_text", "file_offer", "lock")) {
            assertEquals(type, Pairing.Gate.QUEUE, Pairing.gate(s, type))
        }
    }

    @Test fun pairMessagesAlwaysAllowedAndPairedSendsAll() {
        for (state in PairState.values()) {
            for (type in listOf("pair_request", "pair_accept", "pair_reject")) {
                assertEquals(Pairing.Gate.SEND, Pairing.gate(state, type))
            }
        }
        for (type in featureTypes) {
            assertEquals(Pairing.Gate.SEND, Pairing.gate(PairState.PAIRED, type))
        }
    }

    @Test fun inboundUnpairedQueuedOrDroppedUnlessTrusted() {
        // Asymmetric trust: announce burst held for replay, rest dropped,
        // never delivered, never a disconnect (PROTOCOL.md pairing flow).
        for (type in listOf("capabilities", "command_list", "battery",
                "connectivity", "media")) {
            assertEquals(type, Pairing.Inbound.QUEUE_ANNOUNCE,
                Pairing.inbound(PairState.AWAITING_PAIR_REQUEST, type, false))
        }
        for (type in listOf("clipboard", "ping", "file_chunk", "run_command")) {
            assertEquals(type, Pairing.Inbound.DROP,
                Pairing.inbound(PairState.AWAITING_PAIR_REQUEST, type, false))
        }
        assertEquals(Pairing.Inbound.CONFIRM_THEN_PROCESS,
            Pairing.inbound(PairState.AWAITING_PAIR_REQUEST, "capabilities", true))
        assertEquals(Pairing.Inbound.PROCESS,
            Pairing.inbound(PairState.AWAITING_LOCAL_ACCEPT, "pair_request", false))
        assertEquals(Pairing.Inbound.DROP,
            Pairing.inbound(PairState.REJECTED, "ping", true))
    }

    @Test fun reorderTolerantDecrypt() {
        val key = Crypto.unb64("/gINaslUElUCD3XgTWj711v2bXa6l4NZfdYiVTjNjJo=")
        val send = Crypto.Half(key, 0)
        val frames = (0 until 6).map { send.encrypt("msg$it".toByteArray()) }
        val recv = Crypto.Half(key, 0)
        // Out of order + gap, within window: all decrypt.
        for (i in listOf(2, 0, 5, 1, 4, 3)) {
            assertEquals("msg$i", String(recv.decrypt(frames[i])))
        }
        // Replay rejected.
        assertTrue(runCatching { recv.decrypt(frames[3]) }.isFailure)
        // Wrong direction rejected.
        val other = Crypto.Half(key, 1)
        assertTrue(runCatching { other.decrypt(frames[0]) }.isFailure)
        // Auth failure does not consume the counter: corrupt, fail, then
        // the genuine frame still decrypts.
        val send2 = Crypto.Half(key, 0); val recv2 = Crypto.Half(key, 0)
        val good = send2.encrypt("hello".toByteArray())
        val bad = good.copyOf(); bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 1).toByte()
        assertTrue(runCatching { recv2.decrypt(bad) }.isFailure)
        assertEquals("hello", String(recv2.decrypt(good)))
        // Beyond window rejected.
        val send3 = Crypto.Half(key, 0)
        var far = ByteArray(0)
        repeat(1030) { far = send3.encrypt("x".toByteArray()) }
        assertTrue(runCatching { Crypto.Half(key, 0).decrypt(far) }.isFailure)
    }

    @Test fun dedupeWinnerIsSymmetric() {
        // Both ends keep the socket initiated by the smaller device id.
        assertTrue(Pairing.keepConnection("aaa", "bbb", iAmInitiator = true))
        assertTrue(!Pairing.keepConnection("aaa", "bbb", iAmInitiator = false))
        assertTrue(!Pairing.keepConnection("bbb", "aaa", iAmInitiator = true))
        assertTrue(Pairing.keepConnection("bbb", "aaa", iAmInitiator = false))
        // Same-direction duplicate (reconnect): newest wins either way.
        assertTrue(Pairing.keepNewConnection("bbb", "aaa", true, true))
        assertTrue(Pairing.keepNewConnection("aaa", "bbb", false, false))
        // Glare: smaller-id-initiated wins.
        assertTrue(Pairing.keepNewConnection("aaa", "bbb", false, true))
        assertTrue(!Pairing.keepNewConnection("bbb", "aaa", false, true))
    }

    @Test fun backoffDoublesToCap() {
        assertEquals(0L, Pairing.backoffMs(0))
        assertEquals(2_000L, Pairing.backoffMs(1))
        assertEquals(4_000L, Pairing.backoffMs(2))
        assertEquals(60_000L, Pairing.backoffMs(20))
    }
}
