package com.yoshi507.glassconnect

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Screen-share sizing/watchdog + ack-timeout logic (pure). */
class ScreenLogicTest {

    @Test fun captureSizeCapsLongSideAndStaysEven() {
        // Portrait phone: long side capped, aspect kept, even dims.
        val (w, h) = scaledCaptureSize(1080, 2340, 1600)
        assertEquals(1600, h)
        assertTrue("w=$w", w in 736..740)
        assertEquals(0, w % 2); assertEquals(0, h % 2)
        // Landscape desktop-sized input caps the width instead.
        assertEquals(1280 to 720, scaledCaptureSize(1920, 1080, 1280))
        // Never upscales a small display.
        assertEquals(720 to 1280, scaledCaptureSize(720, 1280, 1600))
        // Degenerate input still yields a usable size.
        assertEquals(2 to 2, scaledCaptureSize(0, -5, 1600))
    }

    @Test fun frameWatchNoFramesTimeout() {
        // Not viewing: never complains.
        assertEquals(FrameWatch.OK, frameWatch(100_000, 0, 0))
        // Waiting, inside the grace period.
        assertEquals(FrameWatch.OK, frameWatch(7_999, 0 + 1, 0))
        // 8s with no picture at all: plain error time.
        assertEquals(FrameWatch.NO_FRAMES, frameWatch(8_001, 1, 0))
    }

    @Test fun frameWatchStallOnlyAfterFramesFlowed() {
        // Frames flowing recently: ok even long after viewing started.
        assertEquals(FrameWatch.OK, frameWatch(60_000, 1, 55_000))
        // Frames stopped for 10s: stalled (warn, keep last picture).
        assertEquals(FrameWatch.STALLED, frameWatch(65_000, 1, 55_000))
        // A fresh frame clears the stall.
        assertEquals(FrameWatch.OK, frameWatch(65_000, 1, 64_500))
    }

    @Test fun pendingAckExpiresOnceWithPlainIdentity() {
        val acks = PendingAcks(timeoutMs = 8_000)
        acks.register("lock", "lock desktop", "Pi", 1_000)
        assertTrue(acks.isPending("lock"))
        assertTrue(acks.expired(8_999).isEmpty())
        val due = acks.expired(9_000)
        assertEquals(1, due.size)
        assertEquals("lock desktop", due[0].label)
        assertEquals("Pi", due[0].peerName)
        // Reported once only.
        assertTrue(acks.expired(20_000).isEmpty())
        assertFalse(acks.isPending("lock"))
    }

    @Test fun pendingAckClearedByAckAndReplacedByRetry() {
        val acks = PendingAcks(timeoutMs = 8_000)
        acks.register("screen_start", "view desktop screen", "Pi", 0)
        assertEquals("view desktop screen", acks.acked("screen_start")?.label)
        assertNull(acks.acked("screen_start"))
        assertTrue(acks.expired(100_000).isEmpty())
        // Pressing again replaces the wait instead of stacking timers.
        acks.register("lock", "lock desktop", "Pi", 0)
        acks.register("lock", "lock desktop", "Pi", 5_000)
        assertTrue(acks.expired(8_000).isEmpty())
        assertEquals(1, acks.expired(13_000).size)
        // Cancel (user stopped viewing) silences the timeout.
        acks.register("screen_start", "view desktop screen", "Pi", 0)
        acks.cancel("screen_start")
        assertTrue(acks.expired(100_000).isEmpty())
    }
}
