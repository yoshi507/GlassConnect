package com.yoshi507.glassconnect

/**
 * Pure screen-share decisions (no Android types) so they are unit-testable:
 * capture sizing and the desktop-picture watchdog.
 */

/** Even dimensions (JPEG/VirtualDisplay friendly) with the longest side
 *  capped at [maxLongSide]; never upscales. A portrait phone at full
 *  1080x2340 made ~8 fps of huge JPEGs; capping the long side keeps the
 *  stream usable on Wi-Fi while staying readable. */
fun scaledCaptureSize(width: Int, height: Int, maxLongSide: Int): Pair<Int, Int> {
    val w = width.coerceAtLeast(2)
    val h = height.coerceAtLeast(2)
    val cap = maxLongSide.coerceAtLeast(2)
    val longest = maxOf(w, h)
    val scale = if (longest > cap) cap.toFloat() / longest else 1f
    fun even(v: Float) = ((v.toInt().coerceAtLeast(2)) / 2 * 2).coerceAtLeast(2)
    return even(w * scale) to even(h * scale)
}

enum class FrameWatch { OK, NO_FRAMES, STALLED }

/**
 * Desktop-picture watchdog. [viewingSinceMs] is when the user tapped
 * "View desktop screen" (or the first pushed frame arrived);
 * [lastFrameMs] is the last decoded frame, or 0 if none yet.
 * NO_FRAMES: nothing arrived within [noFramesMs] of asking — the desktop
 * almost certainly is not sharing (toggle off / capture failed), so say
 * so plainly instead of "Waiting…" forever. STALLED: frames were flowing
 * and stopped for [stallMs] — warn once, keep the last picture.
 */
fun frameWatch(
    nowMs: Long,
    viewingSinceMs: Long,
    lastFrameMs: Long,
    noFramesMs: Long = 8_000,
    stallMs: Long = 10_000,
): FrameWatch = when {
    viewingSinceMs <= 0L -> FrameWatch.OK
    lastFrameMs <= 0L ->
        if (nowMs - viewingSinceMs >= noFramesMs) FrameWatch.NO_FRAMES else FrameWatch.OK
    nowMs - lastFrameMs >= stallMs -> FrameWatch.STALLED
    else -> FrameWatch.OK
}
