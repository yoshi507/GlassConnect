package com.yoshi507.glassconnect

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.DisplayMetrics
import android.view.WindowManager
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Phone screen -> desktop. Starts ONLY from the Android system
 * MediaProjection consent dialog (user taps Start now), shows in the
 * foreground-service notification while active, and stops on request,
 * on projection stop, or when the peer disconnects.
 *
 * Android 14/15 (targetSdk 35) ordering that the caller MUST follow:
 * consent intent -> user grants -> service promotes itself to a
 * mediaProjection-typed foreground service -> only then
 * getMediaProjection()/createVirtualDisplay() here. Claiming the
 * mediaProjection FGS type before consent throws SecurityException
 * (project_media is only granted by the consent dialog), and calling
 * getMediaProjection without that FGS type running also throws — the
 * old code did the former at service start, so capture never worked.
 * Each consent is single-use: a fresh dialog per session, one
 * VirtualDisplay per consent, callback registered before creation.
 */
class ScreenShare(
    private val context: Context,
    /** Returns false when the frame could not be sent (peer gone /
     *  unpaired); repeated failures stop the share instead of capturing
     *  into the void. */
    private val sendFrame: (Long, Int, Int, ByteArray) -> Boolean,
    /** System stopped the projection (user tapped the system stop chip,
     *  screen locked on Android 15, ...) or sending died. The owner
     *  demotes the FGS type and tells the peer. Not called for a plain
     *  owner-initiated [stop]. */
    private val onStopped: (String) -> Unit = {},
) {
    private val lock = Any()
    private var projection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var reader: ImageReader? = null
    private var thread: HandlerThread? = null
    val running = AtomicBoolean(false)
    private val seq = AtomicLong(0)
    /** Frames actually handed to the transport; 0 after a few seconds
     *  means capture produced nothing (owner watchdog reports it). */
    val framesSent = AtomicLong(0)
    @Volatile var width = 0; @Volatile var height = 0

    /** Null on success, otherwise a plain reason safe to toast/ack. */
    fun start(resultCode: Int, data: Intent, maxLongSide: Int, quality: Int): String? {
        stop()
        if (resultCode != Activity.RESULT_OK)
            return "screen sharing was declined in the Android dialog"
        val mgr = context.getSystemService(MediaProjectionManager::class.java)
            ?: return "Android screen-capture service is unavailable on this phone"
        val proj = try { mgr.getMediaProjection(resultCode, data) } catch (e: Exception) {
            // SecurityException here almost always means the
            // mediaProjection foreground service was not running yet.
            AppState.log("screen capture failed: ${e.message}")
            return "Android refused screen capture (${e.message ?: e.javaClass.simpleName}) — " +
                "tap View phone screen on the desktop and approve again"
        } ?: return "Android gave no screen-capture session — approve again"
        synchronized(lock) { projection = proj }
        try {
            val wm = context.getSystemService(WindowManager::class.java)
            val metrics = DisplayMetrics()
            @Suppress("DEPRECATION") wm?.defaultDisplay?.getRealMetrics(metrics)
            var w = metrics.widthPixels; var h = metrics.heightPixels
            if (w <= 0 || h <= 0) {
                val dm = context.resources.displayMetrics
                w = dm.widthPixels; h = dm.heightPixels
            }
            if (w <= 0 || h <= 0) { w = 1080; h = 2400 }
            val (cw, ch) = scaledCaptureSize(w, h, maxLongSide)
            width = cw; height = ch
            val density = metrics.densityDpi.takeIf { it > 0 }
                ?: context.resources.displayMetrics.densityDpi.takeIf { it > 0 } ?: 320
            val t = HandlerThread("glass-screen").also { it.start() }
            val handler = Handler(t.looper)
            val r = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 3)
            synchronized(lock) { thread = t; reader = r }
            var lastSentMs = 0L
            var sendFailures = 0
            var frameErrors = 0
            r.setOnImageAvailableListener({ rd ->
                val image = try { rd.acquireLatestImage() } catch (_: Exception) { null }
                    ?: return@setOnImageAvailableListener
                try {
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastSentMs < 120) return@setOnImageAvailableListener // ~8 fps cap
                    lastSentMs = now
                    val plane = image.planes.firstOrNull()
                        ?: throw IllegalStateException("capture frame had no image plane")
                    val buffer = plane.buffer
                    val pixelStride = plane.pixelStride
                    val rowStride = plane.rowStride
                    val rowPadding = rowStride - pixelStride * width
                    buffer.rewind()
                    val bmp = Bitmap.createBitmap(
                        width + rowPadding / pixelStride, height, Bitmap.Config.ARGB_8888)
                    try {
                        bmp.copyPixelsFromBuffer(buffer)
                        val cropped = if (rowPadding == 0) bmp
                            else Bitmap.createBitmap(bmp, 0, 0, width, height)
                        try {
                            val out = ByteArrayOutputStream()
                            if (!cropped.compress(Bitmap.CompressFormat.JPEG,
                                    quality.coerceIn(30, 90), out) || out.size() == 0)
                                throw IllegalStateException("JPEG encode produced no data")
                            if (running.get()) {
                                if (sendFrame(seq.incrementAndGet(), width, height,
                                        out.toByteArray())) {
                                    framesSent.incrementAndGet()
                                    sendFailures = 0
                                } else if (++sendFailures >= 3) {
                                    AppState.log("screen frames cannot be sent — stopping share")
                                    stop()
                                    onStopped("connection to the desktop was lost while sharing")
                                }
                            }
                        } finally { if (cropped !== bmp) cropped.recycle() }
                    } finally { bmp.recycle() }
                    frameErrors = 0
                } catch (e: Exception) {
                    // One bad frame is noise; a stream of them is a broken
                    // capture — stop and say so instead of a frozen picture.
                    AppState.log("screen frame failed: ${e.message}")
                    if (++frameErrors >= 10) {
                        stop()
                        onStopped("phone screen capture kept failing " +
                            "(${e.message ?: e.javaClass.simpleName})")
                    }
                } finally { image.close() }
            }, handler)
            // Required before createVirtualDisplay on Android 14+.
            proj.registerCallback(object : MediaProjection.Callback() {
                override fun onStop() {
                    if (!running.get()) return // our own stop() already handled it
                    AppState.log("screen sharing stopped by Android")
                    stop()
                    onStopped("screen sharing was stopped on the phone " +
                        "(Android stop button or screen lock)")
                }
            }, handler)
            val vd = proj.createVirtualDisplay(
                "GlassConnect", width, height, density,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, r.surface, null, handler)
                ?: return failStart("Android could not create the capture display — approve again")
            synchronized(lock) { virtualDisplay = vd }
        } catch (e: Exception) {
            AppState.log("screen capture start failed: ${e.message}")
            return failStart("screen capture could not start " +
                "(${e.message ?: e.javaClass.simpleName})")
        }
        running.set(true)
        AppState.update { it.copy(sharingPhone = true,
            screenStatus = "Sharing this phone's screen (${width}x$height)") }
        AppState.log("sharing phone screen ${width}x$height")
        return null
    }

    private fun failStart(reason: String): String {
        stop()
        return reason
    }

    /** Idempotent; safe from the capture thread, the projection callback
     *  and the UI at once. Does not call [onStopped]. */
    fun stop() {
        val vd: VirtualDisplay?; val r: ImageReader?
        val p: MediaProjection?; val t: HandlerThread?
        synchronized(lock) {
            if (!running.getAndSet(false) && projection == null &&
                virtualDisplay == null && reader == null) return
            vd = virtualDisplay; r = reader; p = projection; t = thread
            virtualDisplay = null; reader = null; projection = null; thread = null
        }
        // Release the display before stopping the projection so Android
        // does not deliver a spurious onStop for our own teardown; the
        // callback also checks running, which is already false.
        try { vd?.release() } catch (_: Exception) {}
        try { r?.close() } catch (_: Exception) {}
        try { p?.stop() } catch (_: Exception) {}
        try { t?.quitSafely() } catch (_: Exception) {}
        AppState.update { it.copy(sharingPhone = false,
            screenStatus = if (it.viewingDesktop) it.screenStatus else "") }
    }
}
