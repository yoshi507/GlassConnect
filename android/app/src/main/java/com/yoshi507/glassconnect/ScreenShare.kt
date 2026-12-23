package com.yoshi507.glassconnect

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
 */
class ScreenShare(private val context: Context, private val sendFrame: (Long, Int, Int, ByteArray) -> Unit) {
    private var projection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var reader: ImageReader? = null
    private var thread: HandlerThread? = null
    val running = AtomicBoolean(false)
    private val seq = AtomicLong(0)
    @Volatile var width = 0; @Volatile var height = 0

    fun start(resultCode: Int, data: Intent, maxWidth: Int, quality: Int): Boolean {
        stop()
        val mgr = context.getSystemService(MediaProjectionManager::class.java) ?: return false
        val proj = try { mgr.getMediaProjection(resultCode, data) } catch (e: Exception) {
            AppState.log("screen capture consent failed: ${e.message}"); return false
        } ?: return false
        projection = proj
        val wm = context.getSystemService(WindowManager::class.java)
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION") wm?.defaultDisplay?.getRealMetrics(metrics)
        var w = metrics.widthPixels; var h = metrics.heightPixels
        if (w <= 0 || h <= 0) { w = 1080; h = 2400 }
        val scale = if (w > maxWidth) maxWidth.toFloat() / w else 1f
        width = (w * scale).toInt().coerceAtLeast(2) / 2 * 2
        height = (h * scale).toInt().coerceAtLeast(2) / 2 * 2
        val density = metrics.densityDpi
        thread = HandlerThread("glass-screen").also { it.start() }
        val handler = Handler(thread!!.looper)
        reader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 2)
        var lastSent = 0L
        reader!!.setOnImageAvailableListener({ r ->
            val image = try { r.acquireLatestImage() } catch (_: Exception) { null } ?: return@setOnImageAvailableListener
            try {
                val now = System.currentTimeMillis()
                if (now - lastSent < 120) return@setOnImageAvailableListener // ~8 fps cap
                lastSent = now
                val plane = image.planes[0]
                val buffer = plane.buffer
                val pixelStride = plane.pixelStride
                val rowStride = plane.rowStride
                val rowPadding = rowStride - pixelStride * width
                val bmp = Bitmap.createBitmap(width + rowPadding / pixelStride, height, Bitmap.Config.ARGB_8888)
                bmp.copyPixelsFromBuffer(buffer)
                val cropped = if (rowPadding == 0) bmp else Bitmap.createBitmap(bmp, 0, 0, width, height)
                val out = ByteArrayOutputStream()
                cropped.compress(Bitmap.CompressFormat.JPEG, quality.coerceIn(30, 90), out)
                if (running.get()) sendFrame(seq.incrementAndGet(), width, height, out.toByteArray())
                if (cropped !== bmp) cropped.recycle()
                bmp.recycle()
            } catch (e: Exception) {
                AppState.log("screen frame failed: ${e.message}")
            } finally { image.close() }
        }, handler)
        proj.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() { AppState.log("screen sharing stopped by system"); stop() }
        }, handler)
        virtualDisplay = proj.createVirtualDisplay(
            "GlassConnect", width, height, density,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, reader!!.surface, null, handler)
        running.set(true)
        AppState.update { it.copy(sharingPhone = true, screenStatus = "Sharing this phone's screen (${width}x$height)") }
        AppState.log("sharing phone screen ${width}x$height")
        return true
    }

    fun stop() {
        if (!running.getAndSet(false) && projection == null) return
        try { virtualDisplay?.release() } catch (_: Exception) {}
        try { reader?.close() } catch (_: Exception) {}
        try { projection?.stop() } catch (_: Exception) {}
        virtualDisplay = null; reader = null; projection = null
        thread?.quitSafely(); thread = null
        AppState.update { it.copy(sharingPhone = false,
            screenStatus = if (it.viewingDesktop) it.screenStatus else "") }
    }
}
