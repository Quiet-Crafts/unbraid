package app.unbraid.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ColorSpace
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.content.FileProvider
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.WriterException
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile

/** One pixel per square, with a white border four squares wide. */
internal fun serverQr(server: OwnServer): BitMatrix = try {
    QRCodeWriter().encode(Manual.serverLink(server), BarcodeFormat.QR_CODE, 0, 0)
} catch (_: WriterException) {
    throw IllegalArgumentException("This server link is too long for one QR code.")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ServerQrSheet(server: OwnServer, close: () -> Unit) {
    val result by produceState<Result<BitMatrix>?>(null, server) {
        value = withContext(Dispatchers.Default) { runCatching { serverQr(server) } }
    }
    // Whoever turns the screen back on, or opens the app again, doesn't find the code on it.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { close() }
    ModalBottomSheet(close, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text,
        properties = ModalBottomSheetProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        SecureWindow()
        BoxWithConstraints(Modifier.fillMaxWidth().padding(horizontal = Gutter)) {
            val side = minOf(maxWidth, maxHeight)
            val pixels = minOf(constraints.maxWidth, constraints.maxHeight)
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                val code = result?.getOrNull()
                val error = result?.exceptionOrNull()
                Text(if (code == null) "Show QR code" else server.name, style = Type.title, modifier = Modifier.semantics { heading() })
                when {
                    error != null -> Text(problem(error), style = Type.sub)
                    code == null -> Text("Making QR code…", style = Type.sub)
                    code.width > pixels -> Text("Make the window larger to see the QR code.", style = Type.sub)
                    else -> {
                        Text("Anyone who scans this code can use this server.", style = Type.sub)
                        Canvas(Modifier.size(side).align(Alignment.CenterHorizontally), "Server QR code") {
                            drawRect(Color.White)
                            val cell = (size.minDimension.toInt() / code.width).toFloat()
                            val start = ((size.minDimension - cell * code.width) / 2).toInt()
                            for (y in 0 until code.height) for (x in 0 until code.width) {
                                if (code[x, y]) drawRect(Color.Black, Offset(start + x * cell, start + y * cell), Size(cell, cell))
                            }
                        }
                    }
                }
                Secondary("Done", close, Modifier.fillMaxWidth())
            }
        }
    }
}

/** A QR code from a photo the camera app takes, or from a picture the user picks; [rememberQrScan]'s callback receives a nullable URI and an optional photo stream. */
class QrScan(val photo: () -> Unit, val picture: () -> Unit)

private fun cameraFile(context: Context) = File(context.cacheDir, "scan/qr.jpg")

/** Only one external camera launch is pending. Start it with a fresh inode, even after a process restart. */
fun qrPhoto(context: Context): File = cameraFile(context).apply {
    parentFile?.mkdirs()
    java.nio.file.Files.deleteIfExists(toPath())
    check(createNewFile())
}

/**
 * The picture a camera launch left in the cache for good: Android killed the process before its result came back, and
 * that start didn't restore the launch either, so no result is on its way. Run at app start, before any screen: the
 * capture a restored launch still needs is kept ([rememberQrScan] drops it once its own state says nothing waits), and
 * the result itself deletes it either way. True when a picture was there.
 */
fun dropAbandonedCapture(context: Context): Boolean = cameraFile(context).delete()

@Composable
fun rememberQrScan(onPicked: (Uri?, InputStream?) -> Unit): QrScan {
    val context = LocalContext.current
    var cameraPending by rememberSaveable { mutableStateOf(false) }
    // A capture whose result this process never got (Android killed it) would keep its picture in the cache for good:
    // the picker's next start drops it. While a launch still waits for its result the file is that capture's, not stale.
    LaunchedEffect(Unit) { if (!cameraPending) cameraFile(context).delete() }
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { ok ->
        val file = cameraFile(context)
        // Detach the completed capture before the next launch can reuse its path. The recipient owns the handle.
        val photo = if (ok) runCatching { file.inputStream() }.getOrNull() else null
        file.delete()
        cameraPending = false
        onPicked(if (ok) Uri.fromFile(file) else null, photo)
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { onPicked(it, null) }
    return QrScan(
        photo = {
            if (!cameraPending) runCatching {
                val file = qrPhoto(context)
                cameraPending = true
                camera.launch(FileProvider.getUriForFile(context, "${context.packageName}.scan", file))
            }.onFailure {
                cameraFile(context).delete()
                cameraPending = false
                onPicked(Uri.EMPTY, null)
            }
        },
        picture = { runCatching { picker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }.onFailure { onPicked(null, null) } },
    )
}

private const val MAX_BYTES = 32 * 1024 * 1024
private const val MAX_SIDE = 2000
// One scan across all forms: waiters suspend before they open the provider or allocate a snapshot.
internal val qrReadLock = kotlinx.coroutines.sync.Mutex()

/** Power-of-two sampling on a bounded source, accounting for codecs that round dimensions up. */
internal fun qrSample(width: Int, height: Int): Int? {
    if (width !in 1..16384 || height !in 1..16384 || width.toLong() * height > 210_000_000) return null
    var sample = 1
    while (maxOf(width, height) > MAX_SIDE * sample) sample *= 2
    return sample
}

internal fun qrPixelCount(width: Int, height: Int): Int? =
    if (width in 1..MAX_SIDE && height in 1..MAX_SIDE) (width.toLong() * height).toInt() else null

/** Both passes read the same private bytes. Unlink before writing so a killed process leaves no picture here. */
internal fun <T> qrSnapshot(cache: File, source: InputStream, limit: Int, read: (RandomAccessFile) -> T?): T? {
    val file = File.createTempFile("qr-snapshot-", null, cache)
    try {
        return RandomAccessFile(file, "rw").use { snapshot ->
            if (!file.delete()) return null
            val buf = ByteArray(DEFAULT_BUFFER_SIZE)
            var remaining = limit
            while (true) {
                val count = source.read(buf, 0, minOf(buf.size, remaining + 1))
                if (count < 0) break
                if (count == 0 || count > remaining) return null
                snapshot.write(buf, 0, count)
                remaining -= count
            }
            snapshot.seek(0)
            read(snapshot)
        }
    } finally { file.delete() }
}

/** The caller owns the input and holds [qrReadLock] for the entire read. */
internal fun decodeQr(context: Context, photo: InputStream): String? = try {
    qrSnapshot(context.cacheDir, photo, MAX_BYTES, ::decode)
} catch (_: Exception) { null }

/** A picker result. A camera URI by itself cannot reopen a newer capture at the staging path. */
fun decodeQr(context: Context, uri: Uri): String? = try {
    if (uri.scheme != "content") null else context.contentResolver.openInputStream(uri)?.use { decodeQr(context, it) }
} catch (_: Exception) { null }

private fun decode(snapshot: RandomAccessFile): String? {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeFileDescriptor(snapshot.fd, null, bounds)
    val sample = qrSample(bounds.outWidth, bounds.outHeight) ?: return null
    val options = BitmapFactory.Options().apply {
        inSampleSize = sample
        inPreferredConfig = Bitmap.Config.ARGB_8888
        inPreferredColorSpace = ColorSpace.get(ColorSpace.Named.SRGB)
        inScaled = false
    }
    val bitmap = BitmapFactory.decodeFileDescriptor(snapshot.fd, null, options) ?: return null
    val source = try {
        val w = bitmap.width
        val h = bitmap.height
        val grey = ByteArray(qrPixelCount(w, h) ?: return null)
        val row = IntArray(w)
        for (y in 0 until h) {
            bitmap.getPixels(row, 0, w, 0, y, w, 1)
            for (x in row.indices) {
                val rgb = row[x]
                val r = rgb ushr 16 and 255
                val g = rgb ushr 8 and 255
                val b = rgb and 255
                grey[y * w + x] = ((r + 2 * g + b) / 4).toByte()
            }
        }
        PlanarYUVLuminanceSource(grey, w, h, 0, 0, w, h, false)
    } finally { bitmap.recycle() }
    return decodeQr(source)
}

internal fun decodeQr(source: PlanarYUVLuminanceSource): String? {
    val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
    val reader = MultiFormatReader()
    return try { reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text } catch (_: ReaderException) {
        try { reader.decode(BinaryBitmap(HybridBinarizer(source.invert())), hints).text } catch (_: ReaderException) { null }
    }
}
