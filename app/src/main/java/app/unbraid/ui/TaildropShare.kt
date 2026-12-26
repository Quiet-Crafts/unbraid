package app.unbraid.ui

import android.content.ClipData
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Process
import android.provider.OpenableColumns
import app.unbraid.vpn.SendRefusal
import app.unbraid.vpn.ShareGate
import app.unbraid.vpn.TaildropClient
import app.unbraid.vpn.TaildropIntake
import app.unbraid.vpn.TaildropSource
import app.unbraid.vpn.UnbraidVpn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.withContext
import java.io.IOException

/** One file of a share, as its provider described it. [uri] is read only through [TaildropShare.sources]. */
internal class ShareItem(val uri: Uri, val name: String, val size: Long)

/** Why a share is turned away before any device is offered. */
internal enum class ShareProblem { NothingToSend, CannotRead, TooMany }

/**
 * The Android side of sharing a file: the intent, the provider and the grants. Every rule that can be decided without a
 * phone is in [TaildropIntake]; what is left here only asks Android, and asks again at the moment of reading.
 */
internal object TaildropShare {
    /** The one URI that is judged and later read: parsed once from the text, so what is checked is what is opened. */
    private fun parts(u: Uri): TaildropIntake.Parts { val n = Uri.parse(u.toString()); return TaildropIntake.Parts(n.scheme, n.authority, n.toString()) }

    /** The authorities this app's own providers answer to: no share may name one of them. */
    private fun own(ctx: Context): Set<String> = runCatching {
        ctx.packageManager.getPackageInfo(ctx.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PROVIDERS.toLong()))
            .providers.orEmpty().flatMap { (it.authority ?: "").split(';') }.filter { it.isNotBlank() }.toSet()
    }.getOrDefault(emptySet())

    /** What an intent carries, read without trusting it: a hostile extra counts as one refused entry; each list is cut at the limit. */
    private class Carried(val stream: List<Uri>, val clip: List<Uri>, val flag: Boolean)

    private fun carried(intent: Intent): Carried {
        val cap = TaildropIntake.MAX_FILES + 1
        val stream = ArrayList<Uri>()
        val ok = runCatching {
            when (intent.action) {
                Intent.ACTION_SEND -> intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)?.let(stream::add)
                Intent.ACTION_SEND_MULTIPLE -> intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)?.filterNotNull()?.take(cap)?.let(stream::addAll)
                else -> Unit
            }
        }.isSuccess
        if (!ok) stream.add(Uri.EMPTY) // refused whole, never skipped
        val clip = ArrayList<Uri>()
        if (intent.action == Intent.ACTION_SEND || intent.action == Intent.ACTION_SEND_MULTIPLE) {
            val c: ClipData? = intent.clipData
            if (c != null) for (i in 0 until minOf(c.itemCount, cap)) c.getItemAt(i).uri?.let(clip::add)
        }
        return Carried(stream.take(cap), clip, intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
    }

    /** A share's file list, judged without opening one. See [TaildropIntake.merge] for why the grant flag and the clip matter. */
    fun take(ctx: Context, intent: Intent): TaildropIntake.Taken {
        val c = carried(intent)
        val merged = TaildropIntake.merge(c.flag, c.stream.map(::parts), c.clip.map(::parts))
            ?: return TaildropIntake.Taken(emptyList(), 1, false)
        return TaildropIntake.accept(ctx.packageName, own(ctx), merged)
    }

    /** Files the person chose with Android's own picker: judged the same way, with no sender to doubt. */
    fun takePicked(ctx: Context, uris: List<Uri>): TaildropIntake.Taken =
        TaildropIntake.accept(ctx.packageName, own(ctx), uris.take(TaildropIntake.MAX_FILES + 1).map(::parts))

    /** The gate as it stands right now, from the sources themselves. Reads the disk: never from the main thread. */
    fun gateNow(ctx: Context): ShareGate {
        val store = app.unbraid.Unbraid.store
        val v = UnbraidVpn.state.value
        return TaildropIntake.gate(
            Onboarding.termsOk, store.unreadable.value, store.taildropChoice.value.choice, store.setup.value.home.tailscale,
            v.phase, store.tsStored, v.tsState,
        )
    }

    /** A cancel that never blocks the caller: dropping a stuck engine call can wait on the engine. */
    fun cancel(token: Long) { Thread({ UnbraidVpn.taildropCancel(token) }, "taildrop-cancel").apply { isDaemon = true }.start() }

    fun granted(ctx: Context, uri: Uri) =
        ctx.checkUriPermission(uri, Process.myPid(), Process.myUid(), Intent.FLAG_GRANT_READ_URI_PERMISSION) == PackageManager.PERMISSION_GRANTED

    /** Names and sizes, off the main thread. Null when any file is no longer readable: the share is never trimmed. */
    suspend fun load(ctx: Context, taken: TaildropIntake.Taken): List<ShareItem>? = withContext(Dispatchers.IO) {
        val app = ctx.applicationContext
        // A provider that never answers must not hold the screen: the reading runs on its own thread with a deadline, and a
        // thread still stuck in the provider is left to the provider (it is a daemon and holds nothing of ours).
        if (!TaildropIntake.ReaderGate.tryEnter()) return@withContext null // a reader is still stuck: no second thread
        val signal = android.os.CancellationSignal()
        val started = java.util.concurrent.atomic.AtomicBoolean()
        val task = java.util.concurrent.FutureTask<List<ShareItem>?> { started.set(true); try { read(app, taken, signal) } finally { TaildropIntake.ReaderGate.exit() } }
        try { Thread(task, "taildrop-read").apply { isDaemon = true }.start() } catch (e: Throwable) { TaildropIntake.ReaderGate.exit(); return@withContext null }
        try { task.get(READ_SECONDS, java.util.concurrent.TimeUnit.SECONDS) }
        catch (e: java.util.concurrent.TimeoutException) { signal.cancel(); task.cancel(true); if (!started.get()) TaildropIntake.ReaderGate.exit(); null } // the provider is told to stop; the gate opens when it does
        catch (e: java.util.concurrent.ExecutionException) { null }
        catch (e: kotlinx.coroutines.CancellationException) { signal.cancel(); task.cancel(true); if (!started.get()) TaildropIntake.ReaderGate.exit(); throw e }
    }

    private const val READ_SECONDS = 15L

    private fun read(app: Context, taken: TaildropIntake.Taken, signal: android.os.CancellationSignal): List<ShareItem>? {
        val raw = taken.uris.mapIndexed { i, text ->
            val uri = Uri.parse(text)
            if (Thread.interrupted() || signal.isCanceled) return null
            // Asked again for every file: the share may have stopped being allowed since the screen opened.
            if (gateNow(app) != ShareGate.Ready || !granted(app, uri)) return null
            var name: String? = null
            var size: Long? = null
            try {
                app.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null, signal)?.use { c ->
                    if (c.moveToFirst()) {
                        c.getColumnIndex(OpenableColumns.DISPLAY_NAME).takeIf { it >= 0 && !c.isNull(it) }?.let { name = c.getString(it) }
                        c.getColumnIndex(OpenableColumns.SIZE).takeIf { it >= 0 && !c.isNull(it) }?.let { size = c.getLong(it) }
                    }
                }
            } catch (_: Exception) { return null }
            Triple(uri, TaildropIntake.name(name, i), TaildropIntake.size(size))
        }
        val senderId = UnbraidVpn.tsDevices.flow.value?.self?.id ?: return null
        val names = TaildropIntake.unique(raw.map { it.second }, senderId)
        return raw.mapIndexed { i, t -> ShareItem(t.first, names[i], t.third) }
    }

    /** The sources a send streams: the grant is asked again at the moment each file is opened. */
    fun sources(ctx: Context, items: List<ShareItem>): List<TaildropSource> {
        val app = ctx.applicationContext
        return items.map { item ->
            TaildropSource(item.name, item.size) { token ->
                if (!granted(app, item.uri)) throw IOException("no grant")
                // A provider that never answers is told to stop when the send ends.
                val signal = android.os.CancellationSignal()
                token.onCancel { signal.cancel() }
                val fd = app.contentResolver.openFileDescriptor(item.uri, "r", signal) ?: throw IOException("no stream")
                android.os.ParcelFileDescriptor.AutoCloseInputStream(fd)
            }
        }
    }

    /** What happened to a start: the job's token, or the sentence for the person. */
    sealed interface Begin {
        class Started(val client: TaildropClient, val token: Long) : Begin
        class Refused(val text: String) : Begin
    }

    /** Hands [items] to the service's client for [peer]; [seen] is the permission the person was shown. Off the main thread. */
    suspend fun begin(ctx: Context, peer: String, items: List<ShareItem>, seen: Long, onToken: (Long) -> Unit = {}): Begin = withContext(Dispatchers.IO) {
        val client = UnbraidVpn.taildrop ?: return@withContext Begin.Refused(refusalText(SendRefusal.NotRunning))
        var token = 0L
        client.admit(peer, sources(ctx, items), seen) { token = it; onToken(it) }?.let { return@withContext Begin.Refused(refusalText(it)) }
        Begin.Started(client, token)
    }

    /** The device card's path: files chosen with Android's picker go straight to [peer]. Null = started, else what to tell the person. */
    suspend fun sendPicked(ctx: Context, peer: String, uris: List<Uri>, seen: Long): String? {
        val taken = withContext(Dispatchers.IO) { takePicked(ctx, uris) }
        if (!taken.clean) return problemText(if (taken.tooMany) ShareProblem.TooMany else if (taken.uris.isEmpty() && taken.rejected == 0) ShareProblem.NothingToSend else ShareProblem.CannotRead).first
        val items = load(ctx, taken) ?: return problemText(ShareProblem.CannotRead).first
        return (begin(ctx, peer, items, seen) as? Begin.Refused)?.text
    }

    fun refusalText(r: SendRefusal) = when (r) {
        SendRefusal.Off, SendRefusal.Stale -> "File sharing changed. Choose the files again."
        SendRefusal.NotRunning -> "unbraid is not connected to Tailscale."
        SendRefusal.NoTarget -> "That device can't receive files right now."
        SendRefusal.BadFiles -> "These files can't be sent."
        SendRefusal.Busy -> "Another file is still sending. Wait for it, or cancel it from its notification."
    }

    fun problemText(p: ShareProblem) = when (p) {
        ShareProblem.NothingToSend -> "Nothing to send" to "Share a file, not text: choose a file in another app and share it with unbraid."
        ShareProblem.CannotRead -> "Can't read the file" to "The app that shared it no longer allows reading it. Share it again."
        ShareProblem.TooMany -> "Too many files" to "Send up to ${TaildropIntake.MAX_FILES} files at once."
    }

    /** The share screen's only entry in the system's share list: on while sending files is allowed, off otherwise. */
    fun setEnabled(ctx: Context, on: Boolean) {
        runCatching {
            ctx.packageManager.setComponentEnabledSetting(
                ComponentName(ctx, TaildropShareActivity::class.java),
                if (on) PackageManager.COMPONENT_ENABLED_STATE_ENABLED else PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                PackageManager.DONT_KILL_APP,
            )
        }.onFailure { android.util.Log.w("Unbraid", "share target not updated") }
    }

    /** True while the share target should be offered. */
    fun wanted(allowed: Boolean, unreadable: Boolean) = allowed && !unreadable

    /** Applies [wanted] each time it changes, once per change. */
    suspend fun reconcile(wanted: Flow<Boolean>, set: (Boolean) -> Unit) = wanted.distinctUntilChanged().collect { set(it) }
}
