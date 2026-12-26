package app.unbraid.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import app.unbraid.R
import app.unbraid.data.TaildropSnapshot
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.TaildropInbox
import io.nekohasekai.libbox.TaildropInboxHandler
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.util.concurrent.Executors

/** What the engine's inbox holds: files that are complete, and files still arriving. */
class InboxFile(val name: String, val sender: String)
class Receiving(val name: String, val size: Long, val received: Long, val senderId: String, val sender: String)
class InboxState(val files: List<InboxFile>, val receiving: List<Receiving>)

/** The engine's side of receiving as plain Kotlin (libbox in the app, a fake in a test). */
interface InboxWire {
    /** Starts listening; [onState] comes from the engine's thread. Closing stops it. */
    fun subscribe(endpoint: String, onState: (InboxState) -> Unit): AutoCloseable
    fun cancel(endpoint: String, senderId: String, name: String)
    /** Tells the engine a file left its inbox, so its own list stays true. */
    fun delete(endpoint: String, name: String)
    fun disconnect()
}

/**
 * libbox as an [InboxWire], on its own standalone command client: never the one a send uses. One-off calls (cancel, delete)
 * each take a client of their own: libbox closes a standalone client's connection after every such call, which would end
 * the subscription on it without a word, so no file after the first one moved would ever be offered (emulator BUG 1).
 */
class LibboxInboxWire(
    private val client: CommandClient = Libbox.newStandaloneCommandClient(),
    private val oneShot: () -> CommandClient = Libbox::newStandaloneCommandClient,
) : InboxWire {
    override fun subscribe(endpoint: String, onState: (InboxState) -> Unit): AutoCloseable {
        val sub = client.subscribeTaildropInbox(endpoint, object : TaildropInboxHandler {
            override fun onError(message: String?) = Unit
            override fun onInboxUpdate(inbox: TaildropInbox?) {
                inbox ?: return
                try {
                    val files = ArrayList<InboxFile>(); val ing = ArrayList<Receiving>()
                    inbox.files().let { while (it.hasNext()) it.next().let { f -> files += InboxFile(f.name, f.senderName) } }
                    inbox.receiving().let { while (it.hasNext()) it.next().let { r -> ing += Receiving(r.name, r.size, r.receivedBytes, r.senderID, r.senderName) } }
                    onState(InboxState(files, ing))
                } catch (_: Exception) { } // one bad update is dropped; the next one tells the whole state again
            }
        })
        return AutoCloseable { sub.close() }
    }
    override fun cancel(endpoint: String, senderId: String, name: String) = once { it.cancelTaildropReceiving(endpoint, senderId, name) }
    override fun delete(endpoint: String, name: String) = once { it.deleteTaildropFile(endpoint, name) }
    // Tied to this wire: after disconnect (the engine retired) no call starts, and one in flight is cut, so a late Cancel or
    // delete never reaches the next engine (a transfer or file of the same name there).
    private val calls = HashSet<CommandClient>()
    private var closed = false
    private fun once(call: (CommandClient) -> Unit) {
        val c = synchronized(calls) { if (closed) return; oneShot().also { calls += it } }
        try { call(c) } finally { synchronized(calls) { calls -= c }; runCatching { c.disconnect() } }
    }
    override fun disconnect() {
        synchronized(calls) { closed = true; calls.toList() }.forEach { runCatching { it.disconnect() } }
        client.disconnect()
    }
}

/** Where a received file is published: a pending entry that becomes visible only on [publish]. */
interface ExportSink {
    interface Pending { val out: OutputStream; /** The name the entry really got (the system may change it). */ val shownName: String; /** True when the entry now shows; false when it was gone (deleted by a cleanup). */ fun publish(): Boolean; /** Deletes the entry, shown or not. */ fun abort()
        /** Whether the entry shows now, whatever [publish] answered. */ fun shows(): Boolean = false }
    fun begin(displayName: String, size: Long): Pending
}

/** Receive rules that need no phone. */
object TaildropReceive {
    const val FLOOR = 1L shl 30 // the private storage that is never used up (1 GB)
    const val HOLD_MS = 24L * 3600 * 1000
    /** When this process began (seconds): pending entries from before it are a crash's leftovers. */
    val processStartSeconds: Long = System.currentTimeMillis() / 1000
    const val SCAN_MS = 5_000L
    const val RETRY_MS = 10L * 60 * 1000
    val timer: java.util.concurrent.ScheduledExecutorService by lazy { java.util.concurrent.Executors.newSingleThreadScheduledExecutor { Thread(it, "taildrop-hold").apply { isDaemon = true } } }
    private val OWN = listOf(".partial", ".deleted")
    private val inFlight = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    /** One mover at a time per file, across receivers: a reload's new receiver does not copy what the old one is still finishing. */
    /** What was just exported (path, size and modified time of the staged file, with the time): the same file seen again is never exported twice. */
    private val done = java.util.concurrent.ConcurrentHashMap<String, Pair<String, Long>>()
    private const val DONE_MS = 10 * 60_000L
    private fun identity(f: File) = "${f.length()}:${f.lastModified()}"
    fun alreadyExported(dir: File, f: File, now: Long): Boolean {
        done.entries.removeIf { now - it.value.second > DONE_MS }
        return done[dir.path + "/" + f.name]?.first == identity(f)
    }
    fun exported(dir: File, f: File, now: Long) { if (done.size < 4096) done[dir.path + "/" + f.name] = identity(f) to now }

    fun claim(dir: File, name: String) = inFlight.add(dir.path + "/" + name)
    fun release(dir: File, name: String) { inFlight.remove(dir.path + "/" + name) }

    fun inboxDir(files: File) = File(files, "box/Taildrop")
    fun heldFile(files: File) = File(files, "box/taildrop-held")

    /** A name the engine could have completed: structure only (not what it looks like). The shown name is made clean separately. */
    fun structural(name: String): Boolean = name.isNotEmpty() && name != "." && name != ".." && name.none { it == '/' || it == '\u0000' } &&
        OWN.none { name.endsWith(it) } // the engine's own suffixes, exactly as it checks them

    /** The inbox file to read: a regular file directly in [dir], never a link or a path. Null when there is none (or it is not that). */
    fun openable(dir: File, name: String): File? {
        if (!structural(name)) return null
        val f = File(dir, name)
        return try { f.takeIf { !Files.isSymbolicLink(it.toPath()) && it.isFile && it.canonicalFile.parentFile == dir.canonicalFile } } catch (_: IOException) { null }
    }

    /** Something is there under this name that is not a plain file of the folder (a link, a folder): to be removed, never opened. */
    fun strange(dir: File, name: String): Boolean = structural(name) && try { Files.exists(File(dir, name).toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS) && openable(dir, name) == null } catch (_: Exception) { false }

    private fun hidden(cp: Int) = cp in 0x202A..0x202E || cp in 0x2066..0x2069 || cp == 0x200E || cp == 0x200F || cp == 0x061C
    private fun lost(cp: Int): Boolean {
        val t = Character.getType(cp)
        return hidden(cp) || cp == 0xFEFF || t == Character.CONTROL.toInt() || t == Character.SURROGATE.toInt() || t == Character.LINE_SEPARATOR.toInt() ||
            t == Character.PARAGRAPH_SEPARATOR.toInt() || (t == Character.FORMAT.toInt() && cp != 0x200C && cp != 0x200D)
    }

    /**
     * The name Downloads gets, from what a sender called the file: separators and backslashes become "_", direction and control
     * characters go, joiners and emoji stay (they are ordinary in real names), spaces and dots at the ends go, at most 255 bytes.
     * Never empty. Unique in Downloads by the system.
     */
    fun displayName(raw: String): String {
        val src = if (raw.length > 1024) raw.substring(0, if (raw[1023].isHighSurrogate()) 1023 else 1024) else raw
        val sb = StringBuilder(); var used = 0; var i = 0
        while (i < src.length) {
            val cp = src.codePointAt(i); i += Character.charCount(cp)
            if (lost(cp)) continue
            val c = if (cp == '/'.code || cp == '\\'.code) "_" else String(Character.toChars(cp))
            val n = c.toByteArray(Charsets.UTF_8).size
            if (used + n > 255) break
            used += n; sb.append(c)
        }
        var out = sb.toString().trim().trimStart('.').trim()
        OWN.forEach { if (out.endsWith(it, ignoreCase = true)) out += "_" }
        return out.ifBlank { "file" }
    }

    /** The name shown in a notice: the same cleaning, capped short. */
    /** A device name for a notice, cleaned like a file name; empty stays empty (shown() would turn it into the word "file"). */
    fun deviceLabel(name: String): String = if (name.isBlank()) "" else shown(name).let { if (it == "file" && displayName(name) == "file" && name.trim() != "file") "" else it }

    fun shown(raw: String): String = displayName(raw).let { if (it.length > 80) it.take(79) + "…" else it }

    /** The node whose files these are: if what was recorded differs from [current], the files belong to another identity and go. True when they stay. */
    fun sameNode(files: File, current: String?): Boolean {
        val f = File(files, "box/taildrop-node")
        val was = runCatching { f.readText() }.getOrNull()
        if (current.isNullOrBlank()) return was == null // no node to compare: a recorded one stays unproven
        if (was != null && was != current) { if (!purgeFiles(files)) return false; runCatching { f.parentFile?.mkdirs(); f.writeText(current) }; return false }
        if (was == null) runCatching { f.parentFile?.mkdirs(); f.writeText(current) }
        return true
    }

    /** At app start, with no engine: held files whose day is over go. */
    fun expireHeld(files: File, now: Long) {
        val held = Held(heldFile(files))
        for (name in held.expired(now)) { openable(inboxDir(files), name)?.delete(); held.clear(name) }
    }

    /** The copy fits while the private floor stays: [free] bytes now, [size] more. */
    fun fits(free: Long, size: Long) = free >= FLOOR + size

    /** At app start: received files are kept only while receiving is allowed and this node is still here; settings that won't open decide nothing. */
    fun keepAtStart(unreadable: Boolean, allowed: Boolean, nodeHere: Boolean) = unreadable || (allowed && nodeHere)

    /** Removes every received file and what remembers them, partial ones too; the engine's folder itself stays. True when it is empty. */
    fun purgeFiles(files: File): Boolean {
        val dir = inboxDir(files)
        val kids = dir.listFiles()
        kids?.forEach { it.deleteRecursively() }
        val empty = if (kids == null) !dir.exists() else dir.list().isNullOrEmpty()
        // What remembers the files goes only when they are gone: a survivor stays tied to the node it came for.
        if (empty) { heldFile(files).delete(); File(files, "box/taildrop-node").delete() }
        return empty
    }

    /** Space-refused files and when each was first refused, kept across restarts (private, outside every backup). */
    class Held(private val file: File) {
        private val firstRefused = HashMap<String, Long>()
        init { runCatching { file.readLines().forEach { l -> l.substringBefore('\t').toLongOrNull()?.let { firstRefused[java.net.URLDecoder.decode(l.substringAfter('\t'), "UTF-8")] = it } } } }
        /** When [name] was first refused (now, if never). */
        @Synchronized fun since(name: String, now: Long): Long = firstRefused[name] ?: now.also { firstRefused[name] = it; save() }
        @Synchronized fun known(name: String) = name in firstRefused
        @Synchronized fun expired(now: Long): List<String> = firstRefused.filterValues { now - it > HOLD_MS }.keys.toList()
        @Synchronized fun any() = firstRefused.isNotEmpty()
        @Synchronized fun clear(name: String) { if (firstRefused.remove(name) != null) save() }
        private fun save() { runCatching { file.parentFile?.mkdirs(); file.writeText(firstRefused.entries.joinToString("\n") { "${it.value}\t${java.net.URLEncoder.encode(it.key, "UTF-8")}" }) } }
    }
}

/** What a receive tells the person. */
sealed interface ReceiveEvent {
    /** [name] and [device] are shown clean; [sender] and [file] are the engine's own, for Cancel only. */
    class Progress(val name: String, val device: String, val received: Long, val size: Long, val sender: String = "", val file: String = "") : ReceiveEvent
    /** A received file that could not be saved at all (and was removed): generic. */
    data object Unsaved : ReceiveEvent
    class Arrived(val name: String, val device: String) : ReceiveEvent
    data object NoSpace : ReceiveEvent
    /** The transfer in progress ended (finished or cancelled): its progress notice goes. */
    data object Idle : ReceiveEvent
}

/**
 * Moves completed inbox files, one at a time, into Downloads. A file is published only if, right before that, the same
 * permission still stands, the engine is current and the receiver was not closed; otherwise the pending entry is deleted.
 */
class TaildropMover(
    private val dir: File,
    private val sink: ExportSink,
    private val permission: () -> TaildropSnapshot,
    private val engineUp: () -> Boolean,
    private val free: () -> Long,
    private val engineDelete: (String) -> Unit,
    private val held: TaildropReceive.Held,
    private val emit: (ReceiveEvent) -> Unit,
    private val now: () -> Long = System::currentTimeMillis,
    /** Runs a job after a delay (ms), on the mover's own thread; tests drive it by hand. */
    private val later: (Long, () -> Unit) -> Unit = { ms, job -> TaildropReceive.timer.schedule(Runnable(job), ms, java.util.concurrent.TimeUnit.MILLISECONDS) },
    run: ((() -> Unit) -> Unit)? = null,
) {
    /** The mover's own copy thread (none when a test drives the jobs): it ends when the receiver closes, so reloads leave no threads behind. */
    private val own = if (run == null) Executors.newSingleThreadExecutor { Thread(it, "taildrop-move").apply { isDaemon = true } } else null
    private val run: (() -> Unit) -> Unit = run ?: { job -> own!!.execute(job) }
    @Volatile var closed = false; private set
    fun close() { closed = true; own?.shutdown() }
    /** The sending device's name for a file name, as the transfer reported it while it arrived; empty when never seen. The engine's own file listing is not trusted for it. */
    @Volatile var senderOf: (String) -> String = { "" }
    @Volatile private var lastGen = -1L
    private val retryAt = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val timerSet = java.util.concurrent.atomic.AtomicBoolean()

    /** While a file is held, the listing is offered again every few minutes: space may have come back, and the day must end without another update. */
    private fun arm() {
        if (closed || !timerSet.compareAndSet(false, true)) return
        later(TaildropReceive.RETRY_MS) { timerSet.set(false); if (!closed) scan() }
    }

    /**
     * Looks at the folder itself every few seconds while the receiver lives: a completed file is a plain file without the engine's
     * own suffixes, so the move never depends on an update arriving (a subscription that goes quiet must not strand files).
     */
    fun watch(gen: Long) { lastGen = gen; tick() }

    private fun tick() {
        if (closed) return
        later(TaildropReceive.SCAN_MS) { if (!closed) { scan(); tick() } }
    }

    /** Offers what the folder holds right now. */
    fun scan() {
        val names = try { dir.list() } catch (_: Exception) { null } ?: return
        // A name the engine marked for deletion (`<name>.deleted` beside it) is never exported while its cleanup is pending.
        val marked = names.filter { it.endsWith(".deleted") }.map { it.removeSuffix(".deleted") }.toSet()
        val files = names.filter { TaildropReceive.structural(it) && it !in marked }.map { InboxFile(it, "") }
        if (files.isNotEmpty()) offer(lastGen, files)
    }

    /** Queues every complete file not already queued. [gen] is the permission generation they arrive under. */
    fun offer(gen: Long, files: List<InboxFile>) {
        lastGen = gen
        for (f in files) {
            if (closed) continue
            // The folder scan and the subscription both see held files between retries.
            val due = retryAt[f.name]
            // Farther away than one retry: the clock was set back.
            if (due != null && due - now() in 1..TaildropReceive.RETRY_MS) continue
            if (!TaildropReceive.claim(dir, f.name)) { arm(); continue } // another move has it now: looked at again later, never forgotten
            if (due != null) retryAt.remove(f.name)
            run { try { move(gen, f) } finally { TaildropReceive.release(dir, f.name) } }
        }
    }

    private fun valid(gen: Long) = !closed && permission().let { it.allowed && it.generation == gen } && engineUp()

    private fun move(gen: Long, f: InboxFile) {
        if (!valid(gen)) {
            // Fixed words only (no names): which of the three conditions stopped a move, for a bug report.
            val p = permission()
            android.util.Log.i("Unbraid", "taildrop move waits: closed=$closed allowed=${p.allowed} sameGeneration=${p.generation == gen} engineUp=${engineUp()}")
            arm(); return
        }
        if (!TaildropReceive.structural(f.name) || TaildropReceive.strange(dir, f.name)) { dropUnsaved(f.name); return }
        val src = TaildropReceive.openable(dir, f.name) ?: return // already gone (moved, or taken by the engine)
        if (TaildropReceive.alreadyExported(dir, src, now())) { src.delete(); runCatching { engineDelete(f.name) }; return } // the same file again: it is already in Downloads
        val size = src.length()
        if (!TaildropReceive.fits(free(), size)) {
            // Refused for space: kept up to a day (the first refusal's time survives a restart), the person told once. Space is looked at first.
            val first = !held.known(f.name)
            heldAgain(f.name)
            if (first) emit(ReceiveEvent.NoSpace)
            return
        }
        val p = try { sink.begin(TaildropReceive.displayName(f.name), size) } catch (_: Exception) { heldAgain(f.name); return } // Android refused it: tried again, and gone after a day
        try {
            src.inputStream().use { input ->
                val buf = ByteArray(64 * 1024); var n8 = 0
                while (true) {
                    val n = input.read(buf); if (n < 0) break
                    if (!valid(gen)) { p.abort(); arm(); return }
                    // Someone else may use the space meanwhile: the private floor still holds while it copies.
                    if (++n8 % 128 == 0 && free() < TaildropReceive.FLOOR) { p.abort(); heldAgain(f.name); return }
                    p.out.write(buf, 0, n)
                }
            }
            if (!TaildropReceive.fits(free(), 0)) { p.abort(); heldAgain(f.name); return } // the reserve went meanwhile
            if (!valid(gen)) { p.abort(); arm(); return } // right before it becomes visible
            // Gone meanwhile (a cleanup): the staged file stays for the next try. An entry that shows though "not published" was answered is out.
            if (!p.publish()) {
                val shows = p.shows()
                android.util.Log.w("Unbraid", "taildrop publish answered no: shows=$shows") // fixed words: which path ended a move (BUG 3)
                if (!shows) { p.abort(); heldAgain(f.name); return }
            }
            // Out from here on: recorded first, so whatever fails below (an abort the system ignores, an error) never brings
            // another copy of this staged file (emulator BUG 3); a later offer only removes it.
            TaildropReceive.exported(dir, src, now())
            if (!permission().let { it.allowed && it.generation == gen }) { // revoked in the instant it showed: the entry goes again
                android.util.Log.w("Unbraid", "taildrop revoked as it showed: allowed=${permission().allowed} sameGeneration=${permission().generation == gen}")
                p.abort(); arm(); return
            }
        } catch (e: Exception) {
            android.util.Log.w("Unbraid", "taildrop move failed: ${e.javaClass.simpleName}")
            runCatching { p.abort() }
            if (runCatching { p.shows() }.getOrDefault(false)) TaildropReceive.exported(dir, src, now()) // it stayed out: never a second copy
            heldAgain(f.name); return
        }
        src.delete(); runCatching { engineDelete(f.name) }; held.clear(f.name)
        emit(ReceiveEvent.Arrived(TaildropReceive.shown(p.shownName), TaildropReceive.deviceLabel(senderOf(f.name))))
    }

    /** Room went while it copied: it is held (the day counts from now if it was not held yet) and offered again later. */
    private fun heldAgain(name: String) {
        val at = now()
        val expires = held.since(name, at) + TaildropReceive.HOLD_MS + 1
        if (at >= expires) { runCatching { Files.deleteIfExists(File(dir, name).toPath()) }; runCatching { engineDelete(name) }; held.clear(name); return }
        retryAt[name] = minOf(at + TaildropReceive.RETRY_MS, expires)
        arm()
    }

    /** A name that can never be saved: it does not stay in private storage. The engine is told and the person, generically. */
    private fun dropUnsaved(name: String) {
        if (TaildropReceive.structural(name)) runCatching { Files.deleteIfExists(File(dir, name).toPath()) } // a link or folder: itself, never what it points to
        runCatching { engineDelete(name) }; held.clear(name)
        emit(ReceiveEvent.Unsaved)
    }
}

/** The inbox of one engine under one permission generation: it listens on its own client, moves what completes, and shows what arrives. */
class TaildropReceiver(
    private val wire: InboxWire, private val endpoint: String, private val gen: Long,
    private val mover: TaildropMover, private val emit: (ReceiveEvent) -> Unit,
    private val now: () -> Long = System::currentTimeMillis,
) : AutoCloseable {
    @Volatile private var current: Receiving? = null
    private var lastPost = 0L; private var lastPct = -1; private var lastKey = ""
    // A subscription that fails to open must not stop the folder from being watched: the move never depends on it.
    private val sub: AutoCloseable = runCatching { wire.subscribe(endpoint) { s ->
        if (mover.closed) return@subscribe
        val was = current
        current = s.receiving.firstOrNull()
        s.receiving.forEach { if (it.sender.isNotBlank() && senders.size < 256) senders[it.name] = it.sender }
        val c = current
        if (c != null) progress(c) else if (was != null) { lastKey = ""; lastPct = -1; emit(ReceiveEvent.Idle) }
        mover.offer(gen, s.files)
    } }.getOrElse { AutoCloseable { } }
    private val senders = java.util.concurrent.ConcurrentHashMap<String, String>()
    /** A remembered sender is used once: a later file of the same name never inherits it. */
    init { mover.senderOf = { senders.remove(it) ?: "" }; mover.watch(gen) }

    /** At most once a second, or when the file or the whole percent changes: the system drops what is posted faster than that. */
    private fun progress(c: Receiving) {
        val key = c.senderId + "\u0000" + c.name
        val pct = if (c.size > 0) (c.received * 100 / c.size).toInt() else -1
        val t = now()
        if (key == lastKey && pct == lastPct && t - lastPost < 1000) return
        if (key == lastKey && t - lastPost < 1000 && pct != 100) return
        lastKey = key; lastPct = pct; lastPost = t
        emit(ReceiveEvent.Progress(TaildropReceive.shown(c.name), TaildropReceive.deviceLabel(c.sender), c.received, c.size, c.senderId, c.name))
    }

    /** Cancel for the transfer the notice named: only while it is still the one arriving, and only in this generation. */
    fun cancel(senderId: String, name: String, forGen: Long) {
        val c = current ?: return
        if (forGen != gen || c.senderId != senderId || c.name != name) return
        runCatching { wire.cancel(endpoint, c.senderId, c.name) }
    }

    override fun close() {
        mover.close(); runCatching { sub.close() }; runCatching { wire.disconnect() }
        if (current != null) { current = null; emit(ReceiveEvent.Idle) } // a reload or switch-off leaves no "Receiving" behind
    }

    val generation get() = gen
}

/** Downloads, through the system's pending entries: an entry nobody sees until it is whole. */
class MediaSink(private val ctx: Context) : ExportSink {
    override fun begin(displayName: String, size: Long): ExportSink.Pending {
        val r = ctx.contentResolver
        val v = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, displayName)
            put(MediaStore.Downloads.MIME_TYPE, java.net.URLConnection.guessContentTypeFromName(displayName) ?: "application/octet-stream")
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = r.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v) ?: throw IOException("no entry")
        val stream = r.openOutputStream(uri) ?: run { r.delete(uri, null, null); throw IOException("no stream") }
        return object : ExportSink.Pending {
            override val out = stream
            override val shownName: String get() = runCatching { r.query(uri, arrayOf(MediaStore.Downloads.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null } }.getOrNull() ?: displayName
            override fun publish(): Boolean { stream.close(); return r.update(uri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null) > 0 }
            override fun abort() { runCatching { stream.close() }; r.delete(uri, null, null) }
            override fun shows() = runCatching { r.query(uri, arrayOf(MediaStore.MediaColumns.IS_PENDING), null, null, null)?.use { it.moveToFirst() && it.getInt(0) == 0 } }.getOrNull() == true
        }
    }

    /** Pending entries this app left (a crash mid-copy): removed. Only its own, and only those still pending (the API 30 way to see them). */
    fun cleanStale() = runCatching {
        // Only what an earlier process left: a copy a live receiver is writing now is newer than this process.
        val before = TaildropReceive.processStartSeconds
        ctx.contentResolver.delete(MediaStore.Downloads.EXTERNAL_CONTENT_URI, android.os.Bundle().apply {
            putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_ONLY)
            putString(android.content.ContentResolver.QUERY_ARG_SQL_SELECTION, "${MediaStore.Downloads.OWNER_PACKAGE_NAME} = ? AND ${MediaStore.MediaColumns.DATE_ADDED} < ?")
            putStringArray(android.content.ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, arrayOf(ctx.packageName, before.toString()))
        })
    }

    companion object { fun free(ctx: Context) = StatFs(ctx.filesDir.path).availableBytes }
}

/** The words and actions of receiving. Names appear in the private version only; logs never carry them. */
object ReceiveNotice {
    const val CHANNEL = "taildrop-receive"
    const val PROGRESS = 8
    const val EVENT = 9
    const val CANCEL = "app.unbraid.TAILDROP_RECEIVE_CANCEL"

    class Text(val title: String, val text: String, val max: Int = 0, val now: Int = 0)

    /** Private, public. */
    fun render(e: ReceiveEvent, str: (Int, List<Any>) -> String): Pair<Text, Text> = when (e) {
        is ReceiveEvent.Progress -> {
            val bar = if (e.size > 0) 1000 to (e.received * 1000 / e.size).toInt().coerceIn(0, 1000) else 0 to 0
            Text(str(R.string.taildrop_receiving, listOf(e.name, e.device)), "", bar.first, bar.second) to Text(str(R.string.taildrop_public_receiving, emptyList()), "", bar.first, bar.second)
        }
        is ReceiveEvent.Arrived -> Text(if (e.device.isBlank()) str(R.string.taildrop_received_anon, listOf(e.name)) else str(R.string.taildrop_received, listOf(e.name, e.device)), str(R.string.taildrop_received_hint, emptyList())) to Text(str(R.string.taildrop_public_received, emptyList()), "")
        ReceiveEvent.Idle -> Text("", "") to Text("", "")
        ReceiveEvent.Unsaved -> Text(str(R.string.taildrop_unsaved, emptyList()), "") to Text(str(R.string.taildrop_unsaved, emptyList()), "")
        ReceiveEvent.NoSpace -> Text(str(R.string.taildrop_no_space, emptyList()), str(R.string.taildrop_no_space_hint, emptyList())) to Text(str(R.string.taildrop_no_space, emptyList()), "")
    }

    fun post(ctx: Context, e: ReceiveEvent, gen: Long = 0) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.taildrop_receive_channel), NotificationManager.IMPORTANCE_LOW))
        val (priv, pub) = render(e) { id, args -> ctx.getString(id, *args.toTypedArray()) }
        fun builder(t: Text) = Notification.Builder(ctx, CHANNEL).setSmallIcon(R.drawable.ic_tile).setContentTitle(t.title).setContentText(t.text.ifEmpty { null })
            .also { if (t.max > 0) it.setProgress(t.max, t.now, false) }
        if (e == ReceiveEvent.Idle) { nm.cancel(PROGRESS); return }
        val live = e is ReceiveEvent.Progress
        val open = PendingIntent.getActivity(ctx, 0, Intent(android.app.DownloadManager.ACTION_VIEW_DOWNLOADS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE)
        val n = builder(priv).setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(builder(pub).setVisibility(Notification.VISIBILITY_PUBLIC).build())
            .setOngoing(live).setOnlyAlertOnce(true).setAutoCancel(!live).setContentIntent(open)
            .also { if (e is ReceiveEvent.Progress) it.addAction(Notification.Action.Builder(null, ctx.getString(R.string.taildrop_cancel), PendingIntent.getBroadcast(ctx, (e.sender + "\u0000" + e.file).hashCode(),
                Intent(CANCEL, null, ctx, TaildropReceiveCancelReceiver::class.java).putExtra("sender", e.sender).putExtra("name", e.file).putExtra("gen", gen),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)).build()) }.build()
        nm.notify(if (live) PROGRESS else EVENT, n)
        if (!live) nm.cancel(PROGRESS)
    }

    fun clear(ctx: Context) = ctx.getSystemService(NotificationManager::class.java).apply { cancel(PROGRESS); cancel(EVENT) }
}

/** The Cancel of a receive notification: stops the transfer in progress now; an old one is nothing. */
class TaildropReceiveCancelReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == ReceiveNotice.CANCEL) UnbraidVpn.taildropReceiveCancel(intent.getStringExtra("sender") ?: return, intent.getStringExtra("name") ?: return, intent.getLongExtra("gen", -1))
    }
}
