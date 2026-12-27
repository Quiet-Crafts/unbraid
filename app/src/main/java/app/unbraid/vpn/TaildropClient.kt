package app.unbraid.vpn

import app.unbraid.data.TaildropSnapshot
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

/** What a send was admitted as: [fileLabel] and [deviceLabel] are for the private notification only. */
class SendProgress(val token: Long, val state: SendState, val fileLabel: String, val deviceLabel: String, val files: Int, val peer: String = "")

/** Why a send isn't started. None of them opens a source or starts an RPC. */
enum class SendRefusal { Off, Stale, NotRunning, NoTarget, BadFiles, Busy }

/**
 * The service's one owner of Taildrop's command client and of the single active send, with one retirement path
 * ([retire]) for every way an engine ends. The inbox subscription joins [inbox] and is closed by the same path.
 * Admission and ownership changes are serialized under [lock], short and memory-only; closing, IO and native waits
 * always run outside it.
 */
class TaildropClient(
    private val newWire: () -> TaildropWire,
    /** The saved choice with Reach, and the revocation count it was read at ([app.unbraid.data.Store.taildropSnapshot]). */
    private val permission: () -> TaildropSnapshot,
    /** The VPN is On, Tailscale Running in the engine now serving, and the store readable. */
    private val engineUp: () -> Boolean,
    private val directory: () -> TsDirectory?,
    private val endpoint: String = Compiler.TS_TAG,
    private val chunk: Int = LibboxTaildropWire.CHUNK,
    /** Runs a send's worker and its closings off every lock and off the engine's threads. */
    private val spawn: (() -> Unit) -> Unit = { f -> Thread(f, "taildrop-send").apply { isDaemon = true }.start() },
    private val stallMs: Long = 60_000,
    /** Opens the inbox for an engine under the permission generation given, on its own command client; null = none. Blocking: never called under a lock. */
    private val inboxFactory: (Long) -> AutoCloseable? = { null },
) {
    private val lock = Any()
    private val letGo = Any() // command-client disconnects, one at a time: a retirement returns only after an earlier drop is done
    private var gen = 0 // counts retirements: a job admitted under an older one never writes again
    private var wire: TaildropWire? = null // the active job's own command client: every job opens its own, none is reused (one ending closes its connection)
    private var active: TaildropSendJob? = null
    private var inbox: AutoCloseable? = null
    // Random start: a Cancel kept by an older service or process never matches a job of this one.
    private val tokens = AtomicLong(java.util.concurrent.ThreadLocalRandom.current().nextLong(1, Long.MAX_VALUE / 4))
    private var activeGen = 0L // the permission generation the active job was admitted under
    @Volatile private var latest = 0L // the newest job's token: only it may speak to the screen and the notification

    /** The current send's progress for the screen and the notification; null before the first one. Names live here only. */
    val progress = MutableStateFlow<SendProgress?>(null)

    /** The receiver hands over the inbox subscription so [retire] closes it too, after the send and before the command client. */
    fun holdInbox(subscription: AutoCloseable?) {
        val old = synchronized(lock) { inbox.also { inbox = subscription } }
        runCatching { old?.close() }
    }

    /**
     * Starts [sources] to the device [peer] when everything still holds: the permission is the one [seen] was read at
     * (a picker's proof is never reused after a revocation), an engine is up, and [peer] is in the directory shown now as
     * an eligible target. Null = started. Checked again before the first byte and before every write.
     */
    fun admit(peer: String, sources: List<TaildropSource>, seen: Long): SendRefusal? = admit(peer, sources, seen) { }

    /** As [admit], and [onToken] gets the new job's token (under the admission lock, so keep it to a field write): a screen cancels exactly its own job. */
    fun admit(peer: String, sources: List<TaildropSource>, seen: Long, onToken: (Long) -> Unit): SendRefusal? {
        val mine = synchronized(lock) { gen } // before anything is judged: a retirement after this makes the job dead on arrival
        val perm = permission()
        if (!perm.allowed) return SendRefusal.Off
        if (perm.generation != seen) return SendRefusal.Stale
        if (!engineUp()) return SendRefusal.NotRunning
        val dir = directory()
        val sender = dir?.self ?: return SendRefusal.NotRunning
        val device = TsDevices.sendTarget(dir, peer) ?: return SendRefusal.NoTarget
        if (sources.isEmpty() || sources.any { !TaildropNames.ok(it.name) }) return SendRefusal.BadFiles
        // A reload can clear the sender ID while Android is reading the file names.
        val names = try { TaildropIntake.unique(sources.map { it.name }, sender.id) } catch (_: IllegalArgumentException) { return SendRefusal.BadFiles }
        val files = sources.mapIndexed { i, source -> TaildropSource(names[i], source.size, source.open) }
        val job: TaildropSendJob
        var finishing: () -> Unit = {}
        synchronized(lock) {
            if (gen != mine) return SendRefusal.NotRunning
            if (active?.live == true) return SendRefusal.Busy
            val token = tokens.getAndIncrement()
            onToken(token)
            val label = files.first().name
            latest = token
            activeGen = perm.generation
            val note = { s: SendState -> progress.update { cur -> if (latest == token) SendProgress(token, s, label, device.name, files.size, device.id) else cur } }
            var mineWire: TaildropWire? = null
            lateinit var self: TaildropSendJob
            // The job's own command client lets go (once), and retirement waits for a drop that already began: letGo is taken first.
            val release = { synchronized(letGo) { val w = synchronized(lock) { mineWire.also { if (wire === it) wire = null } }; runCatching { w?.disconnect() } }; Unit }
            job = TaildropSendJob(
                token, peer, endpoint, files,
                { synchronized(lock) { check(gen == mine) { "retired" }; (mineWire ?: OnceWire(newWire()).also { mineWire = it; if (active === self) wire = it }) } },
                { synchronized(lock) { gen == mine } && permission().let { it.allowed && it.generation == perm.generation } && engineUp() && TsDevices.sendTarget(directory(), peer) != null },
                chunk, spawn, note,
                stallMs = stallMs,
                abortOpen = { release() },
            )
            self = job
            active = job
            finishing = {
                synchronized(lock) { if (active === job) active = null }
                release()
            }
            progress.value = SendProgress(token, SendState.Sending(0, files.size, 0, files.first().size), label, device.name, files.size, device.id) // shown at once
        }
        spawn { job.run(); finishing() }
        return null
    }

    /** The user's Cancel for the job [token]: a stale one (an older job, an expired action) is nothing. */
    fun cancel(token: Long) {
        val job = synchronized(lock) { active?.takeIf { it.token == token } } ?: return
        job.cancel()
    }

    private var inboxGen = -1L
    private var opening = false

    /** Receiving follows the permission and the engine: opened once while both hold, closed the moment either does not. */
    private fun syncInbox() {
        repeat(3) {
            // Read inside the lock that decides: a verdict read earlier must not close an inbox opened since.
            val stale = synchronized(lock) { val p = permission(); val w = p.allowed && engineUp(); inbox?.takeIf { !w || inboxGen != p.generation }?.also { inbox = null } }
            runCatching { stale?.close() }
            val perm = permission()
            val wanted = perm.allowed && engineUp()
            if (!wanted) return
            val mine = synchronized(lock) { if (inbox != null || opening) return; opening = true; gen }
            val made = try { inboxFactory(perm.generation) } catch (e: Exception) { null }
            val keep = synchronized(lock) { opening = false; (made != null && gen == mine && inbox == null).also { if (it) { inbox = made; inboxGen = perm.generation } } }
            if (made != null && !keep) runCatching { made.close() }
            // Off or replaced while it opened: look again (the checks above close what no longer holds).
            val p2 = permission()
            if (keep && p2.allowed && p2.generation == perm.generation && engineUp()) return
            if (!keep && made == null) return
        }
    }

    /** Cancel for the file arriving now (the receive notification's button). */
    fun cancelReceiving(senderId: String, name: String, gen: Long) { (synchronized(lock) { inbox } as? TaildropReceiver)?.cancel(senderId, name, gen) }

    /** A permission change: a send admitted under another one ends now, even while a write is blocked. */
    fun recheck() {
        syncInbox()
        val (job, was) = synchronized(lock) { active to activeGen }
        if (job == null) return
        val now = permission()
        if (!now.allowed || now.generation != was || !engineUp() || TsDevices.sendTarget(directory(), job.peer) == null) job.cancel()
    }

    /**
     * The one end of everything an engine owned, in this order: the send, the inbox subscription, the command client.
     * Whatever is returned late by a call that was already running is closed by its own job, never given to a replacement.
     */
    fun retire() {
        val (job, sub, w) = synchronized(lock) {
            gen++
            Triple(active.also { active = null }, inbox.also { inbox = null }, wire.also { wire = null })
        }
        job?.cancel()
        runCatching { sub?.close() }
        synchronized(letGo) { runCatching { w?.disconnect() } } // (waits out a drop that began first) now, before any replacement engine can admit work (the status client's own close is as direct)
    }

    /** True while a send is admitted and not over; for the notification's owner and tests. */
    val busy get() = synchronized(lock) { active?.live == true }
}

/** A command client that lets go once, whoever asks first: a retirement, an aborted open, or its own job ending. */
private class OnceWire(private val w: TaildropWire) : TaildropWire by w {
    private val done = java.util.concurrent.atomic.AtomicBoolean()
    override fun disconnect() { if (done.compareAndSet(false, true)) w.disconnect() }
}

/** The names the engine accepts for a file to send: what a peer's folder can hold, and nothing that disguises what it is. */
object TaildropNames {
    private const val MAX_BYTES = 255 // the engine counts UTF-8 bytes
    private val SUFFIXES = listOf(".partial", ".deleted") // the engine keeps these for its own files

    /** Direction overrides, zero-width and other invisible format characters, which make a name read as another; and lone surrogates. */
    private fun odd(cp: Int): Boolean {
        val t = Character.getType(cp)
        return cp in 0xD800..0xDFFF || t == Character.FORMAT.toInt() || t == Character.SURROGATE.toInt() || t == Character.CONTROL.toInt() ||
            t == Character.LINE_SEPARATOR.toInt() || t == Character.PARAGRAPH_SEPARATOR.toInt() || t == Character.UNASSIGNED.toInt()
    }

    private fun odd(name: String): Boolean {
        var i = 0
        while (i < name.length) {
            val cp = name.codePointAt(i)
            if (odd(cp)) return true
            i += Character.charCount(cp)
        }
        return false
    }

    private fun bytes(name: String) = name.toByteArray(Charsets.UTF_8).size

    fun ok(name: String) = name.isNotBlank() && bytes(name) <= MAX_BYTES && name != "." && name != ".." &&
        name.none { it == '/' || it == '\\' || it == '\u0000' } && !odd(name) && name == name.trim() &&
        SUFFIXES.none { name.endsWith(it, ignoreCase = true) }

    /** At most this much of what a provider or a peer says is looked at: the rest of a hostile name costs nothing. */
    private const val LOOK = 1024

    private fun capped(raw: String, units: Int): String {
        if (raw.length <= units) return raw
        val end = if (raw[units - 1].isHighSurrogate()) units - 1 else units
        return raw.substring(0, end)
    }

    /** A name made safe from what a provider reported, or null when nothing usable is left. One pass: the cost follows the cap, never the input. */
    fun clean(raw: String?): String? {
        if (raw == null) return null
        val src = capped(raw, LOOK).trim()
        val sb = StringBuilder()
        var used = 0
        var i = 0
        while (i < src.length) {
            val cp = src.codePointAt(i)
            i += Character.charCount(cp)
            val c = if (cp == '/'.code || cp == '\\'.code || odd(cp)) "_" else String(Character.toChars(cp))
            val n = c.toByteArray(Charsets.UTF_8).size
            if (used + n > MAX_BYTES) break
            used += n; sb.append(c)
        }
        var out = sb.toString().trim()
        SUFFIXES.forEach { if (out.endsWith(it, ignoreCase = true)) out += "_" }
        return out.takeIf { ok(it) }
    }

    /**
     * A device or owner name for the screen: what Tailscale says, with invisible and direction-changing characters taken out
     * (a peer sets its own host name, and a look-alike must not pass). Empty when nothing is left.
     */
    fun label(raw: String?): String {
        if (raw == null) return ""
        val sb = StringBuilder()
        val src = capped(raw, 128)
        var i = 0
        while (i < src.length) {
            val cp = src.codePointAt(i)
            i += Character.charCount(cp)
            if (!odd(cp)) sb.appendCodePoint(cp)
        }
        return sb.toString().trim()
    }
}
