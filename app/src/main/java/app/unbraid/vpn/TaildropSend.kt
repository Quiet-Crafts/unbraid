package app.unbraid.vpn

import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.TaildropSendHandler
import io.nekohasekai.libbox.TaildropSendSession
import java.io.InputStream

/** Lets a provider open that never returns be cancelled: the opener hangs its cancellation on [onCancel]; a send that ends calls [cancel]. */
class OpenToken {
    @Volatile var cancelled = false; private set
    private var hook: (() -> Unit)? = null

    fun onCancel(h: () -> Unit) { val now = synchronized(this) { hook = h; cancelled }; if (now) h() }
    fun cancel() { val h = synchronized(this) { cancelled = true; hook }; h?.invoke() }
}

/** One file to send: the name the peer sees, the size its provider declared (-1: unknown) and how to open it (cancellable through [OpenToken]). */
class TaildropSource(val name: String, val size: Long, val open: (OpenToken) -> InputStream)

/** Why a send failed, in words that never carry a name, a path or what the peer said. */
enum class SendFailure { Refused, Interrupted, Source, Size }

/** Where one send stands. [Done] only once the peer and every file have said so. */
sealed interface SendState {
    data class Sending(val file: Int, val files: Int, val sent: Long, val size: Long) : SendState
    data object Done : SendState
    data class Failed(val why: SendFailure) : SendState
    /** Stopped before a single byte went: nothing reached the other device. */
    data object Cancelled : SendState
    /** Stopped after bytes were handed to the engine: what is already queued still goes out, so part or all of it may have arrived. */
    data object MayHaveArrived : SendState
    val over get() = this !is Sending
}

/** The engine's side of a send, as plain Kotlin (libbox in the app, a fake in tests). */
interface TaildropWire {
    /** Opens the send RPC; may block. The handler's calls come from the engine's own thread. */
    fun start(endpoint: String, peer: String, files: List<Pair<String, Long>>, events: TaildropEvents): TaildropWireSession
    /** Lets the command client go; the engine's own end of every send on it ends too. */
    fun disconnect()
}

interface TaildropWireSession {
    fun write(chunk: ByteArray)
    fun finishFile()
    /** Waits for the engine's callback worker: never call it from that worker nor under a lock. */
    fun close()
}

interface TaildropEvents {
    fun progress(file: Int, sent: Long)
    fun fileCompleted(file: Int, sent: Long)
    /** [error] is empty on success. Its text is the peer's or the engine's own: never shown, logged or kept. */
    fun finish(error: String)
}

/**
 * One send: streams each source into the RPC in order and waits for the peer. It owns no policy: [valid] says whether
 * the permission, the service and the engine it was admitted under still stand, and is asked before every write.
 * Whoever ends it first (peer, cancel, retirement) wins; every later callback is dropped. IO and native waits never
 * run under [lock]; closing runs on [closer], never on the engine's callback thread.
 */
class TaildropSendJob(
    val token: Long,
    val peer: String,
    private val endpoint: String,
    private val sources: List<TaildropSource>,
    private val wire: () -> TaildropWire,
    private val valid: () -> Boolean,
    private val chunk: Int,
    private val closer: (() -> Unit) -> Unit,
    private val onState: (SendState) -> Unit,
    /** Called when the send ends while its RPC is still opening: the command client is dropped, as that is all that frees a blocked open. */
    private val abortOpen: () -> Unit = {},
    /** How long nothing may happen (no progress report, no write, no file confirmed) before the send fails and frees the sender. Any progress starts it over. */
    private val stallMs: Long = 60_000,
) : TaildropEvents {
    @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
    private val lock = java.lang.Object()
    private var end: SendState? = null
    private var session: TaildropWireSession? = null
    private var stream: InputStream? = null
    private var finished = false // the peer's terminal success
    private val completed = HashSet<Int>() // each file once, by index: a repeated report counts for nothing
    private var written = 0
    private var opening = false
    @Volatile private var wrote = false // a write has begun: from then on a stop cannot promise that nothing arrived
    private var openToken: OpenToken? = null
    private var last = System.nanoTime() // when something last happened, for the stall watchdog
    private var aborting = false // ended while its RPC was opening: its command client is still being dropped

    val state get() = synchronized(lock) { end }

    /** Not over, or over but still letting go of its command client: a new send waits for both. */
    val live get() = synchronized(lock) { end == null || aborting }

    /** Ends the send as [why] unless it already ended; closes the source and the RPC. True when this call ended it. */
    fun end(why: SendState, onlyIfStalled: Boolean = false): Boolean {
        val (t, tok) = synchronized(lock) {
            if (end != null) return false
            // The watchdog's verdict is taken here, under the same lock that progress reports take: fresh progress wins.
            if (onlyIfStalled && stallMs * 1_000_000 > System.nanoTime() - last) return false
            // A plain stop becomes "may have arrived" the moment a write has begun: decided under the lock that also decides whether a write may begin.
            val cut = why == SendState.Cancelled || (why is SendState.Failed && (why.why == SendFailure.Refused || why.why == SendFailure.Interrupted))
            val final = if (cut && wrote) SendState.MayHaveArrived else why
            end = final
            lock.notifyAll()
            onState(final) // under the lock, so no progress report can land after it
            if (opening) aborting = true
            Triple(session, stream, opening) to openToken
        }
        val (s, st, wasOpening) = t
        tok?.let { closer { runCatching { it.cancel() } } } // a hook that blocks or throws holds up nothing else
        // Independent closings: a source that won't close must not hold up the RPC's.
        if (st != null) closer { runCatching { st.close() } }
        if (s != null) closer { runCatching { s.close() } }
        // Before this returns, so nothing admitted after it can take the client that is being dropped.
        if (wasOpening) { try { runCatching { abortOpen() } } finally { synchronized(lock) { aborting = false } } }
        else closer { runCatching { abortOpen() } } // the send is over: its own command client goes now, not when its worker is back
        return true
    }

    fun cancel() = end(SendState.Cancelled)

    private fun touch() { synchronized(lock) { last = System.nanoTime() } }

    /** The one watchdog of a send: it fails when nothing has happened for [stallMs]; every report or write starts the time over. */
    private fun watch() {
        synchronized(lock) {
            while (end == null) {
                val left = stallMs * 1_000_000 - (System.nanoTime() - last)
                if (left <= 0) break
                lock.wait(left / 1_000_000 + 1)
            }
            if (end != null) return
        }
        end(SendState.Failed(SendFailure.Interrupted), onlyIfStalled = true)
        // Progress that came in between: the time starts over.
        if (state == null) watch()
    }

    private fun total() = sources.size

    override fun progress(file: Int, sent: Long) {
        synchronized(lock) {
            if (end != null) return
            last = System.nanoTime()
            val i = file.coerceIn(0, total() - 1)
            onState(SendState.Sending(i, total(), sent, sources[i].size))
        }
    }

    override fun fileCompleted(file: Int, sent: Long) {
        synchronized(lock) { if (end == null) last = System.nanoTime(); if (end == null && file in 0 until total() && completed.add(file)) lock.notifyAll() }
    }

    override fun finish(error: String) {
        if (error.isNotEmpty()) { end(SendState.Failed(SendFailure.Refused)); return }
        // The peer ends the RPC before the last byte went: a failure, however it said it (stops a blocked source read too).
        val early = synchronized(lock) { if (end == null) { finished = true; lock.notifyAll() }; end == null && written < total() }
        if (early) end(SendState.Failed(SendFailure.Refused))
    }

    /** Runs the whole send on the caller's (worker) thread and returns once it has ended one way or the other. */
    fun run() {
        closer { watch() }
        try { stream() } catch (_: Throwable) { end(SendState.Failed(SendFailure.Interrupted)) }
        // A write that failed because the peer ended the RPC lets the callback worker say why: wait for the end.
        val verdict = synchronized(lock) {
            var v: SendState? = null
            while (end == null && v == null) {
                v = when {
                    finished && (written < total() || completed.size < total()) -> SendState.Failed(SendFailure.Refused) // ended before every byte and file was confirmed
                    finished -> SendState.Done
                    else -> null
                }
                if (v == null) lock.wait() // the watchdog started with the last file ends it if the peer never answers
            }
            v
        }
        if (verdict != null) end(verdict)
    }

    private fun stream() {
        if (!valid()) { end(SendState.Cancelled); return }
        val w = wire()
        if (!valid()) { end(SendState.Cancelled); return }
        // Ended while its client was being made: that client is let go here, nothing else will.
        synchronized(lock) { if (end != null) { closer { runCatching { abortOpen() } }; return }; opening = true }
        val s = try { w.start(endpoint, peer, sources.map { it.name to it.size }, this) } finally { synchronized(lock) { opening = false } }
        // Registered before the first byte; one that lost the race to a cancel or a retirement is closed here, unused.
        val lost = synchronized(lock) { if (end != null) true else { session = s; false } }
        if (lost) { closer { runCatching { s.close() } }; return }
        val buf = ByteArray(chunk)
        for ((i, src) in sources.withIndex()) {
            if (!valid()) { end(SendState.Cancelled); return }
            val token = OpenToken()
            // Registered under the lock that end() takes, so a stop either sees the token or is seen here before the open.
            if (synchronized(lock) { if (end != null) true else { openToken = token; false } }) return
            val input = try { src.open(token) } catch (_: Throwable) { end(SendState.Failed(SendFailure.Source)); return } finally { synchronized(lock) { openToken = null; last = System.nanoTime() } }
            val late = synchronized(lock) { if (end != null) true else { stream = input; false } }
            if (late) { runCatching { input.close() }; return }
            var total = 0L
            while (true) {
                val n = try { input.read(buf) } catch (_: Throwable) { if (state == null) end(SendState.Failed(SendFailure.Source)); return }
                if (n < 0) break
                if (n == 0) continue
                // Checked right before the bytes go: a revoked permission or a replaced engine never gets one more.
                if (!valid()) { end(SendState.Cancelled); return }
                if (state != null) return
                total += n
                if (src.size >= 0 && total > src.size) { end(SendState.Failed(SendFailure.Size)); return }
                // From here on a stop says "may have arrived"; set under the lock that end() decides under, and never after an end.
                if (synchronized(lock) { if (end != null) true else { wrote = true; false } }) return
                s.write(if (n == buf.size) buf else buf.copyOf(n)) // exactly the bytes read
                touch()
            }
            runCatching { input.close() }
            synchronized(lock) { stream = null }
            if (src.size >= 0 && total != src.size) { end(SendState.Failed(SendFailure.Size)); return }
            if (state != null) return
            if (!valid()) { end(SendState.Cancelled); return } // revoked after the last chunk, or during an empty file: not finalized
            // Counted before the engine hears it: its terminal callback may follow at once, on another thread.
            synchronized(lock) { written = i + 1 }
            touch()
            s.finishFile()
            touch()
        }
    }
}

/** libbox as a [TaildropWire]: one standalone command client. Everything it hands out is plain Kotlin. */
class LibboxTaildropWire(private val client: CommandClient = Libbox.newStandaloneCommandClient()) : TaildropWire {
    override fun start(endpoint: String, peer: String, files: List<Pair<String, Long>>, events: TaildropEvents): TaildropWireSession {
        val options = Libbox.newTaildropSendOptions().apply {
            endpointTag = endpoint
            peerStableID = peer
            files.forEach { (name, size) -> addFile(name, size) }
        }
        val session: TaildropSendSession = client.sendTaildropFiles(options, object : TaildropSendHandler {
            override fun onProgress(fileIndex: Int, sentBytes: Long) = events.progress(fileIndex, sentBytes)
            override fun onFileCompleted(fileIndex: Int, sentBytes: Long) = events.fileCompleted(fileIndex, sentBytes)
            override fun onFinish(errorMessage: String?) = events.finish(errorMessage.orEmpty())
        })
        return object : TaildropWireSession {
            override fun write(chunk: ByteArray) = session.writeChunk(chunk)
            override fun finishFile() = session.finishFile()
            override fun close() = session.close()
        }
    }

    override fun disconnect() { client.disconnect() }

    companion object { val CHUNK: Int get() = Libbox.TaildropChunkSize.toInt() }
}
