package app.unbraid.vpn

import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.math.roundToInt
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/** One answer to a ping: how long it took and how it travelled, or the error that came instead of an answer. */
data class PingReply(val ms: Double?, val path: String?, val error: String?)

/** One attempt at one device: [replies] so far; [done] once it ended, [timedOut] when the deadline ended it. */
data class PingState(
    val peerId: String, val ip: String, val replies: List<PingReply>, val done: Boolean, val timedOut: Boolean,
)

/**
 * How a reply travelled, in words: "direct", through a peer relay ("peer relay <name>"), through a relay region
 * ("relay <CODE>", the DERP code upper-case), or null when Tailscale didn't say.
 */
fun pingPath(isDirect: Boolean, peerRelay: String, derpCode: String): String? = when {
    isDirect -> "direct"
    peerRelay.isNotBlank() -> "peer relay $peerRelay"
    derpCode.isNotBlank() -> "relay ${derpCode.uppercase()}"
    else -> null
}

/** A reply as one line: "23 ms · direct", "23 ms" when the path is unknown, or "No reply: <error>". */
fun pingLine(r: PingReply): String {
    val error = r.error
    if (error != null) return "No reply: $error"
    val ms = r.ms ?: return "No reply"
    return "${ms.roundToInt()} ms" + (r.path?.let { " · $it" } ?: "")
}

/** What a finished attempt adds: nothing while it runs or once replies came, and never the word "offline". */
fun pingSummary(s: PingState): String? =
    if (s.done && s.timedOut && s.replies.isEmpty()) "No answer in 10 s. The device may be asleep or blocking pings." else null

/**
 * The one ping attempt allowed at a time: which device, its replies, and whether it ended. Attempts are numbered, so a
 * reply of an attempt replaced by a newer one is ignored rather than mixed into what the page shows.
 */
class Pinger(private val maxReplies: Int = 5) {
    /** The attempt running now; 0 before the first one. */
    private var attempt = 0
    private val flow = MutableStateFlow<PingState?>(null)

    /** What the page shows, or null before anything was pinged. */
    val state: StateFlow<PingState?> = flow

    /** Starts pinging [peerId] at [ip]: a new attempt, replacing the one before it. Its number is the token its replies carry. */
    @Synchronized
    fun start(peerId: String, ip: String): Int {
        attempt++
        flow.value = PingState(peerId, ip, emptyList(), done = false, timedOut = false)
        return attempt
    }

    /** [r] as attempt [token]'s next reply; false when that attempt is over (a newer one runs, or it ended). True: close the session now. */
    @Synchronized
    fun reply(token: Int, r: PingReply): Boolean {
        val s = flow.value
        if (s == null || s.done || token != attempt) return false
        val replies = s.replies + r
        val done = replies.size >= maxReplies
        flow.value = s.copy(replies = replies, done = done)
        return done
    }

    /** Ends attempt [token] for its deadline, keeping its replies: true when that attempt was still running. */
    @Synchronized
    fun timeout(token: Int): Boolean {
        val s = flow.value
        if (s == null || s.done || token != attempt) return false
        flow.value = s.copy(done = true, timedOut = true)
        return true
    }

    /** Whether attempt [token] is the one running now and hasn't ended: what an open that waited its turn checks first. */
    @Synchronized
    fun isCurrent(token: Int): Boolean {
        val s = flow.value
        return s != null && !s.done && token == attempt
    }

    /** Ends attempt [token] with [why] as a reply that carries no time: false when a newer attempt runs, or this one ended. */
    @Synchronized
    fun fail(token: Int, why: String): Boolean {
        val s = flow.value
        if (s == null || s.done || token != attempt) return false
        flow.value = s.copy(replies = s.replies + PingReply(null, null, why), done = true)
        return true
    }

    /** Ends the current attempt, keeping what it showed: a reply that arrives after this is ignored. Its number is what closing its session goes by; 0 before the first ping. */
    @Synchronized
    fun stop(): Int {
        val s = flow.value ?: return 0
        if (!s.done) flow.value = s.copy(done = true)
        return attempt
    }
}

/** A native ping session: [close] blocks until its receive loop ends, so it is never called from a callback. */
fun interface PingSession { fun close() }

/** Opens a session for [ip]; [onReply] and [onEnd] are called from the session's own receive thread. */
fun interface PingOpener { fun open(ip: String, onReply: (PingReply) -> Unit, onEnd: (String) -> Unit): PingSession }

/** Where the sessions' native work runs: one thread in the app ([PingThread]), a queue the test drains. */
interface PingWorker {
    fun execute(f: () -> Unit)
    /** Runs [f] after [ms]; the function it returns calls it off. */
    fun schedule(ms: Long, f: () -> Unit): () -> Unit
}

/** The app's one ping thread: opens, closes and deadlines run in the order they were queued, off every caller. */
class PingThread : PingWorker {
    private val executor = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "unbraid-ping").apply { isDaemon = true } }
    override fun execute(f: () -> Unit) = executor.execute(f)
    override fun schedule(ms: Long, f: () -> Unit): () -> Unit {
        val task = executor.schedule(f, ms, TimeUnit.MILLISECONDS)
        return { task.cancel(false) }
    }
}

/**
 * The native half of a ping: [pinger] says what the page shows, this opens and closes the sessions behind it. Every
 * open and every close runs on [worker], one after another, so a new attempt never starts before the last closed, and
 * a close — which waits for a receive loop — runs neither on that loop nor on the caller's thread.
 */
class PingRunner(
    val pinger: Pinger, private val opener: PingOpener, private val worker: PingWorker, private val limitMs: Long = 10_000,
) {
    // Touched only on [worker]: the session it opened, and whose attempt that is.
    private var session: PingSession? = null
    private var sessionToken = 0
    private var deadline: (() -> Unit)? = null

    /** Pings [ip], the address of [peerId]: [pinger] starts the attempt, and [worker] takes over the session before it. */
    fun ping(peerId: String, ip: String, via: PingOpener = opener, remaining: () -> Long = { limitMs }) {
        val token = pinger.start(peerId, ip)
        worker.execute { run(token, ip, via, remaining) }
    }

    /** Ends the running attempt: its replies stop landing, and its session closes on [worker]. */
    fun stop() {
        val token = pinger.stop() // the attempt this ends: a ping started meanwhile keeps its own session
        worker.execute { closeIf(token) }
    }

    /** Attempt [token]'s turn: what an earlier attempt left open closes, then [ip] opens if it still runs. */
    private fun run(token: Int, ip: String, via: PingOpener, remaining: () -> Long) {
        closeCurrent()
        if (!pinger.isCurrent(token)) return // a newer ping or a stop took over: nothing to open
        val s = runCatching {
            via.open(
                ip,
                { r -> if (pinger.reply(token, r)) worker.execute { closeIf(token) } }, // the fifth reply: end it
                { why -> if (pinger.fail(token, why)) worker.execute { closeIf(token) } }, // the engine's own failure
            )
        }.getOrElse {
            pinger.fail(token, "the ping didn't start") // refused by the engine: an error, not a timeout
            return
        }
        // The attempt ended while it opened (a stop, or a deadline that came): nothing else would close this one.
        if (!pinger.isCurrent(token)) {
            runCatching { s.close() }
            return
        }
        session = s
        sessionToken = token
        deadline = worker.schedule(remaining().coerceAtLeast(0)) { if (pinger.timeout(token)) closeIf(token) }
    }

    /** Closes attempt [token]'s session, and only that one: the close of a replaced attempt closes nothing of the new. */
    private fun closeIf(token: Int) {
        if (sessionToken == token) closeCurrent()
    }

    /** Cancels the deadline and closes whatever is held; [session] is null after it, so a second call closes nothing. */
    private fun closeCurrent() {
        deadline?.invoke(); deadline = null
        val s = session
        session = null
        if (s != null) runCatching { s.close() } // a close that fails changes nothing the page shows
    }
}

/** Native commands take a tag only. Hold the engine lifecycle lock through dispatch. */
internal class TsCommands(private val lock: Mutex, private val current: (String) -> TsAccountStatus?,
                          private val runner: PingRunner, private val open: (String) -> PingOpener,
                          private val allowed: (TsAccountStatus, String) -> Boolean) {
    private class Request(val binding: TsBinding)
    @Volatile private var active: Request? = null

    class LogoutCall(val send: () -> Boolean, val disconnect: () -> Unit, val confirmed: () -> Unit = {})

    suspend fun logout(scope: CoroutineScope, tag: String, timeout: Long = 8_000,
                       owner: Any? = null, prepare: (TsBinding) -> LogoutCall?): Boolean {
        val binding = current(tag)?.binding ?: return false
        val started = System.nanoTime()
        return withTimeoutOrNull(timeout) {
            withContext(Dispatchers.IO) {
                // The waiter owns the lock. A native call can outlive coroutine cancellation.
                suspend fun send(): Boolean {
                    if (current(tag)?.binding !== binding) return false
                    val client = prepare(binding) ?: return false
                    try {
                        ensureActive()
                        val call = scope.async(Dispatchers.IO) {
                            ensureActive()
                            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < timeout && client.send()
                        }
                        try {
                            return call.await().also { if (it) client.confirmed() }
                        } finally { call.cancel() }
                    } finally { runCatching { client.disconnect() } }
                }
                // During removal the caller already owns this non-reentrant lifecycle lock.
                if (owner == null) lock.withLock { send() } else lock.holdsLock(owner) && send()
            }
        } == true
    }

    @Synchronized fun ping(peer: String, ip: String, tag: String) {
        val binding = current(tag)?.binding ?: run {
            stop()
            runner.pinger.fail(runner.pinger.start(peer, ip), "the ping didn't start")
            return
        }
        val request = Request(binding)
        active = request
        val started = System.nanoTime()
        fun remaining() = 10_000L - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        fun live() = active === request && current(tag)?.binding === binding && remaining() > 0
        runner.ping(peer, ip, PingOpener { address, reply, end ->
            // Only the ping worker waits for the lifecycle lock. Never block a native callback on it.
            runBlocking {
                var session: PingSession? = null
                withTimeoutOrNull(remaining()) {
                    lock.withLock {
                        val status = checkNotNull(current(tag))
                        check(live() && allowed(status, address))
                        session = open(tag).open(address, { if (live()) reply(it) }, { if (live()) end(it) })
                    }
                }
                checkNotNull(session)
            }
        }, ::remaining)
    }

    @Synchronized fun retireMissing() {
        val binding = active?.binding ?: return
        if (current(binding.tag)?.binding !== binding) stop()
    }

    @Synchronized fun stop() {
        active = null
        runner.stop()
    }
}
