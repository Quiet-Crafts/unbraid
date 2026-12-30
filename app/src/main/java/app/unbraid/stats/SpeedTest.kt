package app.unbraid.stats

import android.os.SystemClock
import app.unbraid.Unbraid
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Store.TsTestNote
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsNode
import app.unbraid.vpn.UnbraidVpn
import io.nekohasekai.libbox.Libbox
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * On-demand speed test through one exit with M-Lab's ndt7 ([Ndt7]), on a server in the exit's own country when known. Results go
 * to [Stats] with the exit, provider and VPN server they were taken on.
 *
 * A Tailscale exit node that no route uses is tested by switching Tailscale to it for the test and back afterwards
 * (Tailscale has one exit node at a time); [app.unbraid.data.Store.tsTestFrom] remembers a switch a killed app couldn't undo.
 *
 * [startAll] tests several routed exits at the same time instead ([All]); one test or one combined run at a time.
 */
object SpeedTest {
    /** [Deciding]: a combined run waits for the person (an exit without a server at home, or a metered network). */
    enum class Phase { Preparing, Deciding, Download, Upload, Done, Failed }

    /** Exit id of a Tailscale exit node tested without a route: "ts:" and its tailnet IP. */
    const val NODE = "ts:"

    /** M-Lab's limit for interactive users (measurementlab.net/aup). */
    const val PER_DAY = 40
    private const val DAY_LIMIT = "M-Lab allows $PER_DAY tests a day. Try again tomorrow."
    private const val NO_SERVER = "No test server can be reached through this route."
    private const val NO_SERVER_LEG = "M-Lab's test server can't be reached through it. Not in the totals."

    /** The allowance ran out when the first data arrived (never while one test runs alone; a safeguard). */
    private class DayLimit : Exception()
    /** The engine restarted during a node test ([Run.engine]). */
    private class Moved : Exception()

    /** What a failed single test says: before any data flowed the test server was out of reach, after it the test broke off. */
    internal fun failText(flowed: Boolean) = if (flowed) "The test couldn't finish. Check the connection and try again." else NO_SERVER

    internal fun stallText(setup: Setup, exit: String): String {
        val r = setup.route(exit)
        val suggest = r?.wg != null && setup.servers.any { it.id == r.own && it.wg == r.wg && it.plainWireGuard && !it.junkPackets }
        return "The server answers, but downloads stall on this network." +
            if (suggest) " Try Junk packets in this server's settings." else ""
    }

    /** What a combined run's leg says when its [phase] (lower case) stopped; [flowed]: data had arrived through it. */
    internal fun legFailText(phase: String, flowed: Boolean) = if (flowed) "Stopped during the $phase: the route stopped answering. Not in the totals." else NO_SERVER_LEG

    /** Whether [n] more tests fit in today's allowance after [used]. */
    internal fun fits(used: Int, n: Int) = used + n <= PER_DAY

    /**
     * The country a "no test server" note names: none when the test already ran anywhere (the nearest server), so the
     * page says that no server answered instead of repeating the same country.
     */
    internal fun missingCountry(anywhere: Boolean, routeCountry: String?, country: String?): String? =
        if (anywhere) null else (routeCountry ?: country)?.ifBlank { null }

    /**
     * Speeds in bits/s, [ping] in ms (median, low, high); null = not measured yet. [server] is the M-Lab server once located; [missing]
     * names the exit's country when M-Lab has no server there (the user may then test with the nearest one).
     */
    data class Run(
        val exit: String, val phase: Phase = Phase.Preparing, val now: Long = 0, val down: Long? = null, val up: Long? = null,
        val ping: Ndt7.Ping? = null, val elapsedMs: Long = 0, val server: Ndt7.Server? = null, val missing: String? = null, val error: String? = null,
        /** The engine start ([app.unbraid.vpn.VpnState.engine]) a Tailscale node test switched, 0 until done; a restart puts the configured node back. */
        val engine: Int = 0,
    )

    /** Ten seconds each way. */
    const val MAX_SECONDS = 20
    private val _run = MutableStateFlow<Run?>(null)
    val run = _run.asStateFlow()
    @Volatile private var attempt = 0
    @Volatile internal var testStarts = 0
        private set
    /** The ndt7 run the current test dials on: its own cancel, so a newer test never clears a cancelled run's workers. */
    private var ndt: Ndt7.Run? = null
    /** Guards [attempt] with [_run] and [_all]: a cancelled test can't publish once a newer one (or none) took over. */
    private val lock = Any()
    /** Tailscale exit-node switches, in order: a restore never overtakes the next test's switch. */
    private val tsq = java.util.concurrent.Executors.newSingleThreadExecutor()

    private fun client() = Libbox.newStandaloneCommandClient()
    private val tsSwitches = java.util.concurrent.atomic.AtomicLong()
    internal val tsSwitchRevision get() = tsSwitches.get()

    // Owned by tsq. The note outlives this process; ownership only keeps old tasks from clearing a later test.
    private var switchOwner: Int? = null
    private data class RestoredExit(val engine: Int, val exit: String?, val note: TsTestNote)
    private var restoredExit: RestoredExit? = null
    private var heldExitEngine: Int? = null
    private val recoveryReset = RecoveryReset()

    /** Confined to tsq. Coalesce resets for the same recovery note and installed engine. */
    internal class RecoveryReset {
        private var note: TsTestNote? = null
        private var engine = 0

        fun waitingFor(note: TsTestNote, engine: Int) = this.note == note && this.engine == engine

        enum class Action { Restart, Hold }

        fun request(note: TsTestNote, engine: Int): Action? {
            if (waitingFor(note, engine)) return null
            // One immediate restart per note. A replacement engine that still cannot recover uses the VPN's retry policy.
            val action = if (this.note == note) Action.Hold else Action.Restart
            this.note = note
            this.engine = engine
            return action
        }

        fun clear() { note = null }
    }

    /** A tunnel's usual probe name, with the route too when two routes use the same tunnel. */
    internal fun combinedUser(tag: String, exit: String, tags: Map<String, String>) =
        if (tags.values.count { it == tag } > 1) "$tag/$exit" else tag

    /** A Tailscale tag is ready only after the actual exit and route eligibility have been published. */
    internal fun combinedRouteReady(route: String, expectedExit: String?, tag: String?, routing: Compiler.TailscaleRouting?): Boolean =
        if (expectedExit == null) tag != null && tag != Compiler.TS_TAG
        else tag == Compiler.TS_TAG && routing != null && routing.exit == expectedExit && route in routing.routes

    /** Called under the VPN lifecycle lock. Invalidate observers even for an RPC with an uncertain result. */
    private fun switchExit(node: String): Boolean {
        tsSwitches.incrementAndGet()
        // A standalone client holds a Go context until Disconnect: one call, then it goes.
        val c = client()
        return try { runCatching { c.setTailscaleExitNode(Compiler.TS_TAG, node) }.isSuccess }
        finally { runCatching { c.disconnect() } }
    }

    private fun bindTailscale(ndt: Ndt7.Run, engine: Int, routing: Compiler.TailscaleRouting?): (() -> Boolean)? {
        val credentials = UnbraidVpn.probe ?: return null
        val revision = tsSwitchRevision
        val current = {
            val state = UnbraidVpn.state.value
            routing != null && state.tsRouting === routing && state.engine == engine &&
                UnbraidVpn.probe == credentials && tsSwitchRevision == revision
        }
        if (!current()) return null
        ndt.bindTailscale { if (current()) credentials else throw Moved() }
        return current
    }

    /** Tailscale exit nodes the test can switch to: online, and not already carrying a route (those test as the route). */
    fun nodes(): List<TsNode> {
        val s = UnbraidVpn.state.value
        val routed = (s.tsRouting ?: return emptyList()).exit
        return s.tsExitNodes.filter { it.online && it.id.isNotBlank() && it.ip != routed }
    }

    /** Counts [n] tests against M-Lab's daily allowance, unless a newer test took over or they don't fit. Called once data flows. */
    private fun reserve(n: Int, mine: Int) = synchronized(lock) {
        (attempt == mine && fits(Unbraid.store.testsToday, n)).also { if (it) Unbraid.store.testsToday += n }
    }

    /** Runs [f] on the located server, then on Locate's other candidates while they turn the test away. */
    private fun <T> anyOf(s: Ndt7.Server, f: (Ndt7.Server) -> T): Pair<Ndt7.Server, T> =
        try { s to f(s) } catch (e: Ndt7.Refused) { anyOf(s.others.firstOrNull()?.copy(others = s.others.drop(1)) ?: throw e, f) }

    /** A relay's server name repeats the protocol. Leave it empty so history shows the exit name. */
    internal fun historyServer(route: Route?, server: Server?) =
        if (route?.relay != null) "" else server?.name ?: route?.originalName.orEmpty()

    /** On a relay link the local proxy can report success before the relay gets the target. */
    internal fun canPing(route: Route?) = route?.relay == null

    /** Tests [exit]; [anywhere] = with the nearest M-Lab server even outside the exit's country. */
    fun start(exit: String, anywhere: Boolean = false): Boolean {
        val node = if (exit.startsWith(NODE)) nodes().firstOrNull { NODE + it.ip == exit } ?: return false else null
        val tag = if (node != null) Compiler.TS_TAG else UnbraidVpn.tags[exit] ?: return false
        cancel()
        val ndt = ndt7Run() // this run's own cancel: the one above stays cancelled, and this one starts alive
        if (Unbraid.store.testsToday >= PER_DAY) { _run.value = Run(exit, Phase.Failed, error = DAY_LIMIT); return false }
        val setup = UnbraidVpn.runningForStats ?: Unbraid.store.setup.value // what the engine runs, for the label and the record
        val route = setup.route(exit)
        val vpnServer = UnbraidVpn.state.value.servers[exit]
        val via = node?.let { "Tailscale" } ?: route?.source.orEmpty()
        val name = node?.name ?: historyServer(route, vpnServer)
        val ip = node?.ip ?: vpnServer?.ip.orEmpty()
        // Provider routes know their country; imported servers and Tailscale nodes are located by their address alone.
        val home = route?.takeIf { !it.imported && it.tsExit == null }?.loc?.countryCode?.uppercase()
        val country = home?.takeIf { !anywhere }
        val epoch = Stats.epoch
        // An engine restart (a reload, or a move to new fake IPs) puts Tailscale back on its configured exit node.
        val vpn = UnbraidVpn.state.value
        val engine = vpn.engine
        val routing = vpn.tsRouting
        if (tag == Compiler.TS_TAG && (routing == null || node == null && (exit !in routing.routes || route?.tsExit != routing.exit))) {
            _run.value = Run(exit, Phase.Failed, error = "The Tailscale connection changed. Try again.")
            return false
        }
        var bound: (() -> Boolean)? = null
        val recordAs = Stats.note(exit, setup)
        val mine = synchronized(lock) { testStarts++; this.ndt = ndt; _run.value = Run(exit); ++attempt }
        val stop = { attempt != mine }
        // A tested node after an engine restart: what goes through Tailscale since leaves by the configured node.
        val moved = { tag == Compiler.TS_TAG && (bound?.invoke() == false ||
            UnbraidVpn.state.value.let { it.engine != engine || it.tsRouting !== routing }) }
        val halt = { stop() || moved() }
        val set = { f: (Run) -> Run -> synchronized(lock) { if (!stop()) _run.value?.let { _run.value = f(it) } } }
        var flowed = false // data has come from the test server: only then does the test use up one of the day's
        val test = Runnable {
            try {
                if (moved()) throw Moved() // before any of its own traffic, which would go through another engine
                val located = Ndt7.locate(ndt, tag, home, strict = !anywhere)
                if (stop()) return@Runnable
                if (moved()) throw Moved()
                if (located == null) {
                    // With no country to name there is nothing for "missing" to say: say that no server answered.
                    val named = missingCountry(anywhere, route?.loc?.country, country)
                    set { it.copy(phase = Phase.Failed, missing = named, error = "No test server answered. Try again later.".takeIf { named == null }) }
                    return@Runnable
                }
                set { it.copy(server = located) }
                val ping = if (canPing(route)) Ndt7.ping(ndt, tag, located) else null
                if (stop()) return@Runnable
                if (moved()) throw Moved()
                set { it.copy(ping = ping, phase = Phase.Download) }
                val t0 = SystemClock.elapsedRealtime()
                val elapsed = { SystemClock.elapsedRealtime() - t0 }
                val (server, down) = anyOf(located) { s -> Ndt7.download(ndt, tag, s.download, halt, firstData = { if (!flowed) { if (moved()) throw Moved(); flowed = true; if (!reserve(1, mine) && !stop()) throw DayLimit() } }) { bps -> set { it.copy(now = bps, elapsedMs = elapsed()) } } }
                if (stop()) return@Runnable
                if (moved()) throw Moved()
                set { it.copy(phase = Phase.Upload, down = down, now = 0, server = server, ping = it.ping.takeIf { server == located }) }
                val up = Ndt7.upload(ndt, tag, server.upload, halt) { bps -> set { it.copy(now = bps, elapsedMs = elapsed()) } }
                if (stop()) return@Runnable
                // Moved to another provider or server meanwhile: the numbers belong to neither.
                if (Stats.idOf(exit, UnbraidVpn.runningForStats ?: setup) != recordAs) { set { it.copy(phase = Phase.Failed, error = "The route changed during the test. Try again.") }; return@Runnable }
                if (moved()) throw Moved()
                set { it.copy(phase = Phase.Done, up = up, now = 0, elapsedMs = MAX_SECONDS * 1000L) }
                val done = _run.value ?: return@Runnable
                Stats.saveTests(listOf(Stats.Test(System.currentTimeMillis(), recordAs, via, name, ip, down, up, done.ping?.median ?: 0, 0, 0)), epoch)
            } catch (e: Ndt7.Limited) {
                set { it.copy(phase = Phase.Failed, error = "M-Lab is limiting tests from this route's address right now (VPN servers share theirs). Try again later.") }
            } catch (e: DayLimit) {
                set { it.copy(phase = Phase.Failed, error = DAY_LIMIT) }
            } catch (e: Moved) {
                set { it.copy(phase = Phase.Failed, error = "The connection changed during the test. Try again.") }
            } catch (e: Ndt7.Stalled) {
                set { it.copy(phase = Phase.Failed, error = stallText(setup, exit)) }
            } catch (e: Exception) {
                set { it.copy(phase = Phase.Failed, error = failText(flowed)) }
            } finally {
                if (node != null) queueRestore(mine)
                freeSoon()
            }
        }
        val changed = { set { it.copy(phase = Phase.Failed, error = "The connection changed during the test. Try again.") } }
        if (tag != Compiler.TS_TAG) Thread(test, "speedtest").start()
        else if (node == null) tsq.execute {
            if (stop()) return@execute
            if (moved()) { changed(); return@execute }
            if (Unbraid.store.tsTestFrom != null && !switchBack { !stop() && !moved() }) {
                val error = recoveryError()
                set { it.copy(phase = Phase.Failed, error = error) }
                return@execute
            }
            if (stop()) return@execute
            bound = bindTailscale(ndt, engine, routing)
            if (bound == null) changed() else Thread(test, "speedtest").start()
        } else tsq.execute {
            if (stop()) return@execute
            fun fail(reason: String) = set { it.copy(phase = Phase.Failed, error = reason) }
            val store = Unbraid.store
            if (store.tsTestNote() != TsTestNote.Missing && !switchBack { !stop() && !moved() }) {
                fail(recoveryError())
                return@execute
            }
            val note = UnbraidVpn.underLock {
                if (stop() || moved()) return@underLock null
                val vpnNow = UnbraidVpn.state.value
                if (vpnNow.tsState != "Running" || vpnNow.tsExitNodes.none { it.online && it.id == node.id && it.ip == node.ip })
                    return@underLock null
                val exitBefore = routing?.exit
                if (exitBefore == null) TsTestNote.Recorded("")
                else restoreTo(exitBefore, null, vpnNow.tsExitNodes)?.let { TsTestNote.Recorded("$exitBefore\n$it") }
            }
            if (note == null) {
                if (!stop()) fail("Tailscale couldn't confirm the exit to go back to. Try again.")
                return@execute
            }
            if (!store.saveTsTestFrom(note)) {
                // A failed read-back can follow a completed write. Remove only our exact note.
                store.clearTsTestFrom(note)
                fail("Couldn’t save the Tailscale recovery note. The exit node was left as it was.")
                return@execute
            }
            val ok = UnbraidVpn.underLock {
                if (stop() || moved() || UnbraidVpn.state.value.tsState != "Running") return@underLock null
                switchOwner = mine
                restoredExit = null
                heldExitEngine = null
                recoveryReset.clear()
                switchExit(node.id).also { switched -> if (switched) bound = bindTailscale(ndt, engine, routing) }
            }
            if (ok == null) {
                store.clearTsTestFrom(note) // this attempt did not send a switch
                if (!stop()) changed()
                return@execute
            }
            if (!ok || bound == null) {
                fail("Tailscale couldn't switch to ${node.name}.")
                queueRestore(mine)
                return@execute
            }
            set { it.copy(engine = engine) }
            // Let the test node settle without delaying cancellation or recovery on tsq.
            Thread({
                Thread.sleep(1500)
                if (stop() || moved()) {
                    if (!stop()) changed()
                    queueRestore(mine)
                } else test.run()
            }, "speedtest").start()
        }
        return true
    }

    // ---- every exit at once ----------------------------------------------------------------------------------------

    /** Most routes in one combined run: a few people's worth of tests, well inside what M-Lab's terms expect. The sheet
     *  caps the ticks at this and says so, so the count GO promises is the count that runs. */
    const val MAX_TOGETHER = 10
    /** A combined figure needs the exits to have run together at least this long. */
    const val MIN_OVERLAP_MS = 3000L
    /** The exit id of a combined run's own row in [Stats]. */
    const val ALL = "all"

    /**
     * One exit's part in a combined run. [missing]: M-Lab has no server in its country ([server] is then the nearest
     * one, if any); [limited]: M-Lab turned its address away; [error]: it can't take part, or stopped.
     */
    data class Leg(
        val exit: String, val server: Ndt7.Server? = null, val missing: Boolean = false, val limited: Boolean = false,
        val ping: Ndt7.Ping? = null, val now: Long = 0, val down: Long? = null, val up: Long? = null, val error: String? = null,
        /** Data has arrived through it. */ val ran: Boolean = false,
    ) { val usable get() = server != null && !limited && error == null }

    /**
     * Several exits measured at the same time. [down] and [up] count only the stretch every remaining exit was running
     * in that direction. [downloadBytes] counts each exit's bytes in the shared download [windowMs].
     * [now] is the exits' live rates added up. [metered]: the sheet said so.
     */
    data class All(
        val id: Long, val legs: List<Leg>, val metered: Boolean, val phase: Phase = Phase.Preparing, val now: Long = 0,
        val down: Long? = null, val up: Long? = null, val elapsedMs: Long = 0, val windowMs: Long = 0, val error: String? = null,
        val downloadBytes: Map<String, Long> = emptyMap(),
    ) {
        internal fun finished(exits: List<String>, download: Combined, upload: Combined) = copy(
            phase = Phase.Done, down = download.bps, up = upload.bps, now = 0, elapsedMs = MAX_SECONDS * 1000L,
            windowMs = download.ms, downloadBytes = exits.zip(download.bytes).toMap(),
        )
    }

    private val _all = MutableStateFlow<All?>(null)
    val all = _all.asStateFlow()
    /** What [go] starts, bound to the run it belongs to: a cancelled run's never starts a newer one's measuring. */
    private var proceed: Pair<Int, (Set<String>) -> Unit>? = null

    /** Starts the measuring once the person decided: which exits without a server at home go via the nearest one. */
    fun go(nearest: Set<String>) = synchronized(lock) { proceed?.takeIf { it.first == attempt }.also { proceed = null } }?.second?.invoke(nearest)

    /** Before the transfer we can still ask. Once it starts, close this run's sockets and keep the reason on screen. */
    internal fun onMetered() = synchronized(lock) {
        val a = _all.value ?: return@synchronized
        if (a.metered || (a.phase != Phase.Download && a.phase != Phase.Upload)) return@synchronized
        ndt?.abort()
        _all.value = a.copy(phase = Phase.Failed, now = 0, error = "Test stopped because the connection became metered. Start again to use it.")
    }

    /** Runs [f] for every exit at once and waits for all of them. */
    private fun parallel(exits: List<String>, f: (String) -> Unit) =
        exits.map { e -> Thread({ runCatching { f(e) } }, "speedtest").apply { start() } }.forEach { it.join() }

    /**
     * A test leaves the engine holding the memory its transfers used (hundreds of MB): handed back to Android once the
     * engine has closed the test's connections (a few seconds; 3 s was measured too early), again later in case one
     * lingered, instead of over minutes. Nothing is stopped.
     */
    private fun freeSoon() {
        Thread({
            for (wait in longArrayOf(10_000, 20_000)) { Thread.sleep(wait); runCatching { Libbox.releaseMemory() } }
            if (app.unbraid.BuildConfig.DEBUG) android.util.Log.d("Unbraid", "speedtest: memory handed back")
        }, "speedtest-free").apply { isDaemon = true }.start()
    }

    /** Routes connected only for a combined run go down again (the engine reloads without them). */
    private fun release() { if (Unbraid.store.setup.value.testing.isNotEmpty()) Unbraid.store.update { it.copy(testing = emptySet()) } }

    /**
     * Tests [exits] (route ids) at the same time. Routes without apps are connected for the run, as far as their
     * provider's connection limit allows; a Tailscale route can join only if Tailscale's one exit node is free or its.
     * Every exit first finds its M-Lab server; then, after [go], all download together and then all upload together.
     */
    fun startAll(exits: List<String>, metered: Boolean): Boolean {
        val setup = Unbraid.store.setup.value.onSpares(UnbraidVpn.state.value.servers)
        val legs = togetherRun(exits.filter { setup.route(it) != null })
        if (legs.size < 2 || UnbraidVpn.probe == null) return false
        cancel()
        val ndt = ndt7Run() // this run's own cancel: the one above stays cancelled, and this one starts alive
        val id = System.currentTimeMillis()
        val epoch = Stats.epoch
        val recordAs = legs.associateWith { Stats.note(it, setup) }
        val mine = synchronized(lock) { testStarts++; this.ndt = ndt; _all.value = All(id, legs.map { Leg(it) }, metered); ++attempt }
        val stop = { attempt != mine || ndt.cancelled() }
        val set = { f: (All) -> All -> synchronized(lock) { if (!stop()) _all.value?.let { _all.value = f(it) } } }
        val leg = { exit: String, f: (Leg) -> Leg -> set { a -> a.legs.map { if (it.exit == exit) f(it) else it }.let { l -> a.copy(legs = l, now = l.sumOf { it.now }) } } }
        val tsLegs = legs.filter { setup.route(it)?.tsExit != null }.toSet()
        var tsBound: (() -> Boolean)? = null
        val tag = { exit: String ->
            val tags = UnbraidVpn.tags
            val t = tags[exit] ?: error("The route isn't connected")
            if ((t == Compiler.TS_TAG) != (exit in tsLegs) || exit in tsLegs && tsBound?.invoke() != true) throw Moved()
            combinedUser(t, exit, tags)
        }
        val failed = { why: String -> set { it.copy(phase = Phase.Failed, now = 0, error = why) } }
        val armed = { f: (Set<String>) -> Unit -> synchronized(lock) { if (!stop()) proceed = mine to f } }
        /** Starts the measuring on its own thread, never on the caller's (a tap on the sheet). Set below. */
        var start: (Set<String>) -> Unit = {}

        fun askIfMetered(): Boolean {
            if (!UnbraidVpn.metered || _all.value?.metered != false) return false
            armed(start)
            set { it.copy(metered = true, phase = Phase.Deciding) }
            return true
        }

        /** One phase through every exit: their own results, and each one's (time, bytes) samples. */
        fun phase(p: Phase, exits: List<String>, t0: Long, flowed: Set<String>, f: (String, (Long, Long) -> Unit, (Long) -> Unit) -> Long): Map<String, List<Pair<Long, Long>>> {
            val samples = exits.associateWith { java.util.Collections.synchronizedList(mutableListOf<Pair<Long, Long>>()) }
            parallel(exits) { e ->
                try {
                    val r = f(e, { t, b -> samples.getValue(e) += t to b }, { bps -> leg(e) { it.copy(now = bps) }; set { it.copy(elapsedMs = SystemClock.elapsedRealtime() - t0) } })
                    leg(e) { if (p == Phase.Download) it.copy(down = r, now = 0) else it.copy(up = r, now = 0) }
                } catch (x: Exception) {
                    android.util.Log.w("Unbraid", "speed test: ${p.name.lowercase()} through one exit stopped: ${x.javaClass.simpleName}")
                    leg(e) { it.copy(now = 0, error = when (x) {
                        is DayLimit -> DAY_LIMIT
                        is Ndt7.Stalled -> stallText(setup, e) + " Not in the totals."
                        else -> legFailText(p.name.lowercase(), e in flowed)
                    }) }
                }
            }
            return samples.mapValues { it.value.toList() }
        }

        fun measure(nearest: Set<String>) {
            if (askIfMetered()) return
            if (tsBound?.invoke() != true)
                tsLegs.forEach { e -> leg(e) { it.copy(error = "The Tailscale connection changed during the test.") } }
            val going = _all.value?.legs.orEmpty().filter { it.usable && (!it.missing || it.exit in nearest) }
            if (going.size < 2) return failed("At least two routes need a test server to run together.")
            if (!fits(Unbraid.store.testsToday, going.size)) return failed("M-Lab allows $PER_DAY tests a day; this run needs ${going.size} of them. Try fewer routes, or tomorrow.")
            set {
                if (it.phase == Phase.Deciding) testStarts++
                it.copy(legs = going, phase = Phase.Preparing)
            }
            parallel(going.filter { canPing(setup.route(it.exit)) }.map { it.exit }) { e ->
                val p = Ndt7.ping(ndt, tag(e), going.first { it.exit == e }.server!!)
                leg(e) { it.copy(ping = p) }
            }
            // A change during the pings still gets the sheet. From here on, onMetered stops the transfer.
            synchronized(lock) {
                if (stop() || askIfMetered()) return
                set { it.copy(phase = Phase.Download) }
            }
            // The server keeps this with each result, so M-Lab's data shows the line was shared. Nothing that ties
            // the exits' addresses to each other (no run id): they are published, and some are the person's own.
            val extra = "concurrent=${going.size}"
            val used = java.util.concurrent.ConcurrentHashMap<String, Ndt7.Server>()
            // Each exit counts as one test of the day once its data starts to flow; one that never gets there costs nothing.
            val flowed = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
            val t0 = SystemClock.elapsedRealtime()
            val ok = { _all.value?.legs.orEmpty().filter { it.error == null }.map { it.exit } }
            val down = phase(Phase.Download, going.map { it.exit }, t0, flowed) { e, sample, rate ->
                val (s, r) = anyOf(going.first { it.exit == e }.server!!) { s -> Ndt7.download(ndt, tag(e), s.download, stop, extra, sample, { if (flowed.add(e) && !reserve(1, mine) && !stop()) throw DayLimit(); leg(e) { it.copy(ran = true) } }, rate) }
                // Another of Locate's servers took the test: its ping wasn't measured, and the card names it.
                if (s != going.first { it.exit == e }.server) leg(e) { it.copy(server = s, ping = null) }
                used[e] = s; r
            }
            if (stop()) return
            combined(ok().takeIf { it.size >= 2 }.orEmpty().map { down.getValue(it) })?.let { d -> set { it.copy(down = d.bps, windowMs = d.ms) } } ?: return failed(apart(ok().size))
            set { it.copy(phase = Phase.Upload) }
            val up = phase(Phase.Upload, ok(), t0, flowed) { e, sample, rate -> Ndt7.upload(ndt, tag(e), used.getValue(e).upload, stop, extra, sample, rate) }
            if (stop()) return
            // An exit moved to another provider or server meanwhile: its numbers belong to neither.
            val running = UnbraidVpn.runningForStats ?: setup
            set { a -> a.copy(legs = a.legs.map {
                if (it.error == null && (Stats.idOf(it.exit, running) != recordAs[it.exit] || it.exit in tsLegs && tsBound?.invoke() != true))
                    it.copy(error = "The route changed during the test. Not counted.") else it
            }) }
            // Both totals over the exits that made it through both phases, so the run adds up to the rows it lists.
            val last = ok()
            val d = combined(last.map { down.getValue(it) }); val u = combined(last.map { up.getValue(it) })
            if (last.size < 2 || d == null || u == null) return failed(apart(last.size))
            set { it.finished(last, d, u) }
            val done = _all.value?.takeIf { it.phase == Phase.Done } ?: return
            val servers = UnbraidVpn.state.value.servers
            Stats.saveTests(listOf(Stats.Test(id, ALL, "", "", "", d.bps, u.bps, 0, 0, 0, id, last.size)) + done.legs.filter { it.error == null }.mapIndexed { i, l ->
                val r = setup.route(l.exit)
                Stats.Test(id + 1 + i, recordAs.getValue(l.exit), r?.source.orEmpty(), historyServer(r, servers[l.exit]), servers[l.exit]?.ip.orEmpty(),
                    l.down ?: 0, l.up ?: 0, l.ping?.median ?: 0, 0, 0, id, last.size)
            }, epoch)
        }

        Thread({
            try {
                // Routes without apps come up for the run, one at a time while each provider's limit allows.
                val acc = Unbraid.store.accounts.value
                val limit = { p: String -> acc[p]?.let { a -> app.unbraid.data.Providers.get(p)?.limit(a) } }
                var up = emptySet<String>()
                legs.filter { e -> setup.activeRoutes.none { it.id == e } }.forEach { e ->
                    val r = setup.route(e)!!
                    val over = app.unbraid.data.Limits.over(setup.copy(testing = up), setup.copy(testing = up + e), { app.unbraid.data.Limits.others(it, acc[it]) }, limit)
                    val ts = UnbraidVpn.state.value.tsRouting?.exit ?: setup.routes.firstOrNull { it.id in up && it.tsExit != null }?.tsExit
                    // As for Tailscale: the node the engine runs NetBird routes on (as installed), else of one already up for this test.
                    val nb = UnbraidVpn.tags.firstNotNullOfOrNull { (id, t) -> UnbraidVpn.state.value.servers[id]?.host?.takeIf { t == Compiler.NB_TAG } }
                        ?: setup.routes.firstOrNull { it.id in up && it.nbExit != null }?.nbExit
                    when {
                        r.meshExit && setup.viaProblem(r) != null -> leg(e) { it.copy(error = "The route can't be used for the test.") }
                        r.tsExit != null && ts != null && ts != r.tsExit -> leg(e) { it.copy(error = "Tailscale has one exit node at a time, and another route uses it.") }
                        r.nbExit != null && nb != null && nb != r.nbExit -> leg(e) { it.copy(error = "NetBird uses one exit node at a time, and another route uses it.") }
                        over != null -> leg(e) { it.copy(error = "${app.unbraid.data.Providers.get(over.provider)?.name ?: over.provider} allows ${app.unbraid.data.Limits.units(over.limit, over.unit)}, all in use.") }
                        else -> up = up + e
                    }
                }
                if (up.isNotEmpty()) {
                    // With the attempt check, so a cancel either comes first (nothing goes up) or takes them down again.
                    if (!synchronized(lock) { !stop() && Unbraid.store.update { it.copy(testing = up) }.let { true } }) return@Thread
                    val until = SystemClock.elapsedRealtime() + 30_000
                    // NetBird's endpoint runs before NetBird is connected through it.
                    fun ready(id: String) = combinedRouteReady(id, setup.route(id)?.tsExit, UnbraidVpn.tags[id], UnbraidVpn.state.value.tsRouting) &&
                        setup.route(id)?.nbExit.let { exit -> exit == null || UnbraidVpn.state.value.nb?.let { nb -> nb.running && nb.exitNodes.any { it.id == exit && it.selected } } == true }
                    while (!stop() && up.any { !ready(it) } && SystemClock.elapsedRealtime() < until) Thread.sleep(250)
                    up.filter { !ready(it) }.forEach { e -> leg(e) { it.copy(error = "It didn't connect for the test.") } }
                }
                val vpn = UnbraidVpn.state.value
                val routing = vpn.tsRouting
                val usableTs = tsLegs.filter { it in routing?.routes.orEmpty() && setup.route(it)?.tsExit == routing?.exit }
                (tsLegs - usableTs.toSet()).forEach { e -> leg(e) { it.copy(error = "It didn't connect to its Tailscale exit.") } }
                if (usableTs.isNotEmpty()) {
                    val ready = Unbraid.store.tsTestFrom == null || runCatching {
                        tsq.submit<Boolean> { !stop() && switchBack { !stop() && UnbraidVpn.state.value.engine == vpn.engine } }.get()
                    }.getOrDefault(false)
                    if (ready && !stop()) tsBound = bindTailscale(ndt, vpn.engine, routing)
                    if (tsBound == null) usableTs.forEach { e -> leg(e) { it.copy(error = "Tailscale couldn't go back to its exit node.") } }
                }
                if (stop()) return@Thread
                parallel(_all.value?.legs.orEmpty().filter { it.error == null }.map { it.exit }) { e ->
                    val country = setup.route(e)?.takeIf { !it.imported && it.tsExit == null }?.loc?.countryCode?.uppercase()
                    try {
                        if (stop()) return@parallel // cancelled: nothing more is asked of M-Lab
                        val s = Ndt7.locate(ndt, tag(e), country)
                        // Outside the lock: a slow answer mustn't hold up a cancel on the main thread.
                        // Optional: a failed nearby lookup keeps the confirmed "none in its country"; M-Lab's limit still says so.
                        val near = if (s == null && !stop()) runCatching { Ndt7.locate(ndt, tag(e), country, strict = false) }.getOrElse { if (it is Ndt7.Limited) throw it else null } else null
                        leg(e) { if (s != null) it.copy(server = s) else it.copy(missing = true, server = near) }
                    } catch (x: Ndt7.Limited) { leg(e) { it.copy(limited = true) } }
                    catch (x: Exception) { leg(e) { it.copy(error = "M-Lab couldn't be reached through it.") } }
                }
                val a = _all.value
                if (stop() || a == null) return@Thread
                start = { nearest -> Thread({ try { measure(nearest) } catch (x: Exception) { failed("The test couldn't finish. Check the connection and try again.") } finally { if (_all.value?.phase != Phase.Deciding) done(mine); freeSoon() } }, "speedtest").start() }
                if (metered || UnbraidVpn.metered || a.legs.any { it.missing || !it.usable }) { set { it.copy(metered = metered || UnbraidVpn.metered, phase = Phase.Deciding) }; armed(start) }
                else start(emptySet())
            } catch (x: Exception) { failed("The test couldn't start. Check the connection and try again."); done(mine) }
        }, "speedtest").start()
        return true
    }

    /** A combined run [mine] ended: routes up only for it go down, unless a newer run took over. */
    private fun done(mine: Int) = synchronized(lock) { if (attempt == mine) release() }

    internal fun apart(n: Int) = when (n) {
        0 -> "No routes left to count. Try again."
        1 -> "Only one route kept going, so there's nothing to add up. Try again."
        else -> "The routes didn't run together long enough to add them up. Try again."
    }

    internal class Combined(val bytes: List<Long>, val ms: Long) {
        val bps = bytes.sum() * 8000 / ms
    }

    /**
     * Bytes per exit counted only while all of them ran, and that stretch in ms: from the latest first
     * sample to the earliest last one, each exit's bytes read off its (time, bytes) samples at both ends, linearly
     * between samples. Null when they overlapped less than [MIN_OVERLAP_MS].
     */
    internal fun combined(legs: List<List<Pair<Long, Long>>>): Combined? {
        if (legs.isEmpty() || legs.any { it.isEmpty() }) return null
        val from = legs.maxOf { it.first().first }; val to = legs.minOf { it.last().first }
        if (to - from < MIN_OVERLAP_MS) return null
        return Combined(legs.map { bytesAt(it, to) - bytesAt(it, from) }, to - from)
    }

    internal fun bytesAt(s: List<Pair<Long, Long>>, t: Long): Long {
        val i = s.indexOfFirst { it.first >= t }
        if (i < 0) return s.last().second
        if (i == 0) return s[0].second
        val (a, b) = s[i - 1] to s[i]
        return a.second + (b.second - a.second) * (t - a.first) / (b.first - a.first).coerceAtLeast(1)
    }

    /**
     * The exit a running test measures through tunnel [tag], so its traffic is counted there; null = none. [engine]: the
     * engine the event came from (the running one unless it was queued before a restart). On a shared tunnel the
     * probe [user] names the route too, even if the event is read after the test.
     */
    fun exitOn(tag: String?, engine: Int, user: String = ""): String? =
        if (user.startsWith("$tag/")) user.substringAfter('/')
        else if (!testing) null
        else nodeExitOn(tag, engine) // a node only on the engine it switched
            ?: _run.value?.exit?.takeIf { e -> !e.startsWith(NODE) && tag == UnbraidVpn.tags[e] }
            ?: _all.value?.legs?.singleOrNull { UnbraidVpn.tags[it.exit] == tag }?.exit

    /**
     * The tested node's exit id while a Tailscale node test runs and [tag] is Tailscale's tunnel: whatever goes through
     * it then leaves by the tested node, the apps on the Tailscale route included, so it is counted there. Only on the
     * engine the test switched ([engine]): a restart puts Tailscale back on its configured node.
     */
    internal fun nodeExit(run: Run?, tag: String?, engine: Int): String? =
        run?.takeIf { it.phase.busy && it.exit.startsWith(NODE) && tag == Compiler.TS_TAG && it.engine > 0 && it.engine == engine }?.exit

    /** [nodeExit] for the running test, on [engine] (the running one unless the event came from another). */
    fun nodeExitOn(tag: String?, engine: Int = UnbraidVpn.state.value.engine): String? = nodeExit(_run.value, tag, engine)

    private val Phase?.busy get() = this == Phase.Preparing || this == Phase.Download || this == Phase.Upload

    /** A test is under way (Tailscale may be on its test node on purpose). */
    val testing get() = _run.value?.phase.busy || _all.value?.phase.busy
    internal fun healthCurrent(before: Int) = synchronized(lock) { healthCurrent(before, testStarts, testing) }
    internal fun healthCurrent(before: Int, now: Int, busy: Boolean) = before == now && !busy

    /** A status update may retry pending recovery. A running node test still owns its switch. */
    fun restoreNode() = queueRestore(null)

    private fun queueRestore(owner: Int?) = tsq.execute {
        if (owner != null && switchOwner != owner) return@execute
        if (owner == null && synchronized(lock) { switchOwner == attempt && testing && _run.value?.exit?.startsWith(NODE) == true })
            return@execute
        switchBack()
    }

    /** On tsq, keep a confirmed restore distinct from a storage error clearing its note. */
    private fun recoveryError(): String {
        val vpn = UnbraidVpn.state.value
        return if (restoredExit == RestoredExit(vpn.engine, vpn.tsRouting?.exit, Unbraid.store.tsTestNote()))
            "Tailscale returned to its exit node, but unbraid couldn't remove the recovery note. Try again."
        else "Tailscale couldn't finish recovering its exit node. Try again."
    }

    /** Reads the note and chooses the current engine's configured exit under the same lifecycle lock as the RPC. */
    private fun switchBack(alive: () -> Boolean = { true }): Boolean = UnbraidVpn.underLock {
        if (!alive()) return@underLock false
        val store = Unbraid.store
        val note = store.tsTestNote()
        if (note == TsTestNote.Missing) {
            switchOwner = null
            restoredExit = null
            heldExitEngine = null
            recoveryReset.clear()
            return@underLock true
        }
        val vpn = UnbraidVpn.state.value
        val routing = vpn.tsRouting ?: return@underLock false
        if (vpn.tsState != "Running" || recoveryReset.waitingFor(note, vpn.engine)) return@underLock false

        val recovery = RestoredExit(vpn.engine, routing.exit, note)
        // The disk hint may come from an older tailnet. Only a node identified by this engine is safe to use.
        val want = restoreTo(routing.exit, null, vpn.tsExitNodes)
        if (restoredExit != recovery) {
            if (want == null || !switchExit(want)) {
                if (heldExitEngine != vpn.engine) {
                    if (want != "" && switchExit("")) heldExitEngine = vpn.engine
                    else recoveryReset.request(note, vpn.engine)?.let { action ->
                        UnbraidVpn.recoverTailscaleAfterTest(vpn.engine, tsSwitchRevision, restart = action == RecoveryReset.Action.Restart)
                    }
                }
                return@underLock false
            }
            restoredExit = recovery
            switchOwner = null
        }
        // A failed deletion must not repeat a successful RPC on this same engine.
        store.clearTsTestFrom(note)
    } ?: false

    /**
     * The stable ID to switch back to, for the route's setting now ([routed], an address, ID or name): "" for no exit
     * node; null when not known yet (then no exit meanwhile). A full MagicDNS name picks the node that has it, and a
     * node with one is never picked by the name it shares with another tailnet's node. A short name counts only if one
     * node has it; the [hint] noted at the test's start ("setting\nID") helps only while the setting is unchanged.
     */
    internal fun restoreTo(routed: String?, hint: String?, nodes: List<app.unbraid.vpn.TsNode>): String? {
        if (routed == null) return ""
        val r = routed.trimEnd('.')
        nodes.firstOrNull { it.ip == r || it.id == r }?.let { return it.id.takeIf { id -> id.isNotBlank() } }
        val full = if ('.' in r) nodes.filter { it.dns.equals(r, true) } else emptyList()
        val named = full.ifEmpty {
            nodes.filter { it.name.equals(r, true) || (it.name.equals(r.substringBefore('.'), true) && (it.dns.isEmpty() || '.' !in r)) }
        }
        if (named.size > 1) return null // two nodes by that name: neither is surely the one
        named.singleOrNull()?.let { return it.id.takeIf { id -> id.isNotBlank() } }
        return hint?.takeIf { '\n' in it && it.substringBefore('\n') == routed }
            ?.substringAfter('\n')?.takeIf { it.isNotBlank() && '\n' !in it }
    }

    /** Stops a running test or combined run (or one waiting for a decision); its sockets close as soon as they notice. */
    fun cancel() = synchronized(lock) {
        val wasNode = _run.value?.exit?.startsWith(NODE) == true
        val ending = attempt
        attempt++
        proceed = null
        if (testing || _all.value?.phase == Phase.Deciding) {
            ndt?.abort()
            if (_run.value?.phase.busy) _run.value = null
            _all.value = null
            if (wasNode) queueRestore(ending)
        }
        release()
    }

    /** Leaving the result screen forgets the last run (it's in History if stats are on). */
    fun clear() = synchronized(lock) { if (!testing) { _run.value = null; if (_all.value?.phase != Phase.Deciding) _all.value = null } }
}

/**
 * The routes a combined run measures: the ones given, each once, at most [SpeedTest.MAX_TOGETHER]. The sheet caps the
 * ticks at the same number and says so, so the count GO promises is the count that runs.
 */
internal fun togetherRun(exits: List<String>) = exits.distinct().take(SpeedTest.MAX_TOGETHER)
