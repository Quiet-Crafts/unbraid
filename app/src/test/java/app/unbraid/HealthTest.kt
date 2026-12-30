package app.unbraid

import app.unbraid.data.DIRECT
import app.unbraid.data.Link
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Health
import app.unbraid.vpn.Probe
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.ExitReport
import app.unbraid.ui.recoveredExit
import app.unbraid.data.AUTO_PROTOCOL
import app.unbraid.data.AutoProtocol
import app.unbraid.data.Location
import app.unbraid.data.Setup
import app.unbraid.data.Route
import app.unbraid.data.WgPeer
import app.unbraid.data.WgLink
import app.unbraid.data.Server
import app.unbraid.data.SsHop
import app.unbraid.data.OvpnProfile
import app.unbraid.data.SsProfile
import app.unbraid.vpn.LinkPicker
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HealthTest {
    @Test fun aSpeedTestStartedDuringAProbeInvalidatesItsMove() {
        val src = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        val probe = src.indexOf("val answered = coroutineScope")
        val stamp = src.indexOf("val testStart = SpeedTest.testStarts")
        assertTrue(stamp in 0 until probe)
        assertTrue(src.substring(probe).substringBefore("last = now").contains("SpeedTest.healthCurrent(testStart)"))
        assertTrue(src.substringAfter("fun retryCurrent()").substringBefore("class Ask").contains("SpeedTest::healthCurrent"))
        val before = 3
        assertTrue(app.unbraid.stats.SpeedTest.healthCurrent(before, now = before, busy = false))
        assertFalse(app.unbraid.stats.SpeedTest.healthCurrent(before, now = before + 1, busy = false))
    }

    @Test fun onlyARecoveredRouteStillMissingItsAddressGetsAnotherExitCheck() {
        val route = Route("one", Location(provider = "nord"))
        val routes = mapOf(route.id to route)
        val failed = Health.Passed(2, 11L, emptyMap(), routes)
        val passed = Health.Passed(2, 11L, routes)
        val report = ExitReport(null, 100L, 2, null, 11L)
        assertTrue(recoveredExit(failed, passed, mapOf(route.id to report)))
        assertFalse(recoveredExit(passed, passed, emptyMap()))
        assertFalse(recoveredExit(failed, passed.copy(net = 12L), emptyMap()))
        assertFalse(recoveredExit(failed, passed.copy(engine = 3), emptyMap()))
        assertFalse(recoveredExit(failed, passed, mapOf(route.id to report.copy(ip = "192.0.2.1"))))
    }

    private fun blame(down: Set<String>, checked: Set<String>, direct: Boolean): Set<String>? {
        var asked = false
        return runBlocking { Health.blame(down, checked) { asked = true; direct } }.also {
            // The phone's own network is only checked when every tunnel failed.
            assertEquals(down.isNotEmpty() && down == checked, asked)
        }
    }

    @Test fun everyTunnelDownWithTheNetworkDownBlamesNoServer() {
        assertNull(blame(setOf("a"), setOf("a"), direct = false))
        assertNull(blame(setOf("a", "b"), setOf("a", "b"), direct = false))
    }

    @Test fun everyTunnelDownWhileTheNetworkWorksBlamesThem() = assertEquals(setOf("a"), blame(setOf("a"), setOf("a"), direct = true))

    @Test fun aNetworkWithoutGoogleCanStillBeOnline() {
        val all = setOf("a", "b")
        val asked = mutableListOf<String>()
        fun round(answer: (String) -> Boolean) = blame(all, all, Health.direct { url -> asked += url; answer(url) })
        assertEquals(all, round { true })
        assertEquals(listOf("https://www.google.com/generate_204"), asked)
        asked.clear()
        assertEquals(all, round { if ("google" in it) throw java.net.UnknownHostException() else true })
        assertEquals(listOf("https://www.google.com/generate_204", "https://www.cloudflare.com/robots.txt"), asked)
        assertEquals(all, round { "cloudflare" in it })
        assertNull(round { false })
        assertNull(round { throw java.net.SocketTimeoutException() })
    }

    @Test fun somePartialOrNoFailuresNeedNoNetworkCheck() {
        assertEquals(setOf("a"), blame(setOf("a"), setOf("a", "b"), direct = false))
        assertEquals(emptySet<String>(), blame(emptySet(), setOf("a"), direct = false))
    }

    @Test fun providerProofOnlyJudgesItsTunnels() = runBlocking {
        val all = setOf("mullvad", "other")
        val scoped = setOf("mullvad")
        assertEquals(scoped to scoped, Health.blameWithProvider(all, all, scoped, { false }, { true }))
        assertEquals(all to null, Health.blameWithProvider(all, all, scoped, { false }, { false }))
        assertEquals(all to all, Health.blameWithProvider(all, all, scoped, { true }, { error("already proved") }))
        assertEquals(all to scoped, Health.blameWithProvider(scoped, all, scoped, { error("a tunnel answered") }, { error("already proved") }))
        assertEquals(all to null, Health.blameWithProvider(all, all, emptySet(), { false }, { error("no eligible tunnel") }))
    }

    @Test fun quickFailuresNeedOneFreshAnswerFromAnotherEligibleExit() = runBlocking {
        val own = Route("b", ovpn = OvpnProfile("own", "client"), checkInternet = true)
        val saved = Setup(routes = listOf(Route("a"), own, Route("c")), defaultRoute = "a", apps = mapOf("one" to "b", "two" to "c"))
        val groups = mapOf<String?, List<String>>("A" to listOf("a"), "B" to listOf("b"), "C" to listOf("c"))
        val failed = setOf("A")
        val previous = checkNotNull(Health.round(null, 1, 5L, groups.mapKeys { it.key!! }, failed, saved::route))
        val asked = mutableListOf<String>()
        suspend fun quick(ok: Boolean, setup: Setup = saved, eligible: List<String> = listOf("A", "B", "C")): Set<String>? {
            val (checked, down) = Health.blameWithProvider(failed, failed, emptySet(), { false }, { error("no provider proof") })
            return down ?: Health.blameWithWitness(checked, eligible, groups, previous, setup) { asked += it; ok }
        }
        var streak = Health.next(Health.Streak(), false, 0)
        for (now in listOf(10_000L, 20_000L, 60_000L)) {
            val down = quick(true)
            assertEquals(failed, down)
            streak = Health.next(streak, "A" !in down.orEmpty(), now)
        }
        assertTrue(Health.dead(streak, 60_000L))
        assertEquals(listOf("B", "B", "B"), asked)
        asked.clear()
        assertNull(quick(false))
        assertEquals(listOf("B"), asked)
        asked.clear()
        val disabled = saved.copy(routes = listOf(Route("a"), own.copy(checkInternet = false), Route("c")))
        assertNull(quick(true, disabled, listOf("A", "B")))
        assertTrue(asked.isEmpty())
    }

    @Test fun shadowsocksAttemptsSurviveAnEngineReloadButNotANetworkChange() {
        val first = SsHop("45.142.26.12", 51909, "aes-256-gcm", "mullvad")
        val next = first.copy(port = 51910)
        val peer = WgPeer(name = "pin", privateKey = "private", publicKey = "public", address = listOf("10.64.0.2/32"),
            endpoint = "45.142.26.2:51820", allowedIps = listOf("0.0.0.0/0"), dns = listOf("10.64.0.1"))
        val initial = WgLink(Server("pin", "pin", "45.142.26.2", "public", 0), peer, ss = first)
        val changed = initial.copy(ss = next, peer = peer.copy(ss = next))
        val attempts = Health.ShadowsocksAttempts()
        attempts.round(1, listOf(initial))
        attempts.attempt(initial, next)
        // A rejected install leaves the old endpoint running but still spends the trial.
        attempts.round(1, listOf(initial))
        assertEquals(setOf(first, next), attempts.tried(initial))
        attempts.round(1, listOf(changed))
        assertEquals(setOf(first, next), attempts.tried(changed))
        attempts.round(2, listOf(changed))
        assertTrue(attempts.tried(changed).isEmpty())
        attempts.attempt(changed, first)
        attempts.settled(changed)
        assertTrue(attempts.tried(changed).isEmpty())
        attempts.attempt(changed, first)
        attempts.round(2, emptyList())
        assertTrue(attempts.tried(changed).isEmpty())
    }

    /** On and off counts once three of the last six checks failed, and clears after three answers in a row. */
    @Test fun keepsDropping() {
        fun h(vararg ok: Boolean) = ok.fold(emptyList<Boolean>()) { acc, b -> Health.record(acc, b) }
        assertEquals(false, Health.dropping(h(true, false, true, false, true)))
        assertEquals(true, Health.dropping(h(true, false, true, false, true, false)))
        assertEquals(true, Health.dropping(h(false, true, false, true, false)))
        assertEquals(false, Health.dropping(h(false, true, false, true, false, true, true, true)))
        assertEquals(true, Health.dropping(h(false, false, false))) // dead too: moved by the other rule, flagged meanwhile
        assertEquals(6, h(true, true, true, true, true, true, true, false).size)
    }

    /** A failing tunnel: checked again after 10 and 20 s, then a minute after its first failure; dead only then. */
    @Test fun aFailingTunnelGetsAMinuteOnItsOwnServer() {
        var s = Health.Streak()
        assertNull(Health.due(s))
        s = Health.next(s, ok = false, now = 1_000)
        assertEquals(11_000L, Health.due(s))
        s = Health.next(s, ok = false, now = 11_000)
        assertEquals(21_000L, Health.due(s))
        s = Health.next(s, ok = false, now = 21_000)
        assertEquals(61_000L, Health.due(s))
        assertFalse(Health.dead(s, 61_000))
        s = Health.next(s, ok = false, now = 61_000)
        assertTrue(Health.dead(s, 61_000))
        // One answer ends the streak.
        assertEquals(Health.Streak(), Health.next(s, ok = true, now = 62_000))
    }

    /** A regular round before the minute is up counts, but doesn't end the minute early. */
    @Test fun aRegularRoundDoesntShortenTheMinute() {
        var s = Health.Streak()
        listOf(0L, 10_000L, 20_000L, 48_000L).forEach { s = Health.next(s, ok = false, now = it) }
        assertFalse(Health.dead(s, 48_000))
        assertEquals(60_000L, Health.due(s))
        s = Health.next(s, ok = false, now = 60_000)
        assertTrue(Health.dead(s, 60_000))
        // One just before the minute doesn't push the deadline back.
        var late = Health.Streak()
        listOf(0L, 10_000L, 20_000L, 58_000L).forEach { late = Health.next(late, ok = false, now = it) }
        assertEquals(60_000L, Health.due(late))
    }

    /** A route handled moments ago waits for its cooldown, and isn't checked on its own before then. */
    @Test fun aHeldRouteWaitsForItsCooldown() {
        var s = Health.Streak()
        listOf(0L, 10_000L, 20_000L, 60_000L).forEach { s = Health.next(s, ok = false, now = it) }
        val hold = 60_000L + Health.COOLDOWN
        assertFalse(Health.dead(s, 70_000, hold))
        assertEquals(hold, Health.due(s, hold))
        assertTrue(Health.dead(Health.next(s, ok = false, now = hold), hold, hold))
        assertEquals(hold, Health.due(Health.next(Health.Streak(), ok = false, now = 0), hold)) // quick re-checks wait too
    }
    /**
     * A route whose new servers never work: moved at once, then after waits of 2, 5, 15 and 30 minutes, then left alone
     * as not working on this network. Three answers in a row end the run, so a later failure is moved at once again.
     */
    @Test fun aRouteThatNeverWorksBacksOffThenStops() {
        val min = 60_000L
        var clock = 0L
        var m = Health.Moves()
        var s = Health.Streak()
        val movedAt = mutableListOf<Long>()
        // Checked every 10 s: dead after a minute of failures, once its hold has passed.
        while (clock < 6 * 60 * min) {
            s = Health.next(s, ok = false, now = clock)
            if (Health.dead(s, clock, m.hold)) {
                m = Health.moved(m, clock)
                if (!Health.doesntWork(m)) movedAt += clock
                s = Health.Streak() // the engine restart starts its checks again
            }
            clock += 10_000
        }
        // The first move after a minute of failures, then never sooner than each wait after the one before.
        assertTrue(m.count >= 6)
        assertTrue(Health.doesntWork(m))
        assertTrue(m.hold < 7 * 60 * min) // still handled now and then, to check for a removed device
        assertEquals(5, movedAt.size)
        listOf(2 * min, 5 * min, 15 * min, 30 * min).forEachIndexed { i, wait -> assertTrue(movedAt[i + 1] - movedAt[i] >= wait) }
        assertTrue(movedAt.last() < 60 * min)
        // Not before: four moves in, it still gets its fifth.
        assertFalse(Health.doesntWork(Health.Moves(5, 0)))
        assertEquals(Health.COOLDOWN, Health.BACKOFF.first())
    }

    @Test fun changingProviderOrSavedProtocolResetsOnlyItsOwnTag() {
        val route = Route("one", Location(provider = "airvpn"))
        val other = route.copy(id = "two")
        val groups = mapOf<String?, List<String>>("r-one" to listOf("one"), "r-two" to listOf("two"))
        val choices = mutableMapOf<String, Pair<String, String?>>()
        fun changed(r: Route) = Health.changedProviderOrProtocol(Setup(routes = listOf(r, other)), groups, choices)
        assertTrue(changed(route).isEmpty())
        val automatic = route.copy(loc = route.loc.copy(protocol = AUTO_PROTOCOL))
        assertEquals(setOf("r-one"), changed(automatic))
        try {
            AutoProtocol.toTcp(automatic.id)
            assertEquals("openvpn_tcp", AutoProtocol.of(automatic))
            assertTrue(changed(automatic).isEmpty())
        } finally { AutoProtocol.reset() }
        assertEquals(setOf("r-one"), changed(route))
        assertTrue(changed(route.copy(loc = route.loc.copy(country = "DE"))).isEmpty())
        val replacement = route.copy(loc = Location(provider = "ivpn"))
        assertEquals(setOf("r-one"), changed(replacement))
        assertTrue(changed(replacement).isEmpty())
    }

    /** Three regular answers in a row end a run of moves; on and off doesn't. */
    @Test fun settledAfterThreeAnswers() {
        assertFalse(Health.settled(listOf(true, true)))
        assertFalse(Health.settled(listOf(false, true, true, false, true, true)))
        assertTrue(Health.settled(listOf(false, false, true, true, true)))
    }

    /**
     * Given up on, a route that answers three regular checks on the same network stays given up: failing again, it gets
     * no new run of moves. A route still being moved ends its run the same way.
     */
    @Test fun givenUpStaysUntilTheNetworkChanges() {
        val min = 60_000L
        var clock = 0L
        var m: Health.Moves? = null
        var hold = 0L
        var s = Health.Streak()
        var history = emptyList<Boolean>()
        var moves = 0
        var stalled = false
        // As the service does: checked every 10 s, regular checks counted in the history once a minute.
        fun check(ok: Boolean) {
            s = Health.next(s, ok, clock)
            if (clock % min == 0L) history = Health.record(history, ok).also { h -> if (Health.ends(m, h)) { m = null; hold = 0 } }
            val dead = Health.dead(s, clock, hold)
            if (dead) {
                m = Health.moved(m ?: Health.Moves(), clock).also { hold = it.hold }
                if (!Health.doesntWork(m!!)) moves++
                s = Health.Streak()
            }
            stalled = m?.let(Health::doesntWork) == true && Health.stalled(stalled, dead, history)
            clock += 10_000
        }
        while (m?.let(Health::doesntWork) != true) check(ok = false)
        assertEquals(5, moves)
        assertTrue(stalled)
        history = emptyList() // the provider setting changed, restarting the engine
        repeat(2 * 6) { check(ok = true) }
        assertTrue(stalled)
        repeat(6) { check(ok = true) } // third regular answer
        assertTrue(Health.settled(history))
        assertFalse(stalled)
        assertTrue(Health.doesntWork(m!!))
        repeat(6) { check(ok = false) } // one missed regular check, still within the recovery window
        assertFalse(stalled)
        check(ok = false)
        assertTrue(stalled)
        repeat(6 * 60 * 6) { check(ok = false) } // then six hours of failures
        assertEquals(5, moves)
        assertTrue(Health.doesntWork(m!!))
        // Still being moved: three answers end the run, so a later failure starts from the first wait again.
        assertTrue(Health.ends(Health.Moves(3, 0), listOf(true, true, true)))
        assertTrue(Health.ends(null, listOf(true, true, true)))
        assertFalse(Health.ends(Health.Moves(3, 0), listOf(true, false, true)))
    }

    /**
     * Given up on and still failing, on the same network: never moved again, but its provider is still asked whether it
     * removed this phone, at most once every [Health.COOLDOWN] while it stays dead.
     */
    @Test fun givenUpIsStillCheckedForARemovedDevice() {
        val min = 60_000L
        var clock = 0L
        var m = Health.Moves()
        var s = Health.Streak()
        var moves = 0
        val asked = mutableListOf<Long>() // the rounds whose move would ask the provider about this phone
        while (clock < 6 * 60 * min) {
            s = Health.next(s, ok = false, now = clock)
            if (Health.dead(s, clock, m.hold)) {
                val given = Health.doesntWork(m)
                m = Health.moved(m, clock)
                if (given || Health.doesntWork(m)) asked += clock else moves++
                if (!Health.doesntWork(m)) s = Health.Streak() // only a real move restarts the engine and its checks
            }
            clock += 10_000
        }
        assertEquals(5, moves)
        assertTrue(asked.size > 100)
        asked.zipWithNext().forEach { (a, b) -> assertTrue(b - a >= Health.COOLDOWN) }
        assertTrue(asked.zipWithNext().all { (a, b) -> b - a <= Health.COOLDOWN + 10_000 })
    }

    /**
     * An imported route that keeps failing spends no move budget (nothing moves it): after an unrelated engine restart,
     * which clears its warning, its failures bring the warning back on the same network.
     */
    @Test fun importedRouteKeepsItsWarning() {
        val min = 60_000L
        var clock = 0L
        var m: Health.Moves? = null
        var hold = 0L
        var s = Health.Streak()
        var warned = false
        fun round(): Boolean {
            s = Health.next(s, ok = false, now = clock)
            val dead = Health.dead(s, clock, hold)
            if (dead) Health.handle(m, clock, acts = false).let { (next, h) -> m = next; hold = h }
            clock += 10_000
            return dead
        }
        repeat(2 * 60 * 6) { if (round()) warned = true } // two hours of failures
        assertTrue(warned)
        assertNull(m)
        // An engine restart (another route's move, a sleep) clears the warning and the checks, not the hold.
        s = Health.Streak(); warned = false
        repeat(5 * 6) { if (round()) warned = true }
        assertTrue(warned)
        assertNull(m)
        // A route the app does move spends the budget.
        assertEquals(Health.Moves(1, 1_000 + Health.COOLDOWN), Health.handle(null, 1_000, acts = true).first)
    }

    @Test fun aQuickBindingSkipsTheSecondServerButSilenceDoesNot() = runBlocking {
        val asked = mutableListOf<String>()
        assertTrue(Health.reachable(udp = true, stun = { asked += it; true }) { false })
        assertEquals(1, asked.size)
        val first = asked.single()
        asked.clear()
        assertTrue(Health.reachable(udp = true, stun = {
            asked += it
            if (it == first) kotlinx.coroutines.awaitCancellation()
            true
        }) { false })
        assertEquals(2, asked.distinct().size)
    }

    /** A tunnel that carries TCP only is checked over HTTPS alone: no STUN query goes to its server past the plugin. */
    @Test fun tcpOnlyTunnelGetsNoStun() = runBlocking {
        val stun = java.util.concurrent.atomic.AtomicInteger()
        assertTrue(Health.reachable(udp = false, stun = { stun.incrementAndGet(); true }) { true })
        assertEquals(0, stun.get())
        assertFalse(Health.reachable(udp = false, stun = { stun.incrementAndGet(); true }) { false })
        assertEquals(0, stun.get())
        // Any other tunnel still tries STUN on both servers first.
        assertTrue(Health.reachable(udp = true, stun = { stun.incrementAndGet(); false }) { true })
        assertEquals(2, stun.get())
    }

    /** An exit where one of the two sites is blocked still works. */
    @Test fun aSecondSiteIsAskedWhenTheFirstDoesNotAnswer() = runBlocking {
        val asked = java.util.concurrent.CopyOnWriteArrayList<String>()
        assertTrue(Health.reachable(udp = false, stun = { false }) { asked += it; it == "www.cloudflare.com" })
        assertEquals(listOf("www.google.com", "www.cloudflare.com"), asked)
        asked.clear()
        assertTrue(Health.reachable(udp = false, stun = { false }) { asked += it; true })
        assertEquals(listOf("www.google.com"), asked)
    }

    @Test fun onlyTheSiteThatAnsweredIsTimedAfterWarmup() = runBlocking {
        val asked = mutableListOf<String>()
        var clock = 0L
        val elapsed = Probe.responseMs(false, { clock }) { site ->
            asked += site
            clock += if (asked.size == 3) 37L else 1_000L
            site == "www.cloudflare.com"
        }
        assertEquals(listOf("www.google.com", "www.cloudflare.com", "www.cloudflare.com"), asked)
        assertEquals(37L, elapsed)
    }

    @Test fun routeEligibilityAndMovement() {
        val wg = WgPeer("wg", "private", listOf("10.0.0.2/32"), "public", endpoint = "host:1", allowedIps = listOf("10.0.0.0/8"))
        val provider = Route("provider")
        val privateWg = Route("wg", wg = wg)
        val publicWg = privateWg.copy(wg = wg.copy(allowedIps = listOf("::/0")))
        val ovpn = Route("ovpn", ovpn = OvpnProfile("vpn", "client\nredirect-gateway def1"))
        val ss = Route("ss", ss = SsProfile("ss", "host", 1, "method", "secret"))
        val ts = Route("ts", tsExit = "node", checkInternet = true)
        assertTrue(Health.eligible(provider)); assertTrue(Health.movable(provider))
        assertFalse(Health.eligible(privateWg)); assertTrue(Health.eligible(publicWg))
        assertTrue(Health.eligible(ovpn)); assertFalse(Health.eligible(ovpn.copy(ovpn = OvpnProfile("vpn", "client"))))
        assertTrue(Health.eligible(ss)); assertFalse(Health.eligible(ts))
        assertTrue(Health.eligible(privateWg.copy(checkInternet = true)))
        assertFalse(Health.eligible(publicWg.copy(checkInternet = false)))
        listOf(privateWg, publicWg, ovpn, ss, ts).forEach { assertFalse(Health.movable(it)) }
    }

    @Test fun marksConfirmedFailuresAndClearsPassingAndIneligibleRoutes() {
        val eligible = setOf("a", "b")
        assertEquals(setOf("a"), Health.answering(emptySet(), eligible, emptySet(), setOf("a")))
        assertEquals(setOf("b"), Health.answering(setOf("a", "b", "removed"), eligible, setOf("a"), emptySet()))
        assertEquals(emptySet<String>(), Health.answering(setOf("a"), emptySet(), emptySet(), setOf("a")))
    }

    /**
     * A STUN check already past its TCP-only test when a reload turns its route into a Shadowsocks plugin route: the
     * reload's marking closes it before the new engine starts, and no new one starts through that route.
     */
    @Test fun reloadClosesQueuedStunOnATunnelTurningTcpOnly() {
        val gate = Health.StunGate()
        var tcpOnly = emptySet<String>()
        val closed = mutableListOf<String>()
        val refused = { t: String -> t in tcpOnly }
        val heard = { java.util.concurrent.CountDownLatch(0) } // the engine has reported on these already
        val a = gate.start("r-a", refused, heard(), { "session-a" }) { closed += it }
        val b = gate.start("r-b", refused, heard(), { "session-b" }) { closed += it }
        assertEquals("session-a", a)
        gate.udpless(setOf("r-a")) { tcpOnly = tcpOnly + "r-a" } // route a replaced by a plugin route, same tag
        assertEquals(listOf("session-a"), closed) // b carries UDP still: left alone
        assertNull(gate.start("r-a", refused, heard(), { "late" }) { closed += it })
        gate.done(b!!)
        gate.udpless(setOf("r-b")) { tcpOnly = tcpOnly + "r-b" }
        assertEquals(listOf("session-a"), closed) // b had ended already: nothing to close
    }

    /**
     * A check the engine took but hasn't started (it hasn't reported yet) when its route turns into a plugin route: the
     * reload doesn't go on, nor close it, until the engine reports on it (it then holds the old engine, which the reload
     * closes), and never waits longer than its bound.
     */
    @Test fun reloadWaitsForAQueuedStunCheckToBeTaken() {
        var tcpOnly = emptySet<String>()
        val refused = { t: String -> t in tcpOnly }
        val closed = java.util.concurrent.CopyOnWriteArrayList<String>()
        val gate = Health.StunGate(wait = 5_000)
        val queued = java.util.concurrent.CountDownLatch(1)
        gate.start("r-a", refused, queued, { "queued" }) { closed += it }
        val reload = Thread { gate.udpless(setOf("r-a")) { tcpOnly = tcpOnly + "r-a" } }.apply { start() }
        Thread.sleep(300)
        assertTrue(reload.isAlive) // the new engine doesn't start yet
        assertTrue(closed.isEmpty())
        assertTrue("r-a" in tcpOnly) // and no new check goes through that tunnel meanwhile
        queued.countDown() // the engine's first report: it runs on the old engine
        reload.join(2_000)
        assertFalse(reload.isAlive)
        assertEquals(listOf("queued"), closed)

        // An engine that never reports holds the reload only for the bound, then the check is closed anyway.
        val short = Health.StunGate(wait = 200)
        tcpOnly = emptySet()
        short.start("r-b", refused, java.util.concurrent.CountDownLatch(1), { "silent" }) { closed += it }
        val t0 = System.nanoTime()
        short.udpless(setOf("r-b")) { tcpOnly = tcpOnly + "r-b" }
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertTrue("waited $ms ms", ms in 150..1_500)
        assertEquals(listOf("queued", "silent"), closed)
    }

    private val wg = WgPeer("Main", "private", listOf("10.0.0.2/32"), "public", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
    private val main = Route("r", own = "a", wg = wg, spare = "b")
    private val ovpn = OvpnProfile("Second", "client\nredirect-gateway def1")
    private val spare = OwnServer("b", ovpn = ovpn)
    private val setup = Setup(routes = listOf(main), defaultRoute = DIRECT, apps = mapOf("org.example" to "r"),
        servers = listOf(OwnServer("a", wg = wg), spare))

    private fun pick(s: Setup = setup, keep: Map<String, Link> = emptyMap()) =
        LinkPicker.pick(s, keep, if (keep.isEmpty()) null else s, emptyMap(), emptyMap(), emptyMap(), offline = true) { error("No provider") }

    @Test fun twoQuickChecksCanConfirmTheMoveToASpare() {
        val trials = Health.OwnTrials()
        val live = pick().links
        var clock = Health.BUDGET
        var streak = Health.next(Health.Streak(), false, clock, validated = true)
        fun early(hold: Long = 0) = trials.earlySpares(setup, listOf(main.id), live, streak, hold)
        repeat(2) {
            assertTrue(early().isEmpty())
            clock = Health.due(streak)!! + Health.BUDGET
            streak = Health.next(streak, false, clock, validated = true)
        }
        assertEquals(44_000L, clock)
        assertFalse(Health.dead(streak, clock))
        assertTrue(early(clock + 1).isEmpty())
        assertEquals(main.spare, early(clock)[main.id]?.server?.spare)
    }

    @Test fun aQuickMoveWaitsWhileAnotherFailingTunnelIsJudged() {
        val trials = Health.OwnTrials()
        val live = pick().links.let { it + ("nl" to it.getValue(main.id)) }
        val byTag = mapOf<String?, List<String>>("r-r" to listOf(main.id), "r-nl" to listOf("nl"))
        val ready = Health.Streak(3, 0, 36_000, validated = true)
        fun early(other: Health.Streak?, hold: Long = 0, now: Long = 36_000) =
            trials.earlySpares(setup, byTag, live, listOfNotNull("r-r" to ready, other?.let { "r-nl" to it }).toMap(), mapOf("r-nl" to hold), now)
        assertEquals(setOf("r-r"), early(null).keys)
        assertTrue(early(Health.Streak(1, 36_000, 36_000)).isEmpty())
        assertTrue(early(ready).isEmpty())
        // Handled a moment ago, or moving in this very round: nothing is lost.
        assertEquals(setOf("r-r"), early(ready, hold = 90_000).keys)
        assertEquals(setOf("r-r"), early(Health.Streak(4, 0, 68_000), now = 68_000).keys)
    }

    @Test fun aQuickMoveNeedsThreeFailuresOverHalfAMinuteWithValidationEachTime() {
        val trials = Health.OwnTrials()
        val live = pick().links
        fun early(streak: Health.Streak) = trials.earlySpares(setup, listOf(main.id), live, streak, 0)
        val first = Health.next(Health.Streak(), false, 0, validated = true)
        assertTrue(early(Health.next(first, false, 36_000, validated = true)).isEmpty())
        val second = Health.next(first, false, 15_000, validated = true)
        assertTrue(early(Health.next(second, false, 29_999, validated = true)).isEmpty())
        assertTrue(early(Health.next(second, false, 30_000, validated = true)).isNotEmpty())
        assertEquals(Health.Streak(), Health.next(second, true, 30_000, validated = true))
        val checks = listOf(0L, 18_000L, 36_000L)
        for (lost in checks) {
            val streak = checks.fold(Health.Streak()) { s, now -> Health.next(s, false, now, validated = now != lost) }
            assertTrue(early(streak).isEmpty())
            assertEquals(60_000L, Health.due(streak))
            assertTrue(Health.dead(Health.next(streak, false, 68_000), 68_000))
        }
    }

    private fun installed(s: Setup, links: Map<String, Link> = pick(s).links) =
        Compiler.Input(s, LinkPicker.ported(s, links, emptyMap()), "app.unbraid", true, "", "")

    @Test fun fastestChecksSharedServersOnceInParallelAndBreaksTiesInRouteOrder() = runBlocking {
        val r = main.copy(moreSpares = listOf("c"), fastest = true)
        val other = r.copy(id = "other", spare = "c", moreSpares = listOf("b"))
        val s = setup.copy(routes = listOf(r, other), defaultRoute = other.id,
            servers = setup.servers + OwnServer("c", wg = wg.copy(publicKey = "third", endpoint = "192.0.2.3:51820")))
        fun choices(failed: String?) = s.activeRoutes.associate { route ->
            route.id to LinkPicker.ownCandidates(s, route, failed).associateBy { it.server.spare ?: route.own!! }
        }
        val checked = mutableMapOf<String, String?>()
        val ready = CompletableDeferred<Unit>()
        val input = installed(s)
        val best = Probe.fastest(input, choices(null)) { server, running ->
            assertFalse(server.id in checked)
            checked[server.id] = running
            if (checked.size == 3) ready.complete(Unit)
            ready.await()
            if (server.id == "a") 90L else 12L
        }
        assertEquals(mapOf("a" to r.id, "b" to null, "c" to null), checked)
        assertEquals("b", best.getValue(r.id).server.spare)
        assertEquals("c", best.getValue(other.id).server.spare)
        val none = Probe.fastest(input, choices(null)) { _, _ -> null }
        assertEquals(pick(s).links, none)
        val retry = Probe.fastest(input, choices("a")) { server, _ ->
            assertTrue(server.id != "a")
            null
        }
        assertEquals(best, retry)
        val faster = Probe.fastest(input, choices("a")) { server, _ -> if (server.id == "c") 8L else 60L }
        assertTrue(faster.values.all { it.server.spare == "c" })
    }

    @Test fun fastestChecksAtMostFourAndInterleavesRoutes() = runBlocking {
        val servers = (1..6).map { OwnServer("s$it", wg = wg.copy(publicKey = "key$it", endpoint = "192.0.2.$it:51820")) }
        val input = installed(Setup(servers = servers, routes = emptyList(), defaultRoute = DIRECT), emptyMap())
        fun candidates(rows: List<OwnServer>) = rows.associate { s ->
            s.id to WgLink(Server(s.name, s.id, "", "", 0), s.wg!!)
        }
        val choices = mapOf("a" to candidates(servers.take(3)), "b" to candidates(servers.drop(3)))
        val started = mutableListOf<String>()
        var active = 0
        var peak = 0
        Probe.fastest(input, choices) { server, running ->
            assertNull(running)
            started += server.id
            active++
            peak = maxOf(peak, active)
            kotlinx.coroutines.yield()
            active--
            20L
        }
        assertEquals(4, peak)
        assertEquals(listOf("s1", "s4", "s2", "s5", "s3", "s6"), started)
    }

    @Test fun fastestSkipsFailedMembersUntilTheRouteRecovers() {
        val r = main.copy(moreSpares = listOf("c"), fastest = true)
        val s = setup.copy(routes = listOf(r), servers = setup.servers + spare.copy(id = "c"))
        val trials = Health.OwnTrials()
        trials.round(s, 1)
        val first = pick(s).links
        val last = LinkPicker.ownCandidates(s, r).last()
        trials.installed(r, last, 0)
        val back = trials.replacements(s, listOf("r"), mapOf("r" to last), Health.COOLDOWN)
        assertEquals(first, back)
        trials.installed(r, back.getValue("r"), Health.COOLDOWN, failedSpare = "c")
        val b = trials.replacements(s, listOf("r"), back, 2 * Health.COOLDOWN)
        assertEquals("b", b.getValue("r").server.spare)
        trials.installed(r, b.getValue("r"), 2 * Health.COOLDOWN)
        assertTrue(trials.replacements(s, listOf("r"), b, 3 * Health.COOLDOWN).isEmpty())
        repeat(3) { trials.checked("r", true) }
        assertEquals(last, trials.replacements(s, listOf("r"), b, 3 * Health.COOLDOWN)["r"])
    }

    @Test fun serverCheckUsesTheLastAnswerOfTheServerActuallyCarryingTheRoute() = runBlocking {
        val first = pick().links
        val second = mapOf(main.id to LinkPicker.retryOwn(setup, main.id, first.getValue(main.id))!!)
        for ((links, used) in listOf(first to "a", second to "b")) {
            val tried = mutableListOf<String>()
            val answers = mutableMapOf<String, Probe.ServerCheck>()
            Probe.checkServers(setup.servers, installed(setup, links), { tried += it.id; 84L }) { id, result -> answers[id] = result }
            val idle = if (used == "a") "b" else "a"
            assertEquals(listOf(idle), tried)
            assertEquals("Passed · 84 ms", answers.getValue(idle).text)
            val live = answers.getValue(used)
            val passed = Health.Passed(3, 5L, mapOf(main.id to Health.checkedAs(main)))
            val vpn = VpnState(VpnState.Phase.On, engine = 3, passed = passed)
            assertEquals("Last route check passed", live.latest(vpn, 5L, setup).text)
            val failed = passed.copy(routes = emptyMap(), failed = passed.routes)
            assertEquals("Last route check failed", live.latest(vpn.copy(passed = failed), 5L, setup).text)
            assertEquals("In use, no check yet", live.latest(vpn, 6L, setup).text)
            assertEquals("In use, no check yet", live.latest(vpn.restarted(4), 5L, setup).text)
            assertEquals("In use, checks off", live.latest(vpn, 5L, setup.copy(routes = listOf(main.copy(checkInternet = false)))).text)
        }
    }

    @Test fun serverCheckLeavesCopiesOfRunningKeysAndViaAlone() = runBlocking {
        val copy = OwnServer("copy", wg = wg.copy(name = "Copy"))
        val changed = OwnServer("changed", wg = wg.copy(endpoint = "other.example:51820"))
        val via = OwnServer("via", wg = wg.copy(publicKey = "another"))
        val backup = OwnServer("backup", wg = wg.copy(publicKey = "backup"))
        val later = OwnServer("later", wg = wg.copy(publicKey = "later"))
        val behind = listOf(via, backup, later, via.copy(id = "via-copy"), backup.copy(id = "backup-copy"), later.copy(id = "later-copy"))
        val route = main.copy(id = "idle", own = via.id, wg = via.wg, via = main.id, spare = backup.id, moreSpares = listOf(later.id))
        val s = setup.copy(routes = setup.routes + route, servers = setup.servers + behind)
        val answers = mutableMapOf<String, Probe.ServerCheck>()
        val tried = mutableListOf<String>()
        Probe.checkServers(listOf(copy, changed, spare.copy(keyless = true)) + behind, installed(s), { tried += it.id; null }) { id, result ->
            answers[id] = result
        }
        assertTrue(tried.isEmpty())
        assertEquals(main.id, answers.getValue(copy.id).route)
        assertEquals("WireGuard key in use", answers.getValue(changed.id).text)
        for (server in behind) assertEquals("Not checked: needs Via", answers.getValue(server.id).text)
        assertFalse(spare.id in answers)
        val home = setup.copy(home = app.unbraid.data.Home(wg = wg))
        assertEquals("WireGuard key in use", Probe.inUse(copy, installed(home, emptyMap()))?.text)
    }

    @Test fun aCommentInAnOpenVpnCopyDoesNotStartAnotherSession() = runBlocking {
        val profile = Manual.parseOvpn(HealthTest::class.java.getResource("/ovpn/expressvpn.ovpn")!!.readText(), "Main", "user", "pw")
        val live = OwnServer("a", ovpn = profile)
        val copy = live.copy(id = "copy", ovpn = profile.copy(config = profile.config + "\n# copy"))
        val route = main.copy(wg = null, ovpn = profile, spare = null)
        val s = setup.copy(routes = listOf(route), servers = listOf(live, copy))
        val input = installed(s)
        val tried = mutableListOf<String>()
        val answers = mutableMapOf<String, Probe.ServerCheck>()
        Probe.checkServers(s.servers, input, { tried += it.id; null }) { id, result -> answers[id] = result }
        assertTrue(tried.isEmpty())
        assertEquals(route.id, answers.getValue(copy.id).route)
        assertNull(Probe.inUse(spare, input))
    }

    @Test fun serverChecksKeepAHomeFilterAndUnsupportedSettingsOffTheNetwork() = runBlocking {
        val filter = app.unbraid.data.Filter(app.unbraid.data.Filters.OWN, "10.0.0.1", routes = true)
        val home = setup.copy(home = app.unbraid.data.Home(wg = wg.copy(allowedIps = listOf("10.0.0.0/8"))),
            prefs = setup.prefs.copy(filter = filter))
        assertEquals("Not checked: needs the DNS filter", Probe.inUse(spare, installed(home, emptyMap()))?.text)
        val old = spare.copy(ovpn = ovpn.copy(config = "client\nfragment 1200 mtu"))
        val answers = mutableListOf<String>()
        Probe.checkServers(listOf(old), installed(setup), { error("Unsupported") }) { _, result -> answers += result.text }
        assertEquals(listOf("The mtu option on a fragment line isn't supported."), answers)
    }

    private fun checkProfile(host: String): OvpnProfile {
        val config = """
        client
        dev tun
        remote $host 1194
        remote-cert-tls server
        <ca>
        -----BEGIN CERTIFICATE-----
        AAAA
        -----END CERTIFICATE-----
        </ca>
    """.trimIndent()
        return OvpnProfile("Check", config)
    }

    @Test fun openVpnCopiesAreCheckedOneAtATime() = runBlocking {
        val profile = checkProfile("vpn.example")
        val first = OwnServer("first", ovpn = profile)
        val copy = OwnServer("copy", ovpn = profile.copy(name = "Copy", config = profile.config + "\n# copy"))
        var active = false
        val answers = mutableMapOf<String, String>()
        Probe.checkServers(listOf(first, copy), installed(setup), {
            assertFalse(active)
            active = true
            kotlinx.coroutines.yield()
            active = false
            84L
        }) { id, result -> answers[id] = result.text }
        assertEquals(mapOf(first.id to "Passed · 84 ms", copy.id to "Passed · 84 ms"), answers)
    }

    @Test fun differentOpenVpnServersAreCheckedTogether() = runBlocking {
        val servers = (1..2).map { OwnServer(it.toString(), ovpn = checkProfile("vpn$it.example")) }
        var active = 0
        var peak = 0
        Probe.checkServers(servers, installed(setup), {
            active++
            peak = maxOf(peak, active)
            kotlinx.coroutines.yield()
            active--
            84L
        }) { _, result -> assertEquals("Passed · 84 ms", result.text) }
        assertEquals(2, peak)
    }

    @Test fun aBrokenOpenVpnConfigStillGetsItsCheckResult() = runBlocking {
        val broken = OwnServer("broken", ovpn = OvpnProfile("Broken", "client\ndev tun"))
        val answers = mutableMapOf<String, String>()
        Probe.checkServers(listOf(broken), installed(setup), {
            Manual.ovpnEndpoint(Compiler.CHECK, checkNotNull(it.ovpn))
            84L
        }) { id, result -> answers[id] = result.text }
        assertEquals(mapOf(broken.id to "Couldn't start OpenVPN"), answers)
    }

    @Test fun serverChecksReportAnswersSeparatelyAndKeepErrorsPrivate() = runBlocking {
        val servers = (1..20).map { OwnServer(it.toString(), ovpn = checkProfile("vpn$it.example")) }
        var active = 0
        var peak = 0
        val answers = mutableMapOf<String, String>()
        Probe.checkServers(servers, installed(setup), {
            active++
            peak = maxOf(peak, active)
            kotlinx.coroutines.yield()
            active--
            when (it.id) {
                "1" -> null
                "2" -> error("Private details")
                else -> 84L
            }
        }) { id, result -> answers[id] = result.text }
        assertEquals(4, peak)
        assertEquals(20, answers.size)
        assertEquals("No answer", answers["1"])
        assertEquals("Couldn't start OpenVPN", answers["2"])
        assertEquals(18, answers.values.count { it == "Passed · 84 ms" })
    }

    @Test fun cancellingServerChecksStopsOpenAndWaitingAttempts() = runBlocking {
        val started = CompletableDeferred<Unit>()
        var attempts = 0
        var closed = 0
        val job = launch {
            val servers = (1..20).map { OwnServer(it.toString(), wg = wg.copy(publicKey = "other")) }
            Probe.checkServers(servers, installed(setup), {
                attempts++
                started.complete(Unit)
                try { kotlinx.coroutines.awaitCancellation() } finally { closed++ }
            }) { _, _ -> error("No result after cancellation") }
        }
        started.await()
        job.cancelAndJoin()
        assertEquals(1, attempts)
        assertEquals(1, closed)
    }

    @Test fun aSharedMainSplitsAndRejoinsOnceInEitherOrder() {
        val other = main.copy(id = "other", spare = null)
        for (order in listOf(listOf(main, other), listOf(other, main))) {
            val s = setup.copy(routes = order, defaultRoute = other.id)
            val trials = Health.OwnTrials()
            var live = pick(s).links
            val streak = Health.Streak(3, 0, 36_000, validated = true)
            assertTrue(trials.earlySpares(s, order.map { it.id }, live, streak, 0).isEmpty())
            fun tags() = Compiler.shared(s, live).values.distinct().size
            fun dead(now: Long, network: Long = 1): Set<String> {
                trials.round(s, network)
                val failed = Compiler.shared(s, live).entries.groupBy({ it.value }, { it.key }).values.flatten()
                val changes = trials.replacements(s, failed, live, now)
                live = pick(s, live + changes).links
                assertEquals(setOf("r", "other"), live.keys)
                changes.forEach { (id, l) ->
                    assertEquals(l, live[id])
                    trials.installed(s.route(id)!!, l, now)
                }
                return changes.keys
            }
            assertEquals(1, tags())
            assertEquals(setOf("r"), dead(0))
            assertEquals(2, tags())
            assertEquals("b", live.getValue("r").server.spare)
            assertNull(live.getValue("other").server.spare)
            assertTrue(dead(Health.COOLDOWN - 1).isEmpty())
            assertEquals(setOf("r"), dead(Health.COOLDOWN))
            assertEquals(1, tags())
            repeat(3) { trials.checked(other.id, true) }
            assertTrue(dead(600_000).isEmpty())
            repeat(3) { trials.checked("r", true) }
            assertEquals(setOf("r"), dead(700_000))
            assertEquals(setOf("r"), dead(900_000))
            assertTrue(dead(1_300_000).isEmpty())
            assertEquals(setOf("r"), dead(1_400_000, network = 2))
            val changed = s.copy(routes = order.map { if (it == main) it.copy(spare = "c") else it },
                servers = s.servers + spare.copy(id = "c", ovpn = ovpn.copy(name = "Third")))
            live = pick(changed, live).links
            trials.round(changed, 2)
            assertNull(live.getValue("r").server.spare)
            assertEquals("c", trials.replacements(changed, listOf("r"), live, 1_500_000)["r"]?.server?.spare)
        }
    }

    @Test fun aSettledSpareGetsOneReturnToMainAndChecksOffKeepItInPlace() {
        val trials = Health.OwnTrials()
        trials.round(setup, 1)
        val first = pick().links
        fun next(s: Setup, live: Map<String, Link>, now: Long) = trials.replacements(s, listOf("r"), live, now)
        val second = next(setup, first, 0)
        trials.installed(main, second.getValue("r"), 0)
        repeat(3) { trials.checked(main.id, true) }
        val off = setup.copy(routes = listOf(main.copy(checkInternet = false)))
        assertTrue(next(off, first, 300_000).isEmpty())
        assertTrue(next(off, second, 300_000).isEmpty())
        assertEquals(second, pick(off, second).links)
        assertEquals(first, next(setup, second, 300_000))
        trials.installed(main, first.getValue("r"), 300_000)
        assertTrue(next(setup, first, 600_000).isEmpty())
        assertEquals(first, pick().links)
        assertEquals("r", setup.routeOf("org.example"))
    }

    @Test fun junkPacketsGiveAFailedSpareAnotherTry() {
        val second = OwnServer("b", wg = wg.copy(publicKey = "second", endpoint = "192.0.2.2:51820"))
        val s = setup.copy(routes = listOf(main), servers = listOf(OwnServer("a", wg = wg), second))
        val trials = Health.OwnTrials()
        trials.round(s, 1)
        val back = pick(s).links
        trials.installed(main, back.getValue("r"), 0)
        fun next(server: OwnServer): Link? {
            val now = s.copy(servers = listOf(s.servers.first(), server))
            trials.round(now, 1)
            return trials.replacements(now, listOf("r"), back, Health.COOLDOWN)["r"]
        }
        assertNull(next(second.copy(wg = second.wg!!.copy(name = "New name"))))
        val link = next(second.copy(junkPackets = true))
        assertEquals("b", link?.server?.spare)
        assertEquals(app.unbraid.data.JUNK_COUNT, (link as WgLink).peer.junk)
    }

    @Test fun junkPacketsOnTheMainGiveTheSpareAnotherTry() {
        val second = OwnServer("b", ovpn = ovpn)
        val s = setup.copy(routes = listOf(main), servers = listOf(OwnServer("a", wg = wg), second))
        val trials = Health.OwnTrials()
        trials.round(s, 1)
        val back = pick(s).links
        trials.failed(s, trials.replacements(s, listOf("r"), back, 0), back)
        trials.round(s.copy(apps = mapOf("org.example.other" to "r")), 1)
        assertTrue(trials.replacements(s, listOf("r"), back, Health.COOLDOWN).isEmpty())
        val junk = s.copy(servers = listOf(OwnServer("a", wg = wg, junkPackets = true), second))
        trials.round(junk, 1)
        assertEquals("b", trials.replacements(junk, listOf("r"), back, Health.COOLDOWN)["r"]?.server?.spare)
    }

    @Test fun anEntryRenameKeepsTheTrialAndAReplacementClearsIt() {
        val entry = Route("in", own = "c", ovpn = ovpn)
        val via = main.copy(via = entry.id)
        val second = OwnServer("b", wg = wg.copy(publicKey = "second", endpoint = "192.0.2.2:51820"))
        val s = setup.copy(routes = listOf(via, entry), servers = listOf(OwnServer("a", wg = wg), second, OwnServer("c", ovpn = ovpn)))
        val trials = Health.OwnTrials()
        trials.round(s, 1)
        val back = pick(s).links
        trials.installed(via, back.getValue("r"), 0)
        val renamed = s.copy(routes = listOf(via, entry.copy(hue = 2, ovpn = ovpn.copy(name = "New name"))))
        trials.round(renamed, 1)
        assertTrue(trials.replacements(renamed, listOf("r"), back, Health.COOLDOWN).isEmpty())
        val next = entry.copy(own = "d", ovpn = ovpn.copy(config = "client\nremote 192.0.2.4 1194"))
        val changed = s.copy(routes = listOf(via, next), servers = s.servers + OwnServer("d", ovpn = next.ovpn))
        trials.round(changed, 1)
        assertEquals("b", trials.replacements(changed, listOf("r"), pick(changed).links, Health.COOLDOWN)["r"]?.server?.spare)
    }

    @Test fun aSpareThatFailedThroughAnEntryCanBeTriedAgainWithoutIt() {
        val entry = Route("in", ovpn = ovpn)
        val via = main.copy(via = entry.id, fastest = true)
        assertFalse(via.fastestFirst)
        assertTrue(via.copy(via = null).fastestFirst)
        val second = OwnServer("b", wg = wg.copy(endpoint = "192.0.2.2:51820"))
        val s = setup.copy(routes = listOf(via, entry), servers = listOf(OwnServer("a", wg = wg), second))
        val trials = Health.OwnTrials()
        trials.round(s, 1)
        val first = pick(s).links
        val moved = trials.replacements(s, listOf("r"), first, 0)
        trials.installed(via, moved.getValue("r"), 0)
        val back = trials.replacements(s, listOf("r"), moved, Health.COOLDOWN)
        trials.installed(via, back.getValue("r"), Health.COOLDOWN)
        trials.round(s, 1)
        assertTrue(trials.replacements(s, listOf("r"), back, 2 * Health.COOLDOWN).isEmpty())
        val straight = s.copy(routes = listOf(main, entry))
        trials.round(straight, 1)
        assertEquals(moved, trials.replacements(straight, listOf("r"), back, 2 * Health.COOLDOWN))
    }

    @Test fun aRouteStartedOnItsMainAgainMayTryTheSpareAgain() {
        val trials = Health.OwnTrials()
        trials.round(setup, 1)
        val first = pick().links
        val second = trials.replacements(setup, listOf("r"), first, 0)
        trials.installed(main, second.getValue("r"), 0)
        // Another profile was in use meanwhile, without this route: it starts on the main.
        assertTrue(trials.replacements(setup, listOf("r"), first, Health.COOLDOWN - 1).isEmpty())
        assertEquals(second, trials.replacements(setup, listOf("r"), first, Health.COOLDOWN))
    }

    @Test fun laterSparesGetTheSameCooldownAndAnUnstartableOneDoesNotEndTheRun() {
        val route = main.withSpares(listOf("b", "c", "d"))
        val s = setup.copy(routes = listOf(route), servers = setup.servers + listOf(spare.copy(id = "c"), spare.copy(id = "d")))
        val trials = Health.OwnTrials()
        val first = pick(s).links
        trials.round(s, 1)
        fun next(live: Map<String, Link>, now: Long) = trials.replacements(s, listOf("r"), live, now)
        val b = next(first, 0)
        trials.installed(route, b.getValue("r"), 0)
        assertTrue(next(b, Health.COOLDOWN - 1).isEmpty())
        val c = next(b, Health.COOLDOWN)
        assertEquals("c", c.getValue("r").server.spare)
        trials.failed(s, c, b)
        val d = next(b, 2 * Health.COOLDOWN)
        assertEquals("d", d.getValue("r").server.spare)
        trials.installed(route, d.getValue("r"), 2 * Health.COOLDOWN)
        assertEquals(first, next(d, 3 * Health.COOLDOWN))
        trials.installed(route, first.getValue("r"), 3 * Health.COOLDOWN)
        assertTrue(next(first, 4 * Health.COOLDOWN).isEmpty())
        val changed = s.copy(servers = s.servers.dropLast(1) + spare.copy(id = "d", ovpn = ovpn.copy(config = ovpn.config + "\nremote 192.0.2.4 1194")))
        trials.round(changed, 1)
        assertEquals(b, trials.replacements(changed, listOf("r"), first, 4 * Health.COOLDOWN))
    }

    @Test fun aSpareThatFailsToStartWaitsForANewNetworkOrEdit() {
        val newSpare = spare.copy(id = "c")
        val saved = setup.copy(servers = setup.servers + newSpare)
        val live = pick(saved).links
        val ids = listOf(main.id)
        val trials = Health.OwnTrials()
        trials.round(saved, 1)
        fun next(s: Setup = saved) = trials.replacements(s, ids, live, 10 * Health.COOLDOWN)
        val move = next()
        assertEquals("b", move[main.id]?.server?.spare)
        trials.failed(saved, move, live)
        trials.round(saved, 1)
        assertTrue(next().isEmpty())
        trials.round(saved, 2)
        assertEquals(move, next())
        trials.failed(saved, move, live)
        val edited = saved.copy(routes = listOf(main.copy(spare = newSpare.id)))
        trials.round(edited, 2)
        assertEquals(newSpare.id, next(edited)[main.id]?.server?.spare)
        trials.failed(edited, next(edited), live)
        val updated = edited.copy(servers = saved.servers.dropLast(1) + newSpare.copy(ovpn = ovpn.copy(config = ovpn.config + "\nremote 192.0.2.4 1194")))
        trials.round(updated, 2)
        assertEquals(newSpare.id, next(updated)[main.id]?.server?.spare)
    }

    private val entryPeer = wg.copy(name = "Entry", publicKey = "entry", endpoint = "192.0.2.3:51820")
    private val entry = Route("in", own = "c", wg = entryPeer, spare = "d")
    private val via = main.copy(via = entry.id)
    private val viaSetup = setup.copy(routes = listOf(via, entry), servers = listOf(
        OwnServer("a", wg = wg), OwnServer("b", wg = wg.copy(endpoint = "192.0.2.2:51820")),
        OwnServer("c", wg = entryPeer), OwnServer("d", ovpn = ovpn),
    ))

    @Test fun anUnstartableBatchRetriesOneAtATimeAndTheOtherRouteCanMove() {
        val s = viaSetup.copy(routes = listOf(main, entry), defaultRoute = entry.id)
        val live = pick(s).links
        val trials = Health.OwnTrials()
        val ids = listOf(main.id, entry.id)
        trials.round(s, 1)
        fun next() = trials.replacements(s, ids, live, Health.COOLDOWN)
        val together = next()
        assertEquals(ids.toSet(), together.keys)
        trials.failed(s, together, live)

        val tags = Compiler.shared(s, live)
        val byTag: Map<String?, List<String>> = tags.entries.groupBy({ it.value }, { it.key })
        val mainTag = tags.getValue(main.id)
        val early = Health.Streak(3, 0, 36_000, validated = true)
        assertEquals(1, trials.earlySpares(s, byTag, live, tags.values.associateWith { early }, emptyMap(), 36_000).size)
        val confirmed = mapOf(mainTag to Health.Streak(4, 0, 68_000))
        val streaks = tags.values.associateWith { early } + confirmed
        val (earlyTags, moves) = trials.moves(s, byTag, live, streaks, emptyMap(), confirmed.keys, 68_000, tags)
        assertTrue(earlyTags.isEmpty())
        assertEquals(setOf(main.id), moves.keys)

        val first = next()
        assertEquals(setOf(main.id), first.keys)
        trials.failed(s, first, live)
        val other = next()
        assertEquals(setOf(entry.id), other.keys)
        assertEquals(entry.spare, other[entry.id]?.server?.spare)
        trials.installed(entry, other.getValue(entry.id), Health.COOLDOWN)
        assertTrue(next().isEmpty())
        trials.round(s, 2)
        assertEquals(together, next())
    }

    @Test fun aMainThatFailsToStartLeavesTheRouteOnItsSpare() {
        val trials = Health.OwnTrials()
        val ids = listOf(main.id)
        val first = pick().links
        trials.round(setup, 1)
        val second = trials.replacements(setup, ids, first, 0)
        trials.installed(main, second.getValue(main.id), 0)
        val back = trials.replacements(setup, ids, second, Health.COOLDOWN)
        assertEquals(first, back)
        trials.failed(setup, back, second)
        assertTrue(trials.replacements(setup, ids, second, 10 * Health.COOLDOWN).isEmpty())
        repeat(3) { trials.checked(main.id, true) }
        assertEquals(back, trials.replacements(setup, ids, second, 10 * Health.COOLDOWN))
    }

    @Test fun aFailingEntryMovesEarlyBeforeItsExit() {
        val trials = Health.OwnTrials()
        val live = pick(viaSetup).links
        val tags = Compiler.shared(viaSetup, live)
        val byTag: Map<String?, List<String>> = tags.entries.groupBy({ it.value }, { it.key })
        val entryTag = tags.getValue(entry.id)
        val exitTag = tags.getValue(via.id)
        val early = Health.Streak(3, 0, 36_000, validated = true)
        val first = Health.Streak(1, 36_000, 36_000, validated = true)
        for (exit in listOf(first, early)) {
            val moves = trials.earlySpares(viaSetup, byTag, live, mapOf(entryTag to early, exitTag to exit), emptyMap(), 36_000)
            assertEquals(setOf(entryTag), moves.keys)
            assertEquals(entry.spare, moves[entryTag]?.get(entry.id)?.server?.spare)
        }
        assertEquals(setOf(exitTag), trials.earlySpares(viaSetup, byTag, live, mapOf(exitTag to early), emptyMap(), 36_000).keys)
        val noSpare = viaSetup.copy(routes = listOf(via, entry.copy(spare = null)))
        assertTrue(trials.earlySpares(noSpare, byTag, live, mapOf(entryTag to early, exitTag to early), emptyMap(), 36_000).isEmpty())
    }

    @Test fun aConfirmedExitFailureWaitsForItsFailingEntry() {
        val trials = Health.OwnTrials()
        val live = pick(viaSetup).links
        val tags = Compiler.shared(viaSetup, live)
        val byTag: Map<String?, List<String>> = tags.entries.groupBy({ it.value }, { it.key })
        val entryTag = tags.getValue(entry.id)
        val exitTag = tags.getValue(via.id)
        val confirmed = Health.Streak(4, 0, 68_000)
        val both = mapOf(entryTag to confirmed, exitTag to confirmed)
        assertEquals(setOf(entry.id), trials.replacements(viaSetup, listOf(via.id, entry.id), live, 68_000).keys)
        assertEquals(setOf(entry.id), trials.moves(viaSetup, byTag, live, both, emptyMap(), both.keys, 68_000, tags).second.keys)
        val exitOnly = mapOf(exitTag to confirmed)
        val judgingEntry = exitOnly + (entryTag to Health.Streak(1, 68_000, 68_000))
        assertTrue(trials.moves(viaSetup, byTag, live, judgingEntry, emptyMap(), exitOnly.keys, 68_000, tags).second.isEmpty())
        assertEquals(setOf(via.id), trials.moves(viaSetup, byTag, live, exitOnly, emptyMap(), exitOnly.keys, 68_000, tags).second.keys)
        val noSpare = viaSetup.copy(routes = listOf(via, entry.copy(spare = null)))
        assertTrue(trials.moves(noSpare, byTag, live, both, emptyMap(), both.keys, 68_000, tags).second.isEmpty())
    }

    @Test fun anUncheckedEntryOnASharedFailingTunnelAlsoHoldsBackItsExit() {
        val other = entry.copy(id = "other", spare = null)
        val s = viaSetup.copy(routes = listOf(via, entry.copy(checkInternet = false), other), defaultRoute = other.id)
        val live = pick(s).links
        val tags = Compiler.shared(s, live)
        val byTag: Map<String?, List<String>> = tags.entries.filter { it.key != entry.id }.groupBy({ it.value }, { it.key })
        assertEquals(tags[entry.id], tags[other.id])
        val exitTag = tags.getValue(via.id)
        val streaks = mapOf(exitTag to Health.Streak(4, 0, 68_000), tags.getValue(other.id) to Health.Streak(1, 68_000, 68_000))
        assertTrue(Health.OwnTrials().moves(s, byTag, live, streaks, emptyMap(), setOf(exitTag), 68_000, tags).second.isEmpty())
    }

    @Test fun anEntryThatMovesToItsSpareGivesItsExitAnotherTry() {
        val trials = Health.OwnTrials()
        val live = pick(viaSetup).links
        val ids = listOf(via.id)
        trials.round(viaSetup, 1, live)
        trials.installed(via, live.getValue(via.id), 0, live)
        fun next(links: Map<String, Link>) = trials.replacements(viaSetup, ids, links, Health.COOLDOWN)
        val before = live.getValue(entry.id) as WgLink
        val refreshed = live + (entry.id to before.copy(server = before.server.copy(load = 30, name = "Renamed"),
            peer = before.peer.copy(name = "Renamed", mtu = 1280)))
        trials.round(viaSetup, 1, refreshed)
        assertTrue(next(refreshed).isEmpty())
        trials.round(viaSetup, 1, live - entry.id)
        assertTrue(next(live - entry.id).isEmpty())
        val moved = live + trials.replacements(viaSetup, listOf(entry.id), live, Health.COOLDOWN)
        assertEquals(entry.spare, moved[entry.id]?.server?.spare)
        trials.round(viaSetup, 1, moved)
        assertEquals(via.spare, next(moved)[via.id]?.server?.spare)
    }

    @Test fun aProviderEntryThatMovesGivesItsExitAnotherTry() {
        val providerEntry = Route(entry.id, Location(provider = "nord"))
        val s = viaSetup.copy(routes = listOf(via, providerEntry))
        val live = pick(viaSetup).links
        val before = live.getValue(entry.id) as WgLink
        val ids = listOf(via.id)
        val trials = Health.OwnTrials()
        for (server in listOf(before.peer.copy(endpoint = "192.0.2.4:51820"), before.peer.copy(publicKey = "another"))) {
            trials.round(s, 1, live)
            trials.installed(via, live.getValue(via.id), 0, live)
            assertTrue(trials.replacements(s, ids, live, Health.COOLDOWN).isEmpty())
            val moved = live + (entry.id to before.copy(peer = server))
            trials.round(s, 1, moved)
            assertEquals(via.spare, trials.replacements(s, ids, moved, Health.COOLDOWN)[via.id]?.server?.spare)
        }
    }

    @Test fun aRouteCanTryItsSpareAgainAfterLeavingTheActiveProfile() {
        val active = setup.saveAs("First").add("Second", empty = true)
        val away = active.viewAs("Second")
        val live = pick(active).links
        val trials = Health.OwnTrials()
        val ids = listOf(main.id)
        trials.round(active, 1)
        trials.installed(main, live.getValue(main.id), 0)
        assertTrue(trials.replacements(active, ids, live, Health.COOLDOWN).isEmpty())
        assertEquals(main, away.route(main.id))
        assertTrue(away.activeRoutes.isEmpty())
        trials.round(away, 1)
        trials.round(active, 1)
        assertEquals(main.spare, trials.replacements(active, ids, live, Health.COOLDOWN)[main.id]?.server?.spare)
    }
}
