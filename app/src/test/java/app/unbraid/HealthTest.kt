package app.unbraid

import app.unbraid.vpn.Health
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
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HealthTest {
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
}
