package app.unbraid

import app.unbraid.data.DIRECT
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.WgPeer
import app.unbraid.vpn.Ask
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsAccountStatus
import app.unbraid.vpn.TsBinding
import app.unbraid.vpn.tileSubtitle
import app.unbraid.vpn.Glance
import app.unbraid.vpn.Health
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.VpnState.Phase
import app.unbraid.vpn.glance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The network the checks in these tests ran on ([app.unbraid.vpn.AutoSwitch.Net.id]). */
private const val NET = 7L

class WidgetGlanceTest {
    @Test fun widgetAndTileCountOnlyCurrentReviewedAccounts() {
        val pair = setup.copy(home = reviewedHome())
        val first = Compiler.TS_TAG
        fun status(tag: String) = TsAccountStatus(TsBinding(tag, 1, 1, null, null, null),
            backendState = "Running", phoneName = "private phone")
        val vpn = VpnState(Phase.On, tsAccounts = mapOf(first to status(first), SECOND to status(SECOND)))
        for (blocked in listOf(true, false)) {
            val one = app.unbraid.data.TailnetRemoval(pair, blocked, false).blocked
            val widget = glance(vpn, one)
            assertEquals("1/2", widget.tailnets?.fraction)
            assertEquals("1 of 2 Tailscale accounts connected", widget.tailnets?.spoken)
            assertEquals(Glance.Ts.Down, widget.ts)
            assertEquals("On · TS 1/2", tileSubtitle(vpn, null, one.home))
            val both = app.unbraid.data.TailnetRemoval(one, !blocked, false).blocked
            assertEquals("On · TS 0/2", tileSubtitle(vpn, null, both.home))
        }
        assertEquals(Glance.Ts.Up, glance(vpn, pair).ts)
        assertEquals("On · TS 2/2", tileSubtitle(vpn, null, pair.home))
        assertEquals("On", tileSubtitle(vpn, null, Home(tailscale = true)))
        assertEquals("Disconnecting", tileSubtitle(vpn, Ask(1, false), pair.home))
        assertEquals("Paused", tileSubtitle(vpn.copy(phase = Phase.Paused), null, pair.home))
        val pending = pair.copy(home = pair.home.copy(tailnets = listOf(app.unbraid.data.TailnetAccount("b2", "private label"))))
        assertEquals("On · TS 0/2", tileSubtitle(vpn, null, pending.home))
        assertEquals(Glance.Ts.Idle, glance(vpn, pending).ts)
        val expired = vpn.copy(tsAccounts = vpn.tsAccounts + (SECOND to status(SECOND).copy(backendState = "NeedsLogin")))
        assertEquals("On · TS 1/2", tileSubtitle(expired, null, pair.home))
        assertEquals(Glance.Ts.Down, glance(expired, pair).ts)
        assertFalse("private" in glance(vpn, pending).toString())
    }

    @Test fun staleFirstCannotMakeAPairGreen() {
        val pair = setup.copy(home = reviewedHome())
        val blocked = app.unbraid.data.TailnetRemoval(pair, true, false).blocked
        val state = VpnState(Phase.On, tsState = "Running")
        assertEquals(Glance.Ts.Down, glance(state, blocked).ts)
        assertEquals(Glance.Ts.Idle, glance(state.copy(phase = Phase.Paused), blocked).ts)
    }

    private fun r(id: String, code: String, country: String, provider: String = "nord") = Route(id, Location(provider, 1, code, country))
    private val srv = Server("s", "h", "1.1.1.1", "k", 1)
    private val setup = Setup(
        routes = listOf(r("nl", "NL", "Netherlands"), r("us", "US", "United States"), r("it", "IT", "Italy"), r("br", "BR", "Brazil", "mullvad"), r("idle", "SE", "Sweden")),
        defaultRoute = "nl", apps = mapOf("a" to "us", "b" to "us", "c" to "it", "d" to DIRECT, "e" to "br"), profile = "Home",
        profiles = listOf(app.unbraid.data.Profile("Home", "nl")),
    )
    private val servers = mapOf("nl" to srv, "us" to srv, "it" to srv, "br" to srv)

    /** Routes [ids] of [s] answered their check on this engine and network ([NET]). */
    private fun passed(s: Setup, vararg ids: String) = Health.Passed(0, NET, ids.associateWith { Health.checkedAs(s.route(it)!!) })

    /** Every VPN route in use answered its check on this engine and network ([NET]). */
    private val all = passed(setup, "nl", "us", "it", "br")

    @Test fun countsOnlyTheVpnRoutesInUseAndOrdersThemLikeRoutes() {
        val g = glance(VpnState(Phase.On, servers = servers, passed = all), setup, NET)
        assertEquals(4 to 4, g.ok to g.total) // Direct and the unused Sweden route count in neither
        assertEquals(0, g.unchecked)
        assertEquals("Netherlands", g.default?.name)
        assertEquals(listOf("Brazil", "Italy", "United States", "Direct"), g.others.map { it.name })
        assertEquals(listOf(1, 1, 2, 1), g.others.map { it.apps })
        assertEquals("Home", g.profile)
        assertTrue(g.protects)
    }

    @Test fun withoutProfilesAnUnassignedRouteStaysOnTheWidget() {
        val s = Setup(routes = listOf(r("idle", "SE", "Sweden")), defaultRoute = DIRECT)
        assertTrue(s.profiles.isEmpty() && s.added.isEmpty())
        val g = glance(VpnState(Phase.On), s)
        assertEquals(listOf("Sweden"), g.others.map { it.name })
        assertEquals(0, g.all)
    }

    @Test fun savedRowsAndTilesLeaveTheUsageLabelBlank() {
        val s = Setup(routes = listOf(r("idle", "SE", "Sweden")), defaultRoute = DIRECT)
        val saved = glance(VpnState(Phase.On), s).others.single()
        assertTrue(saved.savedOnly)
        val active = glance(VpnState(Phase.On), s.copy(apps = mapOf("a" to "idle"))).others.single()
        assertFalse(active.savedOnly)
        for (short in listOf(false, true)) {
            assertEquals("", saved.uses(short))
            assertEquals("1 app", active.uses(short))
        }
    }

    @Test fun savedWireGuardRoutesStayNeutral() {
        fun wg(id: String) = Route(id, wg = WgPeer(id, "", emptyList(), "", endpoint = "", allowedIps = emptyList()), checkInternet = true)
        val s = setup.copy(routes = setup.routes + wg("first") + wg("second"), added = listOf("first", "second"))
        // Even old evidence for a route that just stopped being used must not colour its row.
        val v = VpnState(Phase.On, servers = servers + ("first" to srv), stalled = setOf("second"),
            passed = passed(s, "nl", "us", "it", "br", "first"))
        val g = glance(v, s, NET)
        val saved = g.others.filter { it.code == "WG" }
        assertEquals(listOf("WireGuard", "WireGuard"), saved.map { it.name })
        assertTrue(saved.none { it.live || it.working || it.failing || it.missing })
        assertTrue(g.others.last().direct)
        assertEquals(4 to 4, g.ok to g.total)
        assertEquals(0 to 0, g.unchecked to g.missing)
        assertEquals("4/4 routes OK", g.count(false))
        assertEquals(setup.activeRoutes, s.activeRoutes)
        val direct = glance(v, s.copy(defaultRoute = DIRECT, apps = emptyMap()), NET)
        assertEquals(2, direct.others.size)
        assertEquals(0, direct.all)
        assertEquals("", direct.spoken)
        assertFalse(direct.protects)
    }

    @Test fun addedRoutesFollowTheLiveProfile() {
        val home = app.unbraid.data.Profile("Home", "nl", added = listOf("it"))
        val away = app.unbraid.data.Profile("Away", "nl", added = listOf("us"))
        val s = setup.copy(profiles = listOf(home, away), apps = emptyMap(), added = home.added)
        fun names(current: Setup) = glance(VpnState(Phase.On), current).others.map { it.name }
        assertEquals(listOf("Italy"), names(s))
        assertEquals(listOf("United States"), names(s.use("Away")))
    }

    @Test fun aSavedRouteBecomesActiveOnce() {
        val s = setup.copy(added = listOf("idle", "nl"), apps = emptyMap())
        val v = VpnState(Phase.On, servers = servers, passed = all)
        assertEquals(listOf("Sweden"), glance(v, s, NET).others.map { it.name })
        val active = glance(v, s.copy(apps = mapOf("a" to "idle")), NET)
        val row = active.others.single()
        assertEquals("Sweden", row.name)
        assertTrue(row.live && row.failing && row.missing)
        assertEquals(1 to 2, active.ok to active.total)
        assertEquals(1, active.missing)
    }

    @Test fun savedRoutesStayVisibleWhenNotConnected() {
        val s = setup.copy(added = listOf("idle"))
        for (phase in listOf(Phase.Paused, Phase.Off, Phase.Connecting)) {
            val g = glance(VpnState(phase, servers = servers, passed = all, stalled = setOf("idle")), s, NET)
            assertTrue(g.others.any { it.name == "Sweden" })
            assertTrue(g.others.none { it.live || it.working || it.failing || it.missing })
            assertEquals(0 to 0, g.all to g.missing)
            assertNull(g.count(false))
        }
    }

    /**
     * A route used only by a saved website whose rule doesn't apply (printer.lan while the local network bypasses the
     * VPN) still has its tunnel open, so the widget lists it and shows it failing; its website count stays 0.
     */
    @Test fun aRouteWithOnlyANotAppliedWebsiteIsListed() {
        val s = Setup(routes = listOf(r("it", "IT", "Italy")), defaultRoute = DIRECT, sites = mapOf("printer.lan" to "it"))
        assertTrue(s.prefs.lan)
        assertEquals(emptyMap<String, String>(), app.unbraid.data.Sites.applied(s))
        val g = glance(VpnState(Phase.On, servers = mapOf("it" to srv), stalled = setOf("it")), s, NET)
        assertEquals(listOf("Italy"), g.others.map { it.name })
        assertEquals(listOf(true), g.others.map { it.failing })
        assertEquals(listOf(0), g.others.map { it.sites })
        assertEquals(0 to 1, g.ok to g.total)
    }

    @Test fun aRouteFailsWhenItStallsStopsAnsweringKeepsDroppingOrHasNoTunnel() {
        fun down(v: VpnState) = glance(v, setup).let { g -> (listOfNotNull(g.default) + g.others).filter { it.failing }.map { it.code } }
        assertEquals(listOf("IT"), down(VpnState(Phase.On, servers = servers, stalled = setOf("it"))))
        assertEquals(listOf("US"), down(VpnState(Phase.On, servers = servers, notAnswering = setOf("us"))))
        assertEquals(listOf("NL"), down(VpnState(Phase.On, servers = servers, dropping = setOf("nl"))))
        // Mullvad gave Brazil no server; the other routes are untouched.
        assertEquals(listOf("BR"), down(VpnState(Phase.On, servers = servers - "br", stuck = mapOf("mullvad" to false))))
        assertEquals(3 to 4, glance(VpnState(Phase.On, servers = servers, stalled = setOf("it"), passed = all), setup, NET).let { it.ok to it.total })
        // A failure counts, a route nothing checked doesn't.
        assertEquals(Triple(0, 1, 3), glance(VpnState(Phase.On, servers = servers, stalled = setOf("it")), setup, NET).let { Triple(it.ok, it.total, it.unchecked) })
        // A failing route comes first, so no widget hides it below its fold.
        assertEquals(listOf("United States", "Brazil", "Italy", "Direct"), glance(VpnState(Phase.On, servers = servers, notAnswering = setOf("us")), setup).others.map { it.name })
    }

    @Test fun nothingIsLiveOrFailingUnlessConnected() {
        for (p in listOf(Phase.Off, Phase.Connecting, Phase.Paused)) {
            val g = glance(VpnState(p, stalled = setOf("it"), pausedUntil = 99), setup)
            assertTrue((listOfNotNull(g.default) + g.others).none { it.live || it.failing })
            assertEquals(if (p == Phase.Paused) 99L else 0L, g.until)
        }
    }

    @Test fun tailscaleShowsOnlyWhenSetUp() {
        val ts = setup.copy(home = Home(tailscale = true))
        assertEquals(Glance.Ts.None, glance(VpnState(Phase.On, tsState = "Running"), setup).ts)
        assertEquals(Glance.Ts.Up, glance(VpnState(Phase.On, tsState = "Running"), ts).ts)
        assertEquals(Glance.Ts.Down, glance(VpnState(Phase.On, tsState = "NeedsLogin"), ts).ts)
        assertEquals(Glance.Ts.Idle, glance(VpnState(Phase.On, tsState = "Starting"), ts).ts)
        assertEquals(Glance.Ts.Idle, glance(VpnState(Phase.Paused, tsState = "Running"), ts).ts)
    }

    @Test fun directDefaultAndMissingRoutes() {
        val g = glance(VpnState(Phase.On, servers = servers), Setup(routes = listOf(r("us", "US", "United States")), defaultRoute = DIRECT, apps = mapOf("a" to "gone", "b" to DIRECT)))
        assertTrue(g.default!!.direct)
        assertEquals(listOf("United States"), g.others.map { it.name }) // only the saved route, never "gone" or Direct twice
        assertTrue(g.others.single().savedOnly)
        assertEquals(0, g.total)
        assertNull(g.profile)
        // Only when every app goes Direct does running protect nothing.
        assertTrue(g.protects)
        assertFalse(glance(VpnState(Phase.On), Setup(defaultRoute = DIRECT, apps = mapOf("b" to DIRECT))).protects)
    }

    @Test fun ownServersShowTheirKindNotTheirNameAndFailWithoutATunnel() {
        val own = setup.copy(routes = setup.routes + Route("wg", wg = WgPeer("Home box", "k", listOf("10.0.0.2/32"), "p", endpoint = "h:1", allowedIps = listOf("0.0.0.0/0"))), apps = mapOf("a" to "wg"))
        val up = glance(VpnState(Phase.On, servers = mapOf("nl" to srv, "wg" to srv)), own).others.single()
        assertEquals(Triple("WG", "WireGuard", false), Triple(up.code, up.name, up.failing))
        // Restored without its keys it gets no tunnel: its apps are offline, so it doesn't read as working.
        assertTrue(glance(VpnState(Phase.On, servers = mapOf("nl" to srv)), own).others.single().failing)
    }

    @Test fun aTailscaleExitFailsWhileTailscaleIsNotConnected() {
        val ts = setup.copy(routes = setup.routes + Route("ts", tsExit = "100.64.0.9", tsName = "nas"), apps = mapOf("a" to "ts"))
        val all = mapOf("nl" to srv, "ts" to Server("nas", "100.64.0.9", "", "", 0))
        val nl = passed(ts, "nl")
        // A Tailscale exit is never checked here: it works while Tailscale runs with its device online, and isn't known while it starts.
        val online = listOf(app.unbraid.vpn.TsNode("nas", "100.64.0.9", true, inUse = true))
        assertTrue(glance(VpnState(Phase.On, servers = all, tsState = "Running", tsExitNodes = online), ts, NET).others.single().let { !it.failing && it.working })
        assertEquals(Triple(0, 0, 2), glance(VpnState(Phase.On, servers = all, tsState = "Starting"), ts, NET).let { Triple(it.ok, it.total, it.unchecked) })
        val down = glance(VpnState(Phase.On, servers = all, tsState = "NeedsLogin", passed = nl), ts, NET)
        assertTrue(down.others.single().failing)
        assertEquals("Tailscale", down.others.single().name)
        assertEquals(1 to 2, down.ok to down.total)
    }

    /**
     * A Tailscale exit's status counts only for the exit the engine runs for that route now: changed to another device
     * whose status is online, while the engine still runs the old one (the edit not applied yet, or refused), it is not
     * known either way, and the old device's status says nothing of it.
     */
    @Test fun aTailscaleExitCountsOnlyForTheExitTheEngineRuns() {
        val a = "100.64.0.9"; val b = "100.64.0.8"
        fun saved(ip: String) = setup.copy(routes = setup.routes + Route("ts", tsExit = ip, tsName = "nas"), apps = mapOf("a" to "ts"))
        val nodes = listOf(app.unbraid.vpn.TsNode("nas", a, false), app.unbraid.vpn.TsNode("box", b, true, inUse = true))
        val runsA = VpnState(Phase.On, servers = mapOf("nl" to srv, "ts" to Server("nas", a, "", "", 0)), tsState = "Running", tsExitNodes = nodes)
        fun ts(v: VpnState, s: Setup) = glance(v, s, NET).others.single()
        assertTrue(ts(runsA, saved(b)).let { !it.working && !it.failing }) // B saved and online, A still runs
        assertTrue(ts(runsA, saved(a)).let { it.failing && !it.working }) // A saved and runs, reported offline
        val runsB = runsA.copy(servers = runsA.servers + ("ts" to Server("box", b, "", "", 0)))
        assertTrue(ts(runsB, saved(b)).working) // B applied
        assertTrue(ts(runsB, saved(a)).let { !it.working && !it.failing }) // edited back to A, not applied yet
    }

    /** A pass is for the route as it was checked: saved since with another server, or with its check off, it is unknown again. */
    @Test fun aPassHoldsOnlyForTheRouteAsChecked() {
        val v = VpnState(Phase.On, servers = servers, passed = all)
        fun nl(s: Setup) = glance(v, s, NET).default!!
        assertTrue(nl(setup).working)
        // The Netherlands route moved to France while the engine still runs the Netherlands: not known to work.
        val france = setup.copy(routes = setup.routes.map { if (it.id == "nl") it.copy(loc = Location("nord", 74, "FR", "France")) else it })
        assertTrue(nl(france).let { !it.working && !it.failing })
        // Only its colour changed: still the route that was checked.
        assertTrue(nl(setup.copy(routes = setup.routes.map { if (it.id == "nl") it.copy(hue = 5) else it })).working)
        // An own server whose internet check was turned off: its old answer doesn't count.
        val wg = Route("wg", wg = WgPeer("Box", "k", listOf("10.0.0.2/32"), "p", endpoint = "h:1", allowedIps = listOf("0.0.0.0/0")))
        val own = setup.copy(routes = setup.routes + wg, apps = mapOf("a" to "wg"))
        val checked = VpnState(Phase.On, servers = mapOf("nl" to srv, "wg" to srv), passed = passed(own, "nl", "wg"))
        assertTrue(glance(checked, own, NET).others.single().working)
        val off = own.copy(routes = own.routes.map { if (it.id == "wg") it.copy(checkInternet = false) else it })
        assertFalse(glance(checked, off, NET).others.single().working)
    }

    /** A count never reads as "all well" while a route in use isn't checked, and TalkBack claims only checks that happened. */
    @Test fun theCountIsOutOfEveryRouteInUse() {
        // One route answered, two not checked.
        val g = glance(VpnState(Phase.On, servers = servers, passed = passed(setup, "nl")), setup, NET)
        assertEquals(Triple(1, 1, 3), Triple(g.ok, g.total, g.unchecked))
        assertEquals("1/4 OK", g.count(short = true))
        assertEquals("1/4 OK, 3 unchecked", g.count(short = false))
        assertEquals(Glance.Count.Unknown, g.counted)
        assertEquals(", 1 of 4 routes working, 3 not checked", g.spoken)
        // All answered: green.
        glance(VpnState(Phase.On, servers = servers, passed = all), setup, NET).let { assertEquals("4/4 routes OK", it.count(false)); assertEquals(Glance.Count.Good, it.counted) }
        // Two routes with no tunnel: nothing could be checked, and TalkBack says so.
        val keyless = glance(VpnState(Phase.On, servers = servers - "it" - "br", passed = passed(setup, "nl", "us")), setup, NET)
        assertEquals(", 2 of 4 routes working, 2 not connected", keyless.spoken)
        assertEquals(Glance.Count.Bad, keyless.counted)
        assertEquals(", 2 of 4 routes working, 1 not answering, 1 not checked", glance(VpnState(Phase.On, servers = servers, stalled = setOf("it"), passed = passed(setup, "nl", "us")), setup, NET).spoken)
        // Nothing known: no count.
        glance(VpnState(Phase.On, servers = servers), setup, NET).let { assertNull(it.count(true)); assertEquals(", routes not checked", it.spoken) }
    }

    /** A saved website puts its route in use, as in the engine, whether its rule applies or not; only applied ones count as its websites. */
    @Test fun aWebsiteTheEngineLeavesOutStillPutsItsRouteInUse() {
        val s = Setup(routes = listOf(r("nl", "NL", "Netherlands"), r("it", "IT", "Italy")), defaultRoute = "nl", sites = mapOf("printer.lan" to "it"))
        val g = glance(VpnState(Phase.On, servers = mapOf("nl" to srv, "it" to srv)), s, NET)
        assertEquals(listOf("Italy" to 0), g.others.map { it.name to it.sites })
        assertEquals(2, g.all)
    }

    /**
     * A route in use only as another's Via entry, or only for a speed test, opens its tunnel too: the widget lists it and
     * counts it, as the engine does ([Setup.activeRoutes]).
     */
    @Test fun aRouteUsedOnlyAsAViaEntryOrForASpeedTestIsShownAndCounted() {
        val s = Setup(routes = listOf(r("nl", "NL", "Netherlands"), r("us", "US", "United States"), r("br", "BR", "Brazil")), defaultRoute = "us", apps = mapOf("a" to "us"))
        // Brazil opens only for a speed test; the United States goes through the Netherlands.
        val t = s.copy(testing = setOf("br"), routes = s.routes.map { if (it.id == "us") it.copy(via = "nl") else it })
        val v = VpnState(Phase.On, servers = mapOf("nl" to srv, "us" to srv, "br" to srv), passed = passed(t, "nl", "us", "br"))
        val g = glance(v, t, NET)
        assertEquals(listOf("Brazil", "Netherlands"), g.others.map { it.name })
        assertEquals(listOf(0, 0), g.others.map { it.apps }) // neither carries an app of its own; their tunnels are open all the same
        assertEquals(3 to 3, g.ok to g.total)
        assertEquals("3/3 routes OK", g.count(short = false))
    }

    /** A route only websites use is in use: listed, counted and checked like one with apps. */
    @Test fun aRouteOnlyWebsitesUseIsShown() {
        val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("it", Location("nord", 106, "IT", "Italy"))), defaultRoute = "nl",
            sites = mapOf("example.com" to "it", "bank.example" to app.unbraid.data.DIRECT))
        val srv = app.unbraid.data.Server("x", "x", "10.0.0.1", "k", 1)
        val g = glance(VpnState(Phase.On, servers = mapOf("nl" to srv)), s)
        assertEquals(listOf("Italy", "Direct"), g.others.map { it.name })
        assertEquals(listOf(1, 1), g.others.map { it.sites })
        assertEquals(Triple(0, 1, 1), Triple(g.ok, g.total, g.unchecked)) // Italy has no tunnel yet; nothing checked the Netherlands
        assertEquals("1 website", app.unbraid.vpn.usesLabel(0, 1)); assertEquals("2 apps · 3 websites", app.unbraid.vpn.usesLabel(2, 3)); assertEquals("0 apps", app.unbraid.vpn.usesLabel(0, 0))
        assertEquals("1 app, 2 sites", app.unbraid.vpn.usesLabel(1, 2, short = true)); assertEquals("2 websites", app.unbraid.vpn.usesLabel(0, 2, short = true))
        // Tailscale against the user's own server is tagged HS.
        assertFalse(g.hs); assertTrue(glance(VpnState(Phase.On), s.copy(home = Home(tailscale = true, tsControlUrl = "https://hs.example"))).hs)
    }
}
