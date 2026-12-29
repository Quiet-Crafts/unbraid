package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Filter
import app.unbraid.data.Location
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.RestoreTraffic.AppPath
import app.unbraid.data.RestoreTraffic.AppRule
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsProfile
import app.unbraid.data.WgPeer
import app.unbraid.support.Report
import app.unbraid.ui.AppInfo
import app.unbraid.ui.AppRoutes
import app.unbraid.ui.appAdvice
import app.unbraid.ui.appProtocols
import app.unbraid.ui.appRouteCheck
import app.unbraid.ui.appRouteLabels
import app.unbraid.ui.appRowChoice
import app.unbraid.ui.appRuleSummary
import app.unbraid.ui.appRules
import app.unbraid.ui.chooseAppRoute
import app.unbraid.ui.directChoiceNote
import app.unbraid.ui.duplicateAppLabels
import app.unbraid.ui.routeState
import app.unbraid.ui.savedAppChoice
import app.unbraid.ui.savedOnly
import app.unbraid.ui.showAppPackage
import app.unbraid.vpn.AppExplanation
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Health
import app.unbraid.vpn.NbStatus
import app.unbraid.vpn.TsNode
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.glance
import app.unbraid.vpn.noticeRoute
import app.unbraid.vpn.unconfirmedRules
import org.junit.Assert.*
import org.junit.Test

class AppConnectionTest {
    private val reader = "org.reader"
    private val r = Route("north", Location(country = "North"))
    private val s = Setup(routes = listOf(r), defaultRoute = r.id)
    private val server = Server("Test", "test.example", "203.0.113.1", "", 0)
    private val on = VpnState(VpnState.Phase.On, servers = mapOf(r.id to server), engine = 3)

    @Test fun undoRestoresTheExactChoiceUntilAnotherChange() {
        val signer = AppIdentity("current", emptySet())
        val app = AppInfo(reader, "Reader", false, 1, signer)
        for ((from, to) in listOf(null to r.id, r.id to null, DIRECT to BLOCK, BLOCK to DIRECT)) {
            val before = s.chooseAppRoute(null, reader, from, signer)
            val saved = before.chooseAppRoute(null, reader, to, signer)
            val offer = AppRoutes(before) { signer }.undoFor(app, saved)!!
            assertEquals(to, offer.chosen)
            assertEquals(before, saved.chooseAppRoute(offer.profileName, offer.pkg, offer.previous, signer))
            assertTrue(offer.current(saved))
            assertFalse(offer.current(saved.copy(defaultRoute = DIRECT)))
            assertFalse(offer.current(saved.copy()))
        }
    }

    @Test fun noUndoForAHeldOrWaitingAppOrAMissingRoute() {
        val signer = AppIdentity("current", emptySet())
        val app = AppInfo(reader, "Reader", false, 1, signer)
        val before = s.chooseAppRoute(null, reader, r.id, signer)
        val blocked = before.chooseAppRoute(null, reader, BLOCK, null)
        assertNull(AppRoutes(before) { null }.undoFor(app, blocked))
        val waiting = before.copy(waiting = setOf(reader), waitingUntil = 50)
        assertNull(AppRoutes(waiting) { signer }.undoFor(app, waiting.chooseAppRoute(null, reader, BLOCK, null)))
        val missing = before.copy(apps = mapOf(reader to "gone"))
        assertNull(AppRoutes(missing) { signer }.undoFor(app, blocked))
    }

    @Test fun noUndoWhenChoosingDirectClearsADnsException() {
        val signer = AppIdentity("current", emptySet())
        val app = AppInfo(reader, "Reader", false, 1, signer)
        val filter = Filter(id = "quad9", directApps = true, apps = mapOf(reader to false))
        val before = s.copy(apps = mapOf(reader to BLOCK), prefs = Prefs(filter = filter))
        val saved = before.chooseAppRoute(null, reader, DIRECT, signer)
        assertFalse(reader in saved.prefs.filter.apps)
        assertNull(AppRoutes(before) { signer }.undoFor(app, saved))
    }

    @Test fun appRulesCountOnlyInstalledChoicesWhileDirectIncludesFollowers() {
        val signer = AppIdentity("current", emptySet())
        val installed = listOf("one", "two", "three", reader, "system").mapIndexed { i, pkg -> AppInfo(pkg, pkg, pkg == "system", i, signer) }
        val direct = s.copy(defaultRoute = DIRECT, apps = mapOf(reader to DIRECT, "system" to BLOCK, "gone" to BLOCK),
            appSigners = mapOf(reader to signer.current))
        val routes = AppRoutes(direct) { signer }
        val rules = routes.saved.appRules(installed)
        assertEquals(setOf(reader, "system"), rules)
        assertEquals("2 app rules · 1 blocked", routes.appRuleSummary(rules))
        assertEquals(4, installed.count { routes.effective.routeOf(it.pkg) == DIRECT })
        assertEquals(rules, direct.copy(defaultRoute = r.id).appRules(installed))
        assertEquals("2 app rules · 1 blocked · 1 held", AppRoutes(direct) { null }.appRuleSummary(rules))
    }

    @Test fun appRulesIncludeAPinToTheViewedProfilesDefault() {
        val trip = Profile("Trip", r.id, apps = mapOf(reader to r.id), appSigners = mapOf(reader to "current"))
        val routes = AppRoutes(s.copy(profiles = listOf(trip)), "Trip") { AppIdentity("current", emptySet()) }
        val installed = listOf(AppInfo(reader, "Reader", false, 1))
        assertTrue(s.appRules(installed).isEmpty())
        assertEquals("1 app rule", routes.appRuleSummary(routes.saved.appRules(installed)))
    }

    @Test fun onlyChoosingDirectTakesAnOrdinaryFollowerOutside() {
        val signer = AppIdentity("current", emptySet())
        val app = AppInfo(reader, "Reader", false, 1, signer)
        val direct = s.copy(defaultRoute = DIRECT)
        fun note(setup: Setup) = directChoiceNote(AppRoutes(setup) { signer }, app, lockdown = false, sharedUid = false)
        fun excluded(setup: Setup) = Compiler.mayExclude(setup, reader, setOf(reader)) { signer }
        assertNull(note(s))
        assertFalse(excluded(direct))
        assertEquals("‘Follow default’ keeps website rules and home access. Direct takes this app out of unbraid.", note(direct))
        val chosen = direct.chooseAppRoute(null, reader, DIRECT, signer)
        assertTrue(excluded(chosen))
        assertNull(note(chosen))
        assertEquals(note(direct), note(chosen.chooseAppRoute(null, reader, null, signer)))
    }

    @Test fun noDirectNoteWhenExclusionIsUncertain() {
        val signer = AppIdentity("current", emptySet())
        val app = AppInfo(reader, "Reader", false, 1, signer)
        val direct = s.copy(defaultRoute = DIRECT)
        fun note(setup: Setup = direct, shown: AppInfo = app, profile: String? = null, lockdown: Boolean = false, shared: Boolean = false) =
            directChoiceNote(AppRoutes(setup, profile) { shown.identity }, shown, lockdown, shared)
        assertNull(note(shared = true))
        assertNull(note(lockdown = true))
        assertNull(note(shown = app.copy(identity = null)))
        assertNull(note(direct.copy(apps = mapOf(reader to DIRECT))))
        assertNull(note(direct.copy(profiles = listOf(Profile("Trip", DIRECT))), profile = "Trip"))
        val filter = Filter(id = "quad9", directApps = true)
        assertNull(note(direct.copy(prefs = Prefs(filter = filter))))
        for (on in listOf(true, false)) assertNull(note(direct.copy(prefs = Prefs(filter = filter.copy(apps = mapOf(reader to on))))))
        val proxy = Socks5Profile("Proxy", "127.0.0.1", 10808, reader, "a".repeat(64))
        assertNull(note(direct.copy(routes = listOf(r.copy(socks5 = proxy)), apps = mapOf("other" to r.id))))
    }

    @Test fun appRowsShowTheSavedChoiceUnlessTheAppIsHeld() {
        val chosen = s.copy(apps = mapOf(reader to r.id), appSigners = mapOf(reader to "current"))
        fun row(setup: Setup, identity: AppIdentity? = AppIdentity("current", emptySet())) =
            appRowChoice(AppRoutes(setup) { identity }, reader, setup.appRouteLabels().getValue(setup.routeOf(reader)))
        assertEquals("Follows default → Route North", row(s))
        assertEquals("Chosen · Route North", row(chosen))
        assertEquals("Blocked until you choose a route", row(chosen, null))
        val named = chosen.copy(routes = listOf(r.copy(loc = r.loc.copy(country = "Direct"))))
        assertEquals("Chosen · Route Direct", row(named))
        assertEquals("Route Direct, chosen", routeState(named, reader))
        assertEquals("Chosen · Direct", row(chosen.copy(apps = mapOf(reader to DIRECT))))
    }

    @Test fun rowsReuseOneLabelPerSavedDestination() {
        val setup = s.copy(apps = mapOf("a" to DIRECT, "b" to BLOCK, "c" to DIRECT, "d" to "gone"))
        assertEquals(mapOf(r.id to "Route North", DIRECT to "Direct", BLOCK to "Block", "gone" to "Missing route"), setup.appRouteLabels())
    }

    @Test fun aHiddenNamesakeStillCallsForThePackage() {
        val app = AppInfo(reader, "Books", false, 1)
        val duplicates = duplicateAppLabels(listOf(app, app.copy(pkg = "other", system = true)))
        assertTrue(showAppPackage(app, false, duplicates, ""))
        assertFalse(showAppPackage(app, false, emptySet(), "Books"))
        assertTrue(showAppPackage(app, false, emptySet(), "ORG."))
        assertTrue(showAppPackage(app, true, emptySet(), ""))
        assertTrue(showAppPackage(app.copy(system = true), false, emptySet(), ""))
    }

    @Test fun savedChoiceKeepsAnExplicitDefaultAndTheOriginalChoiceOfAHeldApp() {
        assertEquals("Follows default → Route North", savedAppChoice(s, reader))
        val held = AppRoutes(s.copy(apps = mapOf(reader to r.id))) { null }
        assertTrue(held.held(reader))
        assertEquals("Route North", savedAppChoice(held.saved, reader))
        val same = s.copy(routes = listOf(r, r.copy(id = "also", loc = r.loc.copy(provider = "mullvad"))),
            apps = mapOf("a" to r.id, "b" to "also"))
        assertNotEquals(savedAppChoice(same, reader), savedAppChoice(same.copy(defaultRoute = "also"), reader))
        val labels = same.appRouteLabels()
        assertEquals("Route North · Nord, chosen", routeState(same, "a", labels.getValue(r.id)))
        assertEquals("Route North · Mullvad, chosen", routeState(same, "b", labels.getValue("also")))
        val mesh = Route("t", tsExit = "100.101.102.103")
        assertEquals("Follows default → Route Tailscale exit", savedAppChoice(Setup(routes = listOf(mesh), defaultRoute = mesh.id), reader))
    }

    @Test fun routeNamesAreDistinctFromDirectAndBlock() {
        for (name in listOf("Direct", "Blocked")) {
            val route = r.copy(ss = SsProfile(name, "203.0.113.1", 8388, "aes-256-gcm", "test"))
            val setup = s.copy(routes = listOf(route), apps = mapOf(reader to r.id))
            assertEquals("Route $name", savedAppChoice(setup, reader))
            assertEquals("TCP · Route $name\nUDP · Route $name", setup.appProtocols(reader, AppPath(AppRule.App, r.id, false, false, false)))
        }
        assertEquals("Direct", savedAppChoice(s.copy(apps = mapOf(reader to DIRECT)), reader))
        assertEquals("Block", savedAppChoice(s.copy(apps = mapOf(reader to BLOCK)), reader))
        assertEquals("TCP · Direct\nUDP · Direct", s.appProtocols(reader, AppPath(AppRule.Outside, DIRECT, false, false, false)))
        assertEquals("TCP · Blocked\nUDP · Blocked", s.appProtocols(reader, AppPath(AppRule.Block, BLOCK, true, false, false)))
    }

    @Test fun bothProtocolsFollowTheSpareServerLink() {
        val main = app.unbraid.data.Manual.parseRelay("hy2://demo@home.test#Home")
        val spare = app.unbraid.data.Manual.parseRelay("anytls://demo@work.test#Work")
        val route = Route("a", own = "one", relay = main, spare = "two")
        val setup = Setup(routes = listOf(route), defaultRoute = "a", servers = listOf(OwnServer("one", relay = main), OwnServer("two", relay = spare)))
        val path = AppPath(AppRule.App, "a", false, false, false)
        assertEquals("TCP · Route Home\nUDP · Route Home", setup.appProtocols(reader, path))
        val way = "Route Home on spare Work · AnyTLS"
        assertEquals("TCP · $way\nUDP · $way", setup.appProtocols(reader, path, mapOf("a" to server.copy(spare = "two"))))
    }

    @Test fun anIdenticalLabelCannotHideASiblingsChoice() {
        val box = SsProfile("Home", "203.0.113.1", 8388, "aes-256-gcm", "test")
        val setup = s.copy(routes = listOf(r.copy(ss = box), Route("two", ss = box.copy(server = "203.0.113.2"))))
        assertEquals("Follows default → Route Home · Shadowsocks", savedAppChoice(setup, reader))
        val lines = setup.appProtocols(reader, AppPath(AppRule.App, "two", false, false, true))
        assertEquals("A different route with the same name applies.\nTCP · Route Home · Shadowsocks\nUDP · Route Home · Shadowsocks", lines)
    }

    @Test fun aDraftOrStoppedConnectionNeverExplainsLiveRules() {
        val blocked = s.copy(apps = mapOf(reader to BLOCK), profiles = listOf(Profile("Trip", DIRECT)))
        val live = AppRoutes(blocked) { null }
        assertNull(savedOnly(live, on, false))
        assertEquals("Saved choice only · Trip isn't in use.", savedOnly(AppRoutes(blocked, "Trip") { null }, on, false))
        assertEquals("Trusted Wi-Fi can change home tunnel routing. Only the saved choice is shown.", savedOnly(live, on, true))
        for (phase in listOf(VpnState.Phase.Paused, VpnState.Phase.Off, VpnState.Phase.Connecting)) {
            assertFalse(savedOnly(live, VpnState(phase), false)!!.contains("blocked"))
        }
        fun note(answer: AppExplanation) = appAdvice(answer, s, on, false, false)!!
        val hash = s.hashCode()
        val waiting = on.copy(applied = hash - 1)
        assertEquals("Can't confirm all saved rules yet. Check Routes.", note(waiting.unconfirmedRules(s, hash, s, null)!!))
        assertEquals("⚠ Your latest change isn't in use. Check Routes.", note(waiting.unconfirmedRules(s, hash, blocked, s)!!))
        assertEquals(AppExplanation.Pending, waiting.unconfirmedRules(s, hash, blocked, null))
        assertNull(on.copy(applied = hash).unconfirmedRules(s, hash, s, null))
        assertTrue(note(AppExplanation.Changed).contains("Reopen"))
        assertTrue(note(AppExplanation.Tailscale).contains("Can't confirm"))
        assertEquals("Can't tell which rule would apply.", note(AppExplanation.Unknown))
    }

    @Test fun aRefusedRetryCanLeaveTheSavedSetupInUse() {
        val hash = s.hashCode()
        for (published in listOf(hash, hash - 1)) {
            assertEquals(AppExplanation.Partial, on.copy(applied = published).unconfirmedRules(s, hash, s, s))
        }
    }

    @Test fun aRouteCheckNeedsTheSameRouteEngineAndNetwork() {
        val pass = Health.Passed(3, 5, mapOf(r.id to Health.checkedAs(r)))
        val vpn = on.copy(passed = pass)
        assertTrue(appRouteCheck(r, vpn, 5, false).startsWith("✓"))
        assertEquals("No current route check.", appRouteCheck(r, vpn, 5, true))
        assertEquals("No current route check.", appRouteCheck(r, vpn.copy(engine = 4), 5, false))
        assertEquals("No current route check.", appRouteCheck(r, vpn, 6, false))
        assertEquals("No current route check.", appRouteCheck(r, vpn.copy(passed = pass.copy(net = 0)), 0, false))
        assertEquals("No current route check.", appRouteCheck(r.copy(loc = Location(country = "South")), vpn, 5, false))
        val miss = on.copy(passed = pass.copy(routes = emptyMap(), failed = pass.routes))
        assertTrue(appRouteCheck(r, miss, 5, false).contains("didn't answer"))
        assertTrue(appRouteCheck(r, miss.copy(stalled = setOf(r.id)), 5, false).contains("stopped answering"))
    }

    @Test fun meshEvidenceNamesOnlyTheMatchingExitAndIdleIsNotOffline() {
        val ts = r.copy(tsExit = server.host)
        val vpn = on.copy(tsState = "Running", tsExitNodes = listOf(TsNode("Exit", server.host, false)))
        assertTrue(appRouteCheck(ts, vpn, 5, false).contains("offline"))
        assertEquals("No current route check.", appRouteCheck(ts.copy(tsExit = "changed"), vpn, 5, false))
        val nb = r.copy(nbExit = server.host)
        val node = NbStatus.ExitNode(server.host, "Exit", selected = true)
        val idle = on.copy(nb = NbStatus("running", exitNodes = listOf(node)))
        assertEquals("No current route check.", appRouteCheck(nb, idle, 5, false))
        val connected = idle.copy(nb = NbStatus("running", exitNodes = listOf(node.copy(online = true))))
        val online = vpn.copy(tsExitNodes = listOf(TsNode("Exit", server.host, true, inUse = true)))
        for (net in listOf(5L, 6L)) {
            assertEquals("Last NetBird report · exit connected", appRouteCheck(nb, connected, net, false))
            assertEquals("Last Tailscale report · exit online", appRouteCheck(ts, online, net, false))
        }
    }

    @Test fun heldAndBlockedAppsExplainTheLocalAndInboundExceptions() {
        val p = AppPath(AppRule.Block, BLOCK, blocked = true, tcpOnly = false, shared = true)
        val open = s.copy(prefs = Prefs(lan = true, blockLan = false))
        for (held in listOf(false, true)) {
            val answer = AppExplanation.Ready(p, held)
            val note = appAdvice(answer, open, on, true, false)!!
            assertTrue(note.contains("Some local addresses may bypass this block."))
            assertTrue(note.contains("Tailscale"))
            assertEquals(held, note.contains("Choose a route"))
            assertFalse(note.contains("until"))
            assertFalse(appAdvice(answer, open, on.copy(lockdown = true), false, false)!!.contains("local addresses"))
            assertFalse(appAdvice(answer, open.copy(prefs = Prefs(lan = true, blockLan = true)), on, false, false)!!.contains("local addresses"))
        }
    }

    @Test fun missingConfigLocalPermissionAndProxyPolicyHaveDifferentNextSteps() {
        val p = AppPath(AppRule.App, r.id, blocked = false, tcpOnly = true, shared = false)
        fun note(route: Route?, missing: Boolean = false, vpn: VpnState = on) =
            appAdvice(AppExplanation.Ready(p, false), s.copy(routes = listOfNotNull(route)), vpn, false, missing).orEmpty()
        val lan = r.copy(ss = SsProfile("Box", "192.168.1.1", 8388, "aes-256-gcm", "test"))
        assertTrue(note(null).contains("missing"))
        assertTrue(note(lan.copy(keyless = true)).contains("config again"))
        assertTrue(note(lan, true).contains("Nearby devices"))
        assertFalse(note(r, true).contains("Nearby devices"))
        val proxy = Socks5Profile("Proxy", "127.0.0.1", 10808, "org.proxy", "a".repeat(64))
        assertTrue(note(r.copy(socks5 = proxy.copy(needsConfirmation = true))).contains("Confirm"))
        assertTrue(note(r.copy(socks5 = proxy), vpn = on.copy(lockdown = true)).contains("Block connections without VPN"))
    }

    @Test fun eachProtocolNamesTheActiveSpareOnceWhenAnotherRouteUsesTheSameMain() {
        val wg = WgPeer("Atlas", "private", listOf("10.0.0.2/32"), "public", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val main = Route("r", own = "a", wg = wg, spare = "b")
        val plain = main.copy(id = "plain", spare = null)
        val second = wg.copy(name = "Second", publicKey = "second", endpoint = "192.0.2.2:51820")
        val s = Setup(routes = listOf(main, plain), defaultRoute = plain.id, apps = mapOf(reader to main.id),
            servers = listOf(OwnServer("a", wg = wg), OwnServer("b", wg = second)))
        val live = mapOf(main.id to server.copy(spare = "b"))
        val path = AppPath(AppRule.App, main.id, false, false, false)
        assertEquals("Route Atlas · spare Second", savedAppChoice(s, reader))
        assertEquals("Follows default → Route Atlas · no spare", savedAppChoice(s, "other"))
        val way = "Route Atlas on spare Second · WireGuard"
        assertEquals("TCP · $way\nUDP · $way", s.appProtocols(reader, path, live))
    }

    @Test fun liveLabelsFollowTheServerAndTheSavedChoiceStaysPut() {
        val ss = SsProfile("192.0.2.3", "192.0.2.3", 443, "method", "pass", plugin = "obfs-local")
        val wg = WgPeer("Main", "private", listOf("10.0.0.2/32"), "public", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val main = Route("r", own = "a", wg = wg, spare = "b")
        val s = Setup(routes = listOf(main), defaultRoute = DIRECT, apps = mapOf(reader to "r"),
            servers = listOf(OwnServer("a", wg = wg), OwnServer("b", ss = ss)))
        val live = mapOf("r" to server.copy(spare = "b"))
        val vpn = VpnState(VpnState.Phase.On, servers = live)
        assertEquals("SS 1, on spare server (Shadowsocks)", noticeRoute(s, main, live, 1))
        val group = main.withSpares(listOf("c", "b"))
        val many = s.copy(routes = listOf(group), servers = s.servers + OwnServer("c", wg = wg.copy(name = "First spare")))
        assertEquals("SS 1, on spare server 2 of 2 (Shadowsocks)", noticeRoute(many, group, live, 1))
        assertTrue("Own Shadowsocks on spare" in Report.build("1", "foss", "17", "Tablet", many, vpn, many, null))
        val widget = glance(vpn, s).others.single()
        assertEquals("SS", widget.code)
        assertEquals("Spare · Shadowsocks", widget.name)
        val report = Report.build("1", "foss", "17", "Tablet", s, vpn, s, null)
        assertTrue("Own Shadowsocks on spare" in report && ss.name !in report)
        assertEquals("Route Main", savedAppChoice(s, reader))
        val path = AppPath(AppRule.App, main.id, false, true, false)
        assertEquals("TCP · Route Main on spare 192.0.2.3 · Shadowsocks\nUDP · Not available. Calls may fail.",
            s.appProtocols(reader, path, live))
        assertEquals("WG 1", noticeRoute(s, main, emptyMap(), 1))
        val answer = AppExplanation.Ready(path, false)
        val local = ss.copy(server = "192.168.1.1")
        val lan = s.copy(servers = listOf(OwnServer("b", ss = local)))
        assertTrue("Nearby devices" in appAdvice(answer, lan, vpn, false, true).orEmpty())
        val publicSpare = s.copy(routes = listOf(main.copy(wg = wg.copy(endpoint = "192.168.1.1:51820"))))
        assertNull(appAdvice(answer, publicSpare, vpn, false, true))
    }
}
