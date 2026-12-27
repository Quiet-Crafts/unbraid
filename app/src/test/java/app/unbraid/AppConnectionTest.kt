package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Location
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.RestoreTraffic.AppPath
import app.unbraid.data.RestoreTraffic.AppRule
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsProfile
import app.unbraid.ui.AppRoutes
import app.unbraid.ui.appAdvice
import app.unbraid.ui.appProtocols
import app.unbraid.ui.appRouteCheck
import app.unbraid.ui.savedAppChoice
import app.unbraid.ui.savedOnly
import app.unbraid.vpn.AppExplanation
import app.unbraid.vpn.Health
import app.unbraid.vpn.NbStatus
import app.unbraid.vpn.TsNode
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.unconfirmedRules
import org.junit.Assert.*
import org.junit.Test

class AppConnectionTest {
    private val reader = "org.reader"
    private val r = Route("north", Location(country = "North"))
    private val s = Setup(routes = listOf(r), defaultRoute = r.id)
    private val server = Server("Test", "test.example", "203.0.113.1", "", 0)
    private val on = VpnState(VpnState.Phase.On, servers = mapOf(r.id to server), engine = 3)

    @Test fun savedChoiceKeepsAnExplicitDefaultAndTheOriginalChoiceOfAHeldApp() {
        assertEquals("Follows default → Route North", savedAppChoice(s, reader))
        val held = AppRoutes(s.copy(apps = mapOf(reader to r.id))) { null }
        assertTrue(held.held(reader))
        assertEquals("Route North", savedAppChoice(held.saved, reader))
        val same = s.copy(routes = listOf(r, r.copy(id = "also", loc = r.loc.copy(provider = "mullvad"))))
        assertNotEquals(savedAppChoice(same, reader), savedAppChoice(same.copy(defaultRoute = "also"), reader))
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
}
