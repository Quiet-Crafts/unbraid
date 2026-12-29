package app.unbraid

import app.unbraid.data.DIRECT
import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.WgPeer
import app.unbraid.ui.connectedHeader
import app.unbraid.ui.connectedLabel
import app.unbraid.ui.currentExitReport
import app.unbraid.ui.defaultAlert
import app.unbraid.ui.exitText
import app.unbraid.ui.failedExits
import app.unbraid.ui.ownFailures
import app.unbraid.ui.ownWarning
import app.unbraid.ui.publishExits
import app.unbraid.ui.recoveredExit
import app.unbraid.ui.spareChoice
import app.unbraid.ui.spareLine
import app.unbraid.ui.spareOffInfo
import app.unbraid.vpn.ExitCheck
import app.unbraid.vpn.ExitReport
import app.unbraid.vpn.Health
import app.unbraid.vpn.VpnState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OwnRouteStatusTest {
    private val own = Route("one", ovpn = OvpnProfile("Home", "remote 192.0.2.1 443"), checkInternet = true)
    private val other = Route("two", ovpn = OvpnProfile("Work", "remote 192.0.2.2 443"), checkInternet = true)
    private val running = Setup(routes = listOf(own, other), defaultRoute = own.id, apps = mapOf("app" to other.id))
    private val servers = running.routes.associate { it.id to Server(it.name, it.name, "", "", 0) }
    private val checked = running.routes.associate { it.id to listOf(it.id) }
    private val missed = checkNotNull(Health.round(null, 2, 11L, checked, setOf(own.id), running::route))
    private val down = VpnState(VpnState.Phase.On, engine = 2, servers = servers, notAnswering = setOf(own.id), passed = missed)

    @Test fun aSavedSpareSaysWhenItCannotTakeOver() {
        val route = own.copy(own = "a", spare = "b")
        val spare = OwnServer("b", ovpn = other.ovpn)
        val s = running.copy(routes = listOf(route), servers = listOf(OwnServer("a", ovpn = route.ovpn), spare))
        assertEquals("None", s.spareChoice(route.copy(spare = null)))
        assertEquals("Work", s.spareChoice(route))
        assertEquals("Checks off · Work", s.spareChoice(route.copy(checkInternet = false)))
        assertEquals("Needs its config · Work", s.copy(servers = listOf(spare.copy(keyless = true))).spareChoice(route))
        assertEquals("Unavailable · Work", s.spareChoice(route.copy(via = "missing")))
    }

    @Test fun aRouteRowNamesItsSpareAndWhyItIsOff() {
        val route = own.copy(own = "a", spare = "b")
        val spare = OwnServer("b", ovpn = other.ovpn)
        val s = running.copy(routes = listOf(route), servers = listOf(OwnServer("a", ovpn = route.ovpn), spare))
        fun line(r: Route, setup: Setup = s, live: Map<String, Server> = emptyMap()) = setup.spareLine(r, live)?.let { it.text to it.warn }
        assertEquals(null, line(route.copy(spare = null)))
        assertEquals("Spare: Work" to false, line(route))
        assertEquals("Using spare: Work" to false, line(route, live = mapOf(route.id to Server("Work", "Work", "", "", 0, spare = "b"))))
        assertEquals("Spare off: no internet check" to true, line(route.copy(checkInternet = false)))
        assertEquals("Add the spare server’s settings again" to true, line(route, s.copy(servers = listOf(spare.copy(keyless = true)))))
        assertEquals("Spare unusable: check settings" to true, line(route.copy(via = "missing")))
        assertEquals(null, line(route.copy(keyless = true)))
        // Beside a twin the name already says which spare: it isn't given twice.
        assertEquals(null, line(route, s.copy(routes = listOf(route, route.copy(id = "two", spare = null)))))
        assertTrue("Use Work first" in spareOffInfo("Work").lead)
        assertFalse("first" in spareOffInfo(null).lead)
    }

    @Test fun aLaterSpareShowsItsPositionAndThePickerNamesTheOneWithoutKeys() {
        val route = own.copy(own = "a", spare = "b", moreSpares = listOf("c"), fastest = true)
        val s = running.copy(routes = listOf(route), servers = listOf(OwnServer("a", ovpn = route.ovpn),
            OwnServer("b", ovpn = own.ovpn, keyless = true), OwnServer("c", ovpn = other.ovpn)))
        assertEquals("Needs its config · Home", s.spareChoice(route, "b"))
        assertEquals("Work", s.spareChoice(route, "c"))
        assertEquals("1 of 2 spares ready · check settings", s.spareLine(route, emptyMap())?.text)
        val live = mapOf(route.id to servers.getValue(other.id).copy(spare = "c"))
        assertEquals("Using spare 2 of 2 · Work", s.spareLine(route, live)?.text)
        assertEquals("Using spare 1 of 2 · Work", s.spareLine(route.withSpares(listOf("c", "b")), live)?.text)
    }

    @Test fun onlyAConfirmedFailureOfTheCurrentExitCounts() {
        fun failed(v: VpnState = down, s: Setup = running, net: Long? = 11L) = ownFailures(v, s, net)
        assertEquals(setOf(own.id), failed())
        assertTrue(failed(down.copy(notAnswering = emptySet())).isEmpty())
        assertTrue(failed(down.copy(passed = null)).isEmpty())
        assertTrue(failed(down.copy(phase = VpnState.Phase.Paused)).isEmpty())
        assertTrue(failed(down.copy(servers = servers - own.id)).isEmpty())
        assertTrue(failed(down.copy(engine = 3)).isEmpty())
        assertTrue(failed(net = 12L).isEmpty())
        assertTrue(failed(down.copy(passed = missed.copy(net = 0L)), net = 0L).isEmpty())
        assertTrue(failed(s = running.copy(defaultRoute = other.id)).isEmpty())
        val disabled = own.copy(checkInternet = false)
        val sample = missed.copy(failed = mapOf(own.id to Health.checkedAs(disabled)))
        assertTrue(failed(down.copy(passed = sample), running.copy(routes = listOf(disabled))).isEmpty())
        val renamed = own.copy(ovpn = own.ovpn?.copy(name = "New name"))
        assertEquals(setOf(own.id), failed(s = running.copy(routes = listOf(renamed))))
        assertTrue(ownWarning(true, renamed, failed(), down))
        val replacement = own.copy(ovpn = other.ovpn)
        assertTrue(failed(s = running.copy(routes = listOf(replacement))).isEmpty())
        assertFalse(ownWarning(true, replacement, failed(), down))
        assertFalse(ownWarning(false, own, failed(), down))
    }

    @Test fun onlyMatchingLiveAndSavedDefaultsGetTheDirectSubtitle() {
        val pause = "Tap to pause or disconnect"
        assertEquals("Connected" to "Default · Direct · $pause", connectedHeader(DIRECT, DIRECT, active = true, compact = false))
        assertEquals("Connected" to "Default · Direct", connectedHeader(DIRECT, DIRECT, active = true, compact = true))
        assertEquals("Connected" to pause, connectedHeader(DIRECT, DIRECT, active = false, compact = false))
        assertEquals("Connected" to pause, connectedHeader(DIRECT, null, active = true, compact = false))
        assertEquals("Connected" to pause, connectedHeader(DIRECT, own.id, active = true, compact = false))
        assertEquals("Connected" to pause, connectedHeader(own.id, DIRECT, active = true, compact = false))
        assertEquals("Protected" to pause, connectedHeader(own.id, own.id, active = true, compact = false))
        assertEquals("00:01:02", connectedLabel("00:01:02", 0, connectedTitle = true))
        assertEquals("1 route waiting", connectedLabel("00:01:02", 1, connectedTitle = true))
    }

    @Test fun onlyTheLiveDefaultChangesTheHeader() {
        val failed = ownFailures(down, running, 11L)
        val warning = ownWarning(true, own, failed, down)
        assertTrue(warning)
        assertFalse(ownWarning(true, other, failed, down))
        assertEquals("VPN on" to "⚠ Default route isn’t answering", defaultAlert(own.id, running, warning, null))
        assertNull(defaultAlert(own.id, running, warning, "Changing Mullvad location…"))
        val exception = running.copy(defaultRoute = other.id, apps = mapOf("app" to own.id))
        assertEquals(failed, ownFailures(down, exception, 11L))
        assertNull(defaultAlert(own.id, exception, warning, null))
        assertNull(defaultAlert(other.id, exception, ownWarning(true, other, failed, down), null))
    }

    @Test fun aWireGuardRenameKeepsTheExitAddressOnlyForTheSameTunnel() {
        val server = Server("Old", "192.0.2.1", "", "peer", 0)
        val renamed = server.copy(name = "New")
        val wg = WgPeer(renamed.name, "private", listOf("10.0.0.2/32"), server.publicKey, endpoint = "${server.host}:51820", allowedIps = listOf("0.0.0.0/0"))
        val s = Setup(routes = listOf(Route(own.id, wg = wg)), defaultRoute = own.id)
        val vpn = VpnState(VpnState.Phase.On, engine = 2, servers = mapOf(own.id to renamed))
        val report = ExitReport("192.0.2.10", 1L, 2, server, 11L)
        val samples = mapOf(own.id to report)
        assertEquals(report, currentExitReport(report, vpn, own.id, 11L, false))
        assertEquals(samples, publishExits(samples, emptyMap(), vpn, s, 11L))
        assertEquals(samples, publishExits(emptyMap(), samples, vpn, s, 11L))
        assertNull(currentExitReport(report, vpn.copy(engine = 3), own.id, 11L, false))
        assertNull(currentExitReport(report, vpn, own.id, 12L, false))
        for (changed in listOf(renamed.copy(host = "192.0.2.2"), renamed.copy(publicKey = "other"), renamed.copy(spare = "backup"))) {
            assertNull(currentExitReport(report, vpn.copy(servers = mapOf(own.id to changed)), own.id, 11L, false))
        }
        val provider = server.copy(ip = server.host)
        val changed = vpn.copy(servers = mapOf(own.id to provider.copy(name = "New")))
        assertNull(currentExitReport(report.copy(server = provider), changed, own.id, 11L, false))
    }

    @Test fun anExitSaysItGaveNoAnswerAfterTheFirstAttemptAndStillShowsALaterAddress() = runBlocking {
        val vpn = VpnState(VpnState.Phase.On, engine = 2, servers = servers)
        var exits = emptyMap<String, ExitReport>()
        suspend fun attempt(address: String?) {
            ExitCheck.ask(mapOf(own.id to "tunnel"), request = { _, _ -> address }) { _, ids, ip ->
                exits = publishExits(exits, ids.associateWith { ExitReport(ip, 2L, 2, servers[it], 11L) }, vpn, running, 11L)
            }
        }
        fun line(pending: Boolean) = exitText(currentExitReport(exits[own.id], vpn, own.id, 11L, false) ?: ExitReport(null, 0, 2, null, 11L), pending)
        assertEquals("Checking the exit…", line(pending = true))
        attempt(null)
        assertEquals("No answer through this exit yet", line(pending = true))
        assertEquals("Couldn't check this exit's address", line(pending = false))
        attempt("192.0.2.12")
        assertEquals("192.0.2.12", line(pending = true))
    }

    @Test fun retireTheCachedAddressAndRejectALateAnswerUntilRecovery() = runBlocking {
        val cached = servers.mapValues { (id, server) -> ExitReport(if (id == own.id) "192.0.2.10" else "192.0.2.20", 1L, 2, server, 11L) }
        val hidden = failedExits(down, running, 11L)
        assertNull(currentExitReport(cached[own.id], down, own.id, 11L, own.id in hidden))
        assertEquals(cached[other.id], currentExitReport(cached[other.id], down, other.id, 11L, other.id in hidden))
        var exits = cached
        suspend fun reply(v: VpnState, address: String) {
            ExitCheck.ask(mapOf(own.id to "tunnel"), request = { _, _ -> address }) { _, ids, ip ->
                exits = publishExits(exits, ids.associateWith { ExitReport(ip, 2L, 2, servers[it], 11L) }, v, running, 11L)
            }
        }
        reply(down, "192.0.2.11")
        assertEquals(cached - own.id, exits)
        val recovered = down.copy(passed = Health.round(missed, 2, 11L, checked, emptySet(), running::route))
        assertTrue(failedExits(recovered, running, 11L).isEmpty())
        assertTrue(recoveredExit(missed, recovered.passed, exits))
        reply(recovered, "192.0.2.12")
        assertEquals("192.0.2.12", currentExitReport(exits[own.id], recovered, own.id, 11L, false)?.ip)
        assertEquals(cached[other.id], exits[other.id])
    }
}
