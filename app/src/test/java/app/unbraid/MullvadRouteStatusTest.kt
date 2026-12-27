package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.newSetup
import app.unbraid.ui.currentExitReport
import app.unbraid.ui.exitText
import app.unbraid.ui.sameExit
import app.unbraid.vpn.ExitReport
import app.unbraid.vpn.Health
import app.unbraid.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MullvadRouteStatusTest {
    private val route = Route("mullvad-exit", Location("mullvad", countryCode = "SE"))
    private val server = Server("relay", "relay", "45.142.26.12", "", 0)
    private val running = newSetup().copy(
        routes = listOf(route), defaultRoute = route.id,
        opts = mapOf("mullvad" to mapOf(DISGUISE_OPT to "shadowsocks")),
    )
    private val state = VpnState(phase = VpnState.Phase.On, engine = 2, servers = mapOf(route.id to server))
    private val checked = mapOf("tunnel" to listOf(route.id))

    @Test fun failureHidesThisExitUntilAHealthyRound() {
        val observed = Health.round(null, 2, 11L, checked, checked.keys, running::route)
        val failed = state.copy(passed = observed)
        assertEquals(setOf(route.id), failures(failed, running, 11L))
        assertEquals(emptySet<String>(), failures(failed, running, 12L))
        assertEquals(emptySet<String>(), failures(failed.copy(engine = 3), running, 11L))
        assertEquals(emptySet<String>(), failures(failed, running.copy(opts = emptyMap()), 11L))
        val changed = route.copy(loc = route.loc.copy(countryCode = "CH"))
        assertEquals(emptySet<String>(), failures(failed, running.copy(routes = listOf(changed)), 11L))

        val answered = Health.round(observed, 2, 11L, checked, emptySet(), running::route)
        assertEquals(emptySet<String>(), failures(state.copy(passed = answered), running, 11L))
        assertTrue(Health.answered(checkNotNull(answered), route))
    }

    @Test fun locationAndLivenessRetireAnOldExit() {
        val changed = route.copy(loc = route.loc.copy(countryCode = "CH"))
        val pending = method("RoutesScreen", "mullvadLocationChanging")
        assertNotNull(pending)
        assertEquals(true, pending?.invoke(null, changed, route))
        assertFalse(pending?.invoke(null, route.copy(hue = 2), route) as Boolean)
        val matching = method("RoutesScreen", "currentExitReport")
        assertNotNull(matching)
        val old = ExitReport("192.0.2.20", 100L, 2, server)
        val scoped = old.javaClass.copyOnNetwork(old, 11L)
        assertEquals(scoped, matching?.invoke(null, scoped, state, route.id, 11L, false))
        assertNull(matching?.invoke(null, scoped, state, route.id, 12L, false))
        assertNull(matching?.invoke(null, scoped, state, route.id, 11L, true))
    }

    @Test fun anExitSaysItGaveNoAnswerWhileMoreAttemptsFollow() {
        assertEquals("Checking the exit…", exitText(ExitReport(null, 0, 2, null), pending = true))
        assertEquals("No answer through this exit yet", exitText(ExitReport(null, 5, 2, server), pending = true))
        assertEquals("Couldn't check this exit's address", exitText(ExitReport(null, 5, 2, server), pending = false))
        assertEquals("192.0.2.20", exitText(ExitReport("192.0.2.20", 5, 2, server), pending = true))
    }

    @Test fun aWireGuardRenameKeepsTheExitAddressOnlyForTheSameTunnel() {
        val own = Server("Old", "192.0.2.1", "", "peer", 0)
        assertTrue(sameExit(own, own.copy(name = "New")))
        for (other in listOf(own.copy(name = "New", host = "192.0.2.2"), own.copy(name = "New", publicKey = "other"), null)) assertFalse(sameExit(own, other))
        assertFalse(sameExit(server, server.copy(name = "other relay")))
        val report = ExitReport("192.0.2.10", 1, 2, own, 11L)
        val vpn = state.copy(servers = mapOf(route.id to own.copy(name = "New")))
        assertEquals(report, currentExitReport(report, vpn, route.id, 11L, false))
        assertNull(currentExitReport(report, vpn.copy(engine = 3), route.id, 11L, false))
    }

    @Test fun pickerNamesTheMullvadWrapper() {
        val label = method("PickerScreen", "pickerProtocolLabel")
        assertNotNull(label)
        assertEquals("WireGuard · Shadowsocks", label?.invoke(null, "WireGuard", "mullvad", "shadowsocks"))
        assertEquals("WireGuard", label?.invoke(null, "WireGuard", "mullvad", null))
        assertEquals("WireGuard", label?.invoke(null, "WireGuard", "other", "shadowsocks"))
        assertEquals("Other", label?.invoke(null, "Other", "mullvad", "shadowsocks"))
    }

    @Suppress("UNCHECKED_CAST")
    private fun failures(vpn: VpnState, running: Setup, network: Long) =
        method("RoutesScreen", "mullvadFailures")?.invoke(null, vpn, running, network) as? Set<String>

    // The safety net also compiles these tests against the revision before the UI functions and network field.
    private fun method(file: String, name: String) =
        Class.forName("app.unbraid.ui.${file}Kt").declaredMethods.firstOrNull { it.name == name }

    private fun Class<out ExitReport>.copyOnNetwork(old: ExitReport, net: Long): ExitReport =
        constructors.first { it.parameterCount == 5 }.newInstance(old.ip, old.at, old.engine, old.server, net) as ExitReport
}
