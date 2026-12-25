package app.unbraid

import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.ui.offlineExit
import app.unbraid.ui.routeWarning
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsNode
import app.unbraid.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A route through a Tailscale exit device says so when that device is offline, and only then. */
class OfflineExitTest {
    private val ip = "100.64.0.9"
    private val route = Route("ts", tsExit = ip)
    private fun vpn(online: Boolean, state: String = "Running", host: String = ip) = VpnState(
        tsState = state, servers = mapOf("ts" to Server("home-mac", host, host, "", 0)), tsExitNodes = listOf(TsNode("home-mac", ip, online)),
        tsRouting = Compiler.TailscaleRouting(ip, setOf("ts")),
    )

    @Test fun anOfflineDeviceIsNamed() = assertEquals("home-mac", offlineExit(vpn(online = false), route)?.name)

    @Test fun onlyWhenItIsReallyOffline() {
        assertNull(offlineExit(vpn(online = true), route))
        // Tailscale not running yet (signing in, starting): it knows nothing about the device, so nothing is claimed.
        assertNull(offlineExit(vpn(online = false, state = "Starting"), route))
        // The route doesn't use that device now (it was just changed and not applied yet).
        assertNull(offlineExit(vpn(online = false, host = "100.64.0.10"), route))
        // A route of a VPN provider, or none.
        assertNull(offlineExit(vpn(online = false), Route("it")))
        assertNull(offlineExit(vpn(online = false), null))
    }

    /** A Tailscale exit route says so while Tailscale is signed out or stopped. */
    @Test fun aSignedOutTailscaleIsSaid() {
        for (st in listOf("NeedsLogin", "NeedsMachineAuth", "InUseOtherUser", "Stopped")) assertTrue(st, app.unbraid.ui.tsDown(vpn(online = true).copy(tsState = st), route))
        for (st in listOf("Running", "Starting", null)) assertFalse(st, app.unbraid.ui.tsDown(vpn(online = true).copy(tsState = st), route))
        assertFalse(app.unbraid.ui.tsDown(vpn(online = true).copy(tsState = "NeedsLogin"), Route("it")))
        assertTrue(routeWarning(false, false, tsDown = true)!!.startsWith("Tailscale isn't connected"))
    }

    /** A restored file may hold the exit by its Tailscale IPv6 address: said to be gone too. */
    @Test fun anExitNodeSavedByIpv6ThatIsGoneIsSaid() {
        val six = "fd7a:115c:a1e0::9"
        assertTrue(app.unbraid.ui.exitGone(vpn(online = true, host = six).copy(tsExitNodes = emptyList()), Route("ts", tsExit = six)))
    }

    /** A device listed by its IPv6 address isn't gone, however the saved one is written. */
    @Test fun aListedIpv6ExitNodeIsNotGone() {
        val peer = app.unbraid.vpn.TsPeer("n1", "home-mac", "home-mac.example.ts.net.", "linux", listOf(ip, "fd7a:115c:a1e0::9"), online = true,
            exitNode = false, exitNodeOption = true, shareeNode = false, lastSeen = 0)
        val nodes = app.unbraid.vpn.TsDevices.exitNodes(listOf(app.unbraid.vpn.TsGroup("ana@example.com", "Ana", listOf(peer))))
        for (six in listOf("fd7a:115c:a1e0::9", "FD7A:115C:A1E0:0:0:0:0:9")) assertFalse(six, app.unbraid.ui.exitGone(
            vpn(online = true, host = six).copy(tsExitNodes = nodes), Route("ts", tsExit = six)))
    }

    /** An exit node Tailscale, running, no longer lists is said to be gone; one that is only offline isn't. */
    @Test fun anExitNodeThatIsGoneIsSaid() {
        assertTrue(app.unbraid.ui.exitGone(vpn(online = true).copy(tsExitNodes = emptyList()), route))
        assertFalse(app.unbraid.ui.exitGone(vpn(online = false), route)) // listed, only offline
        assertFalse(app.unbraid.ui.exitGone(vpn(online = true, state = "Starting").copy(tsExitNodes = emptyList()), route))
        // The engine stopping (a pause): the list goes first, while the rest still reads as running.
        assertFalse(app.unbraid.ui.exitGone(vpn(online = true).copy(tsExitNodes = emptyList(), tsRouting = null), route))
        assertTrue(routeWarning(false, false, gone = true)!!.startsWith("Tailscale doesn't offer this exit node"))
    }
}
