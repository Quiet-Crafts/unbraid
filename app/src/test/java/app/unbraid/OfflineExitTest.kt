package app.unbraid

import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.ui.listedTsExit
import app.unbraid.ui.nbFailed
import app.unbraid.ui.offlineExit
import app.unbraid.ui.offlineTsExits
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

    @Test fun anOfflineNodeRetiresOnlyItsInstalledExitAddresses() {
        val s = Setup(routes = listOf(route, route.copy(id = "two"), Route("other")), defaultRoute = "other")
        val v = vpn(online = false)
        val ids = setOf(route.id, "two")
        val down = v.copy(phase = VpnState.Phase.On, tsRouting = Compiler.TailscaleRouting(ip, ids),
            servers = ids.associateWith { v.servers.getValue(route.id) })
        assertEquals(ids, offlineTsExits(down, s))
        assertTrue(offlineTsExits(down.copy(tsExitNodes = vpn(online = true).tsExitNodes), s).isEmpty())
        assertTrue(offlineTsExits(down.copy(tsState = "Starting"), s).isEmpty())
        assertTrue(offlineTsExits(down.copy(tsRouting = null), s).isEmpty())
    }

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
        assertEquals("Tailscale", app.unbraid.ui.exitGone(vpn(online = true, host = six).copy(tsExitNodes = emptyList()), Route("ts", tsExit = six)))
    }

    /** A device listed by its IPv6 address isn't gone, however the saved one is written. */
    @Test fun aListedIpv6ExitNodeIsNotGone() {
        val peer = app.unbraid.vpn.TsPeer("n1", "home-mac", "home-mac.example.ts.net.", "linux", listOf(ip, "fd7a:115c:a1e0::9"), online = true,
            exitNode = false, exitNodeOption = true, shareeNode = false, lastSeen = 0)
        val nodes = app.unbraid.vpn.TsDevices.exitNodes(listOf(app.unbraid.vpn.TsGroup("ana@example.com", "Ana", listOf(peer))))
        for (six in listOf("fd7a:115c:a1e0::9", "FD7A:115C:A1E0:0:0:0:0:9")) {
            val r = Route("ts", tsExit = six)
            val setup = Setup(routes = listOf(r), defaultRoute = r.id)
            val up = vpn(online = true, host = six).copy(tsExitNodes = nodes, tsRouting = Compiler.TailscaleRouting(six, setOf(r.id)))
            val down = up.copy(tsExitNodes = nodes.map { it.copy(online = false) })
            assertNull(six, app.unbraid.ui.exitGone(down, r))
            assertEquals(six, setOf(r.id), offlineTsExits(down, setup))
            assertTrue(six, up.listedTsExit()?.online == true)
            assertTrue(six, offlineTsExits(up, setup).isEmpty())
        }
    }

    /** An exit node its running network no longer lists is said to be gone; one of the other network, or not running, isn't judged. */
    @Test fun anExitNodeThatIsGoneIsSaid() {
        val nb = Route("nb", nbExit = "exit-home")
        fun state(vararg ids: String, st: String = "running") = VpnState(servers = mapOf("nb" to Server("box", "exit-home", "", "", 0)),
            nb = app.unbraid.vpn.NbStatus(st, exitNodes = ids.map { app.unbraid.vpn.NbStatus.ExitNode(it) }))
        assertEquals("NetBird", app.unbraid.ui.exitGone(state("exit-2"), nb)); assertEquals("NetBird", app.unbraid.ui.exitGone(state(), nb))
        assertNull(app.unbraid.ui.exitGone(state("exit-home"), nb)); assertNull(app.unbraid.ui.exitGone(state(st = "starting"), nb))
        assertEquals("Tailscale", app.unbraid.ui.exitGone(vpn(online = true).copy(tsExitNodes = emptyList()), route))
        assertNull(app.unbraid.ui.exitGone(vpn(online = false), route)) // listed, only offline
        assertNull(app.unbraid.ui.exitGone(vpn(online = true, state = "Starting").copy(tsExitNodes = emptyList()), route))
        // The engine stopping (a pause): the list goes first, while the rest still reads as running.
        assertNull(app.unbraid.ui.exitGone(vpn(online = true).copy(tsExitNodes = emptyList(), tsRouting = null), route))
        assertTrue(routeWarning(false, false, gone = "Tailscale")!!.startsWith("Tailscale doesn't offer this exit node"))
        assertTrue(routeWarning(false, false, gone = "NetBird")!!.startsWith("NetBird doesn't offer this exit node"))
    }

    @Test fun aRefusedPhoneNeedsSignInForAnyNetbirdExit() {
        val home = app.unbraid.data.Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        val refused = app.unbraid.vpn.NbStatus("failed", needsLogin = true)
        for (r in listOf(null, Route("other"), Route("nb", nbExit = "exit-home"))) {
            assertTrue("Sign in again" in app.unbraid.ui.nbExitSignIn(home.copy(nbRefused = true), null, r).orEmpty())
            assertTrue("Sign in again" in app.unbraid.ui.nbExitSignIn(home, refused, r).orEmpty())
            assertNull(app.unbraid.ui.nbExitSignIn(home, null, r))
        }
    }

    /** A NetBird exit route says so when NetBird failed (a refused sign-in), and only then. */
    @Test fun aFailedNetbirdIsSaid() {
        val nb = Route("nb", nbExit = "exit-home")
        fun state(st: String, runs: Boolean = true) = VpnState(nb = app.unbraid.vpn.NbStatus(state = st),
            servers = if (runs) mapOf("nb" to Server("box", "exit-home", "", "", 0), "ts" to Server("home-mac", ip, ip, "", 0)) else emptyMap())
        assertTrue(nbFailed(state("failed"), nb))
        // A saved NetBird route the engine doesn't run (no app or website uses it) is not said to fail.
        assertFalse(nbFailed(state("failed", runs = false), nb))
        // The engine still runs what the route was before (a refused edit): not this NetBird exit.
        assertFalse(nbFailed(VpnState(nb = app.unbraid.vpn.NbStatus(state = "failed"), servers = mapOf("nb" to Server("nl1", "198.51.100.7", "198.51.100.7", "", 0))), nb))
        // Its server out of reach: the engine keeps trying, and the apps wait meanwhile. Plain starting is no failure.
        assertTrue(nbFailed(state("starting").let { it.copy(nb = it.nb!!.copy(error = "dial tcp: timeout")) }, nb)); assertFalse(nbFailed(state("starting"), nb))
        assertFalse(nbFailed(state("running"), nb)); assertFalse(nbFailed(state("failed"), route)); assertFalse(nbFailed(state("failed"), null))
        assertTrue(routeWarning(false, false, nbFailed = true)!!.startsWith("NetBird couldn't connect"))
    }
}
