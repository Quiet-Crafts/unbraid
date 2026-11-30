package app.unbraid

import app.unbraid.data.DIRECT
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Link
import app.unbraid.data.Socks5Profile
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.usesSocksBridge
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppliedProxyBridgeTest {
    private val route = Route("proxy", socks5 = Socks5Profile("Proxy", "127.0.0.1", 1080, "lab.companion", "a".repeat(64)))
    private val endpoint = Compiler.SocksBridge(30001, "bridge", "fixture")

    private fun input(apps: Map<String, String>) = Compiler.Input(
        Setup(routes = listOf(route), apps = apps + ("lab.companion" to DIRECT)),
        mapOf(route.id to Socks5Link(Server("Proxy", "127.0.0.1", "127.0.0.1", "", 0))),
        "app.unbraid", false, "", "", socksBridges = mapOf(route.id to endpoint),
    )

    @Test fun aSavedRouteWithoutVerifiedClientsWasNotUsingTheBridge() {
        assertFalse(input(emptyMap()).usesSocksBridge(route.id, endpoint))
    }

    @Test fun onlyTheExactEndpointBelongsToAnActiveAcceptedRoute() {
        val accepted = input(mapOf("lab.client" to route.id))
        assertTrue(accepted.usesSocksBridge(route.id, endpoint))
        assertFalse(accepted.usesSocksBridge(route.id, endpoint.copy(password = "replacement")))
        assertFalse(accepted.usesSocksBridge(route.id, endpoint.copy(allowUdp = true)))
    }
}
