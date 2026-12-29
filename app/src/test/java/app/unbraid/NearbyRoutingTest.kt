package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Home
import app.unbraid.data.ListRule
import app.unbraid.data.Manual
import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsProfile
import app.unbraid.data.WIFI
import app.unbraid.data.WgPeer
import app.unbraid.ui.localNetworkReason
import app.unbraid.ui.nearbyReason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class NearbyRoutingTest {
    private val base = Setup(routes = listOf(Route("a"), Route("b")), defaultRoute = "a", prefs = Prefs(lan = false))
    private val directReason = "Lets apps reach printers, network drives and other devices on this network through unbraid."
    private val blockReason = "Printers, casting and network drives need it while Block connections without VPN is on."

    @Test fun directDefaultInWifiProfileWithUnusedRoutes() {
        val before = base.copy(profiles = listOf(Profile("Wi-Fi", DIRECT)))
        assertNull(localNetworkReason(before))
        val after = before.use("Wi-Fi")
        assertEquals(emptyList<Route>(), after.activeRoutes)
        assertEquals(directReason, localNetworkReason(after))
        assertEquals(directReason, nearbyReason(after, lockdown = false))
    }

    @Test fun lanBypassOffersPermissionOnlyInSettings() {
        val s = base.copy(prefs = Prefs(lan = true))
        assertNull(localNetworkReason(s))
        assertNotNull(localNetworkReason(s, settings = true))
    }

    @Test fun blockingLanForAnAppKeepsLanTrafficInTheTunnel() {
        val s = base.copy(prefs = Prefs(lan = true, blockLan = true), apps = mapOf("org.example.app" to BLOCK))
        assertEquals(directReason, localNetworkReason(s))
        assertEquals(directReason, localNetworkReason(s, settings = true))
        assertNull(localNetworkReason(s.copy(apps = emptyMap())))
        assertNull(localNetworkReason(s.copy(prefs = s.prefs.copy(blockLan = false))))
        assertNull(localNetworkReason(s.copy(prefs = s.prefs.copy(lan = false)), lockdown = true))
    }

    @Test fun connectConsidersProfilesFromEnabledWifiRules() {
        val s = base.copy(profiles = listOf(Profile("Wi-Fi", DIRECT)), perWifi = true, onWifi = mapOf("Example Wi-Fi" to "Wi-Fi"))
        assertEquals(directReason, localNetworkReason(s))
        assertNull(localNetworkReason(s, settings = true))
        val off = s.copy(perWifi = false)
        assertNull(localNetworkReason(off))
        assertEquals(directReason, localNetworkReason(off.copy(onNet = mapOf(WIFI to "Wi-Fi"))))
        assertNull(localNetworkReason(s.copy(onWifi = mapOf("Example Wi-Fi" to "Missing"))))
        assertNull(localNetworkReason(s.copy(profiles = listOf(Profile("Wi-Fi", "", sites = mapOf("example.com" to DIRECT))))))
    }

    @Test fun directAppsNeedPermissionOnlyWhenKeptInside() {
        val s = base.copy(apps = mapOf("org.example.app" to DIRECT))
        assertNull(localNetworkReason(s))
        assertEquals(directReason, localNetworkReason(s, lockdown = true))
        val filtered = s.copy(prefs = s.prefs.copy(filter = Filter(id = "quad9", directApps = true)))
        assertEquals(directReason, localNetworkReason(filtered))
        assertNull(localNetworkReason(filtered.copy(prefs = filtered.prefs.copy(filter = Filter(id = "quad9", directApps = true, apps = mapOf("org.example.app" to false))))))
        assertNull(localNetworkReason(s.copy(prefs = s.prefs.copy(filter = Filter(directApps = true)))))
    }

    @Test fun directWebsiteOnlyWhenItsRuleApplies() {
        val s = base.copy(sites = mapOf("example.com" to DIRECT))
        assertEquals(directReason, localNetworkReason(s))
        assertNull(localNetworkReason(s.copy(sites = mapOf("example.com" to "b"))))
        assertNull(localNetworkReason(s.copy(prefs = s.prefs.copy(dnsRules = listOf(DnsRule("example.com", "192.0.2.53", "wg"))))))
    }

    @Test fun directListOnlyWhenItsRuleIsOn() {
        val rule = ListRule("news", DIRECT)
        assertEquals(directReason, localNetworkReason(base.copy(rules = listOf(rule))))
        assertNull(localNetworkReason(base.copy(rules = listOf(rule.copy(on = false)))))
        assertNull(localNetworkReason(base.copy(rules = listOf(rule.copy(to = "b")))))
    }

    @Test fun localProxyCompanionPassesThroughEvenWithoutTheFilter() {
        val proxy = Route("proxy", socks5 = Socks5Profile("Proxy", "127.0.0.1", 1080, "org.example.proxy", "a".repeat(64)))
        val s = base.copy(routes = base.routes + proxy, apps = mapOf("org.example.proxy" to DIRECT))
        assertNull(localNetworkReason(s)) // The proxy route is unused.
        val used = s.copy(apps = s.apps + ("org.example.app" to "proxy"))
        assertEquals(directReason, localNetworkReason(used))
        assertNull(localNetworkReason(used.copy(apps = mapOf("org.example.app" to "proxy")))) // Companion isn't Direct.
    }

    @Test fun vpnDefaultWithoutAnyLocalTrafficDoesNotNeedPermission() {
        assertNull(localNetworkReason(base))
        assertNull(localNetworkReason(base, lockdown = true))
    }

    @Test fun importedServersUseTheParsedHostForConnectAndSettings() {
        fun remote(config: String) = Route("a", ovpn = OvpnProfile("VPN", config))
        val reason = "Needed to reach your own server on this network."
        val wg = WgPeer("VPN", "private", listOf("192.0.2.1/32"), "public", endpoint = "[FDFF::1]:51820", allowedIps = listOf("0.0.0.0/0"))
        for (route in listOf(
            remote("remote 192.168.1.1"),
            remote("remote\t192.168.1.1 1194"),
            remote("remote vpn.example\nremote \"10.0.0.1\""),
            remote("remote fd12::1"),
            remote("remote NAS.home.arpa."),
            Route("a", wg = wg.copy(endpoint = "fritz.box:51820")),
            Route("a", wg = wg),
            Route("a", ss = SsProfile("VPN", "fc00::1", 443, "aes-256-gcm", "test")),
            Route("a", relay = Manual.parseRelay("trojan://test@[fd00::1]:443")),
        )) {
            val setup = base.copy(routes = listOf(route))
            assertEquals(reason, localNetworkReason(setup))
            assertEquals(reason, localNetworkReason(setup, settings = true))
        }
        val other = remote("remote 2001:db8::1\nremote fd::1\nremote fc00.example\nremote local.example")
        assertNull(localNetworkReason(base.copy(routes = listOf(other))))
    }

    @Test fun aServerInAnotherProfileAsksOnlyThereAndInSettings() {
        val nas = Route("nas", ovpn = OvpnProfile("VPN", "remote 192.168.1.1"))
        val s = Setup(routes = listOf(Route("a"), nas), defaultRoute = "a", prefs = Prefs(lan = false)).saveAs("Home")
            .add("Work", true).editing("Work") { it.copy(defaultRoute = "nas") }.editing(null) { it.copy(added = emptyList()) }
        val reason = "Needed to reach your own server on this network."
        assertNull(localNetworkReason(s))
        assertEquals(reason, localNetworkReason(s, settings = true))
        assertEquals(reason, localNetworkReason(s.use("Work")))
        assertEquals(reason, localNetworkReason(s.copy(routes = listOf(Route("a", via = "nas"), nas))))
    }

    @Test fun netbirdNeedsLocalAccessOnceSignedIn() {
        val home = Home(netbird = true, nbManagementUrl = "https://nb.example.org")
        assertNull(localNetworkReason(base.copy(home = home)))
        val signedIn = base.copy(home = home.copy(nbPrivateKey = "A".repeat(43) + "="))
        assertEquals("Lets NetBird reach its server and devices on this network directly, not through a slower relay.",
            localNetworkReason(signedIn))
    }

    @Test fun existingReasonsTakePrecedence() {
        val peer = WgPeer("Home", "private", listOf("192.0.2.1/32"), "public", endpoint = "192.168.1.1:51820", allowedIps = listOf("192.168.1.0/24"))
        val s = base.copy(prefs = Prefs(lan = true))
        // Block connections without VPN first: casting and printers stop altogether, a slower relay is milder.
        assertEquals(blockReason, nearbyReason(s, lockdown = true))
        assertEquals(blockReason, nearbyReason(s.copy(home = Home(wg = peer)), lockdown = true))
        assertEquals(blockReason, nearbyReason(s.copy(home = Home(tailscale = true, wg = peer)), lockdown = true))
        // Without Block the order stands: Tailscale, then the home tunnel.
        assertEquals("Lets Tailscale reach devices on this network directly, not through a slower relay.", nearbyReason(s.copy(home = Home(tailscale = true, wg = peer)), lockdown = false))
        assertEquals("Needed to reach a home tunnel on this network.", nearbyReason(s.copy(home = Home(wg = peer)), lockdown = false))
        assertEquals("Needed to reach your own server on this network.", localNetworkReason(base.copy(routes = listOf(Route("a", wg = peer)))))
    }

    @Test fun onlyAnEnabledSpareNeedsLocalAccess() {
        val main = Route("a", own = "a", ss = SsProfile("Main", "192.0.2.1", 443, "method", "pass"), spare = "b")
        val local = OwnServer("b", ss = main.ss!!.copy(name = "Local", server = "192.168.1.1"))
        val s = base.copy(routes = listOf(main), servers = listOf(OwnServer("a", ss = main.ss), local))
        val reason = "Needed to reach your own server on this network."
        assertEquals(reason, localNetworkReason(s))
        assertEquals(reason, localNetworkReason(s, settings = true))
        assertNull(localNetworkReason(s.copy(routes = listOf(main.copy(checkInternet = false)))))
        assertNull(localNetworkReason(s.copy(servers = listOf(local.copy(keyless = true)))))
        val hidden = s.copy(routes = listOf(main, Route("other")), profiles = listOf(Profile("Home", "a"), Profile("Trip", "other"))).use("Trip")
        assertNull(localNetworkReason(hidden))
        assertEquals(reason, localNetworkReason(hidden, settings = true))
    }
}
