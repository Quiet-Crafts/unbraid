package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.OvpnProfile
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsProfile
import app.unbraid.data.WgPeer
import app.unbraid.support.Report
import app.unbraid.ui.exitChecks
import app.unbraid.vpn.AfterUpdate
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.ExitReport
import app.unbraid.vpn.TsNode
import app.unbraid.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportTest {
    private val secrets = listOf(
        "SECRET-NAME", "wgPRIVATEkey", "wgPUBLICkey", "10.66.66.2", "vpn.secret-host.example", "51820", "OVPN-PASS", "ovpn-user", "ss-passw0rd", "ss.secret-host.example",
        "com.secret.app", "100.64.1.9", "tailnet-secret.ts.net", "TS-AUTH-KEY", "1.2.3.4", "dns.secret.example", "headscale.secret.example", "Home-WiFi", "SECRET-ERROR",
        "SECRET-REGION", "secretcity", "nl9999", "profile-secret", "secretnames.lan", "203.0.113.77",
        "exit-SECRET-NB", "nb.secret.example", "NB-SETUP-KEY", "NB-DEVICE-KEY", "nb-secret.example", "100.101.9.9",
    )

    private val wg = WgPeer("SECRET-NAME wg", "wgPRIVATEkey", listOf("10.66.66.2/32"), "wgPUBLICkey", "wgPRESHARED", "vpn.secret-host.example:51820", listOf("0.0.0.0/0"), listOf("dns.secret.example"))
    private val setup = Setup(
        routes = listOf(
            Route("a", Location("nord", 1, "NL", "Netherlands", city = "secretcity", pinned = Server("nl9999", "nl9999.secret-host.example", "1.2.3.4", "k", 1)), hue = 1),
            Route("b", wg = wg),
            Route("c", ovpn = OvpnProfile("SECRET-NAME ovpn", "remote vpn.secret-host.example 1194", "ovpn-user", "OVPN-PASS")),
            Route("d", ss = SsProfile("SECRET-NAME ss", "ss.secret-host.example", 8388, "aes", "ss-passw0rd")),
            Route("e", tsExit = "100.64.1.9", tsName = "SECRET-NAME ts.tailnet-secret.ts.net"),
            Route("f", Location("secret-provider-id", countryCode = "<script>", region = "SECRET-REGION")),
            Route("g", Location("mullvad", countryCode = "se")),
            Route("h", Location("nord", countryCode = "DE")),
            Route("i", nbExit = "exit-SECRET-NB", nbName = "SECRET-NAME nb"),
        ),
        defaultRoute = "a",
        apps = mapOf("com.secret.app" to "b", "com.secret.two" to "b", "com.secret.three" to DIRECT, "com.secret.four" to "d"),
        home = Home(tailscale = true, tsAuthKey = "TS-AUTH-KEY", tsControlUrl = "https://headscale.secret.example", subnets = listOf("192.168.1.0/24"), tsSuffixAllowed = "tailnet-secret.ts.net",
            netbird = true, nbManagementUrl = "https://nb.secret.example", nbSetupKey = "NB-SETUP-KEY", nbPrivateKey = "NB-DEVICE-KEY"),
        prefs = Prefs(customDns = listOf("dns.secret.example"), filter = Filter("own", "https://dns.secret.example/dns-query", routes = true),
            dnsRules = listOf(DnsRule("secretnames.lan", "203.0.113.77", "ts"))),
        profiles = listOf(app.unbraid.data.Profile("profile-secret", "a")), profile = "profile-secret",
    )
    private val vpn = VpnState(
        phase = VpnState.Phase.On, error = "SECRET-ERROR Home-WiFi 1.2.3.4", tsState = "SECRET-ERROR", stuck = mapOf("nord" to true, "mullvad" to false),
        nb = app.unbraid.vpn.NbStatus(state = "failed", error = "SECRET-ERROR nb", ip = "100.101.9.9", fqdn = "phone.nb-secret.example"),
        notAnswering = setOf("c"), dropping = setOf("d"), servers = mapOf("a" to Server("nl9999", "nl9999.secret-host.example", "1.2.3.4", "k", 1)),
    )

    private fun build(installed: Int? = 20, running: Setup? = setup, device: String = "Pixel 11 Pro") =
        Report.build("2.8.4 (52)", "foss", "17", device, setup, vpn, running, installed)

    @Test fun noSecretAppears() {
        val text = build()
        for (s in secrets) assertFalse("leaked $s", text.contains(s, ignoreCase = true))
        // Other values the system supplies are cleaned too.
        assertFalse(Report.build("<b>1.0</b>\nSECRET", "foss", "17", "Phone;rm -rf /", setup, vpn, null, null).let { it.contains("<") || it.contains(";") || it.contains("SECRET\n") })
    }

    @Test fun aServerLinkReportsOnlyItsKind() {
        for ((link, kind) in listOf(
            "trojan://private-pass@private.example:443?type=ws&path=/private" to "Trojan",
            "hy2://private-pass@private.example?obfs=salamander&obfs-password=private-cover" to "Hysteria2",
            "anytls://private-pass@private.example" to "AnyTLS",
        )) {
            val p = app.unbraid.data.Manual.parseRelay("$link#private%20label")
            val s = setup.copy(routes = listOf(Route("a", relay = p)))
            val report = build(running = s)
            assertTrue(report.contains("Own $kind"))
            assertFalse(report.contains("private", ignoreCase = true))
        }
    }

    @Test fun amneziaOnARouteAndAtHome() {
        val peer = wg.copy(amnezia = mapOf("I1" to "<t>"))
        val report = build(running = setup.copy(routes = listOf(Route("a", wg = peer)), home = Home(wg = peer)))
        assertTrue("Own AmneziaWG" in report)
        assertTrue("Home AmneziaWG: on" in report)
    }

    @Test fun localProxyReportsOnlyItsKind() {
        val proxy = Socks5Profile("private label", "127.0.0.1", 40982, "org.example.privateproxy",
            "a1".repeat(32), "private username", "private password")
        val withProxy = setup.copy(routes = setup.routes + Route("proxy", socks5 = proxy))
        val text = Report.build("1", "foss", "17", "Phone", withProxy, vpn, withProxy, 20)
        assertTrue(text.contains("Own SOCKS5"))
        assertTrue(text.contains("UDP off"))
        val enabled = withProxy.copy(routes = withProxy.routes.dropLast(1) + Route("proxy", socks5 = proxy.copy(allowUdp = true)))
        assertTrue(Report.build("1", "foss", "17", "Phone", enabled, vpn, enabled, 20).contains("UDP on"))
        for (value in listOf(proxy.name, proxy.host, proxy.port.toString(), proxy.packageName, proxy.identity, proxy.username, proxy.password)) {
            assertFalse("report included a proxy setting", text.contains(value))
        }
    }

    @Test fun routesAndStatuses() {
        val lines = build().lines()
        assertEquals("1. NordVPN NordLynx, NL, active, the rest of the apps (16)", lines.first { it.startsWith("1.") })
        assertEquals("2. Own WireGuard, n/a, no tunnel, 2 apps", lines.first { it.startsWith("2.") })
        assertEquals("3. Own OpenVPN, n/a, not answering, 0 apps", lines.first { it.startsWith("3.") })
        assertEquals("4. Own Shadowsocks, n/a, no tunnel, 1 app", lines.first { it.startsWith("4.") })
        assertEquals("5. Tailscale exit, n/a, unused, 0 apps", lines.first { it.startsWith("5.") })
        assertEquals("6. Other provider, unknown, unused, 0 apps", lines.first { it.startsWith("6.") })
        assertTrue(lines.any { it == "7. Mullvad, SE, unused, 0 apps" })
        assertTrue(lines.any { it == "- Direct, active, 1 app" })
    }

    @Test fun netbirdExitReportsFixedReasonsWhenDown() {
        val route = Route("nb", nbExit = "exit.example", nbName = "node.example")
        val s = Setup(routes = listOf(route), defaultRoute = route.id,
            home = Home(nbManagementUrl = "https://netbird.example", nbPrivateKey = "example-key"))
        val v = VpnState(phase = VpnState.Phase.On,
            servers = mapOf(route.id to Server("node.example", "exit.example", "192.0.2.7", "", 0)))
        val failed = app.unbraid.vpn.NbStatus(state = "failed", error = "detail.example")
        val gone = app.unbraid.vpn.NbStatus(state = "running")
        fun report(setup: Setup, state: VpnState, label: String) {
            val text = Report.build("1", "foss", "17", "Phone", setup, state, setup, null,
                exits = mapOf(route.id to Report.Exit.Seen))
            assertTrue(text.lines().any { it == "1. NetBird exit, n/a, $label, the rest of the apps" })
            for (name in listOf("exit.example", "node.example", "detail.example", "netbird.example", "192.0.2.7")) {
                assertFalse(text.contains(name))
            }
        }
        report(s.copy(home = Home()), v.copy(servers = emptyMap()), "sign-in needed")
        report(s, v.copy(nb = failed.copy(needsLogin = true)), "sign-in needed")
        report(s, v.copy(nb = failed), "unreachable")
        report(s, v.copy(nb = failed.copy(state = "starting")), "unreachable")
        report(s, v.copy(nb = gone), "no longer offered")
        report(s, v.copy(nb = gone.copy(exitNodes = listOf(app.unbraid.vpn.NbStatus.ExitNode("exit.example")))), "address seen")
    }

    /** Apps chosen for the default route count with those that follow it. */
    @Test fun appsChosenOnTheDefaultCount() {
        val chosen = setup.copy(apps = setup.apps + ("com.secret.five" to "a"))
        val text = Report.build("1", "foss", "17", "Pixel", chosen, vpn, chosen, 20)
        assertTrue(text.lines().contains("1. NordVPN NordLynx, NL, active, the rest of the apps (16)"))
    }

    @Test fun defaultAndDirect() {
        val direct = setup.copy(defaultRoute = DIRECT, apps = emptyMap())
        val text = Report.build("1", "foss", "17", "Pixel", direct, VpnState(), null, null)
        assertTrue(text.contains("Routes (default: Direct)"))
        assertTrue(text.contains("- Direct, active, the rest of the apps"))
        assertTrue(text.contains("1. NordVPN NordLynx, NL, unused, 0 apps"))
        assertTrue(text.contains("VPN: off"))
        // Without the app list nothing is guessed.
        assertFalse(build(installed = null).contains("the rest of the apps ("))
    }

    @Test fun aMissingTunnelDoesNotAlwaysNeedSignIn() {
        for (auth in listOf(true, false)) {
            val state = vpn.copy(servers = emptyMap(), stuck = mapOf("nord" to auth))
            val text = Report.build("1", "foss", "17", "Phone", setup, state, setup, 20)
            assertTrue(text.contains("NordVPN NordLynx, NL, no tunnel"))
            assertTrue(text.contains("Providers needing sign-in: ${if (auth) 1 else 0}, without a tunnel: 1"))
        }
        val dropping = vpn.copy(dropping = setOf("a"))
        assertTrue(Report.build("1", "foss", "17", "Phone", setup, dropping, setup, 20).contains("NordVPN NordLynx, NL, dropping"))
    }

    @Test fun nordUsesOnlyKnownProtocolLabelsAndNearbyIsOptional() {
        fun report(loc: Location, nearby: Boolean? = null): String {
            val s = setup.copy(routes = listOf(Route("a", loc)), apps = emptyMap())
            return Report.build("1", "foss", "17", "Phone", s, vpn, s, 20, nearby = nearby)
        }
        assertFalse(report(Location()).contains("Nearby devices:"))
        assertTrue(report(Location(), true).contains("Nearby devices: granted"))
        assertTrue(report(Location(), false).contains("Nearby devices: not granted"))
        assertTrue(report(Location(group = "legacy_double_vpn")).contains("NordVPN OpenVPN UDP"))
        assertTrue(report(Location(protocol = "openvpn_tcp")).contains("NordVPN OpenVPN TCP"))
        val other = report(Location(protocol = "unknown_tech"))
        assertTrue(other.contains("NordVPN unknown protocol"))
        assertFalse(other.contains("unknown_tech"))
    }

    @Test fun onlyACurrentExitCheckCountsAndOnlyItsOutcomeIsShown() {
        val s = setup.copy(defaultRoute = "e", apps = emptyMap())
        val node = TsNode("SECRET-NAME", "100.64.1.9", online = true)
        val server = Server(node.name, node.ip, node.ip, "", 0)
        val live = vpn.copy(tsState = "Running", tsRouting = Compiler.TailscaleRouting(node.ip, setOf("e")),
            tsExitNodes = listOf(node), servers = mapOf("e" to server))
        val seen = ExitReport("203.0.113.77", 123L, live.engine, server, 4L)
        fun check(label: String, state: VpnState = live, sample: ExitReport? = seen) {
            val samples = if (sample == null) emptyMap() else mapOf("e" to sample)
            val text = Report.build("1", "foss", "17", "Phone", s, state, s, 20, exits = exitChecks(state, s, 4L, samples))
            assertTrue(text.contains("Tailscale exit, n/a, $label,"))
            for (secret in secrets) assertFalse(text.contains(secret, ignoreCase = true))
        }
        check("address seen")
        check("unchecked", sample = null)
        check("unchecked", sample = seen.copy(engine = live.engine + 1))
        check("unchecked", sample = seen.copy(net = 5L))
        check("unchecked", sample = seen.copy(server = null))
        check("last check failed", sample = seen.copy(ip = null))
        check("offline", live.copy(tsExitNodes = listOf(node.copy(online = false))))
        check("withdrawn", live.copy(tsExitNodes = emptyList()))
        check("stalled", live.copy(stalled = setOf("e")))
        check("no tunnel", live.copy(servers = emptyMap()))
    }

    @Test fun anAutomaticStartFailureHasAFixedReasonUntilTheNextStart() {
        fun report(v: VpnState) = Report.build("1", "foss", "17", "Phone", setup, v, null, null)
        assertTrue(report(VpnState(error = AfterUpdate.RESUME)).contains("Current error: automatic resume failed"))
        assertTrue(report(VpnState(error = AfterUpdate.OFF)).contains("Current error: reconnect after update failed"))
        assertTrue(report(VpnState()).contains("Current error: none"))
        for (phase in VpnState.Phase.entries) {
            val text = report(VpnState(phase, alwaysOn = true))
            val known = phase == VpnState.Phase.On || phase == VpnState.Phase.Paused
            assertTrue(text.contains("Always-on VPN: " + if (known) "on" else "unknown"))
            assertTrue(text.contains("Block connections without VPN: " + if (known) "off" else "unknown"))
        }
    }

    @Test fun problemsAndSettings() {
        val text = build()
        assertTrue(text.contains("Current error: yes"))
        assertTrue(text.contains("Providers needing sign-in: 1, without a tunnel: 2"))
        assertTrue(text.contains("Protection filter: own server (VPN routes on, Direct default off, filtered Direct apps: 0)"))
        assertTrue(text.contains("Tailscale: on"))
        assertTrue(text.contains("Profiles: 1"))
        assertTrue(Report.build("1", "foss", "17", "Pixel", setup, VpnState(), null, null).contains("Current error: none"))
    }

    /** Rules show as a count, never a name, a server or a tunnel: whoever reads the report can't see what the user answers. */
    @Test fun localNameRulesAppearAsACountOnly() {
        val text = build()
        assertTrue(text.lines().contains("Local name rules: 1"))
        for (value in listOf("secretnames.lan", "secretnames", "203.0.113.77", "192.168", "100.100.100.100")) {
            assertFalse("leaked $value", text.contains(value))
        }
        assertTrue(Report.build("1", "foss", "17", "Phone", setup.copy(prefs = Prefs()), VpnState(), null, null).lines().contains("Local name rules: 0"))
        // Two different lists of the same size read the same: not a name, a server or a tunnel of them reaches the report.
        fun report(s: Setup) = Report.build("2.8.4 (52)", "foss", "17", "Pixel 11 Pro", s, vpn, s, 20)
        val other = setup.copy(prefs = setup.prefs.copy(dnsRules = listOf(DnsRule("other.example", "10.0.0.53", "wg"))))
        assertEquals(report(setup), report(other))
        assertTrue(report(other).lines().contains("Local name rules: 1"))
        for (value in listOf("other.example", "10.0.0.53")) assertFalse("leaked $value", report(other).contains(value))
    }

    @Test fun directFilteringCountsOnlyTheDefaultAndVerifiedDirectAppsThatUseIt() {
        val pkg = "com.secret.app"
        fun report(default: String, followers: Boolean, app: Boolean, id: String = DIRECT): String {
            val filter = setup.prefs.filter.copy(routes = false, direct = followers, apps = mapOf(pkg to app))
            val s = setup.copy(defaultRoute = default, apps = mapOf(pkg to DIRECT), sites = mapOf("example.org" to DIRECT),
                prefs = setup.prefs.copy(filter = filter))
            return Report.build("1", "foss", "17", "Phone", s, vpn, s, 20, mapOf(pkg to id))
        }
        assertTrue(report("a", false, true).contains("Direct default off, filtered Direct apps: 1, Direct websites on"))
        assertTrue(report("a", true, false).contains("Direct default off, filtered Direct apps: 0, Direct websites off"))
        assertTrue(report("a", false, true, BLOCK).contains("filtered Direct apps: 0, Direct websites off"))
        assertTrue(report(DIRECT, true, false).contains("Direct default on, filtered Direct apps: 0, Direct websites on"))
    }

    @Test fun directAppCountUsesAndroidUserIds() {
        val filter = Filter("quad9", apps = mapOf("com.x" to true))
        val s = setup.copy(apps = mapOf("com.x" to DIRECT, "com.y" to DIRECT), sites = mapOf("example.net" to DIRECT), prefs = Prefs(filter = filter))
        val report = Report.build("1", "foss", "17", "Phone", s, vpn, s, 20, s.apps, blockedKin = setOf("com.x"))
        assertTrue(report.contains("filtered Direct apps: 0, Direct websites on"))
    }

    @Test fun verifiedAssignmentsCountSeparatelyFromSavedEdits() {
        val saved = setup.copy(apps = mapOf("com.secret.app" to DIRECT, "other" to BLOCK))
        fun report(apps: Map<String, String>) = Report.build("1", "foss", "17", "Phone", saved, vpn, saved, 20, apps)
        val held = report(saved.apps + ("com.secret.app" to BLOCK))
        assertTrue(held.lines().contains("- Block, active, 2 apps, 1 pending verification"))
        assertTrue(held.contains("Unapplied changes: no"))
        assertFalse(held.contains("- Direct,"))
        assertFalse(held.contains("com.secret.app"))
        val verified = report(saved.apps)
        assertTrue(verified.lines().contains("- Direct, active, 1 app"))
        assertTrue(verified.lines().contains("- Block, active, 1 app"))
    }

    @Test fun unappliedChangesAreSaid() {
        assertTrue(build(running = setup).contains("Unapplied changes: no"))
        assertTrue(build(running = setup.copy(defaultRoute = "b")).contains("Unapplied changes: yes"))
        assertTrue(build(running = null).contains("Unapplied changes: no"))
    }
}
