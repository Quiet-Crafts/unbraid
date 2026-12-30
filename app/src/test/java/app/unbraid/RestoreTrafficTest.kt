package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Filter
import app.unbraid.data.Filters
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.RestoreTraffic.AppRule
import app.unbraid.data.RestoreTraffic.Loss
import app.unbraid.data.RestoreTraffic.Outcome
import app.unbraid.data.RestoreTraffic.REJECT
import app.unbraid.data.RestoreTraffic.Resolver
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.Socks5Link
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsLink
import app.unbraid.data.SsProfile
import app.unbraid.data.TsLink
import app.unbraid.data.VERSION
import app.unbraid.data.WgConf
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.data.restoredFrom
import app.unbraid.data.withoutSecrets
import app.unbraid.ui.appCaption
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsNode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/** What a restore makes weaker, asked of the compiled configs: the walk against the compiler, the traps of earlier designs, and random pairs against an independent model. */
class RestoreTrafficTest {
    private val OTHER = "org.example.other"
    private val OTHER_NAME = "unbraid-check.example"
    private fun wg(n: Int, allowed: String = "0.0.0.0/0", dns: String? = null) = WgConf.parse("[Interface]\nPrivateKey = ${('A' + n).toString().repeat(42)}E=\nAddress = 10.0.$n.2/32\n" +
        (dns?.let { "DNS = $it\n" } ?: "") + "[Peer]\nPublicKey = ${('B' + n).toString().repeat(42)}E=\nEndpoint = 203.0.113.$n:51820\nAllowedIPs = $allowed\n", "Box $n")
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val m1 = Route("m1", Location("mullvad", countryCode = "SE", country = "Sweden"))
    private val keyless = OwnServer("k", wg = wg(5).withoutSecrets(), keyless = true)
    private val base = Setup(routes = listOf(nl, m1, Route("w", wg = wg(1), own = "s"), Route("k1", wg = keyless.wg, own = "k", keyless = true)), defaultRoute = "nl",
        servers = listOf(OwnServer("s", wg = wg(1)), keyless), opts = mapOf("nord" to mapOf("protect" to "on")), version = VERSION)

    /** Where a connection goes and who answers its name (the other parts are tested apart). */
    private fun walk(s: Setup, pkg: String?, name: String?, address: String = "203.0.113.80", kin: (String) -> Set<String> = { emptySet() }): Outcome =
        RestoreTraffic.connect(RestoreTraffic.compile(s, kin)!!, (pkg?.let { kin(it) + it } ?: setOf(OTHER)), name, address)!!.let { Outcome(it.exit, it.resolver) }
    private fun notes(a: Setup, b: Setup, kin: (String) -> Set<String> = { emptySet() }) = RestoreTraffic.notes(a, b, kin)

    @Test fun aRestoreSaysWhenARouteLosesItsSpareOrTheSpareNeedsItsSettings() {
        val main = Route("r", wg = wg(1), own = "a", spare = "b")
        val here = Setup(servers = listOf(OwnServer("a", wg = wg(1)), OwnServer("b", wg = wg(2))), routes = listOf(main), defaultRoute = "r")
        val gone = here.copy(routes = listOf(main.copy(spare = null)))
        assertEquals(listOf("Restored \"Box 1\" loses its spare, \"Box 2\""), notes(here, gone))
        assertEquals(emptyList<String>(), notes(gone, gone))
        val bare = here.copy(servers = listOf(here.servers.first(), OwnServer("b", wg = wg(2).withoutSecrets(), keyless = true)))
        assertEquals(listOf("\"Box 1\": add \"Box 2\"'s settings again before it can take over"), notes(here, bare))
        val off = here.copy(routes = listOf(main.copy(checkInternet = false)))
        assertEquals(listOf("\"Box 1\": spare off, no internet check"), notes(here, off).filter { "spare" in it })
        assertEquals(emptyList<String>(), notes(off, off))
        assertEquals(2, notes(here, bare.copy(routes = off.routes)).count { "spare off" in it || "settings again" in it })
        assertEquals(emptyList<String>(), notes(here, here))
    }

    /** The kept copy of the old setup still has the spare the restored route loses: each line says which one it is about. */
    @Test fun aLostSpareAndTheKeptCopysSpareAreToldApart() {
        val main = Route("r", wg = wg(1), own = "a", spare = "b")
        val here = Setup(servers = listOf(OwnServer("a", wg = wg(1)), OwnServer("b", wg = wg(2))), routes = listOf(main), defaultRoute = "r")
        val kept = Route("old", wg = wg(1), own = "a", spare = "b")
        val next = here.copy(routes = listOf(main.copy(spare = null), kept), profile = "Home", profiles = listOf(Profile("Home", "r"), Profile("Old setup", "old")))
        assertEquals(listOf("Restored \"Box 1\" loses its spare, \"Box 2\"", "In profile \"Old setup\", \"Box 1\" can switch to spare server \"Box 2\" at 203.0.113.2."),
            notes(here, next).filter { "spare" in it })
    }

    @Test fun aChangedPasswordIsNotAnotherServer() {
        fun at(link: String) = Manual.parseRelay(link).let { p -> Setup(servers = listOf(OwnServer("a", relay = p)), routes = listOf(Route("r", relay = p, own = "a")), defaultRoute = "r") }
        fun said(a: String, b: String) = notes(at(a), at(b)).first().substringAfter(": ")
        val here = "trojan://mockpass@relay.example:443?sni=www.example.com#Office"
        assertEquals("same address, new settings", said(here, here.replace("mockpass", "otherpass")))
        assertEquals("new server identity, same address", said(here, here.replace("www.example.com", "cdn.example.com")))
        assertEquals("now 203.0.113.9, was relay.example", said(here, here.replace("relay.example", "203.0.113.9")))
        assertEquals("now relay.example:8443, was relay.example:443", said(here, here.replace(":443", ":8443")))
        assertTrue(notes(at(here), at(here)).isEmpty())
        // Without a name of its own, the certificate is checked against the web host.
        val hosted = "trojan://mockpass@203.0.113.7:443?type=ws&host=one.example#Office"
        assertEquals("new server identity, same address", said(hosted, hosted.replace("one.example", "two.example")))
        fun ss(password: String) = SsProfile("Box", "203.0.113.7", 8388, "aes-256-gcm", password).let { p -> Setup(servers = listOf(OwnServer("a", ss = p)), routes = listOf(Route("r", ss = p, own = "a")), defaultRoute = "r") }
        assertEquals("\"Box\": same address, new settings", notes(ss("one"), ss("two")).single())
    }

    @Test fun addedAndRemovedOpenVpnAddressesAreAllNamed() {
        fun at(vararg hosts: String) = Manual.parseOvpn("client\ndev tun\n" + hosts.joinToString("") { "remote ${if (' ' in it) it else "$it 1194"}\n" } + "remote-cert-tls server\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n", "Office", "u", "p")
            .let { o -> Setup(servers = listOf(OwnServer("a", ovpn = o)), routes = listOf(Route("r", ovpn = o, own = "a")), defaultRoute = "r") }
        assertEquals("\"Office\": now 203.0.113.3, was 203.0.113.2, 203.0.113.3", notes(at("203.0.113.2", "203.0.113.3"), at("203.0.113.3")).first())
        assertEquals("\"Office\": now 203.0.113.2, 203.0.113.3, was 203.0.113.2", notes(at("203.0.113.2"), at("203.0.113.2", "203.0.113.3")).first())
        assertEquals("\"Office\": now 203.0.113.4, was 203.0.113.3", notes(at("203.0.113.2", "203.0.113.3"), at("203.0.113.2", "203.0.113.4")).first())
        assertEquals("\"Office\": now 203.0.113.4, 203.0.113.5, was 203.0.113.2, 203.0.113.3", notes(at("203.0.113.2", "203.0.113.3"), at("203.0.113.4", "203.0.113.5")).first())
        val ports = notes(at("203.0.113.2 1194", "203.0.113.3 1194"), at("203.0.113.3 1195", "203.0.113.2 1195")).first()
        assertTrue(ports, "203.0.113.3:1195" in ports && "203.0.113.2:1194" in ports)
    }

    @Test fun restoreNamesLaterSparesAndChangesInOrderOrStartingChoice() {
        val main = Route("r", wg = wg(1), own = "a", spare = "b", moreSpares = listOf("c"))
        val here = Setup(servers = listOf(OwnServer("a", wg = wg(1)), OwnServer("b", wg = wg(2)), OwnServer("c", wg = wg(3))),
            routes = listOf(main), defaultRoute = "r")
        val changed = here.copy(routes = listOf(main.withSpares(listOf("c", "b")).copy(fastest = true)))
        val lines = notes(here, changed)
        assertTrue(lines.any { "fastest server" in it })
        assertTrue(lines.any { "spare server 1 \"Box 3\"" in it })
        assertTrue(lines.any { "spare server 2 \"Box 2\"" in it })
        assertTrue(notes(changed, changed).isEmpty())
        val via = changed.routes.single().copy(via = "entry")
        assertFalse(via.fastestFirst)
        assertTrue(notes(here, changed.copy(routes = listOf(via, Route("entry", wg = wg(4))))).none { "fastest server" in it })
    }

    @Test fun restoreComparesTheChosenSpareEvenWhenBothServersAreSaved() {
        val main = Route("r", wg = wg(1), own = "a", spare = "b")
        val servers = listOf(OwnServer("a", wg = wg(1)), OwnServer("b", wg = wg(2)), OwnServer("c", wg = wg(3, dns = "192.0.2.53")))
        fun saved(r: Route) = Setup(servers = servers, routes = listOf(r), defaultRoute = r.id)
        val next = saved(main.copy(spare = "c"))
        for (old in listOf(main, main.copy(spare = null), main.copy(spare = "c", checkInternet = false))) {
            val changes = notes(saved(old), next)
            assertEquals("\"Box 1\" can switch to spare server \"Box 3\" at 203.0.113.3 with DNS 192.0.2.53.",
                changes.single { it.contains("spare server") })
        }
        assertTrue(notes(next, next).none { "spare server" in it })
        // Without its own config the route stays blocked, spare or not.
        val bare = wg(1).withoutSecrets()
        val waiting = next.copy(servers = servers.map { if (it.id == "a") it.copy(wg = bare, keyless = true) else it },
            routes = listOf(main.copy(wg = bare, spare = "c", keyless = true, checkInternet = true)))
        assertEquals("\"Box 1\" has spare server \"Box 3\" at 203.0.113.3 with DNS 192.0.2.53.",
            notes(saved(main), waiting).single { "spare server" in it })
    }

    @Test fun restoreNamesASpareOnceWhenOnlyAnotherProfileCanUseIt() {
        val main = Route("r", wg = wg(1), own = "a", spare = "b")
        val spare = OwnServer("b", wg = wg(2, dns = "192.0.2.53"))
        val entry = Route("in", wg = wg(3), own = "c")
        val home = Route("home", wg = spare.wg, own = spare.id, via = entry.id)
        val mobile = Profile("Mobile", main.id)
        val next = Setup(servers = listOf(OwnServer("a", wg = main.wg), spare, OwnServer("c", wg = entry.wg)),
            routes = listOf(main, entry, home), defaultRoute = home.id, profile = "Home",
            profiles = listOf(Profile("Home", home.id), mobile), onNet = mapOf("mobile" to mobile.name))
        val added = next.copy(routes = listOf(main.copy(spare = null), entry, home))
        val unavailable = next.editing(mobile.name) { it.copy(apps = mapOf("app" to home.id)) }
        for (old in listOf(added, unavailable, added.copy(profiles = next.profiles.take(1), onNet = emptyMap()))) {
            assertEquals("In profile \"Mobile\", \"Box 1\" can switch to spare server \"Box 2\" at 203.0.113.2 with DNS 192.0.2.53.",
                notes(old, next).single { "spare server" in it })
        }
        assertTrue(notes(next, next).none { "spare server" in it })
        // An earlier profile has the route too, but not its spare: the one that can use it is named.
        val both = next.copy(profiles = listOf(next.profiles.first(), Profile("Away", home.id, added = listOf(main.id)), mobile))
        assertEquals("In profile \"Mobile\", \"Box 1\" can switch to spare server \"Box 2\" at 203.0.113.2 with DNS 192.0.2.53.",
            notes(both.copy(routes = added.routes), both).single { "spare server" in it })
    }

    @Test fun anAddedDnsFilterNamesItsServer() {
        val next = base.copy(prefs = Prefs(filter = Filter("quad9", routes = true)))
        assertTrue(notes(base, next).contains("The DNS filter is added: Quad9."))
    }

    @Test fun anAddedNextDnsFilterNamesItsProfile() {
        // NextDNS's profile is what tells one subscription from another, so the sheet names it.
        val next = base.copy(prefs = Prefs(filter = Filter("nextdns", "abc123", routes = true)))
        assertTrue(notes(base, next).contains("The DNS filter is added: NextDNS profile abc123."))
    }

    @Test fun anAddedHomeWireGuardNamesItsEndpoint() {
        val next = base.copy(home = Home(wg = wg(7, allowed = "10.20.0.0/16")))
        val added = "Your home WireGuard is added and connects to 203.0.113.7."
        assertTrue(notes(base, base.restoredFrom(next, null, 0, keys = true)!!).contains(added))
        assertTrue(added !in notes(base, base.restoredFrom(next, null, 0, keys = false)!!))
        val peer = next.home.wg!!.copy(amnezia = mapOf("I1" to "<t>"))
        val awg = next.copy(home = Home(wg = peer))
        assertTrue("Your home AmneziaWG is added and connects to 203.0.113.7." in notes(base, awg))
        val moved = awg.copy(home = Home(wg = peer.copy(endpoint = "203.0.113.8:51820")))
        assertTrue("Your home AmneziaWG: now 203.0.113.8, was 203.0.113.7" in notes(awg, moved))
    }

    @Test fun aServerLinkFollowsAppAndWebsiteRulesAndWaitsForItsKeys() {
        val p = Manual.parseRelay("trojan://not-a-real-password@relay.example:443")
        val s = base.copy(routes = base.routes + Route("a", relay = p, own = "x"),
            servers = base.servers + OwnServer("x", relay = p), apps = mapOf("org.a" to "a", "org.b" to BLOCK),
            sites = mapOf("work.example" to "a", "blocked.example" to BLOCK))
        assertEquals(Outcome("r-a", Resolver.Route), walk(s, "org.a", OTHER_NAME))
        assertEquals(Outcome("r-a", Resolver.Route), walk(s, null, "work.example"))
        assertEquals(Outcome(REJECT), walk(s, "org.b", "work.example"))
        assertEquals(Outcome(REJECT), walk(s, "org.a", "blocked.example"))
        val waiting = Backup.contents(s, keys = false)
        assertEquals(Outcome(REJECT), walk(waiting, "org.a", OTHER_NAME))
        assertEquals(Outcome(REJECT), walk(waiting, null, "work.example"))
    }

    @Test fun theWalkAgreesWithTheCompilersOwnRules() {
        val s = base.copy(apps = mapOf("org.b" to BLOCK, "org.d" to DIRECT, "org.f" to DIRECT, "org.w" to "w", "org.m" to "m1", "org.k" to "k1"),
            sites = mapOf("tracker.example" to BLOCK, "example.com" to DIRECT, "work.example" to "w"),
            prefs = Prefs(filter = Filter("adguard", apps = mapOf("org.f" to true)), blockLan = false),
            home = Home(wg = wg(7, allowed = "10.20.0.0/16").copy(name = "Home")))
        assertEquals(Outcome("r-nl", Resolver.Provider), walk(s, null, OTHER_NAME))
        assertEquals(Outcome(REJECT), walk(s, "org.b", OTHER_NAME))
        assertEquals(Outcome(REJECT), walk(s, "org.b", "example.com"))
        assertEquals(Outcome("direct", Resolver.Local), walk(s, "org.d", OTHER_NAME))
        assertEquals(Outcome("direct", Resolver.Filter), walk(s, "org.f", OTHER_NAME))
        assertEquals(Outcome("r-w", Resolver.Route), walk(s, "org.w", OTHER_NAME))
        assertEquals(Outcome("r-m1", Resolver.Route), walk(s, "org.m", OTHER_NAME))
        // A route waiting for its config refuses its apps.
        assertEquals(Outcome(REJECT), walk(s, "org.k", OTHER_NAME))
        // Websites: the most specific rule holds for everyone, Block included; a website's route beats its app's.
        assertEquals(Outcome(REJECT), walk(s, null, "x.tracker.example"))
        assertEquals(Outcome("direct", Resolver.Filter), walk(s, null, "example.com"))
        assertEquals(Outcome("r-w", Resolver.Route), walk(s, "org.m", "a.work.example"))
        // An app left outside unbraid never meets a website rule.
        assertEquals(Outcome("direct", Resolver.Local), walk(s, "org.d", "work.example"))
        // Addresses: the local network straight out, the home ranges through the home tunnel.
        assertEquals("direct", walk(s, null, null, "192.168.1.20").exit)
        assertEquals("home-wg", walk(s, null, null, "10.20.0.1").exit)
        assertEquals("direct", walk(s, null, null, "10.21.0.1").exit)
        assertEquals("r-nl", walk(s.copy(prefs = s.prefs.copy(lan = false)), null, null, "192.168.1.20").exit)
        // A blocked app keeps the local network inside unbraid unless the user lets it be: then it reaches it.
        assertEquals("direct", walk(s, "org.b", null, "192.168.1.20").exit)
        assertEquals(REJECT, walk(s.copy(prefs = s.prefs.copy(blockLan = true)), "org.b", null, "192.168.1.20").exit)
        // An app sharing its user id with a blocked one is refused with it, and not left outside.
        val kin = { p: String -> if (p == "org.b" || p == "org.d") setOf("org.b", "org.d") else emptySet() }
        assertEquals(Outcome(REJECT), walk(s, "org.d", OTHER_NAME, kin = kin))
        // A Direct default with apps on a VPN: the default program goes Direct.
        assertEquals("direct", walk(s.copy(defaultRoute = DIRECT), null, OTHER_NAME).exit)
    }

    private val server = Server("Test", "203.0.113.1", "203.0.113.1", wg(1).publicKey, 0)
    private val signed = Setup(routes = listOf(Route("one", wg = wg(1)), Route("two", wg = wg(1))),
        defaultRoute = "one", apps = mapOf("org.reader" to "two", "org.bank" to DIRECT, "org.stop" to BLOCK),
        appSigners = mapOf("org.reader" to "a".repeat(64), "org.bank" to "b".repeat(64)))

    private fun installed(s: Setup = signed, lockdown: Boolean = false, kin: Set<String> = emptySet()) =
        Compiler.Input(s, s.routes.associate { it.id to WgLink(server, wg(1)) }, "app.unbraid", lockdown, "", "",
            probe = 12345 to "test", blockedKin = kin)

    private fun preview(i: Compiler.Input, pkg: String, kin: Set<String> = emptySet(), excluded: Boolean? = false) =
        RestoreTraffic.preview(Compiler.compile(i), i, Compiler.shared(i.setup, i.links, i.blocked + i.unavailableSocks) +
            Compiler.tailscaleRouting(i)?.routes.orEmpty().associateWith { Compiler.TS_TAG } +
            Compiler.netbirdRoutes(i).associateWith { Compiler.NB_TAG }, kin + pkg, excluded)

    @Test fun theAppPreviewNamesTheRuleEvenWhenTwoChoicesShareATunnel() {
        val i = installed()
        val tags = Compiler.shared(signed, i.links)
        assertEquals(tags["one"], tags["two"])
        val plain = preview(i, OTHER)!!
        assertEquals(AppRule.Default, plain.rule)
        assertEquals("one", plain.route)
        val chosen = preview(i, "org.reader")!!
        assertEquals(AppRule.App, chosen.rule)
        assertEquals("two", chosen.route)
        assertFalse(chosen.blocked)
        assertFalse(chosen.tcpOnly)
    }

    @Test fun theAppPreviewUsesAndroidsExclusionAndAllPackagesOfOneUserId() {
        val i = installed()
        assertNull(preview(i, "org.bank", excluded = null))
        assertNull(preview(i, "org.bank", excluded = false))
        assertEquals(AppRule.Outside, preview(i, "org.bank", excluded = true)!!.rule)
        val inside = preview(installed(lockdown = true), "org.bank")!!
        assertEquals(AppRule.App, inside.rule)
        assertEquals(DIRECT, inside.route)
        val held = preview(installed(kin = setOf("org.bank")), "org.bank", setOf("org.stop"))!!
        assertTrue(held.shared)
        assertEquals(AppRule.Block, held.rule)
        assertTrue(held.blocked)
        val missing = signed.copy(apps = mapOf(OTHER to "gone"))
        val refused = preview(installed(missing), OTHER)!!
        assertEquals("gone", refused.route)
        assertTrue(refused.blocked)
    }

    @Test fun theAppPreviewReadsUdpRefusalsForTheBridgeAndPlugin() {
        val p = Socks5Profile("Proxy", "127.0.0.1", 10808, "org.proxy", "a".repeat(64), "test", "test")
        val s = Setup(routes = listOf(Route("p", socks5 = p)), defaultRoute = DIRECT, apps = mapOf(OTHER to "p", "org.proxy" to DIRECT))
        val i = Compiler.Input(s, mapOf("p" to Socks5Link(server)), "app.unbraid", false, "", "",
            socksBridges = mapOf("p" to Compiler.SocksBridge(22331, "test", "test")))
        val text = Compiler.compile(i)
        val config = RestoreTraffic.Config(text, s)
        assertTrue(config.known)
        assertEquals(RestoreTraffic.TCP_ONLY, RestoreTraffic.connect(config, setOf(OTHER), null, net = "udp")!!.exit)
        val app = preview(i, OTHER)!!
        assertFalse(app.blocked)
        assertTrue(app.tcpOnly)
        assertEquals(AppRule.Proxy, preview(i, "org.proxy")!!.rule)
        val unknown = text.replace("\"network\":\"udp\",\"action\":\"reject\"", "\"network\":\"udp\",\"port\":80,\"action\":\"reject\"")
        assertNull(RestoreTraffic.preview(unknown, i, mapOf("p" to "r-p"), setOf(OTHER), false))
        val plugin = SsProfile("Box", "203.0.113.2", 8388, "aes-256-gcm", "test", "obfs-local", "obfs=http")
        val ss = Setup(routes = listOf(Route("s", ss = plugin)), defaultRoute = "s")
        assertTrue(preview(Compiler.Input(ss, mapOf("s" to SsLink(server, plugin)), "app.unbraid", false, "", ""), OTHER)!!.tcpOnly)
    }

    @Test fun aRefusedNetBirdExitStillAllowsSignInPages() {
        val home = Home(nbManagementUrl = "https://nb.example.org", nbSignInHost = "login.example.org", nbPrivateKey = "A".repeat(43) + "=")
        val s = Setup(routes = listOf(Route("n", nbExit = "exit-home")), defaultRoute = "n", home = home)
        val i = Compiler.Input(s, emptyMap(), "app.unbraid", false, "", "", blocked = setOf("n"))
        val path = preview(i, OTHER)!!
        assertTrue(path.blocked)
        assertEquals("direct", RestoreTraffic.connect(RestoreTraffic.Config(Compiler.compile(i), s), setOf(OTHER), home.nbSignInHost)!!.exit)
        assertEquals("Website and local rules can change this route. Sign-in pages may go Direct.", appCaption(path.rule, s.route(path.route)!!.meshExit))
        assertEquals("Website and local rules can change this route.", appCaption(AppRule.App, false))
        assertNull(appCaption(AppRule.Block, true))
    }

    @Test fun browserSignInUsesTheConfiguredException() {
        val ts = Setup(routes = listOf(Route("t", tsExit = "100.101.102.103")), defaultRoute = "t")
        fun browser(pending: Boolean) = preview(Compiler.Input(ts, mapOf("t" to TsLink(server)), "app.unbraid", false, "", "",
            tsLoginPending = pending, tsLoginApp = OTHER), OTHER)!!
        assertEquals("t", browser(false).route)
        val signingIn = browser(true)
        assertEquals(AppRule.SignIn, signingIn.rule)
        assertEquals(DIRECT, signingIn.route)
    }

    @Test fun groupedBlocksMatchWholeLabelsInBothWalks() {
        val s = base.copy(sites = mapOf("ads.example" to BLOCK, "tracker.example" to BLOCK))
        val c = RestoreTraffic.compile(s, { emptySet() })!!
        for ((rules, by) in listOf(c.dnsRules to c.dnsBy, c.rules to c.routeBy)) {
            val i = rules.indices.single { "ads.example" in c.set(rules[it]["domain_suffix"]) }
            assertEquals(RestoreTraffic.By.Name, by[i])
            val suffix = rules[i]["domain_suffix"]
            assertTrue(c.named("ads.example", null, suffix))
            assertTrue(c.named("a.b.ads.example", null, suffix))
            assertFalse(c.named("notads.example", null, suffix))
            assertFalse(c.named("ads.example.org", null, suffix))
        }
    }

    /** Ground truth for a random setup: where each app and website was set to go. */
    private fun expected(s: Setup, app: String?, name: String?): String {
        val routeExit = { id: String -> when {
            id == BLOCK -> REJECT
            id == DIRECT -> "direct"
            s.route(id)!!.keyless -> REJECT
            else -> "tunnel"
        } }
        val byApp = app?.let { s.apps[it] } ?: s.defaultRoute
        if (byApp == BLOCK) return REJECT
        if (app != null && s.outside(app)) return "direct"
        if (name != null) {
            // The most specific website rule wins, Block included.
            Sites.match(name, s.sites.keys)?.let { s.sites.getValue(it) }?.let { return if (it == BLOCK) REJECT else routeExit(it) }
        }
        return routeExit(byApp)
    }

    private val siteNames = listOf("n.example", "b.n.example", "c.b.n.example", "o.example", "x.o.example", "s.example")
    private val appKeys = (0 until 6).map { "org.example.a$it" }
    private val ids = listOf("nl", "m1", "w", "k1")

    private fun random(g: Random): Setup {
        fun <T> pick(l: List<T>) = l[g.nextInt(l.size)]
        val filter = if (g.nextBoolean()) Filter() else Filter(pick(listOf("quad9", "adguard")), routes = g.nextBoolean(), direct = g.nextBoolean(), directApps = g.nextBoolean(),
            apps = appKeys.filter { g.nextInt(10) < 3 }.associateWith { g.nextBoolean() })
        return base.copy(
            routes = base.routes.map { if (it.id == "nl" || it.id == "m1") it.copy(filter = pick(listOf(null, true, false))) else it },
            defaultRoute = pick(listOf("nl", "m1", "w", DIRECT, DIRECT)),
            apps = appKeys.filter { g.nextInt(10) < 6 }.associateWith { pick(ids + DIRECT + BLOCK) },
            sites = siteNames.filter { g.nextBoolean() }.associateWith { pick(ids + DIRECT + BLOCK + BLOCK) },
            prefs = Prefs(filter = filter, lan = g.nextInt(10) < 7, blockLan = g.nextBoolean()),
            opts = mapOf("nord" to mapOf("protect" to pick(listOf("on", "off"))), "mullvad" to mapOf("protect" to pick(listOf("on", "off")))),
        )
    }

    @Test fun theWalkFollowsEveryChoice() {
        val g = Random(0x5EED)
        repeat(500) { i ->
            val s = random(g)
            val c = RestoreTraffic.compile(s, { emptySet() })!!
            for (app in appKeys + listOf<String?>(null)) for (name in siteNames.flatMap { listOf(it, "zz.$it") } + OTHER_NAME) {
                val got = RestoreTraffic.connect(c, setOf(app ?: OTHER), name)!!.exit.let { if (it.startsWith("r-")) "tunnel" else it }
                assertEquals("$i: $app to $name in ${s.apps} ${s.sites} default ${s.defaultRoute}", expected(s, app, name), got)
            }
        }
    }

    // ---- an independent model of what each connection gets, read from the compiler's comments, not from the walk ----

    private data class Treat(val leave: String, val filter: Boolean = false, val provider: Boolean = false)

    private fun model(s: Setup, app: String?, name: String?): Treat {
        val f = s.prefs.filter
        val server = f.server() != null
        val through = s.apps.any { (k, v) -> v == DIRECT && f.through(k) }
        val vpn = { id: String -> s.route(id)!!.let { r -> if (r.keyless) Treat("refused") else Treat("vpn:$id", filter = server && f.routes, provider = !(server && f.routes) && s.protects(r)) } }
        val def = if (s.defaultRoute == DIRECT) Treat("direct", filter = server && f.direct) else vpn(s.defaultRoute)
        val forApp = when (val id = app?.let { s.apps[it] }) {
            null -> def
            BLOCK -> return Treat("blocked")
            DIRECT -> if (f.through(app)) Treat("direct", filter = true) else return Treat("direct")
            else -> vpn(id)
        }
        if (name == null) return forApp
        val id = Sites.match(name, s.sites.keys)?.let(s.sites::getValue) ?: return forApp
        if (id == BLOCK) return Treat("blocked")
        return if (id == DIRECT) Treat("direct", filter = server && ((f.direct && s.defaultRoute == DIRECT) || through)) else vpn(id)
    }

    private fun weaker(was: Treat, now: Treat): Boolean {
        val rank = { t: Treat -> when { t.leave == "blocked" -> 3; t.leave == "direct" -> 0; else -> 2 } }
        if (was.leave == "blocked") return now.leave != "blocked"
        if (now.leave == "refused" || now.leave == "blocked") return false
        if (rank(now) < rank(was)) return true
        if (rank(was) == rank(now)) {
            if (was.filter && !now.filter) return true
            if (was.leave.startsWith("vpn") && now.leave.startsWith("vpn") && was.provider && !now.provider && !now.filter) return true
        }
        return false
    }

    @Test fun randomRestoresAgainstAnIndependentModel() {
        val g = Random(0xB4CC)
        fun <T> pick(l: List<T>) = l[g.nextInt(l.size)]
        val missed = mutableListOf<String>(); val spurious = mutableListOf<String>()
        var weakerCount = 0; var sameCount = 0
        val t = System.nanoTime()
        repeat(3000) { i ->
            val here = random(g)
            var next = here
            val effective = g.nextBoolean()
            repeat(1 + g.nextInt(4)) {
                next = if (effective) when (g.nextInt(8)) {
                    0 -> next.copy(defaultRoute = pick(listOf("nl", "m1", "w", DIRECT)))
                    1 -> pick(appKeys).let { k -> pick(listOf("nl", "m1", "w", "k1", DIRECT, BLOCK, null)).let { v -> next.copy(apps = if (v == null) next.apps - k else next.apps + (k to v)) } }
                    2 -> pick(siteNames).let { n -> pick(listOf("nl", "m1", "w", "k1", DIRECT, BLOCK, null)).let { v -> next.copy(sites = if (v == null) next.sites - n else next.sites + (n to v)) } }
                    3 -> next.copy(prefs = next.prefs.copy(filter = next.prefs.filter.copy(directApps = !next.prefs.filter.directApps, direct = g.nextBoolean(), routes = g.nextBoolean())))
                    4 -> pick(appKeys).let { k -> pick(listOf(true, false, null)).let { v -> next.copy(prefs = next.prefs.copy(filter = next.prefs.filter.copy(apps = if (v == null) next.prefs.filter.apps - k else next.prefs.filter.apps + (k to v)))) } }
                    5 -> next.copy(opts = mapOf("nord" to mapOf("protect" to pick(listOf("on", "off"))), "mullvad" to mapOf("protect" to pick(listOf("on", "off")))))
                    6 -> pick(listOf("nl", "m1")).let { id -> next.copy(routes = next.routes.map { if (it.id == id) it.copy(filter = pick(listOf(null, true, false))) else it }) }
                    else -> next.copy(prefs = next.prefs.copy(filter = Filter()))
                } else when (g.nextInt(4)) {
                    // Changes that change nothing a connection gets (checked below, not assumed).
                    0 -> next.sites.entries.toList().takeIf { it.isNotEmpty() }?.let { pick(it) }?.let { (n, v) -> next.copy(sites = next.sites + ("deep.zz.$n" to v)) } ?: next
                    1 -> next.copy(favorites = next.favorites + Location("nord", 81, "DE", "Germany"))
                    2 -> next.copy(routes = next.routes.map { if (it.id == "nl") it.copy(hue = it.hue + 1) else it })
                    else -> pick(appKeys).takeIf { it !in next.apps && next.defaultRoute != DIRECT }?.let { next.copy(apps = next.apps + (it to next.defaultRoute)) } ?: next
                }
            }
            val apps = (appKeys + here.apps.keys + next.apps.keys).distinct()
            val names = (here.sites.keys + next.sites.keys).flatMap { listOf(it, "zz-check.$it") }.distinct() + OTHER_NAME
            val programs = listOf<String?>(null) + apps
            val lost = programs.flatMap { p -> names.mapNotNull { n -> "$p to $n: ${model(here, p, n)} -> ${model(next, p, n)}".takeIf { weaker(model(here, p, n), model(next, p, n)) } } }
            val said = notes(here, next)
            if (lost.isNotEmpty()) { weakerCount++; if (said.isEmpty()) missed += "$i: ${lost.take(3)} | here d=${here.defaultRoute} ${here.apps} ${here.sites} ${here.prefs} | next d=${next.defaultRoute} ${next.apps} ${next.sites} ${next.prefs}" }
            val sameTraffic = programs.all { p -> names.all { n -> model(here, p, n) == model(next, p, n) } }
            if (sameTraffic && here.prefs == next.prefs && here.opts == next.opts && here.routes.map { it.copy(hue = 0) } == next.routes.map { it.copy(hue = 0) }) {
                sameCount++
                if (said.isNotEmpty()) spurious += "$i: says $said: ${here.sites} -> ${next.sites}, ${here.apps} -> ${next.apps}"
            }
        }
        println("RESTORE-CHECK pairs: weaker=$weakerCount same=$sameCount missed=${missed.size} spurious=${spurious.size} in ${(System.nanoTime() - t) / 1_000_000} ms")
        assertEquals(missed.take(4).joinToString("\n"), 0, missed.size)
        assertEquals(spurious.take(4).joinToString("\n"), 0, spurious.size)
        assertTrue("$weakerCount, $sameCount", weakerCount > 400 && sameCount > 400)
    }

    // ---- the traps earlier designs fell into, one each ----

    @Test fun aWebsiteRuleAddedUnderAnotherOrRemovedIsSaid() {
        val here = base.copy(sites = mapOf("example.com" to "w", "ads.example.com" to BLOCK))
        assertTrue(notes(here, here.copy(sites = mapOf("example.com" to "w", "ads.example.com" to BLOCK, "cdn.example.com" to DIRECT))).contains("1 website goes from a VPN route to Direct."))
        assertTrue(notes(here, here.copy(sites = mapOf("example.com" to "w"))).contains("1 website that is blocked now won't be."))
        // A rule under a blocked website opens that name: the most specific rule wins.
        assertTrue(notes(here, here.copy(sites = here.sites + ("x.ads.example.com" to DIRECT))).contains("1 website that is blocked now goes Direct."))
    }

    @Test fun anAppMovedOutOfAFilterScopeIsSaid() {
        val here = base.copy(apps = mapOf("org.a" to DIRECT), prefs = Prefs(filter = Filter("quad9", directApps = true)))
        assertEquals(listOf("1 app loses the DNS filter."), notes(here, here.copy(prefs = Prefs(filter = Filter("quad9", directApps = true, apps = mapOf("org.a" to false))))))
        // Its own filter switch moved to the routes' scope: the app is on Direct, so it loses it too; and the default route's
        // Nord blocking (ads and malicious domains) gives way to Quad9, which blocks malware only.
        assertEquals(listOf("1 app loses the DNS filter.", "The default route gets DNS blocking that blocks fewer kinds of sites than now."),
            notes(here, here.copy(prefs = Prefs(filter = Filter("quad9", routes = true)))))
    }

    @Test fun removingADirectWebsiteWhoseLookupsTheFilterAnsweredIsSaid() {
        val here = base.copy(defaultRoute = DIRECT, sites = mapOf("example.com" to DIRECT), prefs = Prefs(filter = Filter("quad9", direct = true)))
        // The website now follows its app, here a Direct default that the filter covers too: only its HTTPS and SVCB
        // questions, answered on the phone now, go out.
        assertEquals(listOf("1 website sends some DNS lookups Direct that don't go out Direct now."), notes(here, here.copy(sites = emptyMap())))
        // With the filter on Direct apps only, a Direct app's website loses it.
        val apps = here.copy(defaultRoute = "nl", apps = mapOf("org.a" to DIRECT), prefs = Prefs(filter = Filter("quad9", directApps = true)))
        assertTrue(notes(apps, apps.copy(sites = emptyMap())).toString(), notes(apps, apps.copy(sites = emptyMap())).isNotEmpty())
    }

    @Test fun appsSharingAUserIdWithABlockedAppAreJudgedTogether() {
        val kin = { p: String -> if (p == "org.b" || p == "org.c") setOf("org.b", "org.c") else emptySet() }
        val here = base.copy(apps = mapOf("org.b" to BLOCK, "org.c" to DIRECT))
        // org.c loses nothing while org.b stays blocked: the block refuses the whole user id.
        assertEquals(emptyList<String>(), notes(here, here.copy(apps = mapOf("org.b" to BLOCK)), kin))
        // org.c alone on Direct stays inside with org.b, which now follows the default: both open, neither goes Direct.
        assertEquals(listOf("2 apps that are blocked now won't be."), notes(here, here.copy(apps = mapOf("org.c" to DIRECT)), kin))
        // Without knowing they share one, only org.b would seem to open.
        assertEquals(listOf("1 app that is blocked now won't be."), notes(here, here.copy(apps = mapOf("org.c" to DIRECT))))
    }

    @Test fun trafficRefusedNowThatWouldGoOutIsSaid() {
        val here = base.copy(apps = mapOf("org.a" to "k1"), sites = mapOf("example.com" to "k1"))
        assertEquals(listOf("1 app and 1 website that can't connect now, because their routes wait for a server's config, go out Direct without it."),
            notes(here, here.copy(apps = mapOf("org.a" to DIRECT), sites = mapOf("example.com" to DIRECT))))
        val def = base.copy(defaultRoute = "k1")
        assertEquals(listOf("The default route can't connect now, because its route waits for a server's config. After the restore its traffic goes out."), notes(def, def.copy(defaultRoute = "nl")))
    }

    @Test fun aNarrowerHomeRangeIsSaidAtEitherEnd() {
        val here = base.copy(home = Home(wg = wg(7, allowed = "10.0.0.0/8").copy(name = "Home")))
        val narrower = here.copy(home = Home(wg = here.home.wg!!.copy(allowedIps = listOf("10.20.0.0/16"))))
        assertTrue(notes(here, narrower).contains("Part of the home network goes Direct instead of through the home tunnel."))
        // Cut at its far end only: the first address stays covered.
        val far = here.copy(home = Home(wg = here.home.wg!!.copy(allowedIps = listOf("10.0.0.0/9"))))
        assertTrue(notes(here, far).contains("Part of the home network goes Direct instead of through the home tunnel."))
        // Wider says nothing.
        assertTrue(notes(narrower, here).none { it.startsWith("Part of") })
    }

    @Test fun ownServersAreComparedByEveryAddressTheyConnectTo() {
        val cfg = { second: String -> "client\ndev tun\nremote 203.0.113.2 1194\nremote $second 1194\nremote-cert-tls server\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n" }
        val o = Manual.parseOvpn(cfg("203.0.113.3"), "Office", "u", "p")
        val here = base.copy(routes = base.routes + Route("o", ovpn = o, own = "so"), servers = base.servers + OwnServer("so", ovpn = o))
        val moved = Manual.parseOvpn(cfg("198.51.100.9"), "Office", "u", "p")
        val next = here.copy(routes = here.routes.map { if (it.id == "o") it.copy(ovpn = moved) else it }, servers = here.servers.map { if (it.id == "so") it.copy(ovpn = moved) else it })
        assertEquals(listOf("\"Office\": now 198.51.100.9, was 203.0.113.3"), notes(here, next))
        // Hosts are compared whole: two long names that differ only at their start are two servers.
        val long = "a".repeat(100) + ".example.net"
        val w1 = here.copy(servers = here.servers.map { if (it.id == "s") it.copy(wg = wg(1).copy(endpoint = "x$long:51820")) else it })
        val w2 = here.copy(servers = here.servers.map { if (it.id == "s") it.copy(wg = wg(1).copy(endpoint = "y$long:51820")) else it })
        assertTrue(notes(w1, w2).toString(), notes(w1, w2).any { it.startsWith("\"Box 1\": another server at …") && it.length < 120 })
        // The home tunnel by its address, key and DNS servers.
        val home = base.copy(home = Home(wg = wg(7, allowed = "10.20.0.0/16", dns = "10.20.0.1").copy(name = "Home")))
        assertEquals(listOf("Your home WireGuard uses other DNS servers: 9.9.9.9."), notes(home, home.copy(home = Home(wg = home.home.wg!!.copy(dns = listOf("9.9.9.9"))))))
        assertEquals(listOf("Your home WireGuard: new server identity, same address"), notes(home, home.copy(home = Home(wg = home.home.wg!!.copy(publicKey = "C".repeat(42) + "E=")))))
    }

    @Test fun aChangeBetweenWireGuardAndAmneziaOnTheSameServerIsShown() {
        val awg = wg(1).copy(amnezia = mapOf("I1" to "<t>"))
        val next = base.copy(routes = base.routes.map { if (it.id == "w") it.copy(wg = awg) else it })
        assertEquals(listOf("\"Box 1\" uses AmneziaWG instead of WireGuard."), notes(base, next))
        assertEquals(listOf("\"Box 1\" uses WireGuard instead of AmneziaWG."), notes(next, base))
    }

    @Test fun openVpnServerTrustChangesAreShown() {
        fun ca(file: String) = javaClass.getResource("/ovpn/$file.ovpn")!!.readText()
            .substringAfter("<ca>").substringBefore("</ca>").trim()
        val a = ca("nord-double.udp")
        val b = ca("expressvpn")
        val pin = "ab".repeat(32)
        val other = "cd".repeat(32)
        fun config(certs: String, checks: String) = "client\ndev tun\nremote office.example 1194\n" +
            (if (certs.isEmpty()) "" else "<ca>\n$certs\n</ca>\n") + checks
        fun setup(text: String) = base.copy(servers = listOf(OwnServer("office", ovpn = Manual.parseOvpn(text, "Office", "", ""))))
        fun check(before: String, after: String, changed: Boolean) {
            val warning = "\"Office\" changes how it verifies the OpenVPN server's identity."
            assertEquals(if (changed) listOf(warning) else emptyList<String>(), notes(setup(before), setup(after)))
        }
        val rules = "verify-x509-name Office name\npeer-fingerprint $pin\nremote-cert-tls server\n"
        val here = config(a, rules)
        check(here, config(b, rules), true)
        check(here, config("", rules), true)
        for (next in listOf(rules.replace(pin, other), rules.replace("Office", "office"), rules.replace("Office name", "Office name-prefix"),
                rules.replace("remote-cert-tls server", "remote-cert-tls client"), rules + "remote-cert-ku a0\n",
                rules + "tls-cert-profile preferred\n", rules + "ns-cert-type server\n")) {
            check(here, config(a, next), true)
        }
        val cert = Manual.pemBlocks(a).first()
        val rewrapped = cert.lines().let { rows -> listOf(rows.first()) + rows.drop(1).dropLast(1).joinToString("").chunked(20) + rows.last() }.joinToString("\n")
        val equivalent = rules.replace("remote-cert-tls server\n", "").replace(pin, pin.uppercase().chunked(2).joinToString(":"))
        check(config("$cert\n$b", rules + "peer-fingerprint $other\n"), config("$b\n$rewrapped\n$cert",
            "peer-fingerprint $other\n$equivalent" + "tls-cert-profile legacy\nverb 4\n"), false)
        check(config(a, "verify-x509-name Office\n"), config(a, "verify-x509-name Office subject\n"), false)
        check(config("", rules), config("", rules + "tls-cert-profile preferred\n"), false)
        check(here, here + "<cert>\n$cert\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n</key>\n", false)
        check(here, here.replace("verify-x509-name Office name", "verify-x509-name old name\nverify-x509-name Office name"), false)
        check(config(a, "remote-cert-ku a0 88\n"), config(a, "remote-cert-ku 88 A0 a0\n"), false)
        check(config(a, "remote-cert-ku 80 a0\n"), config(a, "remote-cert-ku 80\n"), false)
        check(config(a, "remote-cert-ku 0xa0\n"), config(a, "remote-cert-ku a0\n"), true)
        check(config(a, "remote-cert-ku 0 88\n"), config(a, "remote-cert-ku 88 0\n"), true)
        check(config(a, "remote-cert-eku \"TLS Web Server Authentication\"\n"), config(a, "remote-cert-eku 1.3.6.1.5.5.7.3.1\n"), false)
        check(config(a, "remote-cert-eku 1.3.6.1.5.5.7.3.1\n"), config(a, "remote-cert-tls server\n"), true)
    }

    @Test fun restoredOpenVpnProfilesCompareTheTrustThatWillRun() {
        val original = "client\ndev tun\nremote office.example 1194\npeer-fingerprint ${"ab".repeat(32)}\n"
        val peer = Manual.parseOvpn(original, "Office", "", "")
        val route = Route("office", ovpn = peer, own = "server")
        val here = Setup(routes = listOf(route), servers = listOf(OwnServer("server", ovpn = peer)),
            defaultRoute = DIRECT, profiles = listOf(app.unbraid.data.Profile("Work", "office")), version = VERSION)
        fun preview(text: String, keys: Boolean, keep: Boolean): List<String> {
            val replacement = peer.copy(config = text, username = "new", password = "credentials")
            val next = here.copy(servers = listOf(OwnServer("server", ovpn = replacement)),
                routes = listOf(route.copy(ovpn = replacement)))
            val file = Backup.read(Backup.export(next, "", 0, keys))
            return app.unbraid.ui.RestoreGate.check(app.unbraid.ui.RestoreGate.Ask(here, file, keep)).notes
        }
        val note = "\"Office\" changes how it verifies the OpenVPN server's identity."
        val replaced = original.replace("ab".repeat(32), "cd".repeat(32))
        for (keep in listOf(false, true)) {
            assertEquals(1, preview(replaced, true, keep).count { it == note })
            assertTrue(note !in preview(replaced, false, keep))
            assertTrue(note !in preview(original + "verb 3\n", true, keep))
        }
    }

    @Test fun aWebsiteOnDirectTakesAVpnAppDirectThereToo() {
        val here = base.copy(defaultRoute = DIRECT, apps = mapOf("org.browser" to "nl"))
        // Android ties some of its traffic to no app: held off Direct while an app is on a VPN, its website rule now sends it Direct.
        assertEquals(listOf("1 website goes from a VPN route to Direct.", "Traffic Android can't tie to an app is no longer refused and goes Direct."), notes(here, here.copy(sites = mapOf("example.com" to DIRECT))))
    }

    @Test fun everyLossHasASentence() {
        val here = base.copy(apps = mapOf("org.a" to "nl", "org.b" to BLOCK), sites = mapOf("a.example" to "nl", "b.example" to BLOCK),
            prefs = Prefs(filter = Filter("quad9", directApps = true)), home = Home(wg = wg(7, allowed = "10.20.0.0/16").copy(name = "Home")))
        val next = here.copy(defaultRoute = DIRECT, apps = mapOf("org.a" to DIRECT, "org.b" to DIRECT), sites = mapOf("a.example" to DIRECT, "b.example" to DIRECT),
            home = Home(wg = here.home.wg!!.copy(allowedIps = listOf("10.20.0.0/24"))))
        val said = notes(here, next)
        // a.example goes Direct as the default does: said once, for the default. Its own rule picks who answers it,
        // Quad9 for Direct traffic that passes through, which blocks less than Nord's blocking now: said for it.
        assertEquals(listOf("The default route goes from Netherlands to Direct.", "1 app goes from a VPN route to Direct.", "Part of the home network goes Direct instead of through the home tunnel.",
            "1 app that is blocked now goes Direct.", "1 website that is blocked now goes Direct.", "Traffic Android can't tie to an app is no longer refused and goes Direct.",
            "1 website gets DNS blocking that blocks fewer kinds of sites than now."), said)
        assertEquals(listOf("1 website goes from a VPN route to Direct."), notes(here, here.copy(sites = here.sites + ("a.example" to DIRECT))))
        val provider = here.copy(apps = emptyMap(), sites = emptyMap(), prefs = Prefs())
        assertEquals(listOf("The default route loses the provider's ad and tracker blocking it has now."), notes(provider, provider.copy(opts = mapOf("nord" to mapOf("protect" to "off")))))
        val filtered = provider.copy(prefs = Prefs(filter = Filter("quad9", routes = true)))
        assertEquals(listOf("The DNS filter is turned off."), notes(filtered, filtered.copy(prefs = Prefs())))
        assertEquals(listOf("The default route loses the DNS filter."), notes(filtered, filtered.copy(prefs = Prefs(filter = Filter("quad9")))))
        // Another filter that blocks other kinds of sites: AdGuard blocks ads and trackers, not the malware Quad9 blocks.
        assertEquals(listOf("The DNS filter changes to AdGuard DNS.", "The default route gets DNS blocking that blocks fewer kinds of sites than now."),
            notes(filtered, filtered.copy(prefs = Prefs(filter = Filter("adguard", routes = true)))))
        assertEquals(listOf("Apps can reach the local network again."), notes(provider.copy(prefs = Prefs(lan = false)), provider))
        val mullvad = provider.copy(defaultRoute = "m1", opts = mapOf("mullvad" to mapOf("protect" to "on", "adult" to "on", "gambling" to "on", "owned" to "on")))
        // The provider's choices by name, and what they reach: the default route's lookups.
        assertEquals(listOf("Mullvad stops blocking adult sites and gambling sites.", "Mullvad no longer keeps to the servers it owns.", "The default route gets DNS blocking that blocks fewer kinds of sites than now."),
            notes(mullvad, mullvad.copy(opts = mapOf("mullvad" to mapOf("protect" to "on")))))
    }

    @Test fun restoringAnOlderMullvadSetupWarnsWhenDisguiseStops() {
        val current = base.copy(defaultRoute = "m1", opts = mapOf("mullvad" to mapOf("disguise" to "shadowsocks")))
        val older = current.copy(opts = emptyMap())
        val warning = "Mullvad stops using its Shadowsocks disguise, so networks that block VPNs can see its connections."
        assertTrue(warning in notes(current, older))
        assertTrue(warning !in notes(current, current))
        assertTrue(warning !in notes(current, older.copy(routes = older.routes.filter { it.id != "m1" }, defaultRoute = "nl")))
    }

    /** A Tailscale or NetBird exit route that keeps its id but exits through another device: the same tunnel either way, so said apart. */
    @Test fun aMeshExitMovedToAnotherDeviceIsSaid() {
        fun moved(r: Route, to: Route) = base.copy(routes = base.routes + r, apps = mapOf("org.a" to r.id)).let { notes(it, it.copy(routes = base.routes + to)) }
        val ts = Route("t", tsExit = "100.101.102.103", tsName = "nas")
        assertTrue(moved(ts, ts.copy(tsExit = "100.101.102.104", tsName = "box")).contains("\"box\" exits through another Tailscale device: box instead of nas."))
        assertTrue(moved(ts, ts).none { "exits through" in it })
        // One device, by its address on one side and its name on the other, is no change; another name is.
        assertTrue((moved(ts, ts.copy(tsExit = "NAS.tail1234.ts.net")) + moved(ts.copy(tsExit = "nas"), ts)).none { "exits through" in it })
        assertTrue(moved(ts, ts.copy(tsExit = "box", tsName = "box")).any { "box instead of nas." in it })
        // The same name on another device: said by its address.
        assertTrue(moved(ts, ts.copy(tsExit = "100.101.102.104")).contains("\"nas\" exits through another Tailscale device: 100.101.102.104 instead of 100.101.102.103."))
        // Typed names: their case is Tailscale's to ignore, and long ones are told apart in full.
        assertTrue(moved(ts.copy(tsExit = "nas"), ts.copy(tsExit = "NAS")).none { "exits through" in it })
        val (home, evil) = listOf("home.", "evil.").map { it + "a".repeat(51) + ".ts.net" }
        assertTrue(moved(Route("t", tsExit = home, tsName = home), Route("t", tsExit = evil, tsName = evil)).any { "$evil instead of $home." in it })
        // Names that look the same once shortened for showing: by address too.
        assertTrue(moved(ts.copy(tsName = "a" + "x".repeat(63)), ts.copy(tsExit = "100.101.102.104", tsName = "b" + "x".repeat(63))).any { "100.101.102.104 instead of 100.101.102.103." in it })
        val nb = Route("n", nbExit = "exit-home", nbName = "nas")
        assertTrue(moved(nb, nb.copy(nbExit = "exit-office", nbName = "office")).contains("\"office\" exits through another NetBird device: office instead of nas."))
        assertTrue(moved(nb, nb).none { "exits through" in it })
        // The same name on another device: said by its network ID.
        assertTrue(moved(nb, nb.copy(nbExit = "exit-office")).contains("\"nas\" exits through another NetBird device: exit-office instead of exit-home."))
    }

    /** Nothing is said of NetBird's server or sign-in pages, also with a page open now: they go Direct for minutes only, by the user's own tap. */
    @Test fun aNetBirdSignInIsNotSaidToGoDirect() {
        for (page in listOf(null, "login.example.org")) {
            val home = Home(nbManagementUrl = "https://203.0.113.5:33073", nbPrivateKey = "A".repeat(43) + "=", nbSignInHost = page)
            val here = base.copy(home = home, routes = base.routes + Route("nb", nbExit = "exit-home"), defaultRoute = "w")
            assertEquals(emptyList<String>(), notes(here, here.copy(defaultRoute = "nb")))
        }
    }

    /**
     * A route on a NetBird exit that isn't signed in yet is a VPN route in the comparison, as a Tailscale exit is: what
     * leaves it is said as going Direct, never as an app that is blocked now.
     */
    @Test fun aNetBirdExitWhileSignedOutIsAVpnRouteNotABlock() {
        val here = base.copy(routes = base.routes + Route("nb", nbExit = "exit-home"), apps = mapOf("org.a" to "nb"))
        assertEquals(listOf("1 app goes from a VPN route to Direct."), notes(here, here.copy(apps = mapOf("org.a" to DIRECT))))
        // Moved to another VPN route, nothing is lost.
        assertTrue(notes(here, here.copy(apps = mapOf("org.a" to "nl"))).none { "app" in it })
    }

    /** A route that changes from one network to the other is not another device of the one it picks. */
    @Test fun aRouteSwitchedBetweenTailscaleAndNetBirdIsNotAnotherDevice() {
        fun said(from: Route, to: Route) = base.copy(routes = base.routes + from, apps = mapOf("org.a" to from.id))
            .let { notes(it, it.copy(routes = base.routes + to)) }
        val ts = Route("r", tsExit = "100.101.102.103", tsName = "home")
        val nb = Route("r", nbExit = "exit-1", nbName = "office")
        assertTrue(said(ts, nb).toString(), said(ts, nb).none { "device" in it })
        assertTrue(said(nb, ts).toString(), said(nb, ts).none { "device" in it })
    }

    /**
     * A filter at a NetBird peer's private address that the restore replaces with one out on the internet sends its
     * lookups Direct instead of through NetBird, and that is said, as it is when the peer is a Tailscale subnet. The
     * preview has no NetBird map of its own, so the peer's network is handed to it.
     */
    @Test fun aFilterLeavingANetBirdNetworkIsSaid() {
        val home = Home(netbird = true, nbManagementUrl = "https://api.netbird.io", nbPrivateKey = "A".repeat(43) + "=")
        val here = base.copy(home = home, defaultRoute = DIRECT, routes = base.routes + Route("nb", nbExit = "exit-home"),
            prefs = Prefs(filter = Filter(Filters.OWN, "192.168.50.53", direct = true)))
        val out = here.copy(prefs = Prefs(filter = Filter(Filters.OWN, "203.0.113.53", direct = true)))
        val peer = app.unbraid.vpn.Compiler.NbNets(routed = listOf("192.168.50.0/24"))
        val said = RestoreTraffic.notes(here, out, nbNets = peer)
        assertTrue(said.toString(), "The default route sends some DNS lookups Direct that don't go out Direct now." in said)
        // Without the peer's network the preview can't tell the two filters apart: nothing of it is said.
        assertTrue(RestoreTraffic.notes(here, out).toString(), RestoreTraffic.notes(here, out).none { "lookups" in it })
    }

    @Test fun aNetBirdExitBlockedByItsViaDoesntHideAMoveOnAnotherRoute() {
        fun on(id: String): Setup {
            val s = Setup(routes = listOf(Route("w", wg = wg(1)), Route("a", nbExit = "exit-a", via = "w"), Route(id, nbExit = "exit-$id")),
                defaultRoute = DIRECT, apps = mapOf("org.a" to "a", "org.b" to id))
            return Backup.read(Backup.export(s, "3.9.0", 0)).setup
        }
        val said = notes(on("b"), on("c"))
        assertTrue(said.toString(), "1 app exits through another NetBird device: exit-c instead of exit-b." in said)
        assertFalse(said.toString(), RestoreTraffic.UNKNOWN in said)
    }

    @Test fun aNarrowerOrWiderWebsiteRuleThatChangesTheExitDeviceIsSaid() {
        fun on(site: String, id: String): Setup {
            val s = Setup(routes = listOf(Route("w", wg = wg(1)), Route(id, nbExit = "exit-$id")), defaultRoute = "w",
                sites = mapOf(site to id))
            return Backup.read(Backup.export(s, "3.9.0", 0)).setup
        }
        val wide = on("example.org", "b")
        val narrow = on("shop.example.org", "c")
        val said = "1 website exits through another NetBird device: exit-c instead of exit-b."
        assertTrue(notes(wide, narrow).toString(), said in notes(wide, narrow))
        assertTrue(notes(narrow, wide).any { "another NetBird device: exit-b instead of exit-c." in it })
        // Unrelated names are not matched with each other.
        assertTrue(notes(wide, on("shop.example.net", "c")).none { "another NetBird device" in it })
    }

    @Test fun aNetBirdExitOnAnotherPhonesRouteIsSaidApartFromTailscale() {
        fun on(id: String, exit: String, ts: String) = Setup(
            routes = listOf(Route(id, nbExit = exit, nbName = "box"), Route("t$id", tsExit = ts)),
            defaultRoute = id, sites = mapOf("a.example" to id), apps = mapOf("org.a" to "t$id"))
        val here = on("a", "exit-home", "100.101.102.103")
        val next = on("b", "exit-office", "100.101.102.104")
        assertEquals(listOf("The default route and 1 website exit through another NetBird device: exit-office instead of exit-home.",
            "1 app exits through another Tailscale device: 100.101.102.104 instead of 100.101.102.103."),
            notes(here, next).filter { "device:" in it })
        assertTrue(notes(here, on("b", "exit-home", "100.101.102.103")).none { "device:" in it })
    }

    /** A setup that holds two devices of one network uses the default route's: only the blocked one is left out. */
    @Test fun aSecondExitDeviceDoesNotHideTheOneTheDefaultMovesTo() {
        fun on(vararg r: Route, apps: Map<String, String> = emptyMap()) = Setup(routes = r.toList(), defaultRoute = r.first().id, apps = apps)
        fun said(a: Setup, b: Setup) = notes(a, b).filter { "device:" in it }
        val home = on(Route("a", nbExit = "exit-home", nbName = "home"))
        val two = on(Route("b", nbExit = "exit-office", nbName = "office"), Route("c", nbExit = "exit-lab", nbName = "lab"), apps = mapOf("org.a" to "c"))
        assertEquals(listOf("The default route exits through another NetBird device: office instead of home."), said(home, two))
        assertEquals(listOf("The default route exits through another NetBird device: home instead of office."), said(two, home))
        val nas = on(Route("a", tsExit = "100.101.102.103", tsName = "nas"))
        val both = on(Route("b", tsExit = "100.101.102.104", tsName = "box"), Route("c", tsExit = "100.101.102.105", tsName = "lab"), apps = mapOf("org.a" to "c"))
        assertEquals(listOf("The default route exits through another Tailscale device: box instead of nas."), said(nas, both))
    }

    /** Two phones' own Tailscale routes have their own ids: what used one device and will use another is still said. */
    @Test fun aTailscaleExitOnAnotherPhonesRouteIsSaid() {
        val nas = Route("t", tsExit = "100.101.102.103", tsName = "nas")
        val box = Route("u", tsExit = "100.101.102.104", tsName = "box")
        fun on(r: Route, default: String = "nl", apps: Map<String, String> = emptyMap(), sites: Map<String, String> = emptyMap()) =
            base.copy(routes = base.routes + r, defaultRoute = default, apps = apps, sites = sites)
        fun said(a: Setup, b: Setup, kin: (String) -> Set<String> = { emptySet() }) = notes(a, b, kin).filter { "another Tailscale device" in it }
        val here = on(nas, "t", mapOf("org.a" to "t", "org.b" to "t"), mapOf("a.example" to "t"))
        assertEquals(listOf("The default route, 2 apps and 1 website exit through another Tailscale device: box instead of nas."),
            said(here, on(box, "u", mapOf("org.a" to "u", "org.b" to "u"), mapOf("a.example" to "u"))))
        assertEquals(listOf("1 app exits through another Tailscale device: box instead of nas."), said(on(nas, apps = mapOf("org.a" to "t")), on(box, apps = mapOf("org.a" to "u"))))
        // An app that names the route in one setup and follows the default to it in the other: said once, as an app.
        assertEquals(listOf("The default route exits through another Tailscale device: box instead of nas."), said(on(nas, "t"), on(box, "u")))
        assertEquals(listOf("1 app exits through another Tailscale device: box instead of nas."), said(on(nas, apps = mapOf("org.a" to "t")), on(box, "u")).filter { "app" in it })
        // A website under a Headscale domain you allowed is the tailnet's to answer: its rule, and so its exit, isn't used.
        val hs = Home(tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example")
        val inside = mapOf("wiki.corp.example" to "t")
        assertEquals(emptyList<String>(), said(on(nas, sites = inside).copy(home = hs), on(box, sites = inside.mapValues { "u" }).copy(home = hs)))
    }

    @Test fun oneExitForManyWebsitesIsLookedUpOncePerSetup() {
        val sites = (0 until 128).associate { "s$it.example" to "t" }
        var scans = 0
        val counted = object : Map<String, String> by sites {
            override fun containsValue(value: String): Boolean { scans++; return sites.containsValue(value) }
        }
        val here = Setup(routes = listOf(nl, m1, Route("t", tsExit = "100.101.102.103")), defaultRoute = DIRECT, sites = counted)
        RestoreTraffic.check(here, here, budget = RestoreTraffic.Budget(0))
        assertTrue("$scans website scans", scans <= 10 * here.routes.size)
    }

    /** Nothing is said where the two may be one device, or where the traffic doesn't go from one device to another. */
    @Test fun oneTailscaleDeviceOnTwoRouteIdsIsNotSaid() {
        fun on(id: String, exit: String, name: String? = null) = base.copy(routes = base.routes + Route(id, tsExit = exit, tsName = name), apps = mapOf("org.a" to id))
        fun said(a: Setup, b: Setup, kin: (String) -> Set<String> = { emptySet() }) = notes(a, b, kin).filter { "another Tailscale device" in it }
        val here = on("t", "100.101.102.103", "nas")
        assertEquals(emptyList<String>(), said(here, on("u", "100.101.102.103", "renamed")))
        // Typed by name on one phone, picked by address on the other: not known to differ.
        assertEquals(emptyList<String>(), said(here, on("u", "box", "box")))
        assertEquals(emptyList<String>(), said(on("t", "nas"), on("u", "NAS.tail1234.ts.net")))
        assertEquals(emptyList<String>(), said(here, base.copy(apps = mapOf("org.a" to "nl"))))
        assertEquals(emptyList<String>(), said(base.copy(apps = mapOf("org.a" to "nl")), here))
        // An app sharing its Android identity with one on another route may not go where its own entry says.
        val box = on("u", "100.101.102.104", "box")
        assertEquals(emptyList<String>(), said(here, box) { if (it == "org.a") setOf("org.z") else emptySet() })
    }

    @Test fun typedTailscaleNamesThatDifferAreAnotherDevice() {
        fun on(id: String, exit: String) = base.copy(routes = base.routes + Route(id, tsExit = exit), defaultRoute = id)
        assertTrue("The default route exits through another Tailscale device: box instead of nas." in notes(on("t", "nas"), on("u", "box")))
    }

    /** A routed device's label is not its identity: the current exit list's ids decide whether two identifiers are one device. */
    @Test fun aTailscaleExitLabelDoesNotHideAnotherDevice() {
        val exits = listOf(
            TsNode("nas", "100.64.0.1", true, "n1", dns = "nas.tail.ts.net"),
            TsNode("office", "100.64.0.2", true, "n2", dns = "office.tail.ts.net"),
        )
        fun said(a: Setup, b: Setup) = RestoreTraffic.notes(a, b, tsExits = exits).filter { "another Tailscale device" in it }
        val here = base.copy(routes = base.routes + Route("t", tsExit = "100.64.0.1", tsName = "office"))
        val changed = here.copy(routes = base.routes + Route("t", tsExit = "office", tsName = "office"))
        assertEquals(listOf("\"office\" exits through another Tailscale device: office instead of 100.64.0.1."), said(here, changed))
        // The same device picked by its address or its name is not another one.
        assertEquals(emptyList<String>(), said(here, here.copy(routes = base.routes + Route("t", tsExit = "nas", tsName = "office"))))
        // Another route id moving between the same two devices is said too.
        val moved = base.copy(routes = base.routes + Route("t", tsExit = "100.64.0.1", tsName = "office") + Route("u", tsExit = "100.64.0.1", tsName = "office"),
            apps = mapOf("org.a" to "u"))
        val movedTo = moved.copy(routes = base.routes + Route("t", tsExit = "100.64.0.1", tsName = "office") + Route("v", tsExit = "office", tsName = "office"),
            apps = mapOf("org.a" to "v"))
        assertEquals(listOf("1 app exits through another Tailscale device: office instead of 100.64.0.1."), said(moved, movedTo))
    }

    @Test fun aSetupThatCanNotBeCompiledIsSaidSo() {
        val broken = base.copy(home = base.home.copy(tailscale = true, tsControlUrl = "http://hs.example.org"))
        assertEquals(listOf(RestoreTraffic.UNKNOWN), notes(broken, base))
    }

    @Test fun theLargestSetupIsComparedQuickly() {
        val many = (0 until 5000).associate { "org.example.app$it" to listOf("nl", "m1", "w", DIRECT, BLOCK)[it % 5] }
        val sites = (0 until Sites.MAX).associate { "s$it.example" to listOf("nl", DIRECT, BLOCK)[it % 3] }
        val here = base.copy(apps = many, sites = sites)
        val next = here.copy(apps = many.mapValues { (k, v) -> if (k.hashCode() % 3 == 0) DIRECT else v }, sites = sites.mapValues { DIRECT })
        val t = System.nanoTime()
        val said = notes(here, next)
        val ms = (System.nanoTime() - t) / 1_000_000
        println("RESTORE-CHECK largest setup: $ms ms, $said")
        assertTrue(said.isNotEmpty())
        assertTrue("$ms ms", ms < 3000)
    }

    /** The walk takes its stand-in address from the config, so it follows the engine wherever its address pool stands. */
    @Test fun theWalkFollowsTheFakeAddressBlock() = app.unbraid.vpn.Compiler.FAKE_RANGES.indices.forEach { b ->
        val s = base.copy(apps = mapOf("org.w" to "w"))
        val links = mapOf("nl" to app.unbraid.data.WgLink(app.unbraid.data.Server("x", "198.51.100.1", "198.51.100.1", wg(2).publicKey, 0), wg(2)), "w" to app.unbraid.data.WgLink(app.unbraid.data.Server("w", "203.0.113.1", "", wg(1).publicKey, 0), wg(1)))
        val c = RestoreTraffic.Config(app.unbraid.vpn.Compiler.compile(app.unbraid.vpn.Compiler.Input(s, links, "app.unbraid", false, "", "", fakeBlock = b)), s)
        assertEquals("block $b", "r-w", RestoreTraffic.connect(c, setOf("org.w"), OTHER_NAME)!!.exit)
    }

    @Test fun aRestoreOverTheSameSetupSaysNothing() {
        val s = base.copy(apps = mapOf("org.a" to "w", "org.b" to BLOCK), sites = mapOf("example.com" to DIRECT), prefs = Prefs(filter = Filter("quad9", routes = true, directApps = true)),
            home = Home(wg = wg(7, allowed = "10.20.0.0/16").copy(name = "Home")))
        val c = Backup.read(Backup.export(s, "3.0.2", 0))
        assertEquals(emptyList<String>(), notes(s, s.restoredFrom(c.setup, null, 0, c.keys)!!))
        // Saved without keys on the same phone: own servers get their config back, nothing changes.
        val k = Backup.read(Backup.export(s, "3.0.2", 0, keys = false))
        assertEquals(emptyList<String>(), notes(s, s.restoredFrom(k.setup, null, 0, k.keys)!!))
        assertNotNull(RestoreTraffic.compile(s, { emptySet() }))
    }

    // ---- probes, lockdown, ranges, profiles and the budget, one trap each ----

    /** A website or app named like a made-up probe can't stand in for the default route: the probes are chosen against every rule. */
    @Test fun aRuleCanNotCaptureTheProbes() {
        val next = base.copy(defaultRoute = DIRECT, sites = mapOf("unbraid-check.example" to "nl"), apps = mapOf("app.unbraid.check.other" to "nl"))
        assertEquals(listOf("The default route goes from Netherlands to Direct."), notes(base, next))
    }

    /** Under Android's lockdown a Direct app stays inside unbraid, where websites' routes reach it: a website's loss there is said. */
    @Test fun aLossUnderLockdownIsSaid() {
        val here = base.copy(apps = mapOf("org.browser" to DIRECT), sites = mapOf("work.example" to "nl"))
        assertEquals(listOf("1 website goes from a VPN route to Direct."), notes(here, here.copy(sites = emptyMap())))
        // Blocked apps' local network: only said when it opens, not when the local network stays closed anyway.
        val closed = base.copy(apps = mapOf("org.game" to BLOCK), prefs = Prefs(lan = false, blockLan = true))
        assertEquals(emptyList<String>(), notes(closed, closed.copy(prefs = Prefs(lan = false, blockLan = false))))
        val open = closed.copy(prefs = Prefs(lan = true, blockLan = true))
        assertEquals(listOf("Blocked apps can reach the local network."), notes(open, open.copy(prefs = Prefs(lan = true, blockLan = false))))
    }

    /** A hole in the middle of a home range: one address between every two range boundaries is walked. */
    @Test fun aHoleInAHomeRangeIsSaid() {
        val here = base.copy(home = Home(wg = wg(7, allowed = "10.0.0.0/8").copy(name = "Home")))
        val split = here.copy(home = Home(wg = here.home.wg!!.copy(allowedIps = listOf("10.0.0.0/9", "10.192.0.0/10"))))
        assertEquals(listOf("Part of the home network goes Direct instead of through the home tunnel."), notes(here, split))
        assertEquals(emptyList<String>(), notes(split, here))
    }

    /** A website with a route of its own that goes Direct with the default is said for itself, not folded into the default. */
    @Test fun aWebsiteLeavingItsOwnRouteWithTheDefaultIsSaid() {
        val here = base.copy(sites = mapOf("bank.example" to "m1"))
        assertEquals(listOf("The default route goes from Netherlands to Direct.", "1 website goes from a VPN route to Direct."),
            notes(here, here.copy(defaultRoute = DIRECT, sites = mapOf("bank.example" to DIRECT))))
    }

    /** A restored profile the rules switch to on a kind of network runs without anyone choosing it: judged too, through a real file. */
    @Test fun aProfileTheRestoredRulesSwitchToIsJudged() {
        val here = base.copy(apps = mapOf("org.bank" to "nl"))
        val backup = here.copy(profiles = listOf(app.unbraid.data.Profile("Mobile", DIRECT, mapOf("org.bank" to DIRECT))), onNet = mapOf(app.unbraid.data.MOBILE to "Mobile"))
        val c = Backup.read(Backup.export(backup, "3.0.2", 0))
        assertEquals(listOf("On mobile data unbraid runs the profile Mobile instead of your current setup. Compared with now there:", "The default route goes from Netherlands to Direct.", "1 app goes from a VPN route to Direct."),
            notes(here, here.restoredFrom(c.setup, null, 0, c.keys)!!))
        // The same rule on this phone already: nothing changes there.
        assertEquals(emptyList<String>(), notes(backup, backup.restoredFrom(c.setup, null, 0, c.keys)!!))
        // A rule this phone has that the backup drops: on that network the phone stays on the restored setup.
        val phone = base.copy(defaultRoute = DIRECT, profiles = listOf(app.unbraid.data.Profile("Mobile", "nl")), onNet = mapOf(app.unbraid.data.MOBILE to "Mobile"))
        assertEquals(listOf("On mobile data unbraid runs the restored setup instead of the profile Mobile. Compared with now there:", "The default route goes from Netherlands to Direct."),
            notes(phone, phone.copy(profiles = emptyList(), onNet = emptyMap())))
    }

    /** A setup too large to walk every app against every website says so; one within the budget is walked whole. */
    @Test fun aCutCheckIsSaidAndTheBudgetCoversARealSetup() {
        val servers = (0 until 200).map { OwnServer("s$it", wg = wg(1).copy(endpoint = "203.0.113.${it % 250}:${51000 + it}", publicKey = ('C' + it % 20).toString().repeat(42) + "E=", privateKey = ('D' + it % 20).toString().repeat(41) + "${it % 10}E=")) }
        val routes = servers.map { Route("r" + it.id, wg = it.wg, own = it.id) }
        val here = base.copy(defaultRoute = DIRECT, routes = base.routes + routes, servers = base.servers + servers, apps = routes.withIndex().associate { (i, r) -> "org.example.a$i" to r.id },
            sites = (0 until 49).associate { "s$it.example" to DIRECT })
        val t = System.nanoTime()
        val said = notes(here, here.copy(sites = here.sites + ("work.example" to DIRECT)))
        println("RESTORE-CHECK 200 exits, 50 websites: ${(System.nanoTime() - t) / 1_000_000} ms, $said")
        assertEquals(listOf("1 website goes from a VPN route to Direct.", "Traffic Android can't tie to an app is no longer refused and goes Direct."), said)
        assertEquals(false, RestoreTraffic.found(here, here.copy(sites = here.sites + ("work.example" to DIRECT)))!!.cut)
        // Every website on an exit of its own and every app on another: too many pairs, and the sheet says the check was cut.
        val apart = here.copy(sites = (0 until 49).associate { "s$it.example" to routes[it].id }, apps = (0 until 5000).associate { "org.example.a$it" to routes[it % 200].id })
        val t2 = System.nanoTime()
        val cut = notes(apart, apart.copy(sites = apart.sites + ("work.example" to DIRECT)))
        println("RESTORE-CHECK 200 exits, 49 websites apart, 5000 apps: ${(System.nanoTime() - t2) / 1_000_000} ms, $cut")
        assertEquals(listOf("1 website goes from a VPN route to Direct.", "Traffic Android can't tie to an app is no longer refused and goes Direct.", RestoreTraffic.CUT), cut)
    }

    /**
     * The rules a setup holds are part of what the check is sized by: measured just under the most entries one check may
     * hold, the most rules a setup may keep cross it, and the sheet says the rest went unchecked.
     */
    @Test fun rulesCountTowardTheRestoreBudget() {
        val here = base.copy(defaultRoute = DIRECT, sites = (0 until 3842).associate { "s$it.example" to DIRECT })
        val rules = (1..DnsRules.MAX).map { DnsRule("lan$it", "192.168.1.1", "ts") }
        val next = here.copy(prefs = here.prefs.copy(dnsRules = rules))
        val (was, now) = RestoreTraffic.size(here) to RestoreTraffic.size(next)
        println("RESTORE-CHECK sized $was without rules, $now with ${rules.size} rules, the budget is ${RestoreTraffic.MAX_ENTRIES}")
        assertTrue("$was", was <= RestoreTraffic.MAX_ENTRIES)
        assertTrue("$now", now > RestoreTraffic.MAX_ENTRIES)
        assertEquals(rules.size.toLong(), now - was)
        // Said the way every setup too large to check is, before anything is built.
        assertTrue(RestoreTraffic.found(here, next)!!.cut)
        assertEquals(RestoreTraffic.CUT, notes(here, next).last())
    }

    /**
     * A rule's names go only through the rule's own tunnel, as the compiler sends them: the rule's server answered the
     * lookup, and the connection is the home tunnel's, never its app's route nor Direct. A rule that can't run refuses them.
     */
    @Test fun aRulesNameGoesOnlyThroughItsTunnel() {
        val rule = DnsRule("lan", "192.168.178.10", "ts")
        val here = base.copy(home = Home(tailscale = true, subnets = listOf("192.168.178.0/24")), prefs = Prefs(dnsRules = listOf(rule)))
        val c = RestoreTraffic.compile(here, { emptySet() })!!
        assertEquals(Outcome("home-ts", Resolver.Rule, "home-ts"), RestoreTraffic.connect(c, setOf(OTHER), "printer.lan"))
        // Its app's route does not decide it: the US route's app goes the same way.
        assertEquals("home-ts", RestoreTraffic.connect(c, setOf("org.a"), "printer.lan")!!.exit)
        // A rule whose tunnel can't reach its server refuses its names, at the lookup and at the connection.
        val unreachable = here.copy(home = here.home.copy(subnets = emptyList()))
        val off = RestoreTraffic.compile(unreachable, { emptySet() })!!
        assertEquals(Outcome(REJECT), RestoreTraffic.connect(off, setOf(OTHER), "printer.lan"))
        assertEquals(Outcome(REJECT), RestoreTraffic.lookup(off, setOf(OTHER), "printer.lan", "A")!!.out)
        // Without the rule, the same name is the local network's, as it always was.
        val plain = RestoreTraffic.compile(here.copy(prefs = Prefs()), { emptySet() })!!
        assertEquals(Resolver.Local, RestoreTraffic.connect(plain, setOf(OTHER), "printer.lan")!!.resolver)
    }

    /** A rule of yours for the names Wi-Fi Calling uses is listed like any other of yours, and never as somebody else's names. */
    @Test fun aRuleForWifiCallingsNamesIsListedLikeAnyOther() {
        val here = base.copy(home = Home(tailscale = true, subnets = listOf("192.168.178.0/24")))
        for (name in listOf("pub.3gppnetwork.org", "epdg.epc.att.net", "wo.vzwwo.com")) {
            val there = here.copy(prefs = Prefs(dnsRules = listOf(DnsRule(name, "192.168.178.10", "ts"))))
            assertEquals("1 DNS rule removed: $name.", notes(there, here).first())
            assertEquals("1 DNS rule added for $name.", notes(here, there).first())
            assertTrue((notes(there, here) + notes(here, there)).none { "sign-in pages" in it })
        }
    }

    /** The rule for carriers' gateways is one the restore check can read, with and without websites of the user's, which it still lists. */
    @Test fun aGatewaysRuleIsReadLikeTheOthers() {
        val there = base.copy(sites = mapOf("epdg.carrier.example" to "w"))
        val side = RestoreTraffic.compile(there, { emptySet() })!!
        for (type in listOf("A", "TXT")) for (name in listOf("epdg.carrier.example", "epdg.other.example", "other.example"))
            assertTrue("$name $type", RestoreTraffic.lookup(side, setOf(OTHER), name, type) != null)
        assertEquals("fake", RestoreTraffic.lookup(side, setOf(OTHER), "epdg.carrier.example", "A")!!.out.exit)
        assertTrue(RestoreTraffic.lookup(side, setOf(OTHER), "epdg.other.example", "A")!!.out.exit != "fake")
        assertTrue(notes(base, there).isNotEmpty()); assertTrue(notes(there, there).isEmpty())
    }

    /** A website named like a carrier's gateway is walked on its own: what is said doesn't hang on which name comes first. */
    @Test fun aWebsiteNamedLikeAGatewayIsNotTakenForItsNeighbour() {
        val exit = base.copy(routes = base.routes + Route("t", tsExit = "100.101.102.103"), defaultRoute = "t", home = Home(tailscale = true))
        fun said(neighbour: String) = notes(exit, exit.copy(sites = listOf(neighbour, "epdg.tailscale.com").associateWith { "t" })).map { it.replace(neighbour, "NAME") }
        assertEquals(said("abc.tailscale.com"), said("xyz.tailscale.com"))
    }

    /** Your own Wi-Fi Calling server names are said by name, and a website of the same name is still said as a website. */
    @Test fun wifiCallingNamesOfYoursAreSaid() {
        fun with(vararg n: String) = base.copy(prefs = base.prefs.copy(callingNames = n.toList()))
        assertEquals(listOf("1 Wi-Fi Calling server name added: wifi.carrier.example."), notes(base, with("wifi.carrier.example")))
        assertEquals(listOf("1 Wi-Fi Calling server name added: c.example.org.", "2 Wi-Fi Calling server names removed: a.example.org and b.example.org."), notes(with("a.example.org", "b.example.org"), with("c.example.org")))
        assertTrue(notes(with("a.example.org"), with("a.example.org")).isEmpty())
        // A name that is also your own Tailscale server hides nothing said about that server.
        fun exit(calling: List<String>, default: String) = base.copy(routes = base.routes + Route("t", tsExit = "100.101.102.103"), defaultRoute = default,
            home = Home(tailscale = true, tsControlUrl = "https://hs.example.org"), prefs = base.prefs.copy(callingNames = calling))
        assertEquals(notes(exit(emptyList(), "nl"), exit(emptyList(), "t")), notes(exit(listOf("hs.example.org"), "nl"), exit(listOf("hs.example.org"), "t")))
        val site = with("a.example.org").copy(sites = mapOf("a.example.org" to "w"))
        assertEquals(notes(base.copy(sites = site.sites), base).filter { "Calling" !in it }, notes(site, base).filter { "Calling" !in it })
    }

    /** A rule of yours added, removed or pointed elsewhere is listed, before what it does to each connection. */
    @Test fun aRuleChangesAreListed() {
        val lan = DnsRule("lan", "192.168.178.10", "ts")
        val here = base.copy(home = Home(tailscale = true, subnets = listOf("192.168.178.0/24")))
        val there = here.copy(prefs = Prefs(dnsRules = listOf(lan)))
        assertEquals(listOf("1 DNS rule added for lan."), notes(here, there))
        assertEquals("1 DNS rule removed: lan.", notes(there, here).first())
        val other = there.copy(prefs = Prefs(dnsRules = listOf(lan.copy(server = "192.168.178.11"))))
        assertEquals("1 DNS rule answered by another server or through another tunnel now: lan.", notes(there, other).first())
        // A second rule beside it, listed by its own name.
        val more = there.copy(prefs = Prefs(dnsRules = listOf(lan, DnsRule("corp.example", "100.64.0.5", "ts"))))
        assertEquals("1 DNS rule added for corp.example.", notes(there, more).first())
        assertTrue(notes(there, there).isEmpty())
    }

    /** What gets weaker for a rule's name is said for that rule, never for a website, the home network or a sign-in page. */
    @Test fun aRulesNameIsSaidForItsRule() {
        val rule = DnsRule("lan", "192.168.178.10", "ts")
        val here = base.copy(home = Home(tailscale = true, subnets = listOf("192.168.178.0/24")), prefs = Prefs(dnsRules = listOf(rule)))
        val said = notes(here, here.copy(prefs = Prefs()))
        assertEquals("1 name your DNS rules answer sends some DNS lookups Direct that don't go out Direct now.", said.last())
        assertTrue(said.toString(), said.none { it.contains("website") || it.startsWith("Part of the home") || it.startsWith("While Tailscale") })
    }

    /** A name a rule of yours covers is said for that rule, ahead of a website above it, as the compiler orders them. */
    @Test fun aRuleIsSaidBeforeTheWebsiteAboveIt() {
        val here = base.copy(defaultRoute = DIRECT, sites = mapOf("example.com" to "nl"), prefs = Prefs(dnsRules = listOf(DnsRule("home.example.com", "192.168.50.1", "ts"))))
        val found = RestoreTraffic.found(here, here.copy(prefs = Prefs()))!!
        assertEquals(mapOf(RestoreTraffic.Who.Rule("home.example.com") to setOf(Loss.Unblocked)), found.losses)
        assertEquals(listOf("1 DNS rule removed: home.example.com.", "1 name your DNS rules answer is no longer refused."), notes(here, here.copy(prefs = Prefs())))
    }

    @Test fun restoringTheSwitchesForTheNetworksOwnDnsRulesIsSaidEvenWithoutRules() {
        val here = Setup(defaultRoute = DIRECT, prefs = Prefs(tailnetDns = false, netbirdDns = false))
        val old = Backup.read(Backup.export(Setup(defaultRoute = DIRECT), "3.8.2", 0))
        val next = here.restoredFrom(old.setup, "Before", 0, old.keys)!!
        val on = listOf("In Local names, \"Use your tailnet's rules\" is turned on.",
            "In Local names, \"Use your NetBird network's rules\" is turned on.")
        assertEquals(on, notes(here, next))
        assertEquals(on.map { it.replace("turned on", "turned off") }, notes(next, here))
        assertTrue(notes(here, here).isEmpty())
    }

    /** A name a tailnet rule covers is said for that rule too, ahead of a website above it: here a refused one the switch opens. */
    @Test fun aTailnetRulesNameIsSaidForItsRule() {
        val copy = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "", "", listOf(app.unbraid.data.TsDnsRoute("home.example.com", listOf(app.unbraid.data.TsDnsServer("", false, false)))))
        val here = base.copy(defaultRoute = DIRECT, sites = mapOf("example.com" to "nl"), home = Home(tailscale = true, tsDns = copy))
        val off = here.copy(prefs = here.prefs.copy(tailnetDns = false))
        assertEquals(mapOf(RestoreTraffic.Who.Rule("home.example.com") to setOf(Loss.Unblocked)), RestoreTraffic.found(here, off)!!.losses)
    }

    /**
     * A copy whose sign-in is in doubt refuses its names: a lookup for one is refused, never asked of the default route's
     * provider, and a restore that lifts the doubt is said as the name no longer refused, for its rule.
     */
    @Test fun anUnconfirmedTailnetCopyRefusesItsNames() {
        val copy = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "example.com", "userid:1",
            listOf(app.unbraid.data.TsDnsRoute("corp.example", listOf(app.unbraid.data.TsDnsServer("100.64.0.53", true, false)))))
        val here = base.copy(home = Home(tailscale = true, tsDns = copy))
        val doubt = here.copy(home = here.home.copy(tsDns = copy.copy(confirmed = false)))
        // Confirmed, the rule answers the name itself.
        assertEquals(Resolver.Rule, walk(here, null, "x.corp.example").resolver)
        // In doubt, the name is refused: the walk never reaches a resolver on the default route with it.
        assertEquals(Outcome(REJECT), walk(doubt, null, "x.corp.example"))
        // Lifting the doubt is said for the rule, as opening a refused one is; the doubt itself loses nothing.
        assertEquals(mapOf(RestoreTraffic.Who.Rule("corp.example") to setOf(Loss.Unblocked)), RestoreTraffic.found(doubt, here)!!.losses)
        assertTrue(RestoreTraffic.found(here, doubt)!!.losses.isEmpty())
    }

    /** The tailnet's names go ahead of a rule only while Reach your tailnet is on: off, a Headscale domain under a rule is the rule's. */
    @Test fun aRuleIsTheTailnetsOnlyWhileReachYourTailnetIsOn() {
        val home = Home(tailscale = false, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example", wg = wg(7, "192.168.178.0/24"))
        val here = base.copy(defaultRoute = DIRECT, home = home, prefs = Prefs(dnsRules = listOf(DnsRule("corp.example", "192.168.178.10", "wg"))))
        val found = RestoreTraffic.found(here, here.copy(prefs = Prefs()))!!
        assertEquals(setOf(RestoreTraffic.Who.Rule("corp.example")), found.losses.keys)
    }

    /** A Headscale domain under a local ending, with no rules, is said for the local network, as before rules existed. */
    @Test fun withoutRulesAHeadscaleDomainIsSaidAsBefore() {
        val here = base.copy(defaultRoute = DIRECT, home = Home(tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.lan"))
        val next = here.copy(home = Home())
        assertEquals(mapOf(RestoreTraffic.Who.Local to setOf(Loss.Lookups), RestoreTraffic.Who.Home to setOf(Loss.ToDirect)), RestoreTraffic.found(here, next)!!.losses)
    }

    /** A rule's names it refused (its server out of its tunnel's reach), opened by a restore, are said: no longer refused. */
    @Test fun aRefusingRuleRemovedIsSaid() {
        val here = base.copy(defaultRoute = DIRECT, home = Home(tailscale = true), prefs = Prefs(dnsRules = listOf(DnsRule("corp.example", "192.168.50.1", "ts"))))
        assertEquals(listOf("1 DNS rule removed: corp.example.", "1 name your DNS rules answer is no longer refused and goes Direct."), notes(here, here.copy(prefs = Prefs())))
    }

    /** A rule's own server is its own kind of resolver, never taken for the filter: it keeps no port the filter is read by. */
    @Test fun aRuleServerIsNeverTakenForTheFilter() {
        val rule = DnsRule("lan", "192.168.178.10", "ts")
        val s = base.copy(home = Home(tailscale = true, subnets = listOf("192.168.178.0/24")),
            prefs = Prefs(filter = Filter("adguard", routes = true), dnsRules = listOf(rule)))
        val c = RestoreTraffic.compile(s, { emptySet() })!!
        assertTrue("server_port" !in c.servers.getValue("dns-rule-0"))
        val txt = RestoreTraffic.lookup(c, setOf(OTHER), "printer.lan", "TXT")!!
        assertEquals(Resolver.Rule, txt.out.resolver)
        assertTrue(txt.out.blocks.isEmpty())
        // The filter is on the routes all the same: it answers the names that are not a rule's.
        val other = RestoreTraffic.lookup(c, setOf(OTHER), OTHER_NAME, "TXT")!!
        assertEquals(Resolver.Filter, other.out.resolver)
        assertTrue(other.out.blocks.isNotEmpty())
    }

    // ---- situations the phone can be in, and the cost of the check ----

    private val desk = app.unbraid.data.Profile("Desk", DIRECT)
    private val work = app.unbraid.data.Profile("Work", "nl")

    @Test fun anExitThatMovesOnlyInTheWifiProfileIsSaidThere() {
        fun on(r: Route) = Setup(routes = listOf(r), defaultRoute = DIRECT, profiles = listOf(desk, Profile("Work", r.id)),
            profile = "Desk", onNet = mapOf(app.unbraid.data.WIFI to "Work"))
        for ((here, next) in listOf(
            Route("a", tsExit = "100.101.102.103") to Route("b", tsExit = "100.101.102.104"),
            Route("a", nbExit = "exit-home") to Route("b", nbExit = "exit-office"),
        )) {
            val said = notes(on(here), on(next))
            val at = said.indexOf("On Wi-Fi unbraid runs the restored profile Work. Compared with now there:")
            assertTrue(said.toString(), at >= 0 && said[at + 1].startsWith("The default route exits through another ${here.source} device:"))
            assertTrue(notes(on(here), on(here)).none { "another ${here.source} device" in it })
        }
    }

    /** A network with no rule keeps the profile the last one switched to: the pair after Wi-Fi then mobile data is judged too. */
    @Test fun aNetworkWithNoRuleKeepsTheProfileBefore() {
        val here = base.copy(defaultRoute = DIRECT, profiles = listOf(desk, work), profile = "Desk", onNet = mapOf(app.unbraid.data.WIFI to "Work"))
        val next = here.copy(onNet = here.onNet + (app.unbraid.data.MOBILE to "Desk"))
        assertEquals(listOf("On mobile data after Wi-Fi unbraid runs the profile Desk instead of the profile Work. Compared with now there:", "The default route goes from Netherlands to Direct."),
            notes(here, next))
    }

    /** A profile of the same name replaced by the backup's runs once picked by hand or from its tile: judged against the one here. */
    @Test fun aProfileReplacedUnderItsNameIsJudged() {
        val here = base.copy(profiles = listOf(work))
        assertEquals(listOf("When you switch to the profile Work, compared with Work now:", "The default route goes from Netherlands to Direct."),
            notes(here, here.copy(profiles = listOf(work.copy(defaultRoute = DIRECT)))))
        assertEquals(emptyList<String>(), notes(here, here))
    }

    /** Traffic Android names no app for meets a website's rule before the hold that keeps it off Direct: walked as its own program. */
    @Test fun trafficWithNoAppIsWalkedOnItsOwn() {
        val here = base.copy(defaultRoute = "k1", prefs = Prefs(lan = false))
        val said = notes(here, here.copy(defaultRoute = DIRECT, apps = mapOf("org.vpn" to "nl"), sites = mapOf("bank.example" to DIRECT)))
        assertTrue(said.toString(), "Traffic Android can't tie to an app is no longer refused and goes Direct." in said)
    }

    /** Ping let out on the normal connection is a rule of rules the walk still reads: the sheet keeps its per app sentences. */
    @Test fun lettingPingOutOnTheNormalConnectionKeepsTheCheckKnown() {
        val direct = base.copy(defaultRoute = DIRECT, apps = mapOf("org.a" to "nl"))
        val ping = direct.copy(prefs = Prefs(directPing = true))
        assertTrue(RestoreTraffic.compile(ping, { emptySet() })!!.known)
        assertEquals(emptyList<String>(), notes(ping, ping))
    }

    /** What could not leave before and leaves Direct after is said as going Direct, not only as no longer refused. */
    @Test fun somethingUnreachableThatGoesDirectIsSaidSo() {
        val blocked = base.copy(sites = mapOf("bank.example" to BLOCK))
        assertEquals(listOf("1 website that is blocked now goes Direct."), notes(blocked, blocked.copy(sites = mapOf("bank.example" to DIRECT))))
        assertEquals(listOf("1 website that is blocked now won't be."), notes(blocked, blocked.copy(sites = mapOf("bank.example" to "m1"))))
        val waiting = base.copy(sites = mapOf("bank.example" to "k1"))
        assertEquals(listOf("1 website that can't connect now, because its route waits for a server's config, goes out Direct without it."),
            notes(waiting, waiting.copy(sites = mapOf("bank.example" to DIRECT))))
        val def = base.copy(defaultRoute = "k1")
        assertEquals(listOf("The default route can't connect now, because its route waits for a server's config. After the restore its traffic goes out Direct."),
            notes(def, def.copy(defaultRoute = DIRECT)))
    }

    private val headscale = Home(tailscale = true, tsControlUrl = "https://hs.example.com", tsSuffixAllowed = "corp.example")

    /** Tailscale's states are inputs the check walks, every one of them, not read from the running VPN. */
    @Test fun everyTailscaleStateIsWalked() {
        val here = base.copy(home = headscale, sites = mapOf("box.corp.example" to "nl"))
        val sits = RestoreTraffic.situations(here, here)
        assertEquals(setOf(null, "corp.example"), sits.map { it.suffix }.toSet())
        assertEquals(setOf(false), sits.map { it.signIn }.toSet())
        // Reported, the tailnet answers the name and the website's rule is left out; not reported, the rule holds.
        // (Left out, a rule only refuses a stand-in address the name got earlier.)
        val rule = { c: RestoreTraffic.Config -> c.rules.any { "box.corp.example" in c.set(it["domain"]) && it["action"]?.toString()?.contains("reject") != true } }
        assertEquals(false, rule(RestoreTraffic.compile(here, { emptySet() }, at = RestoreTraffic.Situation(false, "corp.example"))!!))
        assertEquals(true, rule(RestoreTraffic.compile(here, { emptySet() })!!))
        // So moving it to Direct is said: until Tailscale reports its domain, that website goes Direct.
        assertEquals(listOf("1 website goes from a VPN route to Direct."), notes(here, here.copy(sites = mapOf("box.corp.example" to DIRECT))))
        // Waiting for a sign-in, a Tailscale exit's sign-in pages skip it: a default moved from WireGuard to that exit says so.
        val exit = Route("t", tsExit = "100.101.102.103")
        val wgDefault = base.copy(routes = base.routes + exit, defaultRoute = "w", home = Home())
        assertEquals(listOf("While Tailscale waits for you to sign in, its sign-in pages go Direct."), notes(wgDefault, wgDefault.copy(defaultRoute = "t")))
        assertEquals(setOf(false, true), RestoreTraffic.situations(wgDefault, wgDefault.copy(defaultRoute = "t")).map { it.signIn }.toSet())
        // NetBird's go Direct only while the user has one open, never by a restore: nothing to say, and nothing of Tailscale's.
        val nbDefault = wgDefault.copy(routes = wgDefault.routes + Route("n", nbExit = "exit-home"), home = Home(nbManagementUrl = "https://api.netbird.io", nbPrivateKey = "A".repeat(43) + "="))
        assertEquals(emptyList<String>(), notes(nbDefault, nbDefault.copy(defaultRoute = "n")))
    }

    /** Now and once a waiting route gets its config are compared apart, each said in its own sentences. */
    @Test fun nowAndOnceAConfigIsAddedAreSaidApart() {
        // Blocked now and moved to a route waiting for its config: refused both now, open once the config is added.
        val blocked = base.copy(sites = mapOf("bank.example" to BLOCK))
        assertEquals(listOf("Once a server's config is added again, 1 website is no longer blocked."), notes(blocked, blocked.copy(sites = mapOf("bank.example" to "k1"))))
        // The filter on VPN routes now; a default route waiting for its config without it: refused now, unfiltered once added.
        val filtered = base.copy(prefs = Prefs(filter = Filter("adguard", routes = true)))
        assertEquals(listOf("Once a server's config is added again, the default route loses the DNS filter."),
            notes(filtered, filtered.copy(defaultRoute = "k1", prefs = Prefs(filter = Filter("adguard")))))
        // A loss now that holds once the config is added too is said once, for now.
        val vpn = base.copy(apps = mapOf("org.a" to "nl"))
        assertEquals(listOf("1 app goes from a VPN route to Direct."), notes(vpn, vpn.copy(apps = mapOf("org.a" to DIRECT))))
    }

    /** A route's own DNS server at the address of a provider's blocking resolver is not that provider's blocking. */
    @Test fun providerBlockingIsCreditedOnlyWhereItsPolicyChoseTheResolver() {
        val iv = Route("iv", Location("ivpn", countryCode = "NL", country = "Netherlands"))
        val lab = wg(9, dns = "10.0.254.2")
        // An app keeps IVPN's route in use after the restore, so its blocking resolver is in both configs.
        val here = base.copy(routes = base.routes + iv, defaultRoute = "iv", apps = mapOf("org.keep" to "iv"), opts = mapOf("ivpn" to mapOf("protect" to "on")))
        val next = here.copy(routes = here.routes + Route("x", wg = lab, own = "sx"), servers = here.servers + OwnServer("sx", wg = lab), defaultRoute = "x")
        assertEquals(listOf("The default route loses the provider's ad and tracker blocking it has now."), notes(here, next))
        // IVPN's own route asks the same address and keeps it.
        assertEquals(Resolver.Provider, walk(here, null, OTHER_NAME).resolver)
        assertEquals(Resolver.Route, walk(next, null, OTHER_NAME).resolver)
    }

    /** A name with nothing visible in it is said as what it is. */
    @Test fun aNameWithNothingVisibleIsSaidAsAVpn() {
        val blank = wg(3).copy(name = "⁠")
        val here = base.copy(routes = base.routes + Route("b", wg = blank, own = "sb"), servers = base.servers + OwnServer("sb", wg = blank), defaultRoute = "b")
        assertEquals("The default route goes from a VPN to Direct.", notes(here, here.copy(defaultRoute = DIRECT)).first())
        val moved = here.copy(servers = here.servers.map { if (it.id == "sb") it.copy(wg = blank.copy(endpoint = "198.51.100.9:51820")) else it })
        assertEquals("An own server: now 198.51.100.9, was 203.0.113.3", notes(here, moved).first())
    }

    /** A Shadowsocks route waiting for its config keeps its plugin's limit: UDP stays refused once the config is added. */
    @Test fun aWaitingShadowTlsRouteStillRefusesUdp() {
        val p = SsProfile("Box", "server.example", 443, "aes-128-gcm", "", "shadow-tls")
        val waiting = Setup(servers = listOf(OwnServer("s", ss = p, keyless = true)),
            routes = listOf(Route("r", own = "s", ss = p, keyless = true)), defaultRoute = "r")
        val config = RestoreTraffic.compile(waiting, { emptySet() }, given = true)!!
        assertEquals(RestoreTraffic.TCP_ONLY, RestoreTraffic.connect(config, setOf(OTHER), null, net = "udp")!!.exit)
    }

    @Test fun aWaitingShadowsocksRouteKeepsItsPluginsLimit() {
        val ss = Manual.parseSs("ss://chacha20-ietf-poly1305:secret@203.0.113.30:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com", "Obfs")
        val here = base.copy(routes = base.routes + Route("x", ss = ss, own = "sx"), servers = base.servers + OwnServer("sx", ss = ss), defaultRoute = "x")
        val waiting = ss.withoutSecrets()
        val next = here.copy(routes = here.routes.map { if (it.id == "x") it.copy(ss = waiting, keyless = true) else it },
            servers = here.servers.map { if (it.id == "sx") it.copy(ss = waiting, keyless = true) else it })
        val said = notes(here, next)
        assertTrue(said.toString(), said.none { "UDP" in it })
        assertEquals(RestoreTraffic.TCP_ONLY, RestoreTraffic.connect(RestoreTraffic.compile(next, { emptySet() }, given = true)!!, setOf(OTHER), null, net = "udp")!!.exit)
    }

    /** A provider's blocking choice turned off is said only where its resolver answered something before. */
    @Test fun aProvidersBlockingChoiceIsSaidOnlyWhereItAnswered() {
        val iv = Route("iv", Location("ivpn", countryCode = "NL", country = "Netherlands"))
        val on = mapOf("ivpn" to mapOf("protect" to "on", "hardcore" to "on"))
        val here = base.copy(routes = base.routes + iv, defaultRoute = "iv", opts = base.opts + on)
        val off = { s: Setup -> s.copy(opts = s.opts + ("ivpn" to on.getValue("ivpn") + ("hardcore" to "off"))) }
        assertTrue(notes(here, off(here)).toString(), "IVPN stops blocking Google and Facebook." in notes(here, off(here)))
        // The DNS filter answers for VPN routes: IVPN's resolver answered nothing, so nothing of it is said.
        val filtered = here.copy(prefs = Prefs(filter = Filter("adguard", routes = true)))
        assertEquals(emptyList<String>(), notes(filtered, off(filtered)))
        // The same for its block list, which a backup never carries.
        val listed = { s: Setup -> s.copy(opts = s.opts + ("ivpn" to on.getValue("ivpn") + ("list" to "198.51.100.53|198.51.100.54"))) }
        assertTrue(notes(listed(here), here).toString(), "IVPN's block list goes back to the standard one." in notes(listed(here), here))
        assertTrue(notes(listed(filtered), filtered).none { "block list" in it })
    }

    /**
     * A switch by network the phone refuses now (no room to keep the setup in use as a profile) and makes after the
     * restore: the walk follows what really runs on both sides.
     */
    @Test fun aSwitchRefusedNowAndMadeAfterIsWalked() {
        val work = app.unbraid.data.Profile("Work", DIRECT)
        val full = (1 until app.unbraid.data.MAX_PROFILES).map { app.unbraid.data.Profile("P$it", "w") }
        val here = base.copy(profiles = full + work, onNet = mapOf(app.unbraid.data.WIFI to "Work"))
        assertEquals(null, here.use("Work", app.unbraid.data.PREVIOUS).profile)
        val next = here.copy(profiles = listOf(work))
        assertEquals(listOf("On Wi-Fi unbraid runs the profile Work instead of your current setup. Compared with now there:", "The default route goes from Netherlands to Direct."), notes(here, next))
        // Room on both sides: Work runs on both, alike.
        assertEquals(emptyList<String>(), notes(here.copy(profiles = listOf(work)), next))
    }

    /** Traffic Android ties to no app, held off Direct now and out Direct after, is said in a sentence of its own. */
    @Test fun heldTrafficWithNoAppThatGoesDirectIsSaid() {
        val here = base.copy(defaultRoute = DIRECT, apps = mapOf("com.example.private" to "nl"))
        val next = here.copy(apps = emptyMap())
        assertEquals(RestoreTraffic.HELD, RestoreTraffic.connect(RestoreTraffic.compile(here, { emptySet() })!!, emptySet(), null, "203.0.113.80")!!.exit)
        assertEquals(listOf("1 app goes from a VPN route to Direct.", "Traffic Android can't tie to an app is no longer refused and goes Direct."), notes(here, next))
    }

    /** Sorting addresses into classes is paid before it is done: a very long list of home subnets is cut, not scanned for seconds. */
    @Test fun manyHomeSubnetsArePaidForBeforeTheyAreScanned() {
        val subnets = (0 until 24_000).map { "10.${40 + it / 65_536}.${it / 256 % 256}.${it % 256}/32" }
        val here = base.copy(home = Home(tailscale = true, subnets = subnets), prefs = Prefs(lan = true))
        assertTrue(RestoreTraffic.size(here) <= RestoreTraffic.MAX_ENTRIES)
        val budget = RestoreTraffic.Budget()
        val t = System.nanoTime()
        val said = RestoreTraffic.check(here, here.copy(defaultRoute = DIRECT), budget = budget)
        val ms = (System.nanoTime() - t) / 1_000_000
        println("RESTORE-CHECK 24000 home subnets: $ms ms, $said")
        assertTrue("$ms ms", ms < 1500)
        assertEquals(RestoreTraffic.CUT, said.last().text)
    }

    /** The largest setups a backup may hold, built to cost the most: bounded before anything is walked, and stopped when cancelled. */
    @Test fun aHostileBackupIsBoundedBeforeItIsWalked() {
        val box = { n: Int -> WgConf.parse("[Interface]\nPrivateKey = ${"A".repeat(42)}E=\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = ${"B".repeat(42)}E=\nEndpoint = 203.0.113.7:51820\nAllowedIPs = " +
            (0 until n).joinToString(", ") { "10.${it / 250}.${it % 250}.1/32" } + "\n", "Home") }
        val k = OwnServer("k", wg = wg(5).withoutSecrets(), keyless = true)
        val routes = (0 until 497).map { Route("p$it", Location("nord", it + 1, "NL", "Netherlands", city = "C$it")) } + Route("t", tsExit = "100.101.102.103") + Route("k1", wg = k.wg, own = "k", keyless = true)
        val apps = routes.withIndex().associate { (i, r) -> "org.example.a$i" to r.id }
        // 500 websites a profile: the most that still fits the walk's cap beside 500 app groups, so the costliest walk.
        val sitesOf = { n: Int -> (0 until n).associate { "s$it.example" to routes[it * 7 % routes.size].id } }
        val sites = sitesOf(500)
        val profilesOf = { s: Map<String, String> -> (0 until 20).map { app.unbraid.data.Profile("P$it", routes[it].id, apps.mapValues { (_, v) -> if (v.hashCode() % 2 == 0) DIRECT else v }, sites = s) } }
        val profiles = profilesOf(sites)
        val hostileWith = { n: Int, s: Map<String, String> -> Backup.valid(Setup(routes = routes, servers = listOf(k), defaultRoute = "p0", apps = apps, sites = s, profiles = profilesOf(s),
            onNet = mapOf(app.unbraid.data.WIFI to "P1", app.unbraid.data.MOBILE to "P2"), home = headscale.copy(wg = box(n)), version = VERSION)) }
        val hostile = { n: Int -> hostileWith(n, sites) }
        val timed = { s: Setup, budget: RestoreTraffic.Budget -> val t = System.nanoTime(); val said = RestoreTraffic.check(s, s.copy(defaultRoute = DIRECT, onNet = mapOf(app.unbraid.data.WIFI to "P3"),
            profiles = profiles.map { it.copy(defaultRoute = DIRECT) }), budget = budget); said to (System.nanoTime() - t) / 1_000_000 }
        // A thousand home ranges after every one of 500 app groups: too large to hold, said at once.
        var built = 0
        val (huge, hugeMs) = timed(hostile(1000), RestoreTraffic.Budget { built++ })
        // Never built: nothing is paid for, beyond the comparisons' first look.
        assertTrue("$hugeMs ms, $built", hugeMs < 2000 && RestoreTraffic.CUT == huge.last().text && built == 0)
        // Every profile full of websites: too large to walk as well, said at once.
        val (crowded, crowdedMs) = timed(hostileWith(70, sitesOf(Sites.MAX)), RestoreTraffic.Budget { built++ })
        assertTrue("$crowdedMs ms, $built", crowdedMs < 2000 && RestoreTraffic.CUT == crowded.last().text && built == 0)
        // The largest that is held: every situation, waiting routes, profiles and networks.
        val big = hostile(70)
        assertTrue(RestoreTraffic.size(big) <= RestoreTraffic.MAX_ENTRIES)
        // The estimate made before building is above what the config holds.
        fun entries(x: kotlinx.serialization.json.JsonElement): Int = when (x) { is kotlinx.serialization.json.JsonArray -> x.sumOf(::entries); is kotlinx.serialization.json.JsonObject -> x.values.sumOf(::entries); else -> 1 }
        val text = app.unbraid.vpn.Compiler.compile(app.unbraid.vpn.Compiler.Input(big, emptyMap(), "app.unbraid", false, "", "", blocked = big.routes.map { it.id }.toSet()))
        val full = RestoreTraffic.compile(big, { emptySet() }, true, RestoreTraffic.Situation(true, "corp.example", true))!!
        assertTrue(RestoreTraffic.size(big) >= entries(kotlinx.serialization.json.Json.parseToJsonElement(text)))
        assertTrue(RestoreTraffic.size(big) >= full.rules.sumOf(::entries) + full.dnsRules.sumOf(::entries))
        val budget = RestoreTraffic.Budget()
        val (said, ms) = timed(big, budget)
        println("RESTORE-CHECK hostile within the cap: $ms ms, ${RestoreTraffic.BUDGET - budget.left} spent, $said")
        assertTrue("$ms ms", ms < 20_000 && budget.left >= 0 && said.last().text == RestoreTraffic.CUT)
        // Cancelled: the next tick stops it.
        var ticks = 0
        val t = System.nanoTime()
        val stopped = runCatching { timed(big, RestoreTraffic.Budget { if (++ticks > 20) throw java.util.concurrent.CancellationException() }) }
        assertTrue(stopped.exceptionOrNull() is java.util.concurrent.CancellationException && (System.nanoTime() - t) / 1_000_000 < 1500)
    }

    /**
     * A filter that lives in the home ranges is still the filter the preview reports while the home tunnel is paused: the
     * walk can't know which Wi-Fi the phone is on, so it walks the branch that answers off the trusted one, and the filter's
     * own server is still the one it names.
     */
    @Test fun aPausedHomeFilterStillShowsTheFilter() {
        val home = Home(wg = wg(7, allowed = "10.20.0.0/16").copy(name = "Home"))
        val written = Prefs(filter = Filter(Filters.OWN, "10.20.0.53", routes = true))
        val plain = base.copy(home = home, prefs = written)
        val paused = plain.copy(home = home.copy(pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")))
        for (s in listOf(plain, paused)) {
            val c = RestoreTraffic.compile(s, { emptySet() })!!
            // A question goes out through the home tunnel, and the filter's own server answers it.
            assertEquals("home-wg", RestoreTraffic.lookup(c, setOf(OTHER), OTHER_NAME, "TXT")!!.out.exit)
            assertEquals(Resolver.Filter, RestoreTraffic.lookup(c, setOf(OTHER), OTHER_NAME, "TXT")!!.out.resolver)
            assertEquals(Resolver.Filter, RestoreTraffic.connect(c, setOf(OTHER), OTHER_NAME)!!.resolver)
            // An app on a route of its own is answered by it too.
            assertEquals(Resolver.Filter, RestoreTraffic.connect(c, setOf(OTHER, "org.w"), OTHER_NAME)!!.resolver)
            // Direct traffic the filter applies to is asked it too: through the home tunnel off the trusted Wi-Fi, the
            // branch the walk takes, and straight on the network only on it.
            val direct = s.copy(defaultRoute = DIRECT, prefs = s.prefs.copy(filter = s.prefs.filter.copy(direct = true)))
            val d = RestoreTraffic.compile(direct, { emptySet() })!!
            assertEquals("home-wg", RestoreTraffic.lookup(d, setOf(OTHER), OTHER_NAME, "TXT")!!.out.exit)
            assertEquals(Resolver.Filter, RestoreTraffic.connect(d, setOf(OTHER), OTHER_NAME)!!.resolver)
        }
        // How a name is asked changes with the pause; who answers it does not, so the preview says the same either way.
        assertEquals(emptyList<String>(), notes(plain, paused))
        assertEquals(emptyList<String>(), notes(paused, plain))
    }

    /** The pause-on-trusted-Wi-Fi rule never fires in the restore preview and never makes home ranges look local-straight. */
    @Test fun aPausedHomeRangeIsNotCalledLocal() {
        val plain = base.copy(home = Home(wg = wg(7, allowed = "10.20.0.0/16").copy(name = "Home")), prefs = Prefs(lan = false))
        val paused = plain.copy(home = plain.home.copy(pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")))
        for (lockdown in listOf(false, true)) {
            val c = RestoreTraffic.compile(paused, { emptySet() }, at = RestoreTraffic.Situation(lockdown))!!
            assertTrue("10.20.0.0/16" in c.home)
            assertFalse("10.20.0.0/16" in c.local)
            assertEquals("home-wg", RestoreTraffic.connect(c, setOf(OTHER), null, "10.20.0.1")!!.exit)
        }
        assertEquals(emptyList<String>(), notes(plain, paused))
        assertEquals(emptyList<String>(), notes(paused, plain))
        // Removing the paused home tunnel on a Direct default is reported as the home network, never as the local network.
        val pausedDirect = paused.copy(defaultRoute = DIRECT)
        assertEquals(listOf("Part of the home network goes Direct instead of through the home tunnel."), notes(pausedDirect, pausedDirect.copy(home = Home())))
    }

    // ---- profiles by Wi-Fi name: counted, never named, and never walked ----

    /** Two profiles the Wi-Fi names' rules can point at, so each rule names a profile the phone could run. */
    private val wifiProfiles = listOf(Profile("Home", "nl"), Profile("Work", DIRECT))
    private val SETS_ONE = "This restore sets profiles for 1 Wi-Fi network by name. What changes on those networks isn't checked here."
    private val SETS_TWO = "This restore sets profiles for 2 Wi-Fi networks by name. What changes on those networks isn't checked here."
    private val STOPS = "This restore turns off switching profiles by Wi-Fi name."

    /** A setup with the switch by Wi-Fi name on and [names] set, which is what a backup of another phone brings. */
    private fun byWifi(names: Map<String, String>) = base.copy(profiles = wifiProfiles, perWifi = true, onWifi = names)

    /**
     * The rules by Wi-Fi name a restore sets are counted and never named: the names are the user's own networks, and the
     * check walks no network, so it can't say what changes on them. One sentence for the whole sheet, however many rules.
     */
    @Test fun restoredWifiRulesAreSaidWithoutNames() {
        val off = base.copy(profiles = wifiProfiles)
        val one = byWifi(mapOf("Home-5G" to "Home"))
        val two = byWifi(mapOf("Home-5G" to "Home", "Cafe Bianco" to "Work"))
        assertEquals(listOf(SETS_ONE), notes(off, one))
        assertEquals(listOf(SETS_TWO), notes(off, two))
        // A restore that moves them from one network to two counts what it sets, and says it once, not once per name.
        assertEquals(listOf(SETS_TWO), notes(one, two))
        // Said beside the traffic's own sentences too: still one copy of it, and no network's name anywhere in the sheet.
        val said = notes(off, two.copy(defaultRoute = DIRECT))
        assertEquals(1, said.count { it == SETS_TWO })
        assertEquals(emptyList<String>(), said.filter { it.contains("Home-5G") || it.contains("Cafe Bianco") })
    }

    /** Rules by Wi-Fi name that the restore leaves as they are are not spoken of at all: the sheet keeps to what changes. */
    @Test fun identicalWifiRulesSayNothing() {
        val filter = Prefs(filter = Filter("quad9", routes = true))
        val here = byWifi(mapOf("Home-5G" to "Home", "Cafe Bianco" to "Work"))
        // The same names on both sides add nothing: the sheet says what it says for the same change without them.
        val plain = base.copy(profiles = wifiProfiles)
        val said = notes(here, here.copy(prefs = filter))
        assertEquals(notes(plain, plain.copy(prefs = filter)), said)
        assertEquals(emptyList<String>(), said.filter { it == SETS_ONE || it == SETS_TWO || it == STOPS })
        // Nothing at all to say when the setups are the same, rules by Wi-Fi name included.
        assertEquals(emptyList<String>(), notes(here, here.copy()))
        // A rule kept for later behind the switch off on both sides is no change either.
        assertEquals(emptyList<String>(), notes(here.copy(perWifi = false), here.copy(perWifi = false)))
    }

    /** A restore whose rules by Wi-Fi name stop, by the switch going off or by naming no network, says so. */
    @Test fun restoringWithoutWifiRulesSaysTheyStop() {
        val here = byWifi(mapOf("Home-5G" to "Home", "Cafe Bianco" to "Work"))
        // The switch off, its names kept for later: they are not in effect after the restore.
        assertEquals(listOf(STOPS), notes(here, here.copy(perWifi = false)))
        // The switch on but no network named: nothing is in effect either.
        assertEquals(listOf(STOPS), notes(here, here.copy(onWifi = emptyMap())))
        // Names dropped behind the switch already off are no stop: they were not in effect before the restore either.
        assertEquals(emptyList<String>(), notes(here.copy(perWifi = false), here.copy(perWifi = false, onWifi = emptyMap())))
        // And a setup that never had a name doesn't say they stop when the restore has none either.
        assertEquals(emptyList<String>(), notes(base.copy(profiles = wifiProfiles), base.copy(profiles = wifiProfiles, perWifi = true)))
    }

    /** A restore with no rules by Wi-Fi name on either side says exactly what the sheet said before there were any. */
    @Test fun aSetupWithoutWifiRulesSaysWhatItSaidBefore() {
        val here = base.copy(sites = mapOf("bank.example" to "m1"))
        val next = here.copy(defaultRoute = DIRECT, sites = mapOf("bank.example" to DIRECT))
        assertEquals(listOf("The default route goes from Netherlands to Direct.", "1 website goes from a VPN route to Direct."), notes(here, next))
        // The switch on with no network named on either side is no rule either: the sheet's words don't move.
        val on = base.copy(profiles = wifiProfiles, perWifi = true)
        assertEquals(listOf("The default route goes from Netherlands to Direct.", "1 website goes from a VPN route to Direct."),
            notes(on.copy(sites = here.sites), on.copy(defaultRoute = DIRECT, sites = next.sites)))
    }
}
