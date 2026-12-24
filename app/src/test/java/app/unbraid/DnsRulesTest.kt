package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.TsDnsServer
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TailnetDns
import app.unbraid.data.Socks5Profile
import app.unbraid.data.Store
import app.unbraid.data.VERSION
import app.unbraid.data.WgConf
import app.unbraid.data.newSetup
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Local name rules: how a name is kept, which names and servers can never have one, and what a save or a backup may hold. */
class DnsRulesTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val rule = DnsRule("lan", "192.168.1.1", "ts")

    @Test fun aNameIsKeptAsItsEnding() {
        for ((raw, want) in listOf(
            "lan" to "lan", "LAN" to "lan", "home.arpa." to "home.arpa", "  Fritz.Box  " to "fritz.box",
            "bücher.lan" to "xn--bcher-kva.lan", "corp.example.net" to "corp.example.net",
        )) assertEquals(raw, want, DnsRules.canonical(raw))
        // A full stop ends a name, the ideographic and fullwidth ones as the dot does.
        for (end in listOf(".", "\u3002", "\uFF0E", "\uFF61")) {
            assertEquals(end, "home.arpa", DnsRules.canonical("home.arpa$end"))
            assertEquals(end, "home.arpa", DnsRules.canonical(" Home.ARPA$end "))
            assertEquals(end, "xn--bcher-kva.lan", DnsRules.canonical("bücher.lan$end"))
        }
        // An encoded label is a label when it is one: kept as it is, refused when it is not a name at all.
        assertEquals("xn--bcher-kva.lan", DnsRules.canonical("xn--bcher-kva.lan"))
        for (bad in listOf("xn--", "xn---", "xn--.lan", "xn--bcher-kva-.lan")) assertNull(bad, DnsRules.canonical(bad))
        for (bad in listOf("", "   ", ".", "-x.lan", "x-.lan", "a..lan", "a".repeat(64) + ".lan", ("a".repeat(60) + ".").repeat(5) + "lan", "lan/24", "la n")) {
            assertNull(bad, DnsRules.canonical(bad))
        }
        // What is kept reads back as itself: a saved rule's name is checked that way.
        for (raw in listOf("LAN", "Home.ARPA.", "Home.ARPA\u3002", "bücher.lan")) DnsRules.canonical(raw)!!.let { assertEquals(it, DnsRules.canonical(it)) }
    }

    @Test fun someEndingsCanNeverHaveARule() {
        for (bad in listOf("", ".", "localhost", "x.localhost", "ts.net", "x.ts.net", "arpa", "in-addr.arpa", "1.0.192.in-addr.arpa", "ip6.arpa", "x.ip6.arpa")) {
            assertNotNull(bad, DnsRules.refusal(bad))
        }
        // The home's own names are what a rule is for; so is a name under another ending.
        for (good in listOf("lan", "home.arpa", "nas.home.arpa", "fritz.box", "corp.example.net", "notts.net", "x.arpa.example")) {
            assertNull(good, DnsRules.refusal(good))
        }
    }

    @Test fun onlyAnIPv4AddressThatCanAnswer() {
        for ((raw, want) in listOf("192.168.1.1" to "192.168.1.1", " 10.0.0.53 " to "10.0.0.53", "1.1.1.1" to "1.1.1.1", "100.100.100.101" to "100.100.100.101")) {
            assertEquals(raw, want, DnsRules.server(raw))
        }
        for (bad in listOf("100.100.100.100", "0.0.0.0", "0.1.2.3", "127.0.0.1", "127.1.2.3", "255.255.255.255", "224.0.0.1", "239.1.1.1",
            "999.1.1.1", "192.168.1", "192.168.1.1/24", "fd00::1", "dns.example", "", "192.168.001.1")) {
            assertNull(bad, DnsRules.server(bad))
        }
    }

    @Test fun whatASavedSetupMayHold() {
        assertTrue(DnsRules.validStored(emptyList()))
        assertTrue(DnsRules.validStored(listOf(rule, DnsRule("nas.home.arpa", "10.0.0.53", "wg"))))
        assertTrue(DnsRules.validStored((1..DnsRules.MAX).map { DnsRule("lan$it", "192.168.1.1", "ts") }))
        fun refused(vararg rules: DnsRule) = !DnsRules.validStored(rules.toList())
        assertTrue(refused(*Array(DnsRules.MAX + 1) { DnsRule("lan$it", "192.168.1.1", "ts") })) // one more than the cap
        assertTrue(refused(rule, rule)) // the same ending twice
        assertTrue(refused(DnsRule("lan", "192.168.1.1", "xx"))) // not a tunnel unbraid has
        assertTrue(refused(DnsRule("LAN", "192.168.1.1", "ts"))) // not as unbraid writes a name
        assertTrue(refused(DnsRule("lan.", "192.168.1.1", "ts")))
        assertTrue(refused(DnsRule("lan", " 192.168.1.1 ", "ts")))
        assertTrue(refused(DnsRule("lan", "100.100.100.100", "ts")))
        assertTrue(refused(DnsRule("localhost", "192.168.1.1", "ts")))
        assertTrue(refused(DnsRule("ts.net", "192.168.1.1", "ts")))
    }

    /** Format 11 protects a rule from a build that would drop it without a word; a setup without one is stamped as before. */
    @Test fun onlyASetupWithRulesIsSavedAsFormat11() {
        val plain = newSetup()
        assertEquals(2, plain.stamped.version)
        assertEquals(2, plain.copy(prefs = Prefs()).stamped.version)
        val setup = plain.copy(prefs = Prefs(dnsRules = listOf(rule)))
        assertEquals(11, setup.stamped.version)
        // A website route and a rule together: the newer stamp wins.
        assertEquals(11, setup.copy(sites = mapOf("example.com" to setup.defaultRoute)).stamped.version)
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        assertTrue(store.update { setup })
        val saved = Store(dir) { key }.setup.value
        assertEquals(VERSION, saved.version)
        assertEquals(listOf(rule), saved.prefs.dnsRules)
        // A backup of it says 11; without a rule, 2, as before.
        fun stamp(s: Setup) = Json.parseToJsonElement(String(Backup.export(s, "3.3.5", 0))).jsonObject["setup"]!!.jsonObject["version"]!!.jsonPrimitive.content
        assertEquals("11", stamp(setup)); assertEquals("2", stamp(plain))
    }

    /** A backup carries a rule as it is, and refuses a damaged or hostile list as it does a website's. */
    @Test fun aBackupWithADamagedRuleIsRefused() {
        val s = newSetup().copy(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl",
            prefs = Prefs(dnsRules = listOf(rule, DnsRule("nas.home.arpa", "10.0.0.53", "wg"))))
        val back = Backup.read(Backup.export(s, "3.3.5", 0)).setup
        assertEquals(s.prefs.dnsRules, back.prefs.dnsRules)
        fun refused(bad: Setup) = runCatching { Backup.read(Backup.export(bad, "3.3.5", 0)) }.exceptionOrNull() is Backup.Failed
        assertTrue(refused(s.copy(prefs = s.prefs.copy(dnsRules = listOf(DnsRule("ts.net", "192.168.1.1", "ts")))))) // a name that can never have one
        assertTrue(refused(s.copy(prefs = s.prefs.copy(dnsRules = listOf(DnsRule("LAN", "192.168.1.1", "ts")))))) // not as unbraid writes it
        assertTrue(refused(s.copy(prefs = s.prefs.copy(dnsRules = listOf(DnsRule("lan", "100.100.100.100", "ts")))))) // never through quad-100
        assertTrue(refused(s.copy(prefs = s.prefs.copy(dnsRules = (1..DnsRules.MAX + 1).map { DnsRule("lan$it", "192.168.1.1", "ts") }))))
        // Also on its own, as a restore preview checks it.
        assertTrue(runCatching { Backup.valid(s.copy(prefs = s.prefs.copy(dnsRules = listOf(rule, rule)))) }.exceptionOrNull() is Backup.Failed)
        assertEquals(s.prefs.dnsRules, Backup.valid(s).prefs.dnsRules)
    }

    /**
     * A setup that holds a rule yet says it is older than rules is impossible: refused as damaged where it is read, not
     * migrated to the newer format, so a file can't pass its rules off as something an older build wrote.
     */
    @Test fun aBackupClaimingAnOlderFormatWithRulesIsRefused() {
        val setup = newSetup().copy(prefs = Prefs(dnsRules = listOf(rule)))
        val plain = String(Backup.export(setup, "3.3.5", 0))
        assertTrue("\"version\":11" in plain)
        for (old in listOf(10, 9, 2, 0)) {
            val older = plain.replace("\"version\":11", "\"version\":$old")
            assertTrue("\"version\":$old" in older)
            val failed = runCatching { Backup.read(older.toByteArray()) }.exceptionOrNull() as? Backup.Failed
            assertEquals("version $old", Backup.Reason.Invalid, failed?.reason)
            assertEquals("version $old", "This backup can't be restored: local name rules need the newer setup format", failed?.message)
        }
        // A setup with no rule still reads the older number it always said, migrated as before.
        val noRules = String(Backup.export(newSetup(), "3.3.5", 0)).replace("\"version\":2", "\"version\":0").toByteArray()
        assertEquals(VERSION, Backup.read(noRules).setup.version)
    }

    /** The neighbouring format: a rule beside a local proxy is stamped 11 and reads back whole; without a rule, 7, 8 or 9 as before. */
    @Test fun rulesWithShadowsocksStillReadAsFormat11() {
        val proxy = Socks5Profile("Box", "127.0.0.1", 1080, "org.example.box", "aa".repeat(32), "user", "pass")
        val server = OwnServer("p", socks5 = proxy)
        val route = Route("r", own = server.id, socks5 = proxy)
        val plain = Setup(routes = listOf(route), servers = listOf(server), defaultRoute = DIRECT, added = listOf(route.id))
        assertEquals(7, plain.stamped.version)
        assertEquals(8, plain.copy(routes = listOf(route.copy(socks5 = proxy.copy(allowUdp = true)))).stamped.version)
        assertEquals(9, plain.copy(defaultRoute = route.id).stamped.version)
        // Disguise's own number, 10, is the one right below rules: still 11 beside them.
        val disguise = plain.copy(opts = mapOf("nord" to mapOf(DISGUISE_OPT to "shadowsocks")))
        assertEquals(10, disguise.stamped.version)
        assertEquals(11, disguise.copy(prefs = Prefs(dnsRules = listOf(rule))).stamped.version)
        val setup = plain.copy(prefs = Prefs(dnsRules = listOf(rule)))
        assertEquals(11, setup.stamped.version)
        // The newer number costs neither the proxy nor the rule: both come back from the saved setup. The file says 11;
        // a setup read back reports the format this build reads ([VERSION]), as any older one does.
        val dir = tmp.newFolder()
        assertTrue(Store(dir) { key }.update { setup })
        val saved = Store(dir) { key }.setup.value
        assertEquals(VERSION, saved.version)
        assertEquals(listOf(rule), saved.prefs.dnsRules)
        assertEquals(proxy, saved.routes.first { it.id == route.id }.socks5)
        // And from a backup of it: read back whole, with the same rule and the same proxy.
        val back = Backup.read(Backup.export(setup, "3.3.5", 0)).setup
        assertEquals(VERSION, back.version)
        assertEquals(listOf(rule), back.prefs.dnsRules)
        assertEquals(proxy, back.routes.first { it.id == route.id }.socks5)
    }

    /**
     * A rule of the home tunnel whose server lies in the home ranges is asked straight on the network on a trusted
     * Wi-Fi, by a twin server of its own with no tunnel; on every other network by the rule's own server through the
     * tunnel, as before.
     */
    @Test fun aHomeRuleIsAskedStraightOnTrustedWifi() {
        val wg = WgConf.parse(CompilerTest.FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))
        val s = newSetup().copy(home = Home(wg = wg, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")),
            prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "wg"))))
        val (dns, route) = RoutingProbe.compiled(s, null)
        val servers = dns["servers"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
        assertEquals("192.168.1.1", servers.getValue("dns-rule-0")["server"]!!.jsonPrimitive.content)
        assertEquals("home-wg", servers.getValue("dns-rule-0")["detour"]!!.jsonPrimitive.content)
        // The twin is the same server and nothing else: the tunnel's detour is all it leaves out.
        assertEquals(servers.getValue("dns-rule-0") - "tag" - "detour", servers.getValue("dns-rule-0-lan") - "tag")
        for ((trusted, at) in listOf(true to "dns-rule-0-lan", false to "dns-rule-0")) {
            assertEquals("$trusted: asked there", at, RoutingProbe.lookup(dns, "com.a", "printer.lan", "TXT", trustedWifi = trusted))
            // The home answer goes straight on the network it is already on; elsewhere the tunnel carries it.
            assertEquals("$trusted: connects", if (trusted) "direct" else "home-wg",
                RoutingProbe.connect(route, dns, "com.a", "printer.lan", trustedWifi = trusted))
        }
    }

    /** A server out on the internet has no twin: only the home tunnel reaches it, so the pause leaves its rule as it was. */
    @Test fun aServerOutsideTheHomeRangesStaysInTheTunnel() {
        val all = WgConf.parse(CompilerTest.FRITZ, "Home") // routes every address, so a server anywhere can be placed
        val s = newSetup().copy(home = Home(wg = all, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")),
            prefs = Prefs(dnsRules = listOf(DnsRule("corp.example", "10.0.0.53", "wg"))))
        val (dns, route) = RoutingProbe.compiled(s, null)
        val tags = dns["servers"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertFalse("$tags", tags.any { it.endsWith("-lan") })
        for (trusted in listOf(true, false)) {
            assertEquals("$trusted: the rule's own server", "dns-rule-0", RoutingProbe.lookup(dns, "com.a", "nas.corp.example", "TXT", trustedWifi = trusted))
            assertEquals("$trusted: the tunnel carries it", "home-wg",
                RoutingProbe.dial(route, dns, "com.a", "nas.corp.example", kept = "fake", answer = listOf("192.168.178.10"), trustedWifi = trusted).first)
        }
    }

    /** Whether a rule can run follows the tunnel it chose, never another tunnel that happens to cover the same address. */
    @Test fun placeableFollowsTheChosenTunnel() {
        val wgLan = WgConf.parse(CompilerTest.FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))
        val wgAll = WgConf.parse(CompilerTest.FRITZ, "Home") // has 0.0.0.0/0
        val tsHome = newSetup().copy(home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")))
        val exitOnly = newSetup().copy(
            routes = listOf(Route("ts", tsExit = "nas")), defaultRoute = "ts",
            home = Home(tailscale = false, subnets = listOf("192.168.1.0/24")),
        )
        // Tailscale: tailnet addresses (not quad-100) and private home subnets, only while Reach your tailnet is on.
        assertTrue(DnsRules.placeable(DnsRule("lan", "100.64.0.5", "ts"), tsHome))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), tsHome))
        assertFalse(DnsRules.placeable(DnsRule("lan", "100.100.100.100", "ts"), tsHome))
        assertFalse(DnsRules.placeable(DnsRule("lan", "192.168.50.1", "ts"), tsHome))
        assertFalse(DnsRules.placeable(DnsRule("lan", "8.8.8.8", "ts"), tsHome.copy(home = tsHome.home.copy(subnets = listOf("8.8.8.0/24")))))
        assertFalse(DnsRules.placeable(DnsRule("lan", "100.64.0.5", "ts"), exitOnly))
        assertFalse(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), exitOnly))

        // Home WireGuard: its allowed ranges, or any valid IPv4 when the peer routes 0.0.0.0/0 (never quad-100).
        val wgOnly = newSetup().copy(home = Home(wg = wgLan))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "wg"), wgOnly))
        assertFalse(DnsRules.placeable(DnsRule("lan", "10.0.0.53", "wg"), wgOnly))
        assertFalse(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), wgOnly))
        val wgFull = newSetup().copy(home = Home(wg = wgAll))
        assertTrue(DnsRules.placeable(DnsRule("lan", "10.0.0.53", "wg"), wgFull))
        assertTrue(DnsRules.placeable(DnsRule("lan", "1.1.1.1", "wg"), wgFull))
        assertFalse(DnsRules.placeable(DnsRule("lan", "100.100.100.100", "wg"), wgFull))

        // Disjoint tunnels: each rule checks ONLY the tunnel it asked for.
        val bothDisjoint = newSetup().copy(home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"), wg = wgLan.copy(allowedIps = listOf("10.20.0.0/16"))))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), bothDisjoint))
        assertFalse(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "wg"), bothDisjoint))
        assertTrue(DnsRules.placeable(DnsRule("lan", "10.20.0.53", "wg"), bothDisjoint))
        assertFalse(DnsRules.placeable(DnsRule("lan", "10.20.0.53", "ts"), bothDisjoint))

        // Overlap: both tunnels cover 192.168.1.0/24; each via is independently placeable and disabling one leaves the other.
        val bothOverlap = newSetup().copy(home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"), wg = wgLan))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), bothOverlap))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "wg"), bothOverlap))
        assertFalse(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), bothOverlap.copy(home = bothOverlap.home.copy(tailscale = false))))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "wg"), bothOverlap.copy(home = bothOverlap.home.copy(tailscale = false))))
        assertTrue(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "ts"), bothOverlap.copy(home = bothOverlap.home.copy(wg = null))))
        assertFalse(DnsRules.placeable(DnsRule("lan", "192.168.1.1", "wg"), bothOverlap.copy(home = bothOverlap.home.copy(wg = null))))
    }

    /**
     * The one decision every analyser shares: which rule answers a name, the longest ending first, and whether its tunnel
     * can carry it (a rule that can't refuses its names). A tailnet's own names stay with the tailnet, as the compiler
     * puts them ahead of a rule; a setup without rules answers nothing.
     */
    @Test fun answerNamesTheLongestRuleAndWhetherItRuns() {
        val home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"))
        val rules = listOf(DnsRule("lan", "192.168.1.1", "ts"), DnsRule("media.lan", "192.168.50.1", "ts"), DnsRule("corp.example", "100.64.0.5", "ts"))
        val s = newSetup().copy(home = home, prefs = Prefs(dnsRules = rules))
        assertEquals("media.lan", DnsRules.answer("tv.media.lan", s)!!.rule.names)
        assertEquals("lan", DnsRules.answer("printer.lan", s)!!.rule.names)
        // Read as Sites.match reads a name: any case, a final dot or not.
        assertEquals("media.lan", DnsRules.answer("TV.Media.LAN.", s)!!.rule.names)
        assertEquals("corp.example", DnsRules.answer("nas.corp.example", s)!!.rule.names)
        assertTrue(DnsRules.answer("printer.lan", s)!!.placed)
        assertFalse("192.168.50.1 is in no home range", DnsRules.answer("tv.media.lan", s)!!.placed)
        assertNull(DnsRules.answer("example.com", s))
        // The tailnet's own names first, a rule's ending above them or not.
        val hs = s.copy(home = home.copy(tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example"))
        assertNull(DnsRules.answer("wiki.corp.example", hs, reported = "corp.example"))
        assertEquals("corp.example", DnsRules.answer("nas.corp.example", hs)!!.rule.names)
        // A setup without rules answers nothing, as every analyser answered before rules could route a name.
        assertNull(DnsRules.answer("printer.lan", s.copy(prefs = Prefs())))
    }

    /** NetBird's own rules stand between yours and the tailnet's, each run through NetBird, by NetBird itself, or refused. */
    @Test fun netbirdsRulesRunThroughNetbird() {
        val own = DnsRule("lan", "192.168.1.1", "nb")
        fun srv(a: String, t: Boolean = false) = TsDnsServer(a, t, false)
        val home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = listOf(
            TsDnsRoute("printer.lan", listOf(srv("100.101.0.9:53", true))), // under yours: yours answers
            TsDnsRoute("a.example", listOf(srv("100.101.0.53:53", true))), TsDnsRoute("b.example", emptyList()),
            TsDnsRoute("c.example", listOf(srv("9.9.9.9:53"))), TsDnsRoute("d.example", listOf(srv("10.0.0.53:53")))))
        val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl", home = home, prefs = Prefs(dnsRules = listOf(own)))
        assertEquals(listOf(own, DnsRule("a.example", "100.101.0.53", "nb"), DnsRule("b.example", "", "nb"), DnsRule("c.example", "9.9.9.9", "exit"), DnsRule("d.example", "", "")), DnsRules.all(s))
        assertEquals(listOf(true, true, true, true, false), DnsRules.all(s).map { DnsRules.placeable(it, s) })
        assertEquals(listOf(own), DnsRules.all(s.copy(prefs = s.prefs.copy(netbirdDns = false))))
        for (off in listOf(home.copy(netbird = false), home.withoutNetbird())) {
            assertEquals(listOf(own), DnsRules.all(s.copy(home = off)))
            assertFalse(DnsRules.placeable(own, s.copy(home = off)))
        }
        assertFalse(DnsRules.placeable(DnsRule("lan", "1.1.1.1", "nb"), s))
        // Its server on another port can't be asked, and a public one after it never is; a reverse lookup is refused; a name no rule can have is left alone.
        val odd = s.copy(home = home.copy(nbDns = listOf(TsDnsRoute("e.example", listOf(srv("100.101.0.53:5353", true), srv("8.8.8.8:53"))),
            TsDnsRoute("10.in-addr.arpa", listOf(srv("100.101.0.53:53", true)), applies = false), TsDnsRoute("x.ts.net", listOf(srv("9.9.9.9:53")), applies = false))))
        assertEquals(listOf(own, DnsRule("e.example", "", ""), DnsRule("10.in-addr.arpa", "", "")), DnsRules.all(odd))
        assertEquals(listOf(false, false), DnsRules.all(odd).drop(1).map { DnsRules.placeable(it, odd) })
    }

    /** A record NetBird answers itself covers its own name alone, a wildcard one the names under it; a phone its server refuses loses both, never to the phone's DNS. */
    @Test fun netbirdsRecordsCoverNoMoreThanTheySay() {
        val s = Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k",
            nbDns = listOf(TsDnsRoute("*.dev.example", emptyList()), TsDnsRoute("app.example", emptyList()), TsDnsRoute("corp.example", listOf(TsDnsServer("100.101.0.53:53", true, false))))))
        assertTrue(DnsRules.answer("app.example", s)!!.placed)
        assertNull(DnsRules.answer("x.app.example", s))
        assertTrue(DnsRules.answer("a.b.dev.example", s)!!.placed)
        assertNull(DnsRules.answer("dev.example", s))
        val refused = s.copy(home = s.home.copy(nbRefused = true))
        for (name in listOf("app.example", "x.dev.example", "nas.corp.example")) assertFalse(name, DnsRules.answer(name, refused)!!.placed)
        assertNull(DnsRules.answer("x.app.example", refused))
        // A record of a name the tailnet has a rule for takes that name; the names under it stay the tailnet's.
        val copy = TailnetDns("https://controlplane.tailscale.com", "", "", listOf(TsDnsRoute("app.example", listOf(TsDnsServer("100.64.0.53", true, false)))))
        val both = s.copy(home = s.home.copy(tailscale = true, tsDns = copy))
        assertEquals("nb", DnsRules.answer("app.example", both)!!.rule.via)
        assertEquals("100.64.0.53", DnsRules.answer("db.app.example", both)!!.rule.server)
    }

    /** Another management server gets neither key meant for the last one; the same one keeps them. */
    @Test fun anotherNetbirdServerGetsNoKeys() {
        val h = Home(nbManagementUrl = "https://nb.example.org", nbSetupKey = "s", nbPrivateKey = "k", nbNew = true)
        assertEquals(h, h.nbServer("https://nb.example.org"))
        assertEquals(Home(nbManagementUrl = "https://nb.example.net"), h.nbServer("https://nb.example.net"))
    }

    /** A Headscale domain the user hasn't allowed is carved out of the tailnet's rules only: NetBird's answers it, as yours would. */
    @Test fun netbirdsRulesAreNoTailnets() {
        val hs = "https://hs.example.org"
        fun srv(a: String) = TsDnsServer(a, true, false)
        val s = Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(tailscale = true, tsControlUrl = hs, netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k",
            nbDns = listOf(TsDnsRoute("example.net", listOf(srv("100.101.0.53")))), tsDns = TailnetDns(hs, "", "", listOf(TsDnsRoute("example.com", listOf(srv("100.64.0.53")))))))
        assertEquals(listOf(false, true), DnsRules.all(s).map { DnsRules.tailnets(it, s) })
        assertEquals("example.net", DnsRules.answer("nas.hs.example.net", s, reported = "hs.example.net")!!.rule.names)
        assertNull(DnsRules.answer("nas.hs.example.com", s, reported = "hs.example.com"))
    }

    /** Every rule a setup runs: yours, then the tailnet's as each runs: through Tailscale, Tailscale's own, the default route's, or refused. */
    @Test fun allListsYourRulesThenTheTailnetsAsTheyRun() {
        val own = DnsRule("lan", "192.168.1.1", "ts")
        fun srv(a: String, t: Boolean = false) = TsDnsServer(a, t, false)
        val copy = TailnetDns("https://controlplane.tailscale.com", "", "", listOf(
            TsDnsRoute("printer.lan", listOf(srv("100.64.0.9", true))), // under yours: yours answers
            TsDnsRoute("a.example", listOf(srv("100.64.0.53:53", true))),
            TsDnsRoute("b.example", emptyList()),
            TsDnsRoute("c.example", listOf(srv("2001:4860:4860::8888"), srv("9.9.9.9"))),
            TsDnsRoute("d.example", listOf(srv(""), srv("100.64.0.53", true))),
            TsDnsRoute("e.example", listOf(srv("10.0.0.53"))),
            TsDnsRoute(".", emptyList(), false), TsDnsRoute("x.ts.net", emptyList())))
        val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl",
            home = Home(tailscale = true, tsDns = copy), prefs = Prefs(dnsRules = listOf(own)))
        assertEquals(listOf(own, DnsRule("a.example", "100.64.0.53", "tailnet"), DnsRule("b.example", DnsRules.TAILNET_DNS, "tailnet"),
            DnsRule("c.example", "9.9.9.9", "exit"), DnsRule("d.example", "", ""), DnsRule("e.example", "", "")), DnsRules.all(s))
        assertEquals(DnsRule("c.example", "", ""), DnsRules.all(s, unusable = setOf("nl"))[3])
        assertEquals(DnsRule("c.example", "", ""), DnsRules.all(s.copy(defaultRoute = DIRECT))[3])
        assertEquals(listOf(own), DnsRules.all(s.copy(prefs = s.prefs.copy(tailnetDns = false))))
        assertEquals(listOf(own), DnsRules.all(s.copy(home = s.home.copy(tsControlUrl = "https://hs.example.org"))))
        assertEquals(listOf(own), DnsRules.all(s.copy(home = s.home.copy(tailscale = false))))
        // The analysers read them the same way.
        assertEquals("b.example", DnsRules.answer("x.b.example", s)!!.rule.names)
        assertTrue(DnsRules.answer("x.c.example", s)!!.placed)
        assertFalse(DnsRules.answer("x.d.example", s)!!.placed)
        assertEquals(own, DnsRules.answer("x.printer.lan", s)!!.rule)
    }

    /**
     * A copy whose sign-in is in doubt refuses every name it would answer and asks none of its servers: on no tunnel, never
     * the default route's.
     */
    @Test fun anUnconfirmedCopyRefusesItsNamesAndYourOwnStillWin() {
        fun srv(a: String, t: Boolean = false) = TsDnsServer(a, t, false)
        val copy = TailnetDns("https://controlplane.tailscale.com", "", "", listOf(
            TsDnsRoute("a.example", listOf(srv("100.64.0.53", true))),
            TsDnsRoute("b.example", emptyList()),
            TsDnsRoute("c.example", listOf(srv("9.9.9.9"))),
            TsDnsRoute("lan", listOf(srv("100.64.0.54", true)))), confirmed = false)
        val own = DnsRule("lan", "192.168.1.1", "ts")
        val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl",
            home = Home(tailscale = true, tsDns = copy), prefs = Prefs(dnsRules = listOf(own)))
        val refused = listOf(own, DnsRule("a.example", "", ""), DnsRule("b.example", "", ""), DnsRule("c.example", "", ""))
        assertEquals(refused, DnsRules.all(s))
        // Nothing of it answers a name, and nothing of it would be asked through the default route either.
        assertFalse(DnsRules.answer("x.a.example", s)!!.placed)
        assertFalse(DnsRules.answer("x.b.example", s)!!.placed)
        assertFalse(DnsRules.answer("x.c.example", s)!!.placed)
        // Yours for the same names answers as before.
        assertEquals(own, DnsRules.answer("x.lan", s)!!.rule)
        // Confirmed again, the copy runs as it did.
        assertEquals(DnsRule("a.example", "100.64.0.53", "tailnet"), DnsRules.all(s.copy(home = s.home.copy(tsDns = copy.copy(confirmed = true))))[1])
        // With the switch off none of it was ever applied, so none of it is refused.
        assertEquals(listOf(own), DnsRules.all(s.copy(prefs = s.prefs.copy(tailnetDns = false))))
    }

    /** An explicit reverse-lookup route (with resolvers) is refused as a no-tunnel rule; an auto one (no resolvers) is skipped. */
    @Test fun explicitReverseLookupRoutesAreRefusedAndAutoReverseSkipped() {
        fun srv(a: String, t: Boolean = false) = TsDnsServer(a, t, false)
        val copy = TailnetDns("https://controlplane.tailscale.com", "", "", listOf(
            TsDnsRoute("10.in-addr.arpa", listOf(srv("100.64.0.53", true)), applies = false),
            TsDnsRoute("8.b.d.0.1.0.0.2.ip6.arpa", listOf(srv("8.8.8.8")), applies = false),
            TsDnsRoute("64.100.in-addr.arpa", emptyList()),
            TsDnsRoute("corp.example", listOf(srv("100.64.0.53", true))),
        ))
        val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl",
            home = Home(tailscale = true, tsDns = copy))
        assertEquals(listOf(
            DnsRule("10.in-addr.arpa", "", ""),
            DnsRule("8.b.d.0.1.0.0.2.ip6.arpa", "", ""),
            DnsRule("corp.example", "100.64.0.53", "tailnet"),
        ), DnsRules.all(s))
        assertFalse(DnsRules.answer("1.0.0.10.in-addr.arpa", s)!!.placed)
        assertFalse(DnsRules.answer("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", s)!!.placed)
        assertNull(DnsRules.answer("1.0.64.100.in-addr.arpa", s))
        assertEquals(emptyList<DnsRule>(), DnsRules.all(s.copy(prefs = s.prefs.copy(tailnetDns = false))))
    }
}
