package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Filter
import app.unbraid.data.Filters
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.NbLink
import app.unbraid.data.Prefs
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.Route
import app.unbraid.data.SavedSites
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.WgKeys
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Compiler.NbNets
import app.unbraid.vpn.FakePool
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.afterNbRegistration
import app.unbraid.vpn.retryNeeded
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Where names and addresses go with a NetBird network: its own to NetBird, and nothing of the user's or the internet's. */
@OptIn(SavedSites::class)
class NetbirdRoutingTest {
    private val key = WgKeys.generate().private
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = key)
    private val setup = Setup(routes = listOf(nl), defaultRoute = "nl", home = home, prefs = Prefs(lan = false))
    private val app = setOf("com.a")
    private fun peer(vararg ips: String) = WgPeer("peer", key, listOf("10.5.0.2/32"), WgKeys.generate().public, endpoint = "192.0.2.1:51820", allowedIps = ips.toList(), dns = listOf("10.5.0.1"))

    private fun input(s: Setup, nets: NbNets = NbNets("100.101.0.0/16"), blocked: Set<String> = emptySet(), suffix: String? = null) = Compiler.Input(s,
        s.activeRoutes.filter { it.id !in blocked }.associate { it.id to if (it.nbExit != null) NbLink(Server("box", it.nbExit!!, "", "", 0)) else WgLink(Server("s", it.id, "", "", 0), peer("0.0.0.0/0")) },
        "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", suffix, blocked = blocked, nbNets = nets)
    private fun config(i: Compiler.Input) = RestoreTraffic.Config(Compiler.compile(i), i.setup)
    /** The server asked for [name] (a text record: an address may come as a stand-in, whoever answers), or the outcome when none is. */
    private fun asked(i: Compiler.Input, name: String) = RestoreTraffic.lookup(config(i), app, name, "TXT")!!.let { it.tag ?: it.out.exit }
    private fun exit(i: Compiler.Input, address: String) = RestoreTraffic.connect(config(i), app, null, address)!!.exit
    /** Where a connection to [name] by a stand-in address an app kept from before goes. */
    private fun kept(i: Compiler.Input, name: String): String {
        val c = Json.parseToJsonElement(Compiler.compile(i)).jsonObject
        val dns = JsonObject(c["dns"]!!.jsonObject + ("rules" to Json.parseToJsonElement("""[{"query_type":["A"],"server":"fake"}]""")))
        return RestoreTraffic.connect(RestoreTraffic.Config(JsonObject(c + ("dns" to dns)).toString(), i.setup), app, name, "93.184.216.34")!!.exit
    }

    /** Every name under NetBird's domains is asked of NetBird alone, a peer's or not, and a stand-in address kept for one is refused. */
    @Test fun itsWholeDomainIsNetbirds() {
        val i = input(setup)
        for (n in listOf("nas.netbird.cloud", "gone.netbird.cloud", "a.b.netbird.selfhosted")) {
            assertEquals(n, "dns-netbird", asked(i, n))
            assertEquals(n, RestoreTraffic.REJECT, kept(i, n))
        }
        for (n in listOf("example.org", "notnetbird.cloud", "nas.mesh.example")) assertEquals(n, "dns-r-nl", asked(i, n))
        // Off, or signed out: nothing of it.
        for (h in listOf(home.copy(netbird = false), home.copy(nbPrivateKey = null))) assertEquals("dns-r-nl", asked(input(setup.copy(home = h)), "nas.netbird.cloud"))
    }

    /** A peer on a new map gets no address until the phone's rules take it to NetBird. */
    @Test fun aPeerWaitsForItsNetwork() {
        for (ts in listOf(false, true)) {
            val s = setup.copy(defaultRoute = DIRECT, home = home.copy(tailscale = ts))
            for (nets in listOf(NbNets(), NbNets("100.102.0.0/16"), NbNets("100.101.0.0/16"))) {
                val i = input(s, nets)
                val dns = Json.parseToJsonElement(Compiler.compile(i)).jsonObject["dns"]!!.jsonObject
                val ready = nets.own == "100.101.0.0/16"
                assertEquals(if (ready) "dns-netbird" else "reject", RoutingProbe.lookup(dns, "com.a", "nas.netbird.cloud", "A"))
                assertEquals(if (ready) Compiler.NB_TAG else RestoreTraffic.REJECT, RestoreTraffic.connect(config(i), app, "nas.netbird.cloud", "100.101.0.7")!!.exit)
                assertEquals("nxdomain", RoutingProbe.lookup(dns, "com.a", "gone.netbird.cloud", "A") { _, _, _ -> RoutingProbe.Answer.Nxdomain })
            }
        }
    }

    /** NetBird answers its own records under the peers' domain too. The address decides where the connection goes. */
    @Test fun aRecordUnderThePeersDomainCanPointAnywhere() {
        val s = setup.copy(prefs = Prefs(lan = true), home = home.copy(wg = peer("10.6.0.0/24"), nbSuffixAllowed = "mesh.example",
            nbDns = listOf(TsDnsRoute("web.apps.mesh.example", emptyList()), TsDnsRoute("*.dev.apps.mesh.example", emptyList()))))
        for (nets in listOf(NbNets(), NbNets("100.101.0.0/16"), NbNets("10.20.0.0/16"))) {
            val c = config(input(s, nets))
            for (name in listOf("web.apps.mesh.example", "box.dev.apps.mesh.example")) {
                assertEquals("dns-netbird", RestoreTraffic.lookup(c, app, name, "A")!!.tag)
                assertEquals("r-nl", RestoreTraffic.connect(c, app, name, "192.0.2.3")!!.exit)
                assertEquals("home-wg", RestoreTraffic.connect(c, app, name, "10.6.0.3")!!.exit)
                assertEquals("direct", RestoreTraffic.connect(c, app, name, "192.168.1.3")!!.exit)
            }
            assertEquals(if (nets.own == "10.20.0.0/16") Compiler.NB_TAG else RestoreTraffic.REJECT,
                RestoreTraffic.connect(c, app, "nas.mesh.example", "10.20.0.7")!!.exit)
        }
    }

    @Test fun recordsUnderThePeersDomainUsePeerAddressChecksWhenRulesAreOff() {
        val s = setup.copy(prefs = setup.prefs.copy(netbirdDns = false), home = home.copy(nbDns = listOf(
            TsDnsRoute("web.netbird.cloud", emptyList()), TsDnsRoute("*.dev.netbird.cloud", emptyList()),
        )))
        val c = config(input(s))
        for (name in listOf("web.netbird.cloud", "box.dev.netbird.cloud")) {
            assertEquals(name, RestoreTraffic.REJECT, RestoreTraffic.connect(c, app, name, "192.0.2.3")!!.exit)
            assertEquals(name, Compiler.NB_TAG, RestoreTraffic.connect(c, app, name, "100.101.0.7")!!.exit)
        }
    }

    /** A server of your own can name any domain: only the one the user said yes to is NetBird's, and never a shared or a Tailscale one. */
    @Test fun anotherDomainNeedsTheUsersYes() {
        val yes = setup.copy(home = home.copy(nbSuffixAllowed = "mesh.example"))
        assertEquals("dns-netbird", asked(input(yes), "nas.mesh.example"))
        for (d in listOf("ts.net", "tail1.ts.net", "com", "bank", "co.uk", "not a name")) assertEquals(d, 2, Compiler.nbDomains(home.copy(nbSuffixAllowed = d)).size)
        assertEquals("mesh.example", Compiler.nbSuffixAsk("Mesh.Example.", home))
        assertEquals("mesh.example", Compiler.nbSuffixAsk("mesh.example", yes.home))
        for (d in listOf(null, "", "netbird.cloud", "eu.netbird.cloud", "co.uk", "zip", "tail1.ts.net", "single")) assertNull(d, Compiler.nbSuffixAsk(d, home))
        assertNull(Compiler.nbSuffixAsk("hs.example", home, tsReported = "hs.example"))
        assertNull(Compiler.nbSuffixAsk("hs.example", home.copy(tsSuffixAllowed = "hs.example")))
        // The yes is for that account: gone with it, and with a change of server.
        assertNull(yes.home.withoutNetbird().nbSuffixAllowed); assertNull(yes.home.nbServer("https://other.example").nbSuffixAllowed)
    }

    /** The user can take a domain back even after the server changes it, also to NetBird's own. */
    @Test fun anAllowedDomainKeepsItsSwitch() {
        val h = home.copy(nbSuffixAllowed = "mesh.example")
        for (now in listOf(null, "netbird.cloud", "mesh.example"))
            assertEquals(listOf("mesh.example"), Compiler.nbSwitches(now, h, null))
        assertEquals(listOf("mesh.example", "new.example"), Compiler.nbSwitches("new.example", h, null))
        val off = h.copy(nbSuffixAllowed = null)
        assertEquals(listOf("new.example"), Compiler.nbSwitches("new.example", off, null))
        assertEquals("dns-r-nl", asked(input(setup.copy(home = off)), "nas.mesh.example"))
    }

    /** NetBird's own server and the sign-in page open now keep their way, also under the domain NetBird answers: its DNS doesn't know them. */
    @Test fun itsServerKeepsItsWayUnderItsDomain() {
        val h = home.copy(nbSuffixAllowed = "example.org", nbSignInHost = "login.example.org")
        val i = input(setup.copy(home = h, sites = mapOf("nb.example.org" to "nl")))
        for (n in listOf("nb.example.org", "login.example.org")) { assertEquals(n, "dns-r-nl", asked(i, n)); assertEquals(n, "r-nl", kept(i, n)) }
        assertNull(Sites.off("nb.example.org", "nl", i.setup))
        for (n in listOf("nas.example.org", "x.nb.example.org")) { assertEquals(n, "dns-netbird", asked(i, n)); assertEquals(n, RestoreTraffic.REJECT, kept(i, n)) }
    }

    /** A stand-in kept from before the user turned on tailnet access never gets resolved at the NetBird exit. */
    @Test fun savedDeviceAddressesFollowCurrentNameRules() {
        val s = setup.copy(home = home.copy(netbird = false, tailscale = true), routes = listOf(Route("nb", nbExit = "exit")), defaultRoute = "nb")
        assertEquals(RestoreTraffic.REJECT, kept(input(s), "nas.tail.ts.net"))
        assertEquals(Compiler.NB_TAG, kept(input(s), "www.example.org"))
    }

    /** The same number names a NetBird peer by address and a Tailscale device by its MagicDNS name. */
    @Test fun deviceNamesUseTheAnsweringNetwork() {
        val s = setup.copy(home = home.copy(tailscale = true), sites = mapOf("ads.tail.ts.net" to BLOCK))
        val i = input(s, NbNets("100.100.0.0/16"))
        val c = config(i)
        val dns = Json.parseToJsonElement(Compiler.compile(i)).jsonObject["dns"]!!.jsonObject
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "nas.tail.ts.net", "A"))
        assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "com.a", "nas.tail.ts.net", "A", inbound = ""))
        assertEquals("nxdomain", RoutingProbe.lookup(dns, "com.a", "gone.tail.ts.net", "A") { _, _, _ -> RoutingProbe.Answer.Nxdomain })
        for (net in listOf("tcp", "udp", "icmp")) {
            assertEquals(Compiler.TS_TAG, RestoreTraffic.connect(c, app, "nas.tail.ts.net", "100.100.1.1", net)!!.exit)
            assertEquals(Compiler.NB_TAG, RestoreTraffic.connect(c, app, null, "100.100.1.1", net)!!.exit)
            assertEquals(RestoreTraffic.REJECT, RestoreTraffic.connect(c, app, "ads.tail.ts.net", "100.100.1.1", net)!!.exit)
        }
        assertEquals("dns-tailnet", RoutingProbe.lookup(Json.parseToJsonElement(Compiler.compile(input(s))).jsonObject["dns"]!!.jsonObject, "com.a", "nas.tail.ts.net", "A"))
    }

    /** A tailnet's domain inside NetBird's stays the tailnet's, and the other way round. */
    @Test fun oneMeshesDomainInsideTheOthers() {
        fun both(nb: String, ts: String) = input(setup.copy(home = home.copy(nbSuffixAllowed = nb, tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = ts)), suffix = ts)
        both("example.net", "ts.example.net").let { assertEquals("dns-tailnet", asked(it, "nas.ts.example.net")); assertEquals("dns-netbird", asked(it, "nas.example.net")) }
        both("nb.example.net", "example.net").let { assertEquals("dns-netbird", asked(it, "nas.nb.example.net")); assertEquals("dns-tailnet", asked(it, "nas.example.net")) }
        // A DNS filter named there is asked through the same one.
        val filter = Filters.Dns(Filters.OWN, "Own", "", "nas.ts.example.net", "nas.ts.example.net")
        both("example.net", "ts.example.net").setup.let {
            assertEquals(Compiler.TS_TAG, Compiler.homeVia(it, filter))
            assertEquals(Compiler.NB_TAG, Compiler.homeVia(it.copy(home = it.home.copy(tailscale = false)), filter))
        }
    }

    /** A NetBird server's rule takes no name the tailnet's own rules answer: not that ending, not one under it, nor by a wider one. */
    @Test fun itsRulesLeaveTheTailnets() {
        fun route(names: String, server: String) = TsDnsRoute(names, listOf(TsDnsServer(server, true, false)))
        val s = setup.copy(home = home.copy(tailscale = true, tsDns = TailnetDns("https://controlplane.tailscale.com", "t", "u", listOf(route("corp.example", "100.100.0.53"))),
            nbDns = listOf(route("example", "100.101.0.53"), route("corp.example", "100.101.0.54"), route("x.corp.example", "100.101.0.55"), TsDnsRoute("y.corp.example", emptyList()))))
        for (name in listOf("corp.example", "x.corp.example", "y.corp.example", "z.corp.example")) assertEquals(name, "100.100.0.53", DnsRules.answer(name, s)!!.rule.server)
        assertEquals("100.101.0.53", DnsRules.answer("other.example", s)!!.rule.server)
        assertEquals("100.101.0.55", DnsRules.answer("x.corp.example", s.copy(home = s.home.copy(tailscale = false)))!!.rule.server)
        // Under device names the tailnet may not answer (a Headscale's, not allowed), its rule leaves them, and NetBird's stays.
        val hs = s.copy(home = s.home.copy(tsControlUrl = "https://hs.example.org", tsDns = s.home.tsDns!!.copy(controlUrl = "https://hs.example.org")))
        for ((name, server) in mapOf("x.corp.example" to "100.101.0.55", "z.corp.example" to "100.100.0.53")) {
            assertEquals(name, server, DnsRules.answer(name, hs, "x.corp.example")!!.rule.server)
            assertTrue(name, """"server":"$server"""" in asked(input(hs, suffix = "x.corp.example"), name).let { tag -> Compiler.compile(input(hs, suffix = "x.corp.example")).replace(" ", "").substringAfter(""""tag":"$tag"""").take(60) })
        }
    }

    @Test fun acceptingASetupKeyKeepsTheEndpointAndForgetsTheKeyOnRollback() {
        val starting = setup.copy(home = home.copy(nbNew = true, nbSetupKey = "first"))
        val account = home.nbAccount!!
        val links = input(starting).links
        fun run(s: Setup) = Compiler.Input(s, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", probe = 1 to "p",
            fakeBlock = 2, tsLoginApp = "browser", nbNets = NbNets("100.101.0.0/16"))
        val before = run(starting)
        val accepted = before.afterNbRegistration(account, "first")
        assertEquals(setup, accepted.setup)
        assertEquals(Compiler.compile(run(setup)), Compiler.compile(accepted))
        assertEquals(before.tsLoginApp, accepted.tsLoginApp)
        val another = starting.copy(home = starting.home.copy(nbSetupKey = "another"))
        assertEquals(another, another.afterNbRegistration(account, "first"))
        assertEquals(starting, starting.afterNbRegistration("another account", "first"))
        assertNotEquals(Compiler.compile(run(another)), Compiler.compile(accepted))
        for (move in listOf(false, true)) {
            val back = FakePool.restoreInput(accepted, null, 2, 3 to "q", null, null, false, false, move) { emptySet() }
            assertNull(back.setup.home.nbSetupKey)
            assertFalse("setup_key" in Compiler.compile(back))
        }
    }

    @Test fun aRoutedNetworkAlreadyCoveredNeedsNoNewRules() {
        val outer = NbNets("100.101.0.0/16", listOf("10.20.0.0/16", "10.21.0.0/16"))
        val inner = "10.20.7.0/24"
        val both = outer.copy(routed = listOf(inner) + outer.routed)
        val links = input(setup).links
        fun withNets(nets: NbNets) = Compiler.Input(setup, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", nbNets = nets)
        assertEquals(outer, Compiler.nbHome(setup, both))
        assertEquals(Compiler.compile(withNets(outer)), Compiler.compile(withNets(both)))
        assertEquals(both, Compiler.nbHome(setup.copy(prefs = Prefs(lan = true)), both))
        val after = withNets(outer.copy(routed = listOf(inner)))
        assertEquals(Compiler.NB_TAG, exit(after, "10.20.7.1"))
        assertEquals("r-nl", exit(after, "10.20.8.1"))
    }

    /** The networks the user set up come before what a NetBird server routes; its own network comes before the tailnet's range that holds it. */
    @Test fun theUsersNetworksComeFirst() {
        val nets = NbNets("100.101.0.0/16", listOf("10.0.0.0/8", "192.168.7.0/24", "100.64.0.0/10", "0.0.0.0/0", "8.8.8.0/24"))
        val i = input(setup.copy(home = home.copy(tailscale = true, subnets = listOf("192.168.7.0/24"), wg = peer("10.6.0.0/24"))), nets)
        for ((ip, to) in mapOf("100.101.0.7" to Compiler.NB_TAG, "100.64.0.9" to Compiler.TS_TAG, "192.168.7.4" to Compiler.TS_TAG, "10.6.0.3" to "home-wg",
            "10.9.0.3" to Compiler.NB_TAG, "8.8.8.8" to "r-nl", "192.168.9.9" to "r-nl")) assertEquals(ip, to, exit(i, ip))
        // Without Tailscale its range is free for NetBird; the local network's bypass gives way to a routed one.
        assertEquals(Compiler.NB_TAG, exit(input(setup, nets), "100.64.0.9"))
        assertEquals(Compiler.NB_TAG, exit(input(setup.copy(prefs = Prefs(lan = true)), nets), "192.168.7.4"))
    }

    /** What a server says is its own network is believed only as one NetBird gives out: never the tailnet's whole range, nor a home network. */
    @Test fun itsOwnNetworkIsNoWayAroundTheOrder() {
        for (own in listOf("100.64.0.0/10", "192.168.7.0/24", "0.0.0.0/0", "nonsense")) {
            val i = input(setup.copy(home = home.copy(tailscale = true, subnets = listOf("192.168.7.0/24"))), NbNets(own))
            assertEquals(own, Compiler.TS_TAG, exit(i, "100.64.0.9")); assertEquals(own, Compiler.TS_TAG, exit(i, "192.168.7.4")); assertEquals(own, "r-nl", exit(i, "1.1.1.1"))
        }
        assertEquals(NbNets(null, listOf("10.20.0.0/16")), Compiler.nbUsed(NbNets("10.20.0.0/16")))
    }

    /** The endpoint runs for a blocked exit route too, which is how its return is noticed. It carries nothing for it. */
    @Test fun aBlockedExitKeepsNetbirdListeningOnly() {
        val s = setup.copy(home = home.copy(netbird = false), routes = setup.routes + Route("nb", nbExit = "exit"), apps = mapOf("com.b" to "nb"))
        assertTrue("\"netbird\"" in Compiler.compile(input(s)))
        val blocked = Compiler.compile(input(s, blocked = setOf("nb")))
        assertTrue("\"netbird\"" in blocked)
        assertFalse("\"exit_node\"" in blocked)
        assertFalse(""""outbound":"${Compiler.NB_TAG}"""" in blocked.filterNot(Char::isWhitespace))
        // With no route for it, nothing runs.
        assertFalse("\"netbird\"" in Compiler.compile(input(s.copy(routes = setup.routes, apps = emptyMap()))))
        assertTrue("\"netbird\"" in Compiler.compile(input(s.copy(home = home), blocked = setOf("nb"))))
    }

    /** A blocked website stays blocked where NetBird has a record under it, unless a route that runs is set for that name. */
    @Test fun aRecordIsNoWayPastABlock() {
        val s = setup.copy(home = home.copy(nbDns = listOf(TsDnsRoute("nas.corp.example", emptyList()))), sites = mapOf("corp.example" to BLOCK, "nas.corp.example" to "nl"))
        assertEquals("dns-netbird", asked(input(s), "nas.corp.example"))
        val down = input(s.copy(routes = s.routes + Route("nb", nbExit = "exit"), sites = s.sites + ("nas.corp.example" to "nb")), blocked = setOf("nb"))
        assertEquals(RestoreTraffic.REJECT, asked(down, "nas.corp.example"))
        assertEquals(RestoreTraffic.REJECT, kept(down, "nas.corp.example"))
        assertEquals(RestoreTraffic.REJECT, asked(input(s.copy(sites = mapOf("corp.example" to BLOCK))), "nas.corp.example"))
        // Nor for a name under such a website, from a record or from a DNS server of NetBird's.
        for (to in listOf(emptyList(), listOf(TsDnsServer("100.101.0.53", true, false)))) for (names in listOf("x.nas.corp.example", "*.nas.corp.example")) {
            val under = down.setup.copy(home = home.copy(nbDns = listOf(TsDnsRoute(names, to))))
            assertEquals(names, RestoreTraffic.REJECT, asked(input(under, blocked = setOf("nb")), "x.nas.corp.example"))
            assertNotEquals(names, RestoreTraffic.REJECT, asked(input(under), "x.nas.corp.example"))
        }
    }

    /** The most specific rule answers: the longest ending whatever a wildcard's mark adds, and a record before a rule for its very name. */
    @Test fun theMostSpecificRuleAnswers() {
        fun srv(a: String) = listOf(TsDnsServer(a, true, false))
        val s = setup.copy(prefs = Prefs(lan = false, dnsRules = listOf(DnsRule("a.example", "192.168.1.1", "nb"))), home = home.copy(nbDns = listOf(
            TsDnsRoute("*.example", emptyList()), TsDnsRoute("b.example", emptyList()), TsDnsRoute("b.example", srv("100.101.0.53")), TsDnsRoute("*.c.example", emptyList()), TsDnsRoute("c.example", srv("100.101.0.54")))))
        for ((name, server) in mapOf("x.a.example" to "192.168.1.1", "b.example" to "", "x.b.example" to "100.101.0.53", "c.example" to "100.101.0.54", "x.c.example" to "", "z.example" to "")) {
            assertEquals(name, server, DnsRules.answer(name, s)!!.rule.server)
            val tag = asked(input(s), name)
            assertEquals(name, server.isEmpty(), tag == "dns-netbird")
            if (server.isNotEmpty()) assertTrue(name, Compiler.compile(input(s)).replace(" ", "").contains(""""tag":"$tag","server":"$server""""))
        }
    }

    /** A private server NetBird doesn't reach (any more) refuses its names: never the public one after it, nor for one it can't use. */
    @Test fun aServerOutOfReachIsNoLeak() {
        fun dns(vararg servers: Pair<String, Boolean>) = setup.copy(home = home.copy(nbDns = listOf(TsDnsRoute("corp.example", servers.map { (a, inside) -> TsDnsServer(a, inside, false) }))))
        for (first in listOf("192.168.1.1:53", "", "[fd00::53]:53", "192.168.1.1:5353"))
            assertEquals(first, RestoreTraffic.REJECT, asked(input(dns(first to false, "9.9.9.9:53" to false)), "db.corp.example"))
        assertEquals("192.168.1.1", DnsRules.answer("db.corp.example", dns("192.168.1.1:53" to true, "9.9.9.9:53" to false))!!.rule.server)
        assertEquals("exit", DnsRules.answer("db.corp.example", dns("9.9.9.9:53" to false))!!.rule.via)
    }

    /** After a failed change a NetBird record that no longer runs as saved is refused itself; the names under it keep their way. */
    @Test fun aRefusedRecordStaysOneName() {
        val saved = setup.copy(home = home.copy(nbDns = listOf(TsDnsRoute("app.example", emptyList()), TsDnsRoute("*.dev.example", emptyList()))))
        val i = FakePool.ruled(input(setup), saved)
        for (n in listOf("app.example", "x.dev.example")) { assertEquals(n, RestoreTraffic.REJECT, asked(i, n)); assertEquals(n, RestoreTraffic.REJECT, kept(i, n)) }
        for (n in listOf("x.app.example", "dev.example")) assertEquals(n, "dns-r-nl", asked(i, n))
        assertEquals("the same again", DnsRules.all(i.setup), DnsRules.all(FakePool.ruled(i, saved).setup))
        assertFalse(DnsRules.validStored(listOf(DnsRule("app.example", "", DnsRules.VIA_NB_OFF))))
    }

    /** A domain the user took back is not NetBird's any more after a failed change either; a move keeps what ran. */
    @Test fun aRestoreKeepsNoDomainTakenBack() {
        val ran = input(setup.copy(home = home.copy(nbSuffixAllowed = "mesh.example")))
        fun back(move: Boolean) = FakePool.restoreInput(ran, null, 0, 2 to "p", null, null, false, false, move, nbSuffixAllowed = null) { emptySet() }.setup.home
        assertEquals(listOf(null, "mesh.example"), listOf(back(false).nbSuffixAllowed, back(true).nbSuffixAllowed))
    }

    /** A website under NetBird's domain takes no route; blocked, it stays blocked. */
    @Test fun websitesUnderItsDomain() {
        val s = setup.copy(sites = mapOf("nas.netbird.cloud" to "nl", "ads.netbird.cloud" to BLOCK, "example.org" to DIRECT))
        assertEquals(Sites.Off.By.NETBIRD, Sites.off("nas.netbird.cloud", "nl", s)!!.by)
        assertEquals("dns-netbird", asked(input(s), "nas.netbird.cloud"))
        assertEquals(RestoreTraffic.REJECT, asked(input(s), "ads.netbird.cloud"))
        assertEquals("direct", kept(input(s), "example.org"))
    }

    /** A blocked app reaches nothing of NetBird either: not a name, a peer, a routed network, nor its server. */
    @Test fun aBlockedAppGetsNothingOfNetBird() {
        val i = input(setup.copy(apps = mapOf("com.b" to BLOCK)), NbNets("100.101.0.0/16", listOf("192.168.77.0/24")))
        val c = RestoreTraffic.Config(Compiler.compile(i), i.setup)
        val blocked = setOf("com.b")
        for ((name, ip) in listOf("nas.netbird.cloud" to "100.101.0.7", "nb.example.org" to "93.184.216.34", null to "100.101.0.7", null to "192.168.77.9"))
            assertEquals("$name $ip", RestoreTraffic.REJECT, RestoreTraffic.connect(c, blocked, name, ip)!!.exit)
        assertEquals(Compiler.NB_TAG, RestoreTraffic.connect(c, app, null, "100.101.0.7")!!.exit)
    }

    /** A DNS filter inside a network behind NetBird is asked through NetBird, not at the route's own resolver. */
    @Test fun aFilterBehindNetBirdIsAskedThroughIt() {
        val filter = Filter(Filters.OWN, "192.168.77.53", routes = true)
        val i = input(setup.copy(prefs = setup.prefs.copy(filter = filter)), NbNets("100.101.0.0/16", listOf("192.168.77.0/24")))
        val tag = asked(i, "www.example.com")
        val server = Json.parseToJsonElement(Compiler.compile(i)).jsonObject["dns"]!!.jsonObject["servers"].toString()
        assertTrue("$tag in $server", Json.parseToJsonElement(server).let { a -> (a as kotlinx.serialization.json.JsonArray).any { val o = it.jsonObject; o["tag"].toString() == "\"$tag\"" && o["detour"].toString() == "\"${Compiler.NB_TAG}\"" && "192.168.77.53" in o.toString() } })
    }

    /** A router that stops offering a subnet never hands the filter there to the phone's Wi-Fi. */
    @Test fun filterSelectionFollowsNetworkUpdates() {
        val filter = Filter(Filters.OWN, "192.168.77.53", routes = true, direct = true)
        val s = setup.copy(defaultRoute = DIRECT, apps = mapOf("com.vpn" to "nl"), prefs = Prefs(lan = true, filter = filter))
        val ran = input(s, NbNets("100.101.0.0/16", listOf("192.168.77.0/24")))
        val saved = s.copy(home = home.copy(nbFilter = Compiler.nbFilter(ran)))
        assertEquals(filter.value, saved.home.nbFilter)
        val back = FakePool.restoreInput(ran, null, 0, 2 to "p", null, null, false, false, false, nbNets = NbNets()) { emptySet() }
        for (i in listOf(ran, input(saved), input(saved, NbNets()), back)) {
            val servers = config(i).servers
            for (tag in listOf("dns-filter", "dns-r-nl")) assertEquals(tag, JsonPrimitive(Compiler.NB_TAG), servers.getValue(tag)["detour"])
        }
        // A filter that has only ever been on the LAN, another address, or Reach turned off.
        assertNull(Compiler.nbFilter(input(s)))
        assertNull(Compiler.nbFilter(input(s.copy(prefs = Prefs(filter = filter.copy(routes = false, direct = false))), ran.nbNets)))
        for (local in listOf(s, saved.copy(prefs = s.prefs.copy(filter = filter.copy(value = "192.168.77.1"))),
            saved.copy(home = saved.home.copy(netbird = false)))) assertNull(config(input(local)).servers.getValue("dns-filter")["detour"])
    }

    /** A home tunnel or tailnet subnet added later that holds the filter's address takes it over from NetBird. */
    @Test fun aHomeNetworkAddedLaterTakesTheRememberedFilter() {
        val s = setup.copy(home = home.copy(nbFilter = "192.168.77.53"), prefs = Prefs(lan = false, filter = Filter(Filters.OWN, "192.168.77.53", routes = true)))
        fun via(h: Home, nets: NbNets = NbNets()) = Compiler.homeVia(s.copy(home = h), s.prefs.filter.server()!!, nb = nets)
        assertEquals("home-wg", via(s.home.copy(wg = peer("192.168.77.0/24"))))
        assertEquals(Compiler.TS_TAG, via(s.home.copy(tailscale = true, subnets = listOf("192.168.77.0/24"))))
        // With neither it stays NetBird's, its network there or gone.
        for (h in listOf(s.home, s.home.copy(wg = peer("192.168.78.0/24")), s.home.copy(tailscale = true)))
            for (nets in listOf(NbNets(), NbNets(routed = listOf("192.168.77.0/24")))) assertEquals(Compiler.NB_TAG, via(h, nets))
    }

    private val m = Route("m", wg = peer("0.0.0.0/0"))
    private fun exits(ts: Boolean, two: String, default: String = "one", via: String? = null) = setup.copy(
        routes = listOf("two" to two, "one" to "node-1").map { (id, node) -> if (ts) Route(id, tsExit = node) else Route(id, nbExit = node) }
            .map { if (it.id == "one") it.copy(via = via) else it } + m,
        home = if (ts) Home() else home, defaultRoute = default, sites = mapOf("site.example.com" to "two"),
        apps = mapOf("com.one" to "one", "com.two" to "two", "com.m" to "m", "com.b" to BLOCK))
    private fun picked(s: Setup) = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
    private fun out(c: RestoreTraffic.Config, pkg: String, name: String = "www.example.com") = RestoreTraffic.connect(c, setOf(pkg), name)!!.exit
    private fun looked(c: RestoreTraffic.Config, pkg: String, name: String = "www.example.com") = RestoreTraffic.lookup(c, setOf(pkg), name, "TXT")!!.let { it.tag ?: it.out.exit }

    /** Two exit routes on different nodes: the default's node is used, and the other route is refused, never sent out there or Direct. */
    @Test fun aSecondExitNodeIsBlockedAndTheRestRuns() {
        for (ts in listOf(false, true)) {
            val tag = if (ts) Compiler.TS_TAG else Compiler.NB_TAG
            val s = exits(ts, "node-2")
            val p = picked(s)
            assertEquals(setOf("two"), p.blocked.keys)
            assertFalse(retryNeeded(s, p.blocked) { false }) // only an edit changes it
            // The compiler decides the same on its own.
            for (blocked in listOf(p.blocked.keys, emptySet())) {
                val i = Compiler.Input(s, p.links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blocked = blocked)
                val c = config(i)
                for (pkg in listOf("com.a", "com.one")) { assertEquals(tag, out(c, pkg)); assertEquals("dns-r-one", looked(c, pkg)) }
                assertEquals("r-m", out(c, "com.m")); assertEquals("dns-r-m", looked(c, "com.m"))
                assertEquals(RestoreTraffic.REJECT, out(c, "com.two")); assertEquals(RestoreTraffic.REJECT, looked(c, "com.two"))
                for (pkg in listOf("com.a", "com.m")) { assertEquals(RestoreTraffic.REJECT, out(c, pkg, "site.example.com")); assertEquals(RestoreTraffic.REJECT, looked(c, pkg, "site.example.com")) }
                assertEquals(RestoreTraffic.REJECT, out(c, "com.b"))
                assertEquals(setOf("one"), if (ts) Compiler.tailscaleRouting(i)!!.routes else Compiler.netbirdRoutes(i))
                assertFalse("node-2" in Compiler.compile(i))
            }
        }
    }

    /** Without an exit as the default the first route's node is used; a route its Via blocks never holds the node. */
    @Test fun theNodeUsedIsTheFirstRoutesThatCanRun() {
        for (ts in listOf(false, true)) {
            assertEquals(setOf("one"), picked(exits(ts, "node-2", default = "m")).blocked.keys)
            val s = exits(ts, "node-2", via = "m")
            val p = picked(s)
            assertEquals(setOf("one"), p.blocked.keys)
            val c = config(Compiler.Input(s, p.links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blocked = p.blocked.keys))
            assertEquals(if (ts) Compiler.TS_TAG else Compiler.NB_TAG, out(c, "com.two"))
            assertEquals(RestoreTraffic.REJECT, out(c, "com.a"))
        }
    }

    @Test fun twoRoutesOnOneExitNodeBothRun() {
        for (ts in listOf(false, true)) {
            val s = exits(ts, "node-1")
            val p = picked(s)
            assertTrue(p.blocked.isEmpty())
            val c = config(Compiler.Input(s, p.links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
            for (pkg in listOf("com.one", "com.two")) assertEquals(if (ts) Compiler.TS_TAG else Compiler.NB_TAG, out(c, pkg))
        }
    }

    /** A sign-in page saved as a website on the NetBird exit skips that exit while it is open, and only then. */
    @Test fun aSignInPageOnTheExitItselfIsReachedWhileOpen() {
        val exit = setup.copy(routes = listOf(nl, Route("nbx", nbExit = "exit-home")), sites = mapOf("sso.example.com" to "nbx"))
        fun out(s: Setup) = input(s).let { RestoreTraffic.connect(RestoreTraffic.Config(Compiler.compile(it), s), app, "sso.example.com", "93.184.216.34")!!.exit }
        assertNotEquals("direct", out(exit))
        assertEquals("direct", out(exit.copy(home = home.copy(nbSignInHost = "sso.example.com"))))
    }

    /** NetBird's sign-in lets its two hosts out of its exit, never another website of NetBird's on that exit. */
    @Test fun browserSignInUsesTheConfiguredHosts() {
        val s = setup.copy(routes = listOf(nl, Route("nbx", nbExit = "exit-home")), apps = mapOf("com.a" to "nbx", "com.browser" to "nbx"),
            home = home.copy(nbManagementUrl = "https://api.netbird.io", nbSignInHost = "login.netbird.io", nbSignInApp = "com.browser"),
            sites = mapOf("docs.netbird.io" to "nbx", "login.netbird.io" to "nbx", "api.netbird.io" to BLOCK))
        for (blocked in listOf(emptySet(), setOf("nbx"))) {
            val c = config(input(s, blocked = blocked))
            val to = if (blocked.isEmpty()) Compiler.NB_TAG else RestoreTraffic.REJECT
            assertEquals(to, RestoreTraffic.connect(c, app, "www.netbird.io")!!.exit)
            assertEquals(to, RestoreTraffic.connect(c, setOf("com.browser"), "docs.netbird.io")!!.exit)
            assertEquals(to, RestoreTraffic.connect(c, setOf("com.b"), "docs.netbird.io")!!.exit)
            assertEquals("direct", RestoreTraffic.connect(c, setOf("com.b"), "login.netbird.io")!!.exit)
            assertEquals(RestoreTraffic.REJECT, RestoreTraffic.connect(c, app, "api.netbird.io")!!.exit)
        }
    }

    /** No way past a block for a website on a route that can't run, also when NetBird's group is asked through the default route, or its domain holds the name. */
    @Test fun noNetBirdNameOpensABlock() {
        val group = home.copy(nbDns = listOf(TsDnsRoute("db.app.corp.example", listOf(TsDnsServer("9.9.9.9:53", false, false)))))
        for ((h, top) in listOf(group to "corp.example", home to "netbird.cloud")) {
            val i = input(setup.copy(home = h, routes = listOf(nl, Route("down", Location("nord", 9, "DE", "Germany"))), sites = mapOf(top to BLOCK, "app.$top" to "down")), blocked = setOf("down"))
            for (n in listOf("db.app.$top", "app.$top")) assertEquals(n, RestoreTraffic.REJECT, asked(i, n))
        }
    }

    /** Both networks have a group for one domain, and the tailnet may not answer its device names under it: NetBird's group does, never the route's resolver. */
    @Test fun whatTheTailnetLeavesOfADomainIsNetBirds() {
        val hs = "https://hs.example.org"
        fun srv(a: String) = TsDnsServer(a, true, true)
        val s = setup.copy(home = home.copy(tailscale = true, tsControlUrl = hs, nbDns = listOf(TsDnsRoute("corp.example", listOf(srv("100.101.0.53:53")))),
            tsDns = TailnetDns(hs, "", "", listOf(TsDnsRoute("corp.example", listOf(srv("100.64.0.53:53"))))).copy(confirmed = true)))
        for ((name, server) in mapOf("db.hs.corp.example" to "100.101.0.53", "db.corp.example" to "100.64.0.53"))
            assertEquals(name, server, DnsRules.answer(name, s, "hs.corp.example")!!.rule.server)
        assertTrue(asked(input(s, suffix = "hs.corp.example"), "db.hs.corp.example").startsWith("dns-rule-"))
        // A wildcard record NetBird answers itself can't be cut to it: refused, never asked elsewhere.
        val wild = s.copy(home = s.home.copy(nbDns = listOf(TsDnsRoute("*.corp.example", emptyList()))))
        assertEquals(RestoreTraffic.REJECT, asked(input(wild, suffix = "hs.corp.example"), "db.hs.corp.example"))
    }

    /** One domain allowed for both networks is the tailnet's, whichever was allowed first. */
    @Test fun aDomainBothMayAnswerIsTheTailnets() {
        val s = setup.copy(home = home.copy(nbSuffixAllowed = "mesh.example", tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "mesh.example"))
        assertEquals("dns-tailnet", asked(input(s, suffix = "mesh.example"), "nas.mesh.example"))
        // Tailscale off, or not reporting it now: NetBird answers, never the route's resolver.
        for (i in listOf(input(s.copy(home = s.home.copy(tailscale = false))), input(s))) assertEquals("dns-netbird", asked(i, "nas.mesh.example"))
        assertEquals(Compiler.TS_TAG, Compiler.homeVia(s, Filters.Dns(Filters.OWN, "Own", "", "dns.mesh.example", "dns.mesh.example"), tsDomains = listOf("mesh.example")))
    }
}
