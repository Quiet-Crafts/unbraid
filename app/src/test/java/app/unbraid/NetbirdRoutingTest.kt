package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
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
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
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

    /** A server of your own can name any domain: only the one the user said yes to is NetBird's, and never a shared or a Tailscale one. */
    @Test fun anotherDomainNeedsTheUsersYes() {
        val yes = setup.copy(home = home.copy(nbSuffixAllowed = "mesh.example"))
        assertEquals("dns-netbird", asked(input(yes), "nas.mesh.example"))
        for (d in listOf("ts.net", "tail1.ts.net", "com", "bank", "co.uk", "not a name")) assertEquals(d, 2, Compiler.nbDomains(home.copy(nbSuffixAllowed = d)).size)
        assertEquals("mesh.example", Compiler.nbSuffixAsk("Mesh.Example.", setup))
        assertNull(Compiler.nbSuffixAsk("mesh.example", yes))
        for (d in listOf(null, "", "netbird.cloud", "eu.netbird.cloud", "co.uk", "zip", "tail1.ts.net", "single")) assertNull(d, Compiler.nbSuffixAsk(d, setup))
        assertNull(Compiler.nbSuffixAsk("hs.example", setup, tsReported = "hs.example"))
        assertNull(Compiler.nbSuffixAsk("hs.example", setup.copy(home = home.copy(tsSuffixAllowed = "hs.example"))))
        // The yes is for that account: gone with it, and with a change of server.
        assertNull(yes.home.withoutNetbird().nbSuffixAllowed); assertNull(yes.home.nbServer("https://other.example").nbSuffixAllowed)
    }

    /** NetBird's own server and the sign-in page open now keep their way, also under the domain NetBird answers: its DNS doesn't know them. */
    @Test fun itsServerKeepsItsWayUnderItsDomain() {
        val h = home.copy(nbSuffixAllowed = "example.org", nbSignInHost = "login.example.org")
        val i = input(setup.copy(home = h, sites = mapOf("nb.example.org" to "nl")))
        for (n in listOf("nb.example.org", "login.example.org")) { assertEquals(n, "dns-r-nl", asked(i, n)); assertEquals(n, "r-nl", kept(i, n)) }
        assertNull(Sites.off("nb.example.org", "nl", i.setup))
        for (n in listOf("nas.example.org", "x.nb.example.org")) { assertEquals(n, "dns-netbird", asked(i, n)); assertEquals(n, RestoreTraffic.REJECT, kept(i, n)) }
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

    /** The endpoint runs for the home toggle or a running exit route, not for one that is blocked. */
    @Test fun aBlockedExitStartsNoNetbird() {
        val s = setup.copy(home = home.copy(netbird = false), routes = setup.routes + Route("nb", nbExit = "exit"), apps = mapOf("com.b" to "nb"))
        assertTrue("\"netbird\"" in Compiler.compile(input(s)))
        assertFalse("\"netbird\"" in Compiler.compile(input(s, blocked = setOf("nb"))))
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
}
