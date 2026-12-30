package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.Filter
import app.unbraid.data.Filters
import app.unbraid.data.Held
import app.unbraid.data.Home
import app.unbraid.data.Link
import app.unbraid.data.ListFiles
import app.unbraid.data.ListRule
import app.unbraid.data.ListTerms
import app.unbraid.data.ListText
import app.unbraid.data.Lists
import app.unbraid.data.Location
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.Route
import app.unbraid.data.RuleList
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.ShadowTls
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsLink
import app.unbraid.data.SsProfile
import app.unbraid.data.Store
import app.unbraid.data.UDP443
import app.unbraid.data.VERSION
import app.unbraid.data.WgConf
import app.unbraid.data.listRoutes
import app.unbraid.data.newSetup
import app.unbraid.data.restoredFrom
import app.unbraid.data.withoutSecrets
import app.unbraid.stats.Collector
import app.unbraid.stats.Stats
import app.unbraid.support.Report
import app.unbraid.ui.backupListNote
import app.unbraid.ui.copyRoute
import app.unbraid.ui.websitesAndLists
import app.unbraid.ui.withoutTailscale
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.ListUpdate
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.glance
import app.unbraid.vpn.usesLabel
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Lists of names and addresses as ordered rules: what is saved, what is on the phone, and where the engine sends what they hold. */
class RulesTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val files by lazy { ListFiles(File(tmp.root, "lists")) }

    /** NL default, A on US, B blocked. */
    private val base = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States")), Route("it", Location("nord", 106, "IT", "Italy"))),
        defaultRoute = "nl", apps = mapOf("com.a" to "us", "com.b" to BLOCK), version = VERSION,
    )
    private val types = listOf("A", "AAAA", "TXT", "HTTPS", "SVCB")
    /** Its plugin carries TCP only. */
    private val ss = SsProfile("s", "198.51.100.4", 8388, "aes-256-gcm", "p", plugin = "obfs-local", pluginOpts = "obfs=http;obfs-host=a.example")
    private val ssLink = mapOf("ss" to SsLink(Server("s", "198.51.100.4", "198.51.100.4", "", 0), ss))

    /** As a list's files say it. A name with a leading dot: only those under it. */
    private fun text(names: List<String> = emptyList(), ips: List<String> = emptyList()): ListText {
        fun file(key: String, l: List<String>) = l.takeIf { it.isNotEmpty() }?.let { """{"version":2,"rules":[{"$key":[${it.joinToString(",") { v -> "\"$v\"" }}]}]}""" }
        return ListText(file("domain_suffix", names), file("ip_cidr", ips))
    }

    private fun described(id: String, text: ListText) = ListTerms.of(text)!!.let { RuleList(id, "List $id", text.digest, it.names, it.ranges.size, it.wide) }

    /** A list that is on this phone. */
    private fun list(id: String, names: List<String> = emptyList(), ips: List<String> = emptyList()): RuleList {
        assertTrue(files.save(text(names, ips)))
        return described(id, text(names, ips))
    }

    /** One on this phone that goes by more than endings: [rule] as it stands in its file. */
    private fun worded(id: String, rule: String) = ListText("""{"version":2,"rules":[$rule]}""").let { assertTrue(files.save(it)); described(id, it) }

    /** Rules in this order, all on; no list means UDP to port 443. */
    private fun Setup.with(vararg rules: Pair<RuleList?, String>) = copy(lists = rules.mapNotNull { it.first }.distinctBy { it.id }, rules = rules.map { (l, to) -> ListRule(l?.id ?: UDP443, to) })
    private fun RuleList.noResolve() = copy(digest = files.read(this)!!.copy(noResolve = true).also { assertTrue(files.save(it)) }.digest, noResolve = true)
    private fun Setup.off() = copy(rules = rules.map { it.copy(on = false) })

    /** [s] compiled, asked where things go. C is an app without a route of its own. */
    private inner class Engine(s: Setup, blocked: Set<String> = emptySet(), links: Map<String, Link>? = null) {
        private val config = RoutingProbe.compiled(s, null, blocked, links, files)
        val dns get() = config.first
        val route get() = config.second
        fun ask(name: String, type: String = "A", app: String = "com.c", wifi: Boolean = false) = RoutingProbe.lookup(dns, app, name, type, trustedWifi = wifi)
        /** Where a connection to [dest], a name or an address the app dials itself, goes; "reject" also when its lookup was refused. [kept]: by a stand-in address from before. [at]: the addresses its name turns out to have. */
        fun go(dest: String, app: String = "com.c", kept: Boolean = false, network: String = "tcp", port: Int = 443, uid: Int? = null, at: List<String>? = null) =
            RoutingProbe.dial(route, dns, app, dest, if (kept) "fake" else null, answer = at, network = network, port = port, uid = uid).first.replace("none", "reject")
    }

    private fun raw(s: Setup) = RoutingProbe.compiled(s, null, lists = files).let { (dns, route) -> "$dns$route" }

    // ---- what the engine does with them ----

    @Test fun aListsNamesGoToItsRoute() = Engine(base.with(list("l", listOf("example.org", ".kids.example")) to "us")).run {
        assertEquals(listOf("fake", "fake", "dns-r-us", "empty", "empty"), types.map { ask("www.example.org", it) })
        for (name in listOf("example.org", "www.example.org", "a.kids.example")) assertEquals(name, "r-us", go(name))
        // Neither a name that only ends alike nor, for a list of what is under a name, the name itself.
        for (name in listOf("notexample.org", "kids.example")) { assertEquals(name, "r-nl", go(name)); assertEquals(name, "dns-r-nl", ask(name, "TXT")) }
    }

    /** For every app, kind of lookup and state of the route: a list on a route does what a website on it does. */
    @Test fun aListOnARouteIsAWebsiteOnIt() {
        val l = list("l", listOf("example.org"))
        val filter = Filter("quad9", routes = true, direct = true)
        for (s in listOf(base, base.copy(defaultRoute = DIRECT), base.copy(defaultRoute = DIRECT, prefs = Prefs(filter = filter)), base.copy(apps = emptyMap(), prefs = Prefs(filter = filter)), base.copy(home = Home(tailscale = true))))
            for (exit in listOf("us", "nl", DIRECT, BLOCK, "gone")) for (blocked in listOf(emptySet(), setOf("us"))) {
                val site = Engine(s.copy(sites = mapOf("example.org" to exit)), blocked)
                val rule = Engine(s.with(l to exit), blocked)
                // While the route can't run, a website's address lookup still gets a stand-in that leads nowhere; a list's is refused at once.
                val alike = if (exit == "gone" || exit in blocked) types - "A" - "AAAA" else types
                for (name in listOf("example.org", "www.example.org", "other.example")) for (app in listOf("com.a", "com.b", "com.c", "")) {
                    val why = "$exit $blocked $app $name ${s.defaultRoute} ${s.prefs.filter}"
                    for (type in if (app.isEmpty()) alike - "AAAA" - "HTTPS" - "SVCB" else alike) assertEquals("$why $type", site.ask(name, type, app), rule.ask(name, type, app))
                    for (kept in listOf(true, false)) assertEquals("$why $kept", site.go(name, app, kept), rule.go(name, app, kept))
                }
            }
    }

    /** Nothing of a blocked app gets out by a list: no lookup, no connection by name or address. */
    @Test fun aBlockedAppGetsNothingFromAList() {
        val l = list("l", listOf("example.org"), listOf("203.0.113.0/24"))
        for (exit in listOf("us", DIRECT, BLOCK)) Engine(base.with(null to BLOCK, l to exit)).run {
            for (type in types) assertEquals("reject", ask("example.org", type, "com.b"))
            for (network in listOf("tcp", "udp")) {
                assertEquals("reject", go("example.org", "com.b", kept = true, network = network))
                assertEquals("reject", go("203.0.113.5", "com.b", network = network))
            }
        }
    }

    @Test fun theFirstRuleThatMatchesDecides() {
        val all = list("all", listOf("example.org"), listOf("203.0.113.0/24"))
        val one = list("one", listOf("www.example.org"), listOf("203.0.113.7/32"))
        Engine(base.with(all to "us", one to BLOCK)).run {
            for (dest in listOf("www.example.org", "203.0.113.7")) assertEquals("r-us", go(dest))
            assertEquals("dns-r-us", ask("www.example.org", "TXT"))
        }
        Engine(base.with(one to BLOCK, all to "us")).run {
            for (type in types) assertEquals("reject", ask("www.example.org", type))
            assertEquals("reject", go("www.example.org", kept = true)); assertEquals("reject", go("203.0.113.7"))
            for (dest in listOf("example.org", "203.0.113.8")) assertEquals("r-us", go(dest))
        }
        // Also where the first one's route can't run: its traffic never falls to the next one.
        for (exit in listOf("it", "gone")) Engine(base.with(one to exit, all to DIRECT), blocked = setOf("it")).run {
            assertEquals("reject", ask("www.example.org")); assertEquals("reject", go("www.example.org", kept = true)); assertEquals("reject", go("203.0.113.7"))
            assertEquals("direct", go("example.org"))
        }
    }

    @Test fun aWebsiteTypedByHandComesBeforeEveryList() {
        val l = list("l", listOf("example.org"))
        Engine(base.with(l to BLOCK).copy(sites = mapOf("ok.example.org" to "it"))).run {
            assertEquals(listOf("fake", "fake", "dns-r-it", "empty", "empty"), types.map { ask("ok.example.org", it) })
            for (name in listOf("ok.example.org", "a.ok.example.org")) assertEquals("r-it", go(name))
            assertEquals("reject", ask("example.org"))
        }
        // A blocked one too, except for a name under it with a route of its own.
        Engine(base.with(l to "it").copy(sites = mapOf("ads.example.org" to BLOCK, "ok.ads.example.org" to "us"))).run {
            assertEquals("reject", ask("ads.example.org")); assertEquals("reject", go("ads.example.org", kept = true))
            assertEquals("r-us", go("ok.ads.example.org")); assertEquals("r-it", go("example.org"))
        }
        // One whose route is down is refused, not left to the list.
        Engine(base.with(l to DIRECT).copy(sites = mapOf("ok.example.org" to "it")), blocked = setOf("it")).run {
            assertEquals("reject", ask("ok.example.org", "TXT")); assertEquals("reject", go("ok.example.org")); assertEquals("direct", go("example.org"))
        }
    }

    /** The local network, the tailnet and the home network keep their names and addresses, whatever a list says about them. */
    @Test fun yourOwnNetworksComeBeforeEveryList() {
        val l = list("l", listOf("lan", "ts.net", "example.org"), listOf("0.0.0.0/0"))
        Engine(base.copy(home = Home(tailscale = true)).with(l to "it")).run {
            assertEquals("local", ask("printer.lan")); assertEquals("dns-tailnet", ask("nas.ts.net"))
            assertEquals("direct", go("192.168.1.20")); assertEquals("home-ts", go("100.100.1.1"))
            // By a stand-in given out while the list still had the name: refused, so the app looks it up again.
            assertEquals("reject", go("printer.lan", kept = true)); assertEquals("reject", go("nas.ts.net", kept = true))
            assertEquals("r-it", go("203.0.113.5"))
        }
    }

    /** Android's own resolver asks for every app: no list takes it, by its server's name or address, and none lets it out while its route is down. */
    @Test fun noListTakesAndroidsOwnResolver() {
        val l = list("l", listOf("dns.example"), listOf("203.0.113.0/24"))
        fun resolver(s: Setup, blocked: Set<String> = emptySet()) = Engine(s, blocked).let { e -> setOf(e.go("dns.example", "", kept = true, port = 853, uid = 1051), e.go("203.0.113.5", "", port = 853, uid = 1051), e.go("dns.example", "", kept = true, network = "udp", uid = 1051)) }
        for (exit in listOf("it", DIRECT, BLOCK)) for (apps in listOf(base.apps, emptyMap())) {
            val s = base.copy(apps = apps).with(null to BLOCK, l to exit)
            assertEquals(exit, setOf("r-nl"), resolver(s))
            assertEquals(exit, setOf("reject"), resolver(s, blocked = setOf("nl")))
            assertEquals(exit, setOf(if (apps.isEmpty()) "direct" else "r-us"), resolver(s.copy(defaultRoute = DIRECT)))
        }
        // A website typed by hand takes it where it did without the list.
        val site = base.copy(apps = emptyMap(), sites = mapOf("dns.example" to "us"))
        for (s in listOf(site, site.with(l to "it"))) assertEquals("r-us", Engine(s).go("dns.example", "", kept = true, port = 853, uid = 1051))
    }

    /** A filter in the home network is asked straight on a trusted Wi-Fi, for a list's names as for any other. */
    @Test fun aListsLookupsFollowTheTrustedWifi() {
        val home = Home(wg = WgConf.parse(CompilerTest.FRITZ, "Home"), pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))
        val s = base.copy(home = home, prefs = Prefs(filter = Filter(Filters.OWN, "192.168.178.53", routes = true)), sites = mapOf("ok.example.org" to "it"))
        Engine(s.with(list("l", listOf("example.org")) to "us")).run {
            assertEquals("dns-r-us-lan", ask("example.org", "TXT", wifi = true)); assertEquals("dns-r-us", ask("example.org", "TXT"))
            assertEquals("dns-r-it-lan", ask("ok.example.org", "TXT", wifi = true)); assertEquals("r-us", go("example.org"))
        }
    }

    @Test fun anAddressListTakesWhatAnAppDials() = Engine(base.with(list("l", ips = listOf("203.0.113.0/24")) to "it")).run {
        for (app in listOf("com.a", "com.c")) for (network in listOf("tcp", "udp")) assertEquals("r-it", go("203.0.113.5", app, network = network))
        assertEquals("r-nl", go("198.51.100.7")); assertEquals("r-us", go("198.51.100.7", "com.a"))
        // The tunnel's own addresses are no destination of an app.
        assertEquals("r-nl", Engine(base.copy(prefs = Prefs(lan = false)).with(list("any", ips = listOf("0.0.0.0/0")) to "it")).go("172.19.0.2"))
    }

    /** A website no rule has by name goes by its addresses, as its app's route finds them: nobody else is asked, and only what is on the list is dialled. */
    @Test fun anAddressListTakesWebsitesByTheirAddresses() {
        val ips = list("ips", ips = listOf("203.0.113.0/24")); val mixed = listOf("203.0.113.5", "198.51.100.7")
        val s = base.with(ips to "it", list("names", listOf("example.org")) to BLOCK).copy(sites = mapOf("example.net" to "nl"))
        for ((setup, asks) in listOf(s to mapOf("com.a" to "dns-r-us", "com.c" to "dns-r-nl"), s.copy(defaultRoute = DIRECT) to mapOf("com.a" to "dns-r-us", "com.c" to "local"))) Engine(setup).run {
            for ((app, server) in asks) for (network in listOf("tcp", "udp")) {
                val asked = mutableListOf<String>()
                assertEquals("r-it" to listOf("203.0.113.5"), RoutingProbe.dial(route, dns, app, "other.example", answer = mixed, resolved = asked, network = network, port = 444))
                assertEquals(listOf(server), asked)
                // A website typed by hand and every list with the name come first, whatever the order.
                assertEquals("r-nl", go("example.net", app, at = mixed)); assertEquals("reject", go("example.org", app, kept = true, at = mixed))
            }
            assertEquals("reject", go("other.example", "com.b", kept = true, at = mixed))
            assertEquals(if (setup.defaultRoute == DIRECT) "direct" else "r-nl", go("other.example", at = listOf("198.51.100.7")))
        }
        // Refused where the list is blocked or its route is down, and the upper list of two decides.
        for (exit in listOf(BLOCK, "it")) assertEquals("reject", Engine(base.with(ips to exit, ips.copy(id = "again") to "us"), blocked = setOf("it")).go("other.example", at = mixed))
        assertEquals("r-us", Engine(base.with(ips.copy(id = "again") to "us", ips to BLOCK)).go("other.example", at = mixed))
        // Your own networks come before it.
        assertEquals("direct", Engine(base.with(list("any", ips = listOf("0.0.0.0/0")) to "it")).go("nas.example", at = listOf("192.168.1.20")))
    }

    /** Android can't always name the app of a connection: an address list decides about it all the same. */
    @Test fun anAddressListTakesAConnectionOfNoNamedApp() {
        val any = list("any", ips = listOf("0.0.0.0/0")); val direct = base.copy(defaultRoute = DIRECT, apps = emptyMap())
        for ((exit, out) in listOf("it" to "r-it", BLOCK to "reject")) for (network in listOf("tcp", "udp"))
            assertEquals(out, Engine(direct.with(any to exit)).go("203.0.113.5", "", network = network))
        assertEquals("reject", Engine(direct.with(null to BLOCK)).go("203.0.113.5", "", network = "udp"))
        // It may be a blocked app's: with one, it goes nowhere.
        assertEquals("reject", Engine(base.with(any to "it")).go("203.0.113.5", ""))
    }

    /** Clash's no-resolve: the addresses are for connections to them, and a website that is at one keeps its app's route. */
    @Test fun aListWithNoResolveLeavesWebsitesAlone() {
        val l = list("l", listOf("example.org"), listOf("203.0.113.0/24"))
        val s = base.with(l.noResolve() to "it")
        Engine(s).run {
            assertEquals("r-it", go("203.0.113.5")); assertEquals("r-it", go("example.org"))
            assertEquals("r-nl", go("other.example", at = listOf("203.0.113.5"))); assertEquals("r-us", go("other.example", "com.a", at = listOf("203.0.113.5")))
        }
        // Another list for the engine, the phone's files and what is counted.
        assertNotEquals(l.digest, s.lists.single().digest); assertEquals(s.lists.single().digest, files.read(s.lists.single())!!.digest)
        assertTrue(LinkPicker.leavesDirect(s, base.with(l to "it"), emptySet()))
        Engine(base.with(l.noResolve() to "it", l.copy(id = "all") to BLOCK)).run { assertEquals("r-it", go("203.0.113.5")); assertEquals("reject", go("other.example", at = listOf("203.0.113.5"))) }
        // A backup brings it back as it is.
        val here = phone(base.with(l.noResolve() to "it"), files.read(s.lists.single())!!)
        assertEquals(s.lists, Store(tmp.newFolder()) { key }.restored(here.saved()).lists)
    }

    /** An app on a server that carries no UDP: a website's address on a list of another route still goes there. */
    @Test fun anAppWithoutUdpStillGoesByAnAddressList() {
        val tls = SsProfile("s", "198.51.100.4", 8388, "aes-256-gcm", "p", plugin = "shadow-tls", shadow = ShadowTls("a.example", "q"))
        val s = base.copy(routes = base.routes + Route("ss", ss = tls), apps = mapOf("com.a" to "ss")).with(list("l", ips = listOf("203.0.113.0/24")) to "it")
        // A server for each: routes to the same one share its tunnel.
        val links = base.routes.withIndex().associate { (n, r) -> r.id to wg(r.id).let { it.copy(peer = it.peer.copy(endpoint = "192.0.2.${n + 1}:51820")) } } + ("ss" to SsLink(Server("s", "198.51.100.4", "198.51.100.4", "", 0), tls))
        Engine(s, links = links).run {
            assertEquals("r-it", go("other.example", "com.a", network = "udp", port = 444, at = listOf("203.0.113.5")))
            assertEquals("reject", go("other.example", "com.a", network = "udp", port = 444, at = listOf("198.51.100.7")))
            assertEquals("r-ss", go("other.example", "com.a", at = listOf("198.51.100.7")))
        }
    }

    /** The phone's calling service connects outside the VPN: a list that has its gateway's name leaves its lookup alone, a website typed by hand doesn't. */
    @Test fun aListLeavesWifiCallingItsAddress() {
        val gateway = "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org"
        for (exit in listOf("us", BLOCK)) Engine(base.with(list("l", listOf("org")) to exit)).run {
            assertEquals("dns-r-nl", ask(gateway)); assertEquals(if (exit == BLOCK) "reject" else "fake", ask("example.org"))
        }
        assertEquals("fake", Engine(base.with(list("l", listOf("org")) to BLOCK).copy(sites = mapOf("3gppnetwork.org" to "us"))).ask(gateway))
    }

    /** An app keeps the stand-in address it got: the name it carries goes by the list as it is now. */
    @Test fun aKeptStandInFollowsTheListAsItIsNow() {
        val before = base.with(list("l", listOf("example.org")) to "it")
        val after = base.with(list("l", listOf("example.net")) to "it")
        assertEquals("r-it", Engine(before).go("example.org", kept = true)); assertEquals("r-nl", Engine(before).go("example.net", kept = true))
        assertEquals("r-nl", Engine(after).go("example.org", kept = true)); assertEquals("r-it", Engine(after).go("example.net", kept = true))
        assertNotEquals(raw(before), raw(after))
    }

    @Test fun udpToPort443IsRefusedInItsPlace() {
        val l = list("l", listOf("example.org"), listOf("203.0.113.0/24"))
        for (dest in listOf("example.org", "203.0.113.5", "other.example")) {
            val listed = dest != "other.example"
            Engine(base.with(null to BLOCK, l to "it")).run {
                assertEquals("reject", go(dest, network = "udp"))
                assertEquals(if (listed) "r-it" else "r-nl", go(dest)); assertEquals(if (listed) "r-it" else "r-nl", go(dest, network = "udp", port = 444))
            }
            Engine(base.with(l to "it", null to BLOCK)).run { assertEquals(if (listed) "r-it" else "reject", go(dest, network = "udp")) }
        }
    }

    /** A route that carries TCP only refuses UDP at once, for a list's names and addresses too. */
    @Test fun aTcpOnlyRouteRefusesAListsUdp() {
        val s = base.copy(routes = listOf(Route("ss", ss = ss)), defaultRoute = DIRECT, apps = emptyMap()).with(list("l", listOf("example.org"), listOf("203.0.113.0/24")) to "ss")
        Engine(s, links = ssLink).run {
            for (dest in listOf("example.org", "203.0.113.5")) { assertEquals("r-ss", go(dest)); assertEquals("reject", go(dest, network = "udp", port = 444)) }
        }
    }

    /** A rule that is off isn't there, and neither is a list without a rule. */
    @Test fun aRuleThatIsOffChangesNothing() {
        val on = base.with(null to BLOCK, list("l", listOf("example.org")) to "it")
        assertNotEquals(raw(base), raw(on)); assertEquals(raw(base), raw(on.off())); assertEquals(raw(base), raw(on.copy(rules = emptyList())))
        assertEquals(listOf("nl", "us", "it"), on.activeRoutes.map { it.id }); assertEquals(listOf("nl", "us"), on.off().activeRoutes.map { it.id })
    }

    /** The engine gets files named by what they hold, each once, and the websites typed by hand once for all lists. */
    @Test fun theEngineReadsTheListsFilesItself() {
        val both = list("both", listOf("example.org"), listOf("203.0.113.0/24"))
        val s = base.with(both to "us", both.copy(id = "again") to "it", list("ip", ips = listOf("198.51.100.0/24")) to DIRECT).copy(sites = mapOf("a.example" to "it", "b.example" to BLOCK))
        val route = Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, s.routes.associate { it.id to wg(it.id) }, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", listDir = files.path))).jsonObject["route"]!!.jsonObject
        val sets = route["rule_set"]!!.jsonArray.map { it.jsonObject }
        val (one, other) = listOf(both.digest, s.lists.last().digest)
        assertEquals(listOf(Lists.tag(one, true), Lists.tag(one, false), Lists.tag(other, false), "websites"), sets.map { it["tag"]!!.jsonPrimitive.content })
        assertEquals(listOf("$one.names.json", "$one.ips.json", "$other.ips.json").map { "${files.path}/$it" }, sets.dropLast(1).map { it["path"]!!.jsonPrimitive.content })
        assertEquals("""{"type":"inline","tag":"websites","rules":[{"domain":["a.example"],"domain_suffix":[".a.example"]}]}""", sets.last().toString())
        assertFalse("example.org" in route.toString())
    }

    private fun wg(id: String) = Server("$id #1", "$id.example", "192.0.2.1", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10).let { app.unbraid.data.WgLink(it, app.unbraid.data.Nord.peer(it, "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=")) }

    /** A rule whose list is gone, or never got its contents, stops the start: its traffic would go where the rule doesn't let it. */
    @Test fun nothingStartsWithoutAListARuleGoesBy() {
        val empty = RuleList("l", "My list", ListText().digest)
        for (s in listOf(base.copy(rules = listOf(ListRule("gone", "us"))), base.with(empty to "us"))) {
            val e = assertThrows(Compiler.MissingList::class.java) { raw(s) }
            assertTrue(e.message!!, e.message!!.endsWith("isn't on this phone. To connect without it, turn its rule off."))
            raw(s.off())
        }
        val here = list("here", listOf("example.org"))
        val s = base.with(here to "us", empty.copy(id = "it", digest = "0".repeat(64), names = 1) to "it")
        assertEquals("it", files.missing(s)?.id); assertNull(files.missing(s.off())); assertNull(files.missing(base.with(here to "us")))
    }

    // ---- what a list may hold ----

    @Test fun aListIsMatchedAsTheEngineMatchesIt() {
        val t = ListTerms.of(ListText("""{"version":2,"rules":[{"domain":["one.example"],"domain_suffix":["example.org",".kids.example","com"],"domain_keyword":["tracker"]}]}""", """{"version":2,"rules":[{"ip_cidr":["203.0.113.0/24","198.51.100.7/32"]}]}"""))!!
        assertEquals(5, t.names); assertEquals(1, t.wide); assertEquals(2, t.ranges.size)
        for (name in listOf("one.example", "example.org", "a.b.example.org", "x.kids.example", "shop.com", "my-tracker.example")) assertEquals(name, true, t.covers(name))
        for (name in listOf("www.one.example", "notexample.org", "kids.example", "example")) assertEquals(name, false, t.covers(name))
        assertTrue(t.holds("203.0.113.9")); assertTrue(t.holds("198.51.100.7")); assertFalse(t.holds("198.51.100.8"))
        // A pattern is the engine's to run: here it only means nobody can say.
        val pattern = ListTerms.of(ListText("""{"version":2,"rules":[{"domain":["one.example"],"domain_regex":["(a+)+$"]}]}"""))!!
        assertEquals(true, pattern.covers("one.example")); assertNull(pattern.covers("two.example"))
    }

    /** The engine would take more in such a file than names or addresses: an app, a port, a rule turned round. */
    @Test fun aListHoldsNothingButNamesOrAddresses() {
        fun names(rule: String) = ListTerms.of(ListText(names = """{"version":2,"rules":[$rule]}"""))
        assertNotNull(names("""{"domain":["example.org"]}"""))
        for (rule in listOf("""{"domain":["example.org"],"package_name":["com.a"]}""", """{"domain":["example.org"],"port":[443]}""", """{"domain":["example.org"],"invert":true}""",
            """{"type":"logical","mode":"and","rules":[{"domain":["example.org"]}]}""", """{"ip_cidr":["203.0.113.0/24"]}""", """{"domain":[]}""", """{"domain":[""]}""", """{"domain":[1]}""", """{"domain":"example.org"}""", "{}", ""))
            assertNull(rule, names(rule))
        for (range in listOf("2001:db8::/32", "203.0.113.5/24", "203.0.113.5", "example.org")) assertNull(range, ListTerms.of(text(ips = listOf(range))))
        for (file in listOf("""{"version":1,"rules":[{"domain":["example.org"]}]}""", """{"rules":[{"domain":["example.org"]}]}""", "<html>", "")) assertNull(file, ListTerms.of(ListText(names = file)))
        assertNull(ListTerms.of(ListText()))
    }

    // ---- what is saved ----

    /** Older versions would drop the rules without a word, so they must not open such settings; all others stay as they were. */
    @Test fun settingsWithListsAreFormat19() {
        val l = list("l", listOf("example.org"))
        val explicit = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        assertTrue(base.stamped.version < 19)
        explicit.encodeToString(Setup.serializer(), base.copy(profiles = listOf(Profile("Trip", "nl")))).let { assertFalse(it, "\"rules\"" in it || "\"lists\"" in it) }
        for (s in listOf(base.with(l to "us"), base.copy(lists = listOf(l)), base.copy(profiles = listOf(Profile("Trip", "nl", rules = listOf(ListRule(UDP443, BLOCK, on = false)))))).map { it.stamped }) {
            assertEquals(19, s.version)
            assertEquals(s, explicit.decodeFromString(Setup.serializer(), explicit.encodeToString(Setup.serializer(), s)))
        }
    }

    @Test fun rulesFollowTheirProfileTheirRouteAndTheirList() {
        val l = list("l", listOf("example.org")).copy(via = "us"); val m = list("m", listOf("example.net"))
        val s = base.with(l.copy(url = "https://lists.example/l", auto = true) to "us", m to "it", null to BLOCK).saveAs("Work").add("Trip", empty = false)
        assertEquals("us", ListUpdate.via(s, s.lists.first()))
        assertEquals(s.rules, s.profiles[1].rules)
        assertEquals(s.rules, s.editing("Trip") { it.copy(rules = emptyList()) }.use("Trip").use("Work").rules)
        assertEquals(emptyList<ListRule>(), s.editing("Trip") { it.copy(rules = emptyList()) }.use("Trip").rules)
        // A route removed takes its rules with it, and the updates that went through it wait for another.
        val without = s.copy(routes = s.routes.filter { it.id != "us" }).tidy(setOf("us"))
        for (p in without.profiles + without.live) assertEquals(listOf("m", UDP443), p.rules.map { it.list })
        assertEquals(listOf(null, null), without.lists.map { it.via })
        assertNull("never through another route by itself", ListUpdate.via(without, without.lists.first()))
        // One copied for a profile keeps that profile's rules.
        assertEquals(listOf("copy", "it", BLOCK), s.copyRoute("Trip", "us", "copy").profiles.single { it.name == "Trip" }.rules.map { it.to })
        assertEquals(listOf("us", "it", BLOCK), s.copyRoute("Trip", "us", "copy").rules.map { it.to })
        val ts = base.copy(routes = base.routes + Route("ts", tsExit = "100.64.0.9"), defaultRoute = DIRECT, apps = emptyMap(), home = Home(tailscale = true)).with(l to "ts")
        assertTrue(withoutTailscale(ts).directOnly)
    }

    /** With a list on a VPN or on Block not everything is on the normal connection, so the screens don't say it is. */
    @Test fun aRuleThatIsOnCountsAsProtection() {
        val s = base.copy(defaultRoute = DIRECT, apps = emptyMap())
        assertTrue(s.directOnly); assertTrue(s.with(list("l", listOf("example.org")) to DIRECT).directOnly)
        assertFalse(s.with(null to BLOCK).directOnly); assertTrue(s.with(null to BLOCK).off().directOnly)
        val proxy = Route("p", socks5 = Socks5Profile("Proxy", "127.0.0.1", 1080, "com.proxy", "a".repeat(64)))
        assertFalse(s.copy(routes = s.routes + proxy).with(list("l", listOf("example.org")) to "p").off().supportsSocks5Assignments())
    }

    @Test fun aChangeToTheRulesIsInstalledAtOnce() {
        val a = list("a", listOf("example.org")); val b = list("b", listOf("www.example.org"))
        val s = base.with(a to DIRECT, b to BLOCK)
        fun changed(new: Setup) = LinkPicker.leavesDirect(s, new, emptySet())
        assertTrue(changed(s.copy(rules = s.rules.reversed()))); assertTrue(changed(s.off())); assertTrue(changed(s.copy(rules = s.rules.map { it.copy(to = "us") })))
        assertTrue("an update of what it holds", changed(s.copy(lists = listOf(a, b.copy(digest = "0".repeat(64))))))
        assertFalse(changed(s)); assertFalse(changed(s.copy(lists = s.lists.map { it.copy(name = "Renamed", auto = true) }, rules = s.rules + ListRule(UDP443, BLOCK, on = false))))
        assertEquals(listOf(a.digest to DIRECT, b.digest to BLOCK), s.listRoutes)
    }

    @Test fun thereIsALimitToWhatTheEngineLoads() {
        fun s(lists: Int, on: Int, each: Int) = base.copy(lists = List(lists) { RuleList("l$it", "L", "", names = each) }, rules = List(lists) { ListRule("l$it", "us", on = it < on) })
        assertNull(Lists.tooMany(s(Lists.MAX, Lists.MAX, 1))); assertNull(Lists.tooMany(s(3, 2, Lists.MAX_TERMS / 2)))
        assertNotNull(Lists.tooMany(s(Lists.MAX + 1, 0, 1))); assertNotNull(Lists.tooMany(s(3, 3, Lists.MAX_TERMS / 2)))
        val saved = s(3, 3, Lists.MAX_TERMS / 2).let { it.copy(rules = emptyList(), profiles = listOf(Profile("Trip", "nl", rules = it.rules))) }
        assertNotNull("a saved profile's too", Lists.tooMany(saved))
        // The profile in use counts as it is now, not as it was last saved.
        assertNull(Lists.tooMany(saved.copy(profile = "Trip")))
    }

    // ---- what is on the phone ----

    private fun store(dir: File) = Store(dir) { key }.apply { assertTrue(update { base }) }

    @Test fun aListIsOnThePhoneBeforeItsRule() {
        val dir = tmp.newFolder(); val store = store(dir)
        val t = text(listOf("example.org"), listOf("203.0.113.0/24")); val l = described("l", t)
        // Without its files the rule can't be turned on, in the setup in use or a saved profile. The list itself can be kept.
        assertTrue(store.update { it.copy(lists = listOf(l), rules = listOf(ListRule("l", "us", on = false))) })
        for (f in listOf<(Setup) -> Setup>({ it.copy(rules = listOf(ListRule("l", "us"))) }, { it.copy(profiles = listOf(Profile("Trip", "nl", rules = listOf(ListRule("l", "us"))))) })) {
            val before = store.setup.value
            store.refusal.value = null; store.update(f)
            assertEquals(before, store.setup.value)
            assertEquals("The list List l isn't on this phone yet. Add what it holds again, then turn its rule on.", store.refusal.value)
        }
        assertTrue(store.update(listOf(t)) { it.copy(rules = listOf(ListRule("l", "us"))) })
        assertTrue(store.setup.value.rules.single().on); assertEquals(t, store.lists.read(l))
        assertEquals(setOf("${t.digest}.names.json", "${t.digest}.ips.json"), File(dir, "lists").list()!!.toSet())
        // Read back as saved, the files too.
        assertEquals(store.setup.value.lists, Store(dir) { key }.setup.value.lists); assertTrue(Store(dir) { key }.lists.has(l))
        // A list that lost its files can be turned off, but not on again.
        assertTrue(File(dir, "lists").deleteRecursively())
        store.update { it.off() }; assertFalse(store.setup.value.rules.single().on)
        store.update { s -> s.copy(rules = s.rules.map { it.copy(on = true) }) }; assertFalse(store.setup.value.rules.single().on)
    }

    /** An update is another file: the one the engine runs on stays until the new one runs, also when the change fails. */
    @Test fun filesStayWhileAnythingGoesByThem() {
        val dir = tmp.newFolder(); val store = store(dir)
        fun held() = File(dir, "lists").list()!!.toSet()
        fun file(t: ListText) = "${t.digest}.names.json"
        val (one, two, three) = listOf("one.example", "two.example", "three.example").map { text(listOf(it)) }
        store.update(listOf(one)) { it.with(described("l", one) to "us") }
        val running = store.setup.value
        store.update(listOf(two)) { it.copy(lists = listOf(described("l", two))) }
        assertEquals(setOf(file(one), file(two)), held())
        store.tidyLists(running); assertEquals(setOf(file(one), file(two)), held())
        store.tidyLists(store.setup.value); assertEquals(setOf(file(two)), held())
        // A list removed takes its rule with it, in every profile. Its file goes when nothing runs on it: at the latest with the next start.
        store.update { it.saveAs("Work") }
        store.update { it.copy(lists = emptyList()) }
        assertEquals(emptyList<ListRule>(), store.setup.value.rules + store.setup.value.profiles.flatMap { it.rules })
        assertEquals(setOf(file(two)), held())
        assertTrue(File(dir, "lists/list1.tmp").createNewFile()) // cut short by a crash
        Store(dir) { key }; assertEquals(emptySet<String>(), held())
        // Not while the settings on disk may still name it.
        store.update(listOf(three)) { it.copy(lists = listOf(described("m", three))) }
        val staging = File(dir, "setup.bin.tmp").apply { assertTrue(mkdir()); resolve("fixture").writeText("x") }
        assertFalse(store.update { it.copy(lists = emptyList()) })
        store.tidyLists(); assertEquals(setOf(file(three)), held())
        assertTrue(staging.deleteRecursively()); assertTrue(store.saveAgain()); store.tidyLists(); assertEquals(emptySet<String>(), held())
    }

    /** Settings that won't open decide nothing, so nothing of theirs is deleted. */
    @Test fun settingsThatWontOpenKeepTheirFiles() {
        val dir = tmp.newFolder(); val t = text(listOf("example.org"))
        assertTrue(store(dir).update(listOf(t)) { it.with(described("l", t) to "us") })
        val other = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        assertTrue(Store(dir) { other }.unreadable.value)
        assertEquals(listOf("${t.digest}.names.json"), File(dir, "lists").list()!!.toList())
    }

    @Test fun oneListTooManyIsRefused() {
        val store = store(tmp.newFolder())
        val many = List(Lists.MAX) { RuleList("l$it", "L", "") }
        assertTrue(store.update { it.copy(lists = many) }); store.update { it.copy(lists = many + RuleList("more", "L", "")) }
        assertEquals(Lists.MAX, store.setup.value.lists.size); assertEquals("unbraid keeps at most 64 lists. Remove one, then add this one.", store.refusal.value)
    }

    // ---- in a backup ----

    /** A phone with setup [s] and what its lists hold. */
    private fun phone(s: Setup, vararg texts: ListText) = Store(tmp.newFolder()) { key }.apply { assertTrue(update(texts.asList()) { s }) }
    private fun Store.saved(keys: Boolean = true) = Backup.export(setup.value, "", 0, keys) { lists }
    private fun Store.restored(plain: ByteArray, keepAs: String? = null): Setup {
        val c = Backup.read(plain); val here = setup.value
        assertTrue(restore(here, here.restoredFrom(c.setup, keepAs, 0, c.keys)!!) { assertTrue(it) })
        return setup.value
    }

    /** What a list of the user's own holds is nowhere else. One with an address is downloaded again, once the user says so. */
    @Test fun aBackupHoldsTheListsNothingElseBringsBack() {
        val (t, u) = listOf(text(listOf("example.org", "com"), listOf("203.0.113.0/24")), text(listOf("example.net")))
        val own = described("own", t); val far = described("far", u).copy(url = "https://lists.example/a.txt", via = "it", auto = true)
        val here = phone(base.with(own to "us", far to BLOCK, null to BLOCK).copy(profiles = listOf(Profile("Trip", "nl", rules = listOf(ListRule("far", "it"), ListRule("own", DIRECT))))), t, u)
        val plain = here.saved(); assertFalse("example.net" in plain.decodeToString())
        val new = Store(tmp.newFolder()) { key }; val r = new.restored(plain)
        assertEquals(listOf(own, far.copy(auto = false)), r.lists)
        assertEquals(listOf(true, false, true), r.rules.map { it.on }); assertEquals(listOf(false, true), r.profiles.single { it.name == "Trip" }.rules.map { it.on })
        assertEquals(t, new.lists.read(own)); assertNull(new.lists.read(far))
        // The phone that has the very list needs no download, and goes on with the updates the user allowed there.
        val before = here.setup.value
        here.restored(plain).let { assertEquals(before.lists, it.lists); assertEquals(before.rules, it.rules) }
    }

    /** Two lists may hold the same. The file the backup brings for one is the other's too: the check has to count both rules, as the phone will. */
    @Test fun aListComesBackWithAnotherThatHoldsTheSame() {
        val t = text(listOf("example.org")); val own = described("own", t); val far = described("far", t).copy(url = "https://lists.example/a.txt")
        val plain = phone(base.with(far to DIRECT, own to BLOCK), t).saved()
        val new = phone(base); val old = new.setup.value
        val said = RestoreTraffic.notes(old, old.restoredFrom(Backup.read(plain).setup, null, 0, true)!!, files = { new.lists })
        val r = new.restored(plain)
        assertEquals(listOf(true, true), r.rules.map { it.on })
        assertEquals("what was said is what the phone got", RestoreTraffic.notes(old, r, files = { new.lists }), said)
    }

    @Test fun aLateDownloadLeavesNewerListStateAlone() {
        val original = described("far", text(listOf("example.org"))).copy(url = "https://example.invalid/list", via = "us")
        val body = text(listOf("example.net"))
        for (held in listOf(Held(body, ListTerms.of(body)!!), null)) {
            val got = ListUpdate.Got(original, "old-response", held)
            for (list in listOf(original.copy(digest = body.digest), original.copy(etag = "newer"),
                original.copy(checked = 8), original.copy(url = "https://example.invalid/other"), original.copy(via = "nl"))) {
                val setup = base.with(list to "us")
                assertTrue(setup === ListUpdate.put(setup, got, 7))
            }
        }
    }

    /** The list may have been renamed or deleted while it was asked for again. */
    @Test fun whatADownloadBringsGoesToItsList() {
        val t = text(listOf("example.net")); val far = described("far", text(listOf("example.org"))).copy(url = "https://lists.example/a.txt")
        val got = ListUpdate.Got(far, "\"e\"", Held(t, ListTerms.of(t)!!)); val s = base.with(far to "us")
        assertEquals(listOf(described("far", t).copy(name = "Mine", url = far.url, etag = "\"e\"", checked = 7)), ListUpdate.put(s.copy(lists = listOf(far.copy(name = "Mine"))), got, 7).lists)
        assertEquals(emptyList<RuleList>(), ListUpdate.put(s.copy(lists = emptyList()), got, 7).lists)
    }

    @Test fun anAddressThatMayHoldAKeyIsLeftOutWithoutKeys() {
        val t = text(listOf("example.org")); val l = described("l", t).copy(url = "https://lists.example/get?token=sEcReT", auto = true)
        val here = phone(base.with(l to "us"), t)
        assertFalse(Backup.hasSecrets(base)); assertTrue(Backup.hasSecrets(here.setup.value))
        for ((url, secret) in listOf("https://me:pass@lists.example/a.json" to true, "https://lists.example/r/sEcReT/a.json" to true,
            "https://cdn.jsdelivr.net/gh/owner/repo@main/a.json" to false, "https://raw.githubusercontent.com/owner/repo/main/a.srs" to false, "https://raw.githubusercontent.com/owner/repo/main/a.srs?token=sEcReT" to true)) assertEquals(url, secret, l.copy(url = url).secret)
        assertTrue("sEcReT" in here.saved().decodeToString()); assertFalse("sEcReT" in "$l")
        val plain = here.saved(keys = false); assertFalse("lists.example" in plain.decodeToString())
        // Elsewhere it is a list like the user's own, with what it held. This phone knows its address.
        val r = Store(tmp.newFolder()) { key }.restored(plain)
        assertEquals(l.copy(url = null, auto = false), r.lists.single()); assertTrue(r.rules.single().on)
        assertEquals(l, here.restored(plain).lists.single())
    }

    @Test fun aBackupTakesTheListsThatFit() {
        fun big(n: Int) = text(List(45_000) { "name-$n-$it.example.org" })
        val texts = listOf(big(1), big(2), text(listOf("example.net")))
        assertTrue(texts.take(2).all { it.bytes < Lists.BACKUP } && texts.take(2).sumOf { it.bytes } > Lists.BACKUP)
        val here = phone(base.with(*texts.mapIndexed { n, t -> described("l$n", t) to "us" }.toTypedArray()), *texts.toTypedArray())
        val s = here.setup.value
        val note = "This backup can hold 2 MiB of list contents. Some won't fit. Keep a separate copy."
        assertEquals(note, backupListNote(s, true, here.lists))
        // A private download address left out of the backup leaves the contents to fit beside the user's own.
        fun remote(url: String) = s.copy(lists = s.lists.map { if (it.id == "l0") it.copy(url = url) else it })
        val privateList = remote("https://lists.example/get?key=test")
        assertNull(backupListNote(privateList, true, here.lists))
        assertEquals(note, backupListNote(privateList, false, here.lists))
        assertNull(backupListNote(remote("https://raw.githubusercontent.com/owner/repo/main/news.srs"), false, here.lists))
        val plain = here.saved()
        assertEquals(listOf(true, false, true), Backup.read(plain).setup.lists.map { it.text != null })
        assertEquals(listOf(true, false, true), Store(tmp.newFolder()) { key }.restored(plain).rules.map { it.on })
    }

    @Test fun aBackupCountsSharedListsOnceAndUnusedListsToo() {
        val l = described("l", text(listOf("example.org")))
        val s = base.with(l to "us").copy(sites = mapOf("news.example" to "it"))
        assertEquals("", websitesAndLists(base))
        assertEquals("1 website, 1 list, ", websitesAndLists(s.copy(profiles = listOf(s.live.copy(name = "Work")))))
        assertEquals("1 website, 2 lists, ", websitesAndLists(s.copy(lists = s.lists + l.copy(id = "unused"))))
    }

    @Test fun aBackupsListsAreCheckedLikeTheRest() {
        val t = text(listOf("example.org")); val l = described("l", t); val s = base.with(l to "us")
        fun refused(s: Setup) { assertThrows(Backup.Failed::class.java) { Backup.valid(s) } }
        assertEquals(s, Backup.valid(s)); assertNull(Backup.valid(s.copy(lists = listOf(l.copy(via = "gone")))).lists.single().via)
        for (bad in listOf(l.copy(id = "../l"), l.copy(digest = "../x"), l.copy(names = -1), l.copy(names = Lists.MAX_TERMS + 1), l.copy(wide = 2), l.copy(url = "http://lists.example/a"), l.copy(url = "https://lists.example/a\nb")))
            refused(base.copy(lists = listOf(bad)))
        // What a download takes, a backup does: it is read back when it is made, and one refused would leave the user without any.
        for (url in listOf("HTTPS://lists.example/a", "https://lists.example/".padEnd(8192, 'a'))) s.copy(lists = listOf(l.copy(url = url))).let { assertEquals(it, Backup.valid(it)) }
        refused(s.copy(lists = listOf(l, l))); refused(s.copy(rules = s.rules + s.rules)); refused(s.copy(lists = List(Lists.MAX + 1) { l.copy(id = "l$it") }, rules = emptyList()))
        for (r in listOf(ListRule("gone", "us"), ListRule("l", "gone"), ListRule(UDP443, "us"))) { refused(s.copy(rules = listOf(r))); refused(s.copy(profiles = listOf(Profile("Trip", "nl", rules = listOf(r))))) }
        // What a list brings along counts, not what the file says of it, and it can bring nothing but names and addresses.
        val plain = phone(s, t).saved().decodeToString()
        fun read(text: String) = Backup.read(text.toByteArray()).setup
        assertEquals(listOf(l), read(plain.replace(l.digest, "0".repeat(64)).replace("\"names\":1", "\"names\":5").also { assertNotEquals(plain, it) }).lists.map { it.copy(text = null) })
        for (bad in listOf(plain.replace("domain_suffix", "process_name"), plain.replace("\"version\":19", "\"version\":18"))) { assertNotEquals(plain, bad); assertThrows(Backup.Failed::class.java) { read(bad) } }
    }

    /** The setup in use, kept as a profile beside the backup's: its rules go by its own lists to its own routes. */
    @Test fun aSetupKeptBesideABackupKeepsItsRules() {
        val (mine, theirs) = listOf("example.org", "example.net").map { text(listOf(it)) }
        val here = phone(base.with(described("l", mine) to "it", null to BLOCK), mine)
        val other = phone(Setup(routes = listOf(Route("it", Location("nord", 81, "DE", "Germany"))), defaultRoute = "it", version = VERSION).with(described("l", theirs) to "it"), theirs)
        val r = here.restored(other.saved(), keepAs = "Old"); val old = r.profiles.single { it.name == "Old" }
        assertEquals(listOf(theirs.digest, mine.digest), r.lists.map { it.digest }); assertEquals(theirs.digest to "it", r.listRoutes.single())
        val kept = r.viewAs("Old"); assertEquals(listOf(mine.digest, UDP443), kept.listRoutes.map { it.first }); assertEquals("Italy", kept.route(old.rules.first().to)!!.loc.country)
        assertEquals(listOf(theirs, mine), r.lists.map { here.lists.read(it) })
        assertEquals(listOf("List l", "List l 2"), r.lists.map { it.name })
        Backup.valid(r)
        // The very same list is there once, and a list more than unbraid keeps leaves no room.
        val same = phone(base.with(described("l", mine) to "it"), mine)
        assertEquals(1, same.restored(same.saved(), keepAs = "Old").lists.size)
        fun many(id: String) = base.copy(lists = List(Lists.MAX / 2 + 1) { RuleList("$id$it", "L", "") })
        assertNull(many("a").restoredFrom(many("b"), "Old", 0)); assertNotNull(many("a").restoredFrom(many("b"), null, 0))
    }

    // ---- the restore check ----

    private fun said(here: Setup, next: Setup) = RestoreTraffic.notes(here, next, files = { files })
    /** What the lists of [s] hold, as the check reads them. */
    private fun contents(s: Setup) = { digest: String -> ListTerms.of(files.read(s.lists.first { it.digest == digest })!!)?.let { RestoreTraffic.Contents(digest, it) } }

    /** The check walks the compiled rules by itself: whoever asks for whatever, it finds what [RoutingProbe] does. */
    @Test fun theRestoreCheckFollowsTheRulesAsTheEngineDoes() {
        val all = list("all", listOf("example.org", ".kids.example"), listOf("203.0.113.0/24", "192.168.0.0/16"))
        val one = list("one", listOf("www.example.org"), listOf("203.0.113.7/32"))
        val words = worded("words", """{"domain":["one.example"],"domain_keyword":["track"]}""")
        val any = list("any", ips = listOf("0.0.0.0/0"))
        val sites = base.copy(sites = mapOf("ok.example.org" to "it", "ads.example" to BLOCK))
        val filtered = Prefs(filter = Filter("quad9", routes = true, direct = true))
        for (s in listOf(
            sites.with(null to BLOCK, one to BLOCK, all to "us", words to DIRECT), sites.with(words to "us", all to "it", null to BLOCK, one to DIRECT), sites.with(one to "gone", words to BLOCK, all to DIRECT),
            sites.copy(defaultRoute = DIRECT).with(one to "us", all to BLOCK, words to "it"), base.copy(apps = emptyMap(), prefs = filtered).with(one to DIRECT, null to BLOCK, all to "us"),
            base.copy(defaultRoute = DIRECT, prefs = filtered.copy(lan = false)).with(all to DIRECT, words to "us"),
            // An address list above one by name, for a connection still under a stand-in; and one that leaves websites alone.
            sites.with(any to "us", all to DIRECT), sites.with(any.noResolve() to BLOCK, words to "it"),
            base.copy(routes = listOf(Route("ss", ss = ss)), defaultRoute = DIRECT, apps = emptyMap()).with(one to DIRECT, all to "ss"),
        )) {
            val engine = Engine(s, links = ssLink.takeIf { s.route("ss") != null })
            val config = RestoreTraffic.compile(s, { emptySet() }, contents = contents(s))!!
            assertTrue(config.known)
            fun exit(o: RestoreTraffic.Outcome) = if (o.exit == RestoreTraffic.HELD || o.exit == RestoreTraffic.TCP_ONLY) RestoreTraffic.REJECT else o.exit
            for (app in listOf("com.a", "com.b", "com.c", "")) {
                val pkgs = setOf(app) - ""
                val why = "${s.listRoutes} ${s.defaultRoute} $app"
                val names = listOf("example.org", "www.example.org", "ok.example.org", "a.kids.example", "kids.example", "ads.example", "one.example", "tracker.example", "other.example")
                for ((net, port) in listOf("tcp" to 443, "udp" to 444, UDP443 to 443)) {
                    for (ip in listOf("203.0.113.5", "203.0.113.7", "198.51.100.7", "192.168.1.20"))
                        assertEquals("$why $ip $net", engine.go(ip, app, network = if (net == "tcp") net else "udp", port = port), exit(RestoreTraffic.connect(config, pkgs, null, ip, net)!!))
                    for (name in names) for (ip in listOf("203.0.113.7", "198.51.100.7"))
                        assertEquals("$why $name $ip $net", engine.go(name, app, network = if (net == "tcp") net else "udp", port = port, at = listOf(ip)), exit(RestoreTraffic.connect(config, pkgs, name, ip, net)!!))
                }
                for (name in names) for (type in types)
                    assertEquals("$why $name $type", engine.ask(name, type, app), RestoreTraffic.lookup(config, pkgs, name, type)!!.let { it.tag ?: exit(it.out) })
            }
        }
    }

    /** What gets weaker for what a list holds is said once, under the list, for its names and its addresses alike. */
    @Test fun aRestoreSaysWhatGetsWeakerForAList() {
        val direct = base.copy(defaultRoute = DIRECT)
        val k = OwnServer("k", wg = WgConf.parse(CompilerTest.FRITZ, "Box").withoutSecrets(), keyless = true)
        val waiting = base.copy(routes = base.routes + Route("k1", wg = k.wg, own = "k", keyless = true), servers = listOf(k))
        val tcp = base.copy(routes = base.routes + Route("ss", ss = ss))
        for (l in listOf(list("names", listOf("example.org")), list("ips", ips = listOf("198.51.100.0/24")), list("both", listOf("example.org"), listOf("198.51.100.0/24")))) {
            for (to in listOf("us", DIRECT, BLOCK)) assertEquals(emptyList<String>(), base.with(null to BLOCK, l to to).let { said(it, it) })
            assertEquals(emptyList<String>(), said(base.with(l to DIRECT), base.with(l to "us")) + said(base, base.with(l to BLOCK)))
            assertEquals(l.id, listOf("1 list goes from a VPN route to Direct."), said(base.with(l to "us"), base.with(l to DIRECT)))
            assertEquals(l.id, listOf("1 list that is blocked now won't be."), said(base.with(l to BLOCK), base))
            assertEquals(l.id, listOf("1 list that is blocked now goes Direct."), said(direct.with(l to BLOCK), direct))
            assertEquals(l.id, listOf("1 list that can't connect now, because its route waits for a server's config, goes out without it."), said(waiting.with(l to "k1"), waiting))
            assertEquals(l.id, listOf("1 list sends UDP traffic through a VPN route, where it is refused now."), said(tcp.with(l to "ss"), tcp.with(l to "us")))
        }
    }

    /** The first rule that holds a name decides, so another order is another route. A website typed by hand comes before them all. */
    @Test fun aRestoreFollowsTheOrderOfTheRules() {
        val site = list("site", listOf("example.org")); val ending = list("ending", listOf("org"))
        assertEquals(listOf("1 list goes from a VPN route to Direct."), said(base.with(site to "us", ending to DIRECT), base.with(ending to DIRECT, site to "us")))
        assertEquals("it decided nothing", emptyList<String>(), said(base.with(ending to DIRECT, site to "us"), base.with(ending to DIRECT)))
        // Both hold the name, only one of them what is under it.
        val exact = worded("exact", """{"domain":["example.org"]}""")
        assertEquals(listOf("1 list that is blocked now won't be."), said(base.with(exact to "us", site to BLOCK), base.with(exact to "us")))
        val typed = base.copy(sites = mapOf("example.org" to "it"))
        assertEquals(emptyList<String>(), said(typed.with(site to "us"), typed.with(site to DIRECT)))
        assertEquals(listOf("1 website goes from a VPN route to Direct."), said(typed.with(site to DIRECT), base.with(site to DIRECT)))
    }

    @Test fun aRestoreSaysWhenQuicIsNoLongerRefused() {
        val direct = base.copy(defaultRoute = DIRECT)
        assertEquals(listOf("QUIC (UDP to port 443) is no longer refused."), said(base.with(null to BLOCK), base))
        assertEquals(listOf("QUIC (UDP to port 443) is no longer refused and goes Direct."), said(direct.with(null to BLOCK), direct))
        assertEquals(emptyList<String>(), said(base, base.with(null to BLOCK)))
    }

    @Test fun aRestoreComparesListsInSavedProfilesAndOnTailnetExits() {
        val l = list("l", listOf("example.org"))
        fun trip(to: String) = base.copy(lists = listOf(l), profiles = listOf(Profile("Trip", "nl", rules = listOf(ListRule("l", to)))))
        assertEquals(listOf("When you switch to the profile Trip, compared with Trip now:", "1 list goes from a VPN route to Direct."), said(trip("us"), trip(DIRECT)))
        fun exit(r: Route) = base.copy(routes = base.routes + r).with(l to r.id)
        assertEquals("1 list exits through another Tailscale device: box instead of nas.",
            said(exit(Route("t", tsExit = "100.101.102.103", tsName = "nas")), exit(Route("u", tsExit = "100.101.102.104", tsName = "box"))).single { "device" in it })
    }

    /** A hosts file may name "local", and a list of bad sites hosts under ts.net: with neither network in use these are the list's. */
    @Test fun aListsNamesAreNotTakenForYourNetworks() {
        val s = base.copy(prefs = Prefs(lan = false))
        for (name in listOf("local", "host.tail1234.ts.net")) assertEquals(name, listOf("1 list that is blocked now won't be."), said(s.with(list("l", listOf(name)) to BLOCK), s))
    }

    /** Nothing is called unchanged that couldn't be compared, and a list the restore brings without its contents is off until it has them. */
    @Test fun aRestoreSaysWhichListsItCantCompare() {
        assertEquals(listOf(RestoreTraffic.UNKNOWN), said(base.with(described("lost", text(listOf("example.org"))) to BLOCK), base))
        val (one, two, own) = listOf("one", "two", "own").map { described(it, text(listOf("$it.example"))) }
        fun far(l: RuleList) = l.copy(url = "https://lists.example/${l.id}")
        val next = base.with(far(one) to "us", far(two) to BLOCK, own to DIRECT)
        for (here in listOf(base, newSetup())) assertEquals(listOf("2 lists need downloading before they work, and their rules are off. Tap Update now in their details on Lists, then turn their rules on.",
            "1 list isn't in this backup. Add what it holds again, then turn its rules on."), said(here, next))
        assertEquals(listOf("1 list needs downloading before it works, and its rules are off. Tap Update now in its details on Lists, then turn its rules on."), said(base, base.with(far(one) to "us")))
    }

    /** Patterns are the engine's to run. What goes by them is compared as one, and where they may meet another rule than before, the sheet says it didn't look. */
    @Test fun aRestoreSaysWhatItDidNotCheckOfPatterns() {
        // The first is Go's way to write a group: run here, it would fail.
        for (rule in listOf("""{"domain_regex":["(?P<x>ads)"]}""", """{"domain_keyword":["tracker"]}""")) {
            val l = worded("l", rule); val s = base.with(l to BLOCK)
            assertEquals(listOf("1 list that is blocked now won't be.", RestoreTraffic.LOOSE), said(s, base))
            assertEquals(listOf("1 list goes from a VPN route to Direct."), said(base.with(l to "us"), base.with(l to DIRECT)))
            // One of its names may be under a new website, or in the local network.
            assertEquals(listOf(RestoreTraffic.LOOSE), said(s, s.copy(sites = mapOf("example.org" to "us"))))
            assertTrue(RestoreTraffic.LOOSE in said(s.copy(prefs = Prefs(lan = false)), s))
        }
    }

    /** A list as large as the usual ones is compared in full. What the budget can't pay for is said, never called unchanged. */
    @Test fun aLargeListIsComparedInFull() {
        val s = base.with(list("l", List(100_000) { "name-$it.example.org" }, List(10_000) { "20.${it / 128}.${it % 128 * 2}.0/24" }) to BLOCK)
        val t = System.nanoTime()
        assertEquals(listOf("1 list that is blocked now won't be."), said(s, base))
        println("RESTORE-CHECK a list of 110000: ${(System.nanoTime() - t) / 1_000_000} ms")
        assertEquals(listOf(RestoreTraffic.CUT), RestoreTraffic.check(s, base, budget = RestoreTraffic.Budget(1000), files = { files }).map { it.text })
    }

    @Test fun manyLargeListsAreComparedInFull() {
        val s = base.with(*List(Lists.MAX) { i ->
            val ips = if (i < 4) List(2_500) { "20.$i.${it / 128}.${it % 128 * 2}/32" } else emptyList()
            list("l$i", List(3_750) { "name-$i-$it.example.org" }, ips) to BLOCK
        }.toTypedArray())
        assertNull(Lists.tooMany(s))
        val t = System.nanoTime()
        assertEquals(listOf("64 lists that are blocked now won't be."), said(s, base))
        println("RESTORE-CHECK 64 lists of 250000 together: ${(System.nanoTime() - t) / 1_000_000} ms")
    }

    /** One sample for each set of lists, also where another rule takes a whole ending. */
    @Test fun overlappingListsKeepTheirOwnAndTheirSharedSamples() {
        val a = RestoreTraffic.Contents("a", ListTerms(setOf("a.test", "both.test"), setOf("wide.test"), setOf("kids.test"),
            emptySet(), emptySet(), setOf("20.0.0.0/24", "20.0.2.0/24")))
        val b = RestoreTraffic.Contents("b", ListTerms(setOf("b.test", "both.test", "one.wide.test", "kids.test", "one.kids.test"),
            emptySet(), emptySet(), emptySet(), emptySet(), setOf("20.0.0.64/26", "20.0.1.0/24")))
        val index = RestoreTraffic.ListIndex(listOf(a, b))
        val budget = RestoreTraffic.Budget()
        assertEquals(listOf("a.test", "both.test", "wide.test", "probe.a.test", "probe.kids.test", "b.test", "one.wide.test", "kids.test", "one.kids.test"),
            index.names(setOf("wide.test", "kids.test"), "probe.example", budget))
        // A alone, B starting just where A ends, neither, then the part of B inside A, in list order.
        assertEquals(listOf("20.0.0.0", "20.0.1.0", "20.0.3.0", "20.0.0.64").map { Compiler.ipv4(it)!!.first },
            index.addresses(listOf(0L, 1L shl 32), RestoreTraffic.Ranges(emptyList()), budget))
    }

    /** What the rules for lists add to a config is in the estimate made before it is built. */
    @Test fun theRestoreCheckKnowsWhatListsCost() {
        fun entries(x: JsonElement): Int = when (x) { is JsonArray -> x.sumOf(::entries); is JsonObject -> x.values.sumOf(::entries); else -> 1 }
        val home = Home(wg = WgConf.parse(CompilerTest.FRITZ, "Home"), pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))
        val s = base.copy(home = home, prefs = Prefs(filter = Filter(Filters.OWN, "192.168.178.53", routes = true)), sites = List(20) { "site$it.example" to "it" }.toMap())
            .with(*List(Lists.MAX) { list("l$it", listOf("name$it.example"), listOf("203.0.113.$it/32")) to "us" }.toTypedArray())
        val config = RestoreTraffic.compile(s, { emptySet() }, contents = contents(s))!!
        assertTrue(RestoreTraffic.size(s) >= config.rules.sumOf(::entries) + config.dnsRules.sumOf(::entries))
    }

    /** The apps page shows where ordinary traffic goes, and reads no list for that. */
    @Test fun theAppPreviewReadsNoLists() {
        val s = base.with(null to BLOCK, described("l", text(listOf("example.org"), listOf("203.0.113.0/24"))) to BLOCK) // its files aren't there
        val i = Compiler.Input(s, s.routes.associate { it.id to wg(it.id) }, "app.unbraid", false, "", "")
        val path = RestoreTraffic.preview(Compiler.compile(i), i, Compiler.shared(s, i.links), setOf("com.c"), false)!!
        assertEquals(RestoreTraffic.AppRule.Default to "nl", path.rule to path.route); assertFalse(path.blocked)
    }

    // ---- where they are counted ----

    /** What went by a list counts under its name, on the route of its rule. The engine tells by the rule's text, here as 1.14.11 writes it. */
    @Test fun aListsTrafficCountsUnderIt() {
        val l = list("l", listOf("example.org"), listOf("203.0.113.0/24"))
        val s = base.with(null to BLOCK, l to "it", l.copy(id = "same") to "us")
        val (names, ips) = listOf(true, false).map { Lists.tag(l.digest, it) }
        for (text in listOf("rule_set=$names", "inbound=tun network=[tcp udp] && !(ip_cidr=172.19.0.0/30) && rule_set=$ips"))
            assertEquals(text, ListRule("l", "it") to l, Lists.ofRule(text, s))
        for (text in listOf("", "package_name=com.a", "domain=ok.example.org domain_suffix=.ok.example.org", "ip_cidr=[10.0.0.0/8 172.16.0.0/12 192.168.0.0/16...]",
            "inbound=tun network=udp port=443", "rule_set=${Lists.tag("0".repeat(64), true)}")) assertNull(text, Lists.ofRule(text, s))
        assertNull(Lists.ofRule("rule_set=$names", s.off()))
        // Routes that share a tunnel: the rule says which of them it was.
        assertEquals("it", Collector.exitOf("r-nl", Lists.ofRule("rule_set=$names", s)!!.first.to, mapOf("nl" to "r-nl", "it" to "r-nl")))
        assertFalse(Stats.isPackage(Stats.LIST + l.name))
    }

    @Test fun aReportCountsListsAndNamesNone() {
        val l = described("l", text(listOf("hidden.example", "example.org"), listOf("203.0.113.0/24"))).copy(name = "HIDDEN", url = "https://lists.example/a?token=hidden")
        val s = base.copy(prefs = Prefs(filter = Filter("quad9", routes = true))).with(l to "us", l.copy(id = "m") to "us", l.copy(id = "n") to DIRECT, l.copy(id = "o") to BLOCK, null to BLOCK)
        fun report(s: Setup) = Report.build("1", "foss", "17", "Phone", s, VpnState(), s, null)
        val lines = report(s).lines()
        for (line in listOf("List rules on: 4 (12 names and addresses), QUIC blocked", "2. NordVPN NordLynx, US, active, 1 app, 2 lists", "- Direct, active, 0 apps, 1 list", "- Block, active, 1 app, 1 list"))
            assertTrue(line, line in lines)
        assertTrue("filtered Direct apps: 0, Direct lists off" in report(s)); assertTrue("Direct websites and lists off" in report(s.copy(sites = mapOf("a.example" to DIRECT))))
        for (secret in listOf("hidden", "example", "203.0")) assertFalse(secret, report(s).contains(secret, ignoreCase = true))
        assertTrue("List rules on: 0" in report(s.off()).lines())
    }

    /** A route that only a list goes to is in use, and Direct has its row for one. */
    @Test fun theWidgetsCountLists() {
        val l = described("l", text(listOf("example.org")))
        val g = glance(VpnState(VpnState.Phase.On), base.copy(apps = emptyMap()).with(l to "it", l.copy(id = "m") to "it", l.copy(id = "n") to DIRECT, null to BLOCK))
        assertEquals(listOf("Italy" to "2 lists", "United States" to "", "Direct" to "1 list"), g.others.map { it.name to it.uses() })
        assertEquals("2 apps · 3 websites · 1 list", usesLabel(2, 3, lists = 1)); assertEquals("1 app, 2 sites, 2 lists", usesLabel(1, 2, short = true, lists = 2))
    }
}
