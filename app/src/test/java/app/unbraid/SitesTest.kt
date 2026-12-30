package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.ListRule
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.Store
import app.unbraid.data.UDP443
import app.unbraid.data.VERSION
import app.unbraid.data.WgLink
import app.unbraid.data.restoredFrom
import app.unbraid.stats.Stats
import app.unbraid.ui.appLabel
import app.unbraid.ui.appsLabel
import app.unbraid.ui.flowCounts
import app.unbraid.ui.flowsSub
import app.unbraid.ui.laneCount
import app.unbraid.ui.dropText
import app.unbraid.ui.emptySites
import app.unbraid.ui.shownSites
import app.unbraid.ui.missingListRules
import app.unbraid.ui.missingListsText
import app.unbraid.ui.missingSitesText
import app.unbraid.ui.removeText
import app.unbraid.ui.removedListCount
import app.unbraid.ui.removedSiteCount
import app.unbraid.ui.routeTiles
import app.unbraid.ui.siteAddLabels
import app.unbraid.ui.siteError
import app.unbraid.ui.siteState
import app.unbraid.ui.sitesInfo
import app.unbraid.ui.summary
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.LinkPicker
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Websites with a route of their own: how an address is kept, what the engine gets, and how profiles, saves and backups carry them. */
class SitesTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val wgKey = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private fun sv(n: String) = Server("$n #1", "$n.nordvpn.com", "10.9.0.${n.hashCode() and 0x7f}", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10)

    /** NL default, app A on US, example.com on IT (no app uses IT), a name under it on US, bank.example Direct. */
    private val setup = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States")), Route("it", Location("nord", 106, "IT", "Italy"))),
        defaultRoute = "nl", apps = mapOf("com.a" to "us"),
        sites = mapOf("example.com" to "it", "api.example.com" to "us", "bank.example" to DIRECT), version = VERSION,
    )

    private fun compile(s: Setup, blocked: Set<String> = emptySet(), tsSuffix: String? = null): JsonObject {
        val links = s.activeRoutes.filter { it.id !in blocked }.associate { it.id to WgLink(sv(it.id), Nord.peer(sv(it.id), wgKey)) }
        return Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", tsSuffix, blocked = blocked))).jsonObject.also { assertRefusesOtherBlocks(it) }
    }
    private fun JsonObject.rules() = this["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
    private fun JsonObject.dns() = this["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
    private fun JsonObject.strings(k: String) = this[k]?.jsonArray?.map { it.jsonPrimitive.content }
    private fun JsonObject.text(k: String) = this[k]?.jsonPrimitive?.content

    @Test fun anAddressIsKeptAsItsName() {
        for ((raw, want) in listOf(
            "netflix.com" to "netflix.com", " https://www.Netflix.com/browse?x=1#top " to "netflix.com", "http://user:pw@Example.org:8080/a" to "example.org",
            "sub.example.co.uk." to "sub.example.co.uk", "www.rai.it" to "rai.it", "www.www.example.com" to "example.com", "WWW.www.com" to "www.com", "münchen.de" to "xn--mnchen-3ya.de", "www.com" to "www.com",
        )) assertEquals(raw, want, Sites.clean(raw))
        for ((raw, want) in listOf("com" to "com", " .DE " to "de", "рф" to "xn--p1ai", "co.uk" to "co.uk", "lan" to "lan", "https://ru/" to "ru", ".it" to "it", ".co.uk" to "co.uk")) assertEquals(raw, want, Sites.clean(raw))
        for (bad in listOf("", "   ", "123", "192.168.1.1", "http://10.0.0.1/x", "[2001:db8::1]", "exa mple.com", "-bad.com", "bad-.com", "a_b.com", "*.example.com",
            "example..com", "a".repeat(64) + ".com", ("a".repeat(60) + ".").repeat(5) + "com")) assertNull(bad, Sites.clean(bad))
        // What is kept reads back as itself: a saved address is checked that way.
        for (raw in listOf("WWW.netflix.com", "www.www.example.com", "www.com", "www.www.com", "https://www.a.b.example/x")) Sites.clean(raw)!!.let { assertEquals(it, Sites.clean(it)) }
        // So a backup of any address the app accepts opens again.
        assertEquals(mapOf("example.com" to "it"), Backup.read(Backup.export(setup.copy(sites = mapOf(Sites.clean("www.www.example.com")!! to "it")), "2.10.0", 0)).setup.sites)
    }

    @Test fun aNameUnderAnotherComesFirstAndRunsShareARoute() {
        assertEquals(listOf("us" to listOf("api.example.com"), DIRECT to listOf("bank.example"), "it" to listOf("example.com")), Sites.runs(setup.sites))
        assertEquals(listOf("us" to listOf("a.com", "b.com")), Sites.runs(mapOf("b.com" to "us", "a.com" to "us")))
    }

    /** A route only a website uses gets its tunnel, and the website's rules come before every app's, after the home and LAN rules. */
    @Test fun aWebsitesRouteBeatsItsApps() {
        val c = compile(setup)
        assertEquals(listOf("r-nl", "r-us", "r-it"), c["endpoints"]!!.jsonArray.map { it.jsonObject.text("tag") })
        val rules = c.rules()
        val out = rules.filter { it["domain"] != null && it["outbound"] != null }
        assertEquals(listOf("r-us" to listOf("api.example.com"), "direct" to listOf("bank.example"), "r-it" to listOf("example.com")), out.map { it.text("outbound") to it.strings("domain") })
        // The name itself and every name under it, never a name that only ends the same ("notexample.com").
        assertEquals(listOf(".example.com"), out.last().strings("domain_suffix"))
        val firstApp = rules.indexOfFirst { it["package_name"] != null }
        assertTrue(rules.indexOf(out.last()) < firstApp)
        val lan = rules.indexOfFirst { it.strings("ip_cidr")?.contains("192.168.0.0/16") == true }
        assertTrue(lan in 0 until rules.indexOf(out.first()))
        // Each is looked up at its own exit first (Direct: the phone's resolver), and the LAN rule follows that lookup.
        val look = rules.filter { it["domain"] != null && it.text("action") == "resolve" }
        assertEquals(listOf("dns-r-us", "local", "dns-r-it"), look.map { it.text("server") })
        look.forEach { assertTrue(rules[rules.indexOf(it) + 1].strings("ip_cidr")!!.contains("192.168.0.0/16")) }
        // Other record types of a website's names go to its exit, before any app's rule.
        val dns = c.dns()
        assertEquals(listOf("dns-r-us", "local", "dns-r-it"), dns.filter { it["domain"] != null && it["server"] != null && it.strings("domain") != null && it["query_type"] == null && it.strings("domain")!!.none { d -> d == "local" } }.map { it.text("server") })
        assertTrue(dns.indexOfFirst { it.strings("domain") == listOf("example.com") } < dns.indexOfFirst { it["package_name"] != null })
        assertTrue(dns.indexOfFirst { it.text("server") == "fake" } < dns.indexOfFirst { it.strings("domain") == listOf("example.com") })
    }

    /** A rule for a whole ending matches every name under it, after every website of its own under it; a block of it leaves those out. */
    @Test fun aWholeEndingComesAfterTheWebsitesUnderIt() {
        val c = compile(setup.copy(sites = mapOf("com" to DIRECT, "example.com" to "it")))
        val out = c.rules().filter { it["domain"] != null && it["outbound"] != null }
        assertEquals(listOf("r-it" to listOf(".example.com"), "direct" to listOf(".com")), out.map { it.text("outbound") to it.strings("domain_suffix") })
        val block = compile(setup.copy(sites = mapOf("com" to BLOCK, "example.com" to "it"))).dns().first { it.text("action") == "reject" }
        assertEquals(listOf(".com"), block["rules"]!!.jsonArray[0].jsonObject.strings("domain_suffix"))
        assertEquals(listOf(".example.com"), block["rules"]!!.jsonArray[1].jsonObject.strings("domain_suffix"))
        // An ending goes to the exit it was given, as any website does.
        assertEquals("r-it", compile(setup.copy(sites = mapOf("it" to "it"))).rules().single { it.strings("domain_suffix") == listOf(".it") && it["outbound"] != null }.text("outbound"))
        // The carrier's gateways keep their real addresses under a rule for org: it isn't about them.
        fun gateways(site: String) = compile(setup.copy(sites = mapOf(site to DIRECT))).dns().first { "3gppnetwork.org" in it.toString() }.toString()
        assertFalse("\".org\"" in gateways("org")); assertTrue("\".3gppnetwork.org\"" in gateways("3gppnetwork.org"))
        assertEquals("Covers every website ending in .co.uk, unrelated ones too. More specific rules still apply.", app.unbraid.ui.siteHint(setup, "co.uk", "it"))
    }

    /** An ending covers itself and names under it, by whole labels: never a name that only looks alike, whatever the ending or the route. */
    @Test fun anEndingCatchesNeitherTooMuchNorTooLittle() {
        val cases = mapOf(
            "it" to (listOf("it", "corriere.it", "www.corriere.it", "a.b.gov.it") to listOf("digit", "summit.com", "it.com", "it.example.com", "corriere.it.example.com", "example.kit", "example.italy")),
            "co.uk" to (listOf("bbc.co.uk", "www.bbc.co.uk") to listOf("notco.uk", "gov.uk", "example.uk", "co.uk.example.com", "bbc.co")),
            "xn--p1ai" to (listOf("xn--e1afmkfd.xn--p1ai") to listOf("xn--e1afmkfd.ru")),
        )
        for ((ending, names) in cases) for ((id, tag) in listOf("us" to "r-us", DIRECT to "direct")) {
            val rule = compile(setup.copy(sites = mapOf(ending to id))).rules().single { it["domain"] != null && it["outbound"] != null }
            assertEquals(tag, rule.text("outbound"))
            assertTrue(listOf("domain_keyword", "domain_regex").none { it in rule })
            // As the engine reads the two: a whole name, or an ending that starts at a dot.
            fun caught(name: String) = name in rule.strings("domain")!! || rule.strings("domain_suffix")!!.any { s -> assertTrue(s.startsWith(".")); name.endsWith(s) }
            for (n in names.first) assertTrue("$ending $n", caught(n))
            for (n in names.second) assertFalse("$ending $n", caught(n))
        }
    }

    /** A name is only ever the one a lookup gave: nothing is read off a connection, where an app could write any name to take a website's route. */
    @Test fun noNameIsReadOffAConnection() {
        assertTrue(compile(setup).rules().none { it.text("action") == "sniff" })
        assertTrue(compile(setup.copy(sites = emptyMap())).rules().none { it["domain"] != null })
    }

    /** A website on a route without a tunnel, or on one that is gone, is refused: never sent on with its app or the default. */
    @Test fun aWebsiteWithoutATunnelIsRefused() {
        val c = compile(setup, blocked = setOf("it"))
        val r = c.rules().single { it.strings("domain") == listOf("example.com") }
        assertEquals("reject", r.text("action")); assertEquals("true", r.text("no_drop"))
        assertEquals("reject", c.dns().single { it.strings("domain") == listOf("example.com") }.text("action"))
        val gone = setup.copy(routes = setup.routes.filter { it.id != "it" })
        assertEquals(setOf("it"), Compiler.missing(gone)); assertEquals(setOf("example.com"), gone.sitesOnMissing)
        assertEquals("reject", compile(gone).rules().single { it.strings("domain") == listOf("example.com") }.text("action"))
    }

    /** While Tailscale waits for a sign-in, a website on its exit that is itself a sign-in page goes Direct, before its own lookup. */
    @Test fun aWebsiteOnATailscaleExitLeavesTheSignInPagesOut() {
        val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("ts", tsExit = "100.64.0.9")), defaultRoute = "nl",
            sites = mapOf("tailscale.com" to "ts"), home = app.unbraid.data.Home(tailscale = true), version = VERSION)
        val links = mapOf("nl" to WgLink(sv("nl"), Nord.peer(sv("nl"), wgKey)), "ts" to app.unbraid.data.TsLink(sv("ts")))
        fun rules(login: Boolean) = Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", tsLoginPending = login))).jsonObject.rules()
        val pending = rules(true)
        val escape = pending.indexOfFirst { it.text("type") == "logical" && it.text("outbound") == "direct" }
        assertTrue(escape in 0 until pending.indexOfFirst { it.strings("domain") == listOf("tailscale.com") && it.text("action") == "resolve" })
        assertEquals(listOf(listOf("tailscale.com"), null), pending[escape]["rules"]!!.jsonArray.map { it.jsonObject.strings("domain") })
        assertTrue(rules(false).none { it.text("type") == "logical" })
    }

    /** HTTPS and SVCB lookups of a routed website are answered empty, before its other types go to its exit; every other lookup is as before. */
    @Test fun addressHintsOfARoutedWebsiteAreAnsweredEmpty() {
        val c = compile(setup)
        val dns = c.dns()
        fun empty(vararg names: String) = dns.indexOfFirst { it.strings("domain") == names.toList() && it.strings("query_type") == listOf("HTTPS", "SVCB") }
        for (names in listOf(arrayOf("api.example.com"), arrayOf("bank.example"), arrayOf("example.com"))) {
            val i = empty(*names)
            assertTrue(names.joinToString(), i >= 0)
            assertEquals("predefined", dns[i].text("action")); assertEquals("NOERROR", dns[i].text("rcode")); assertEquals(null, dns[i]["server"])
            assertEquals(listOf(names.single().let { ".$it" }), dns[i].strings("domain_suffix"))
            // Right before the website's own rule for the other types, which still asks its exit; both after the stand-in rule for A and AAAA.
            assertEquals(names.toList(), dns[i + 1].strings("domain")); assertTrue(dns[i + 1].text("server") != null && dns[i + 1]["query_type"] == null)
            assertTrue(dns.indexOfFirst { it.text("server") == "fake" } < i)
        }
        assertEquals(listOf("A", "AAAA"), dns.single { it.text("server") == "fake" }.strings("query_type"))
        // A refused website (no tunnel) and a blocked one keep their refusals; a setup without websites gains no rule.
        val refused = compile(setup, blocked = setOf("it")).dns()
        assertEquals(listOf("reject"), refused.filter { it.strings("domain") == listOf("example.com") }.map { it.text("action") })
        val blocked = compile(setup.copy(sites = mapOf("example.com" to app.unbraid.data.BLOCK))).dns()
        assertEquals(listOf("reject"), blocked.filter { it.strings("domain") == listOf("example.com") }.map { it.text("action") })
        assertTrue(compile(setup.copy(sites = emptyMap())).dns().none { it.strings("query_type") == listOf("HTTPS", "SVCB") })
    }

    /**
     * A route or Direct for a name the tailnet's or the local network's lookup rule answers first gets no rule, exactly
     * while that rule is on; a block of one stays a block. The same names apply as ordinary websites otherwise.
     */
    @Test fun aNameAnsweredByAnEarlierLookupRuleGetsNoRule() {
        val home = app.unbraid.data.Home(tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example")
        val sites = mapOf("printer.lan" to "it", "box.corp.example" to "it", "nas.ts.net" to app.unbraid.data.BLOCK, "x.fritz.box" to DIRECT, "example.com" to "it", "host.tail9.ts.net" to "it")
        val s = setup.copy(home = home, sites = sites)
        // Headscale: its own domain is the tailnet's once Tailscale reports it, ts.net is anyone's (a Funnel site, say).
        assertEquals(mapOf("nas.ts.net" to app.unbraid.data.BLOCK, "example.com" to "it", "host.tail9.ts.net" to "it"), Sites.applied(s, reported = "corp.example"))
        // Before it reports that domain (or reports another), the tailnet's lookup rule isn't there: the website applies,
        // and its route stays in use, so the compiler never names a route without a tunnel.
        assertEquals(sites - "printer.lan" - "x.fritz.box", Sites.applied(s)); assertEquals(sites - "printer.lan" - "x.fritz.box", Sites.applied(s, reported = "other.example"))
        assertTrue(compile(s).rules().any { it.strings("domain")?.contains("box.corp.example") == true && it.text("outbound") == "r-it" })
        val c = compile(s, tsSuffix = "corp.example")
        val named = c.rules().filter { it["domain"] != null && it["outbound"] != null }.flatMap { it.strings("domain")!! }
        assertEquals(listOf("example.com", "host.tail9.ts.net"), named.sorted())
        // The names left out are refused only on a connection that still carries them (a stand-in address from before);
        // their lookups go to the rule that answers them, as in 3.0.2, with no rule of their own.
        assertEquals(listOf("box.corp.example", "printer.lan", "x.fritz.box", "nas.ts.net"), c.rules().filter { it.text("action") == "reject" && it["domain"] != null }.flatMap { it.strings("domain")!! })
        assertTrue(c.dns().none { r -> r.strings("domain").orEmpty().any { it in setOf("printer.lan", "x.fritz.box", "box.corp.example") } })
        // Tailscale's own server: all of ts.net is the tailnet's. Reach your tailnet off, or the local network not bypassing the VPN: every one applies.
        assertEquals(setOf("nas.ts.net", "example.com", "box.corp.example"), Sites.applied(s.copy(home = home.copy(tsControlUrl = null))).keys)
        assertEquals(sites.keys - "printer.lan" - "x.fritz.box", Sites.applied(s.copy(home = home.copy(tailscale = false))).keys)
        assertEquals(sites, Sites.applied(s.copy(home = home.copy(tailscale = false), prefs = s.prefs.copy(lan = false))))
        // The rows say why, in the screen's words.
        assertEquals("Not applied: your network answers this name while Local network bypasses the VPN is on", siteState(s, "printer.lan"))
        assertEquals("Not applied: your tailnet answers this name while Reach your tailnet is on", siteState(s, "box.corp.example", "corp.example"))
        assertEquals("Italy", siteState(s, "box.corp.example"))
        assertEquals("Not applied: Tailscale answers ts.net names while Reach your tailnet is on", siteState(s.copy(home = home.copy(tsControlUrl = null)), "host.tail9.ts.net"))
        assertEquals("Blocked, no traffic", siteState(s, "nas.ts.net")); assertEquals("Italy", siteState(s, "example.com")); assertEquals("Italy", siteState(s, "host.tail9.ts.net"))
        // Adding one now says it won't apply, unless it is blocked.
        assertEquals("Covers nas.lan and addresses under it. More specific rules can still apply. Not applied now: your network answers this name while Local network bypasses the VPN is on", app.unbraid.ui.siteHint(s, "nas.lan", "it"))
        assertEquals("Covers nas.lan and addresses under it. More specific rules can still apply.", app.unbraid.ui.siteHint(s, "nas.lan", app.unbraid.data.BLOCK))
        // A name under NetBird's domain, or one of its records' own: NetBird answers it ahead of the website's rule, unless that is Block.
        val nb = s.copy(home = app.unbraid.data.Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = listOf(app.unbraid.data.TsDnsRoute("app.example", emptyList()), app.unbraid.data.TsDnsRoute("*.dev.example", emptyList()))),
            sites = mapOf("app.example" to "it", "a.dev.example" to "it", "nas.netbird.cloud" to "it", "box.netbird.cloud" to app.unbraid.data.BLOCK))
        assertEquals("Not applied: NetBird answers this name while Reach your NetBird network is on", siteState(nb, "nas.netbird.cloud"))
        assertEquals("Not applied: NetBird answers this name itself while Reach your NetBird network is on, so only the names under it take the route", siteState(nb, "app.example"))
        assertEquals("Not applied: a DNS rule answers this name (names ending in dev.example)", siteState(nb, "a.dev.example"))
        assertEquals("Blocked, no traffic", siteState(nb, "box.netbird.cloud"))
        val refused = nb.copy(home = nb.home.copy(nbRefused = true))
        val why = "this name is refused until you sign in to NetBird again. Only the names under it take the route"
        assertEquals("Not applied: $why", siteState(refused, "app.example"))
        assertEquals("Covers app.example and addresses under it. More specific rules can still apply. Not applied now: $why", app.unbraid.ui.siteHint(refused, "app.example", DIRECT))
        assertEquals("Blocked, no traffic", siteState(refused.copy(sites = mapOf("app.example" to app.unbraid.data.BLOCK)), "app.example"))
        assertEquals("Italy", siteState(refused.copy(sites = mapOf("x.app.example" to "it")), "x.app.example"))
        for (n in listOf("nas.netbird.cloud", "app.example")) assertEquals("Italy", siteState(nb.copy(home = nb.home.copy(netbird = false)), n))
    }

    /**
     * A name an older version saved that today's reader refuses is listed, routed as before and removable. Its row says
     * only where it goes, whether a browser opens it or not ("xn--n3h.com" opens as a snowman name; "x.0xff" doesn't).
     */
    @Test fun aNameSavedByAnOlderVersionStaysUsable() {
        val old = listOf("x.0xff", "xn--ax-iuk.com", "xn--n3h.com", "123.xn--mgbh0fb.com") // a number as the last label; a Hangul filler browsers drop; a symbol; a digit-leading label beside a right-to-left one
        val s = setup.copy(sites = old.associateWith { "it" })
        for (n in old) {
            assertNull(n, Sites.clean(n)); assertTrue(n, Sites.stored(n)); assertTrue(n, n in Sites.readings(n))
            assertEquals("Italy", siteState(s, n))
        }
        assertEquals(old.sorted(), shownSites(s, "", null).sorted()); assertEquals(old.toSet(), Sites.applied(s).keys)
        assertTrue(compile(s).rules().any { it.strings("domain")?.containsAll(old) == true && it.text("outbound") == "r-it" })
        assertEquals(old - "x.0xff", s.site(null, "x.0xff", null).sites.keys.toList())
    }

    /** A website that doesn't apply shows as protecting nothing and is in no count of what a route carries; its route keeps its tunnel, as in 3.0.2. */
    @Test fun aWebsiteNotAppliedCountsForNothingButKeepsItsTunnel() {
        val s = setup.copy(defaultRoute = DIRECT, apps = emptyMap(), sites = mapOf("printer.lan" to "it"))
        assertTrue(Sites.applied(s).isEmpty())
        assertEquals(listOf("it"), s.activeRoutes.map { it.id })
        assertTrue(s.directOnly)
        // NetBird turned on protects something only once this phone is signed in to it.
        val nb = app.unbraid.data.Home(netbird = true, nbManagementUrl = "https://nb.example.org")
        assertTrue(s.copy(home = nb).directOnly)
        assertFalse(s.copy(home = nb.copy(nbPrivateKey = "k")).directOnly)
        // Nor with a setup key no server has taken yet, nor once its server refuses this phone.
        assertTrue(s.copy(home = nb.copy(nbPrivateKey = "k", nbNew = true)).directOnly)
        assertTrue(s.copy(home = nb.copy(nbPrivateKey = "k", nbRefused = true)).directOnly)
        assertFalse(app.unbraid.vpn.glance(app.unbraid.vpn.VpnState(app.unbraid.vpn.VpnState.Phase.On), s).protects)
        assertEquals(emptyMap<String, List<String>>(), app.unbraid.ui.sitesBy(s))
        assertEquals("Direct · no apps elsewhere · 1 website, 1 not applied", summary(s, Profile("P", DIRECT, sites = s.sites)))
        assertTrue(compile(s).rules().none { it["domain"] != null && it.text("action") != "reject" })
        // The same website where it applies: on Italy, with a tunnel, and counted.
        val on = s.copy(prefs = s.prefs.copy(lan = false))
        assertEquals(listOf("it"), on.activeRoutes.map { it.id }); assertFalse(on.directOnly)
        assertEquals(mapOf("it" to listOf("printer.lan")), app.unbraid.ui.sitesBy(on))
        assertEquals("Direct · no apps elsewhere · 1 website", summary(on, Profile("P", DIRECT, sites = on.sites)))
    }

    @Test fun profilesCarryTheirWebsites() {
        val s = setup.saveAs("Home").add("Trip", empty = false).site("Trip", "rai.it", "it").site("Trip", "example.com", null)
        assertEquals(setup.sites, s.sites) // a profile not in use is edited alone
        val trip = s.use("Trip")
        assertEquals(mapOf("api.example.com" to "us", "bank.example" to DIRECT, "rai.it" to "it"), trip.sites)
        assertEquals(setup.sites, trip.profiles.single { it.name == "Home" }.sites)
        assertEquals(setup.sites, trip.viewAs("Home").sites)
        assertEquals(setup.sites, trip.use("Home").sites)
        // The one in use follows every edit; a failed switch goes back to what ran, websites included.
        assertEquals(mapOf("x.org" to "nl"), s.site(null, "x.org", "nl").saved.single { it.name == "Home" }.sites - setup.sites.keys)
        assertEquals(s.sites, trip.back(s).sites); assertEquals("Home", trip.back(s).profile)
        // A website keeps its route listed and running; removing the route removes its websites everywhere.
        assertTrue("it" in trip.activeRoutes.map { it.id }); assertFalse(trip.hiddenRoutes(null).contains("it"))
        val tidy = trip.copy(routes = trip.routes.filter { it.id != "it" }).tidy(setOf("it"))
        assertTrue(tidy.sites.values.none { it == "it" } && tidy.profiles.all { p -> p.sites.values.none { it == "it" } })
        // Only websites on a VPN make a Direct setup worth running; a setup in no profile with websites is not held by one without.
        assertTrue(Setup(routes = setup.routes, defaultRoute = DIRECT, sites = mapOf("a.com" to DIRECT)).directOnly)
        assertFalse(Setup(routes = setup.routes, defaultRoute = DIRECT, sites = mapOf("a.com" to "us")).directOnly)
        assertTrue(setup.copy(profiles = listOf(Profile("P", "nl", setup.apps))).loose)
        // A website new on a route that waits for its server may have gone Direct until now.
        assertTrue(LinkPicker.leavesDirect(setup.copy(sites = emptyMap()), setup, setOf("it")))
        assertFalse(LinkPicker.leavesDirect(setup, setup, setOf("it")))
    }

    /**
     * A website whose name one of your own DNS rules answers is off, its row naming the rule: the rule's own server
     * answers that name through its own tunnel, so the engine gets no website rule for it. A block of one stays a block.
     */
    @Test fun aNameARuleAnswersIsOffAndNamesTheRule() {
        val home = app.unbraid.data.Home(tailscale = true, subnets = listOf("192.168.1.0/24"))
        val sites = mapOf("printer.lan" to "it", "nas.lan" to app.unbraid.data.BLOCK, "example.com" to "it")
        val s = setup.copy(home = home, prefs = setup.prefs.copy(dnsRules = listOf(app.unbraid.data.DnsRule("lan", "192.168.1.1", "ts"))), sites = sites)
        assertEquals(mapOf("nas.lan" to app.unbraid.data.BLOCK, "example.com" to "it"), Sites.applied(s))
        assertEquals("Not applied: a DNS rule answers this name (names ending in lan)", siteState(s, "printer.lan"))
        assertEquals("Covers nas.lan and addresses under it. More specific rules can still apply. Not applied now: a DNS rule answers this name (names ending in lan)",
            app.unbraid.ui.siteHint(s, "nas.lan", "it"))
        assertEquals("Blocked, no traffic", siteState(s, "nas.lan")); assertEquals("Italy", siteState(s, "example.com"))
        // The engine gets the rule's own lookup for the name, and no website rule beside it.
        val c = compile(s)
        assertTrue(c.dns().any { it.strings("domain_suffix") == listOf("lan") && it.text("server") == "dns-rule-0" })
        assertTrue(c.dns().none { r -> r.strings("domain").orEmpty().contains("printer.lan") })
        // Without a rule the same website applies, as it did before rules could answer a name.
        val plain = s.copy(prefs = s.prefs.copy(lan = false, dnsRules = emptyList()))
        assertTrue("printer.lan" in Sites.applied(plain).keys); assertNull(Sites.off("printer.lan", "it", plain))
        // A rule whose tunnel can't reach its server answers it all the same: its names are refused, never a route's.
        assertTrue(Sites.applied(s.copy(home = home.copy(subnets = emptyList()))).none { it.key == "printer.lan" })
    }

    /** Saved as format 3 only with a website somewhere, so a setup without one still opens in a build from before them. */
    @Test fun onlyASetupWithWebsitesIsSavedInTheNewFormat() {
        val setup = this.setup.copy(apps = emptyMap()) // isolate the older website format from signer-gated app choices
        assertEquals(3, setup.stamped.version)
        assertEquals(2, setup.copy(sites = emptyMap()).stamped.version)
        // A NetBird route needs format 13: an older app would read it as a provider route.
        assertEquals(13, setup.copy(routes = setup.routes + app.unbraid.data.Route("nbx", nbExit = "exit-home")).stamped.version)
        assertEquals(3, setup.copy(sites = emptyMap(), profiles = listOf(Profile("P", "nl", sites = mapOf("a.com" to "nl")))).stamped.version)
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        assertTrue(store.update { setup.copy(sites = emptyMap()) })
        fun saved() = Store(dir) { key }.setup.value
        assertEquals(VERSION, saved().version) // read back as the current format, whatever the file says
        assertTrue(store.update { it.site(null, "example.com", "it") })
        assertEquals(mapOf("example.com" to "it"), saved().sites)
        // Backups likewise: 2 without a website (an older build restores it), 3 with one, 13 with a NetBird route.
        fun stamp(s: Setup) = Json.parseToJsonElement(String(Backup.export(s, "2.10.0", 0))).jsonObject["setup"]!!.jsonObject.text("version")
        assertEquals("2", stamp(setup.copy(sites = emptyMap()))); assertEquals("3", stamp(setup))
        assertEquals("13", stamp(setup.copy(routes = setup.routes + app.unbraid.data.Route("nbx", nbExit = "exit-home"))))
    }

    @Test fun backupsCarryAndCheckWebsites() {
        val s = setup.copy(profiles = listOf(Profile("Trip", "us", sites = mapOf("rai.it" to "it"))), onNet = mapOf("wifi" to "Trip"))
        val back = Backup.read(Backup.export(s, "2.10.0", 0)).setup
        assertEquals(s.sites, back.sites); assertEquals(s.profiles, back.profiles); assertEquals(s.onNet, back.onNet)
        fun refused(bad: Setup) = runCatching { Backup.valid(bad) }.exceptionOrNull() is Backup.Failed
        assertTrue(refused(s.copy(sites = mapOf("Example.com" to "it")))) // not as unbraid writes it
        assertTrue(refused(s.copy(sites = mapOf("example.com" to "gone"))))
        assertTrue(refused(s.copy(sites = (1..Sites.MAX + 1).associate { "s$it.example" to "it" })))
        assertTrue(refused(s.copy(profiles = listOf(Profile("Trip", "us", sites = mapOf("1.2.3.4" to "it"))))))
        assertTrue(refused(s.copy(onNet = mapOf("wifi" to "Nobody")))); assertTrue(refused(s.copy(onNet = mapOf("bluetooth" to "Trip"))))
        // Restoring over a setup kept as a profile: its websites come along, on its routes as they are named there.
        val here = Setup(routes = listOf(Route("it", Location("nord", 81, "DE", "Germany"))), defaultRoute = "it", sites = mapOf("spiegel.de" to "it"), version = VERSION)
        val r = here.restoredFrom(s, "Before", 0)!!
        val kept = r.profiles.single { it.name == "Before" }
        val de = r.route(kept.sites.getValue("spiegel.de"))!!
        assertEquals("DE", de.loc.countryCode); assertEquals(de.id, kept.defaultRoute); assertTrue(de.id != "it")
        assertEquals(s.sites, r.sites)
    }

    @Test fun aNewWebsiteNeedsAChoiceStillOfferedByTheProfile() {
        val choices = routeTiles(setup, setup.routes)
        val proxyOnly = routeTiles(setup, emptyList())
        assertNull(siteAddLabels(choices, null))
        assertNull(siteAddLabels(proxyOnly, null))
        assertEquals("Add" to "Route Italy", siteAddLabels(choices, "it"))
        assertNull(siteAddLabels(proxyOnly, "it"))
        assertEquals("Add · Block" to null, siteAddLabels(proxyOnly, app.unbraid.data.BLOCK))
        assertEquals("Add · Direct" to null, siteAddLabels(proxyOnly, DIRECT))
        assertEquals("Covers nas.lan and addresses under it. More specific rules can still apply.", app.unbraid.ui.siteHint(setup, "nas.lan", null))
    }

    @Test fun theFullServerNameGoesAboveTheAddButton() {
        val name = "Amsterdam Premium Netherlands"
        val routes = listOf("01", "02").map { Route(it, Location(pinned = Server("$name #$it", it, "", "", 0))) }
        val choices = routeTiles(setup, routes)
        for (r in routes) assertEquals("Add" to "Route $name #${r.id}", siteAddLabels(choices, r.id))
    }

    @Test fun whatTheScreensSay() {
        assertNull(siteError(setup, "")); assertNull(siteError(setup, "rai.it"))
        assertEquals("That isn't a website address. Try one like example.com", siteError(setup, "not a site"))
        assertEquals("This website is already on the list", siteError(setup, "https://www.example.com/"))
        assertEquals("A profile holds up to 5,000 websites", siteError(setup.copy(sites = (1..Sites.MAX).associate { "s$it.example" to "it" }), "rai.it"))
        assertEquals("Italy", siteState(setup, "example.com")); assertEquals("Direct, skips the VPN", siteState(setup, "bank.example"))
        assertEquals("A route that no longer exists", siteState(setup.copy(routes = emptyList()), "example.com"))
        // A website under a blocked one keeps its own route: the most specific rule wins.
        assertEquals(siteState(setup.copy(sites = mapOf("api.example.com" to "us")), "api.example.com"), siteState(setup.copy(sites = mapOf("example.com" to app.unbraid.data.BLOCK, "api.example.com" to "us")), "api.example.com"))
        assertEquals("Blocked, no traffic", siteState(setup.copy(sites = mapOf("example.com" to app.unbraid.data.BLOCK)), "example.com"))
        val (all, some) = listOf(false, true).map { with(sitesInfo(it)) { "$lead ${points.joinToString(" ")}" } }
        assertTrue("Website rules don't apply to Direct apps kept outside unbraid." in some)
        for (fact in listOf("override app routes unless the app is blocked", "only in apps that pass through unbraid", "covers www.example.com unless a more specific rule applies",
            "needs each added", "covers every .it website", "secure DNS keeps its app's route")) assertTrue(fact, fact in all)
        assertFalse("Direct" in all)
        assertEquals(listOf("A browser's secure DNS skips rules", "Direct apps and a browser's secure DNS can skip rules"), listOf(false, true).map { app.unbraid.ui.sitesLine(it) })
        assertTrue(app.unbraid.ui.siteNote(app.unbraid.data.BLOCK)!!.contains("apps that pass through it, even on Direct"))
        assertTrue(app.unbraid.ui.TourStop.Websites.body.startsWith("In apps that pass through unbraid"))
        // A route's row names its apps and websites while they fit, then counts them.
        assertEquals("No apps assigned", appsLabel(emptyList(), emptyMap()))
        assertEquals("Mail, example.com", appsLabel(listOf("org.mail"), mapOf("org.mail" to "Mail"), listOf("example.com")))
        assertEquals("example.com", appsLabel(emptyList(), emptyMap(), listOf("example.com")))
        assertEquals("3 apps · 1 website", appsLabel(listOf("a", "b", "c"), emptyMap(), listOf("example.com")))
        assertEquals("4 websites", appsLabel(emptyList(), emptyMap(), listOf("a.com", "b.com", "c.com", "d.com")))
        val next = "A broader website rule or a list can take over. Otherwise the app's route applies."
        assertEquals("No app chose it. 1 website rule is removed. $next You can add the route again, but not those choices.", removeText(0, emptyList(), 1))
        assertEquals("No app in Work chose it. 2 website rules are removed. $next The route stays for other profiles.", dropText("Work", 0, sites = 2))
        assertEquals("1 website is on a route that no longer exists, so it's blocked. Remove it, or choose a route in Rules.", missingSitesText(1))
        assertEquals("Netherlands · 1 app elsewhere · 3 websites", summary(setup, Profile("P", "nl", setup.apps, sites = setup.sites)))
    }

    @Test fun aRouteCanCarryListsAloneOrAlongsideAppsAndWebsites() {
        assertEquals("News", appsLabel(emptyList(), emptyMap(), lists = listOf("News")))
        assertEquals("Mail, example.com, News", appsLabel(listOf("org.mail"), mapOf("org.mail" to "Mail"), listOf("example.com"), listOf("News")))
        assertEquals("1 app · 1 website · 2 lists", appsLabel(listOf("a"), emptyMap(), listOf("example.com"), listOf("News", "Work")))
        val rules = listOf(ListRule("news", "gone"), ListRule("work", "gone", on = false), ListRule("local", DIRECT), ListRule(UDP443, BLOCK))
        val s = setup.copy(apps = emptyMap(), sites = emptyMap(), rules = rules)
        assertEquals(listOf(rules.first()), s.missingListRules())
        assertEquals("1 list uses a route that no longer exists. Traffic matching its rule is blocked. Choose a route in Rules, Lists.", missingListsText(1))
        assertEquals("Netherlands · no apps elsewhere · 3 lists, 1 off", summary(s, s.live))
    }

    @Test fun removalCountsEachListRuleOnceAcrossProfilesEvenWhenOff() {
        val live = listOf(ListRule("news", "it"))
        val work = Profile("Work", "nl", rules = live + ListRule("office", "us", on = false))
        val s = setup.copy(profile = "Home", rules = live, profiles = listOf(Profile("Home", "nl", rules = live), work))
        assertEquals(2, s.removedListCount(setOf("it")))
        assertEquals(3, s.removedListCount(setOf("it", "us")))
        assertEquals("No app chose it. 2 list rules are removed. What the lists hold then follows the remaining rules and each app's route. You can add the route again, but not those choices.",
            removeText(0, emptyList(), lists = 2))
        assertEquals("No app in Work chose it. 1 list rule is removed. What the list holds then follows the rules after it and each app's route. The route stays for other profiles.",
            dropText("Work", 0, lists = 1))
    }

    @Test fun removalCountsEachWebsiteRuleOnceAcrossProfiles() {
        val live = mapOf("example.com" to DIRECT, "shop.example.com" to "it")
        val work = Profile("Work", "nl", sites = mapOf("shop.example.com" to "it", "news.example.com" to "us"))
        val s = setup.copy(profile = "Home", sites = live, profiles = listOf(Profile("Home", "nl", sites = live), work))
        assertEquals(2, s.removedSiteCount(setOf("it")))
        assertEquals(3, s.removedSiteCount(setOf("it", "us")))
        assertEquals(3, s.copy(profile = null, profiles = listOf(work)).removedSiteCount(setOf("it", "us")))
    }

    /** The Websites list filters and searches like the Apps list, and groups the same way: other exits A to Z, Direct, then the default. */
    @Test fun theWebsitesListFiltersAndGroupsLikeApps() {
        val s = setup.copy(sites = setup.sites + ("nos.nl" to "nl") + ("rai.it" to "it"))
        assertEquals(listOf("example.com", "rai.it", "api.example.com", "bank.example", "nos.nl"), shownSites(s, "", null)) // Italy, United States, Direct, the default
        assertEquals(listOf("example.com", "rai.it"), shownSites(s, "", "it"))
        assertEquals(listOf("example.com", "api.example.com", "bank.example"), shownSites(s, "EXAMPLE", null))
        assertEquals(listOf("api.example.com"), shownSites(s, "example", "us"))
        assertEquals(listOf("bank.example"), shownSites(s, "", DIRECT))
        assertTrue(shownSites(s, "nothing", null).isEmpty())
        assertEquals("No websites yet" to false, emptySites(false, "", null))
        assertEquals("No websites use Italy." to true, emptySites(true, "", "Italy"))
        assertEquals("No websites on Italy match \"x\"." to true, emptySites(true, "x", "Italy"))
        assertEquals("No websites match \"x\"." to false, emptySites(true, "x", null))
    }

    /** A connection counts under the most specific of the user's websites it goes to; any other name counts under its app, and is not kept. */
    @Test fun trafficIsCountedUnderTheWebsiteItGoesTo() {
        val sites = setup.sites.keys
        assertEquals("example.com", Sites.match("example.com", sites)); assertEquals("example.com", Sites.match("WWW.Example.com.", sites))
        assertEquals("api.example.com", Sites.match("v2.api.example.com", sites))
        for (other in listOf("notexample.com", "example.org", "com", "", "93.184.216.34", "example.com.evil.net")) assertNull(other, Sites.match(other, sites))
        assertNull(Sites.match("example.com", emptySet()))
        // In Flows a website stands beside the apps under its address, never as a package.
        assertFalse(Stats.isPackage(Stats.SITE + "example.com")); assertTrue(Stats.isPackage("org.example.app"))
        assertEquals("example.com", appLabel(Stats.SITE + "example.com", null, null))
        assertEquals("2 apps and 1 website into 3 routes · Direct traffic not shown", flowsSub(listOf("a", "b", Stats.SITE + "example.com"), 3))
        assertEquals("1 app into 1 route · Direct traffic not shown", flowsSub(listOf("a"), 1))
        assertEquals(2, setup.copy(sites = emptyMap(), apps = emptyMap()).stamped.version)
        assertEquals("1 app · 2 websites", laneCount(listOf("a", Stats.SITE + "x.com", Stats.SITE + "y.com"))); assertEquals("1 website", laneCount(listOf(Stats.SITE + "x.com"))); assertEquals("0 apps", laneCount(emptyList()))
    }

    @Test fun flowsNameListsAndCountThemApartFromAppsAndWebsites() {
        val list = Stats.LIST + "My news"
        assertEquals("My news", appLabel(list, null, null))
        assertEquals("1 list", laneCount(listOf(list)))
        assertEquals("1 list into 1 route · Direct traffic not shown", flowsSub(listOf(list), 1))
        val names = listOf("org.mail", Stats.SITE + "example.com", list, Stats.LIST + "Work")
        assertEquals(listOf("1" to "app", "1" to "website", "2" to "lists"), flowCounts(names))
        assertEquals("1 app · 1 website · 2 lists", laneCount(names))
        assertEquals("1 app, 1 website and 2 lists into 3 routes · Direct traffic not shown", flowsSub(names, 3))
    }

    /** A website a tailnet rule answers is off the same way, the rule named; with "Use your tailnet's rules" off it applies again. */
    @Test fun aNameATailnetRuleAnswersIsOff() {
        val copy = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "", "",
            listOf(app.unbraid.data.TsDnsRoute("corp.example", listOf(app.unbraid.data.TsDnsServer("100.64.0.53", true, false)))))
        val s = setup.copy(home = app.unbraid.data.Home(tailscale = true, tsDns = copy), sites = mapOf("wiki.corp.example" to "it", "example.com" to "it"))
        assertEquals(mapOf("example.com" to "it"), Sites.applied(s))
        assertEquals("Not applied: a DNS rule answers this name (names ending in corp.example)", siteState(s, "wiki.corp.example"))
        assertEquals(s.sites, Sites.applied(s.copy(prefs = s.prefs.copy(tailnetDns = false))))
    }

    /**
     * A copy whose sign-in is in doubt refuses its names: a website under one is off for that rule, as over a confirmed
     * copy, and the name is refused rather than handed to the default route's provider.
     */
    @Test fun aNameUnderAnUnconfirmedTailnetCopyIsOff() {
        val copy = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "example.com", "userid:1",
            listOf(app.unbraid.data.TsDnsRoute("corp.example", listOf(app.unbraid.data.TsDnsServer("100.64.0.53", true, false)))),
            confirmed = false)
        val s = setup.copy(home = app.unbraid.data.Home(tailscale = true, tsDns = copy), sites = mapOf("wiki.corp.example" to "it", "example.com" to "it"))
        assertEquals(mapOf("example.com" to "it"), Sites.applied(s))
        assertEquals("Not applied: a DNS rule answers this name (names ending in corp.example)", siteState(s, "wiki.corp.example"))
        // The rule is there but refuses the name (no tunnel), rather than asking it through the default route.
        val refused = app.unbraid.data.DnsRules.answer("wiki.corp.example", s)!!
        assertEquals("", refused.rule.via)
        assertFalse(refused.placed)
        // Confirmed again, the same rule answers it through Tailscale; the website stays off either way.
        val back = app.unbraid.data.DnsRules.answer("wiki.corp.example", s.copy(home = s.home.copy(tsDns = copy.copy(confirmed = true))))!!
        assertEquals("100.64.0.53", back.rule.server)
        assertTrue(back.placed)
        assertEquals(mapOf("example.com" to "it"), Sites.applied(s.copy(home = s.home.copy(tsDns = copy.copy(confirmed = true)))))
    }
}
