package app.unbraid

import app.unbraid.data.DnsRule
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.stats.Collector
import app.unbraid.stats.Stats
import app.unbraid.vpn.Compiler
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which exit a connection is counted under, and whether a name is one of your own DNS rules'. */
class StatsTest {
    private val rule = DnsRule("lan", "192.168.1.1", "ts")
    private val setup = Setup(
        routes = listOf(Route("it", Location("nord", 106, "IT", "Italy")), Route("ts", tsExit = "100.64.0.1")),
        defaultRoute = "it", apps = mapOf("com.a" to "it"),
        home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")), prefs = Prefs(dnsRules = listOf(rule)),
    )
    private val tags = mapOf("it" to "r-it", "ts" to Compiler.TS_TAG)

    /**
     * A name a rule of yours answers goes through the home tunnel that rule chose, never through its app's exit and never
     * as Direct. A setup without rules, or a rule that can't run, counts as it always did.
     */
    @Test fun aRulesNameCountsAsTheHomeTunnel() {
        assertTrue(Collector.ruled("printer.lan", setup) != null)
        // A Tailscale exit route's tag, the home WireGuard's, and an unnamed one: all the home tunnel's for that name.
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.TS_TAG, "it", tags, ruled = Collector.ruled("printer.lan", setup) != null))
        assertEquals(Stats.HOME, Collector.exitOf("home-wg", "it", tags, ruled = true))
        // Any other name keeps its app's exit, as before.
        assertFalse(Collector.ruled("example.com", setup) != null)
        assertEquals("it", Collector.exitOf("r-it", "it", tags, ruled = Collector.ruled("example.com", setup) != null))
        // A rule whose tunnel can't reach its server answers nothing: no connection of its exists to count anywhere.
        assertFalse(Collector.ruled("printer.lan", setup.copy(home = Home(tailscale = true, subnets = emptyList()))) != null)
        // A setup without rules counts exactly as it did.
        assertFalse(Collector.ruled("printer.lan", setup.copy(prefs = Prefs())) != null)
        assertFalse(Collector.ruled(null, setup) != null)
        // Read as the engine reports a name: any case, a final dot or not.
        assertTrue(Collector.ruled("Printer.LAN.", setup) != null)
    }

    /** The engine's tag says which tunnel: a rule's name only tells the home tunnel from a Tailscale exit on the one tag. */
    @Test fun theTagDecidesARulesNameNever() {
        assertEquals("it", Collector.exitOf("r-it", "it", tags, ruled = true))
        assertEquals(app.unbraid.data.DIRECT, Collector.exitOf(null, "it", tags, ruled = true))
        assertEquals(app.unbraid.data.DIRECT, Collector.exitOf("direct", "it", tags, ruled = true))
        // Unruled, the same Tailscale tag stays the app's Tailscale exit.
        assertEquals("ts", Collector.exitOf(Compiler.TS_TAG, "ts", tags))
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.TS_TAG, "ts", tags, ruled = true))
        // NetBird's tag the same.
        val nb = mapOf("nb" to Compiler.NB_TAG)
        assertEquals("nb", Collector.exitOf(Compiler.NB_TAG, "nb", nb))
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.NB_TAG, "nb", nb, ruled = true))
    }

    /** A name a rule of yours answers counts under its tunnel, never under a routed website above it (round 2). */
    @Test fun aRulesNameIsNoWebsitesInStats() {
        val s = setup.copy(sites = mapOf("example.com" to "it"), prefs = Prefs(dnsRules = listOf(DnsRule("office.example.com", "192.168.1.1", "ts"))))
        val sites = setOf("example.com")
        assertEquals(null, Collector.siteOf("pc.office.example.com", sites, Collector.ruled("pc.office.example.com", s) != null))
        assertEquals("example.com", Collector.siteOf("www.example.com", sites, Collector.ruled("www.example.com", s) != null))
        // Without rules, the website as before.
        assertEquals("example.com", Collector.siteOf("pc.office.example.com", sites, Collector.ruled("pc.office.example.com", s.copy(prefs = Prefs())) != null))
    }

    @Test fun siteLookupAgreesWithTheMostSpecificWebsite() {
        val sites = setOf("example.com", "api.example.com", "example.net")
        for (host in listOf("example.com", "WWW.Example.Com.", "API.example.com", "v2.Api.Example.COM..",
            "notexample.com", "notapi.example.com", "example.com.evil.net", "example.org", "com", "192.0.2.1", "")) {
            assertEquals(host, Sites.match(host, sites), Collector.siteOf(host, sites, ruled = false))
        }
        assertEquals(null, Collector.siteOf(null, sites, ruled = false))
        assertEquals(null, Collector.siteOf("api.example.com", sites, ruled = true))
        assertEquals(null, Collector.siteOf("example.com", emptySet(), ruled = false))
    }

    @Test fun newPeersLookUpKeysWithoutScanningTheWebsiteList() {
        val keys = (1..5_000).associate { "site$it.example" to "it" }.keys
        var probes = 0
        val sites = object : Set<String> by keys {
            override fun iterator(): Iterator<String> = error("Scanned the website list")
            override fun contains(element: String): Boolean { probes++; return element in keys }
        }
        for (i in 1..200) assertEquals(null, Collector.siteOf("192.0.2.$i", sites, ruled = false))
        assertEquals(800, probes)
    }

    @Test fun aNamedTailnetPeerCountsAsHome() {
        val domain = "nas.tail.ts.net"
        val rule = "domain_suffix=ts.net && ip_cidr=100.100.0.0/16"
        val domains = Compiler.tsDomains(setup.home, null)
        val address = Collector.tailnetOverlap(rule, domain, domains)
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.TS_TAG, "ts", tags, byAddress = address))
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.TS_TAG, "ts", tags, byAddress = address, node = "node:x"))
        assertTrue(Collector.tailnetOverlap(rule.replace("ts.net", "[ts.net tail.ts.net]"), domain, Compiler.tsDomains(setup.home, "tail.ts.net")))
        assertFalse(Collector.tailnetOverlap(rule, "other.example", domains))
        assertFalse(Collector.tailnetOverlap(rule, domain, listOf("private.example")))
        assertFalse(Collector.tailnetOverlap("domain_suffix=ts.net", domain, domains))
        assertFalse(Collector.tailnetOverlap("domain_suffix=other.example && ip_cidr=100.100.0.0/16", domain, domains))
    }

    @Test fun aTailnetAddressStaysHomeDuringANodeTest() {
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.TS_TAG, "ts", tags, byAddress = true, node = "ts:100.64.0.5"))
    }

    /** During a Tailscale node test, a rule's names stay the home's. */
    @Test fun aRulesNameStaysHomeDuringANodeTest() {
        assertEquals(Stats.HOME, Collector.exitOf(Compiler.TS_TAG, "ts", tags, ruled = true, node = "node:x"))
        assertEquals("node:x", Collector.exitOf(Compiler.TS_TAG, "ts", tags, node = "node:x"))
    }

    /** A Headscale tailnet's own names are the tailnet's while Reach your tailnet is on, a rule's ending above them or not. */
    @Test fun theTailnetsNamesAreNoRulesInStats() {
        val hs = setup.copy(home = setup.home.copy(tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example"),
            prefs = Prefs(dnsRules = listOf(DnsRule("example", "192.168.1.1", "ts"))))
        assertFalse(Collector.ruled("api.corp.example", hs, "corp.example") != null)
        assertTrue(Collector.ruled("api.other.example", hs, "corp.example") != null)
    }

    /** A tailnet rule may ask a public server through the default route: its names count under that route; one asked in the tailnet, under the home. */
    @Test fun aNameAskedThroughTheDefaultRouteCountsUnderIt() {
        fun counted(server: TsDnsServer, tags: Map<String, String> = this.tags, node: String? = null): String {
            val s = setup.copy(defaultRoute = "ts", prefs = Prefs(), home = setup.home.copy(
                tsDns = TailnetDns("https://controlplane.tailscale.com", "example.com", "u", listOf(TsDnsRoute("corp.example", listOf(server))))))
            return Collector.exitOf(Compiler.TS_TAG, "it", Collector.ruled("www.corp.example", s)!!, s, tags, byAddress = false, node = node)
        }
        assertEquals("ts", counted(TsDnsServer("8.8.4.4", false, false)))
        assertEquals(Stats.HOME, counted(TsDnsServer("100.64.0.2", true, false)))
        // The default route can't run now, so the engine asked in the tailnet: the home's, also while a node is tested.
        assertEquals(Stats.HOME, counted(TsDnsServer("8.8.4.4", false, false), tags - "ts", node = "node:100.64.0.9"))
        // No rule: the app's own route, as before.
        assertEquals("it", Collector.exitOf("r-it", "it", null, setup, tags, byAddress = false, node = null))
    }
}
