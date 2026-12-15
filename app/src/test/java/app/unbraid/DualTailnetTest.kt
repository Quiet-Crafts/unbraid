package app.unbraid

import app.unbraid.data.*
import app.unbraid.stats.Collector
import app.unbraid.stats.SpeedTest
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class DualTailnetTest {
    private val address = "100.72.0.9/32"
    private val other = TailnetAccount("b", "Second", "https://control.example",
        suffix = "extra.example", splitDns = listOf(TsDnsRoute("private.local", emptyList())),
        searchDomains = listOf("search.example"))
    private fun input(account: TailnetAccount = other, first: Boolean = true, suffix: String = "one.ts.net") =
        Compiler.Input(Setup(routes = emptyList(), defaultRoute = DIRECT,
            home = Home(tailscale = first, tailnets = listOf(account))), emptyMap(), "app.example", false,
            "state/tailscale", "cache", suffix, 12345 to "fixture")
    private fun config(i: Compiler.Input) = Json.parseToJsonElement(Compiler.compile(i)).jsonObject
    private fun JsonObject.rules(section: String) = getValue(section).jsonObject.getValue("rules").jsonArray.map { it.jsonObject }
    private fun JsonObject.str(name: String) = get(name)?.jsonPrimitive?.content
    private fun JsonObject.list(name: String) = get(name)?.jsonArray.orEmpty().map { it.jsonPrimitive.content }

    @Test fun pendingGetsOnlyAnEndpointAndBothPeerPathsAreDenied() {
        val c = config(input())
        val endpoints = c.getValue("endpoints").jsonArray.map { it.jsonObject }
        assertEquals(listOf(Compiler.TS_TAG, "ts-b"), endpoints.map { it.str("tag") })
        val b = endpoints.last()
        assertEquals("state/tailscale-more/b", b.str("state_directory"))
        assertEquals(other.controlUrl, b.str("control_url"))
        assertEquals("false", b.str("accept_routes"))
        assertFalse(b.str("hostname").isNullOrBlank())
        assertNull(b["exit_node"])
        assertNull(b["auth_key"])
        for (section in listOf("route", "dns")) {
            val rules = c.rules(section)
            assertEquals(listOf(Compiler.TS_TAG, "ts-b"), rules.first().list("inbound"))
            assertEquals("reject", rules.first().str("action"))
            assertTrue(rules.drop(1).none { "ts-b" in it.toString() })
        }
        assertFalse("ts-b" in c.getValue("inbounds").toString())
        assertFalse("ts-b" in c.getValue("dns").jsonObject.getValue("servers").toString())
    }

    @Test fun reservationsPrecedeRoutingAndFollowEveryResolve() {
        for (state in TailnetState.entries) {
            val account = other.copy(state = state, confirmed = listOf("100.72.0.10/32"), disputed = listOf("100.72.0.11/32"),
                identity = TailnetIdentity("https://different.example", "net", "user"))
            val c = Json.parseToJsonElement(Compiler.forEngine(input(account))).jsonObject
            val rules = c.rules("route")
            fun refused(r: JsonObject) = r.str("action") == "reject" &&
                r.list("ip_cidr").containsAll(listOf("100.64.0.0/10", "fd7a:115c:a1e0::/48"))
            assertTrue(rules.any { it.str("action") == "resolve" })
            assertTrue(rules.takeWhile { it["outbound"] == null && it.str("action") != "hijack-dns" }.any(::refused))
            rules.forEachIndexed { n, r -> if (r.str("action") == "resolve") assertTrue(refused(rules[n + 1])) }
        }
    }

    @Test fun onlyFirstLearnedSuffixCanBeAnsweredAndConflictsLoseInEitherOrder() {
        for ((a, b) in listOf("one.ts.net" to "two.ts.net", "two.ts.net" to "one.ts.net",
            "one.ts.net" to "sub.one.ts.net", "sub.one.ts.net" to "one.ts.net", "one.ts.net" to "one.ts.net")) {
            val i = input(reviewed.copy(suffix = b.uppercase() + "."), suffix = a)
            assertNull(Compiler.searchDomain(i))
            val c = live(pair(i.setup), a)
            for (name in listOf(b, "unrelated.ts.net", "private.local", "search.example"))
                assertTrue(lookups(c, "host.$name").isEmpty())
            if (Sites.under(a, b)) assertTrue(lookups(c, "host.$a").isEmpty())
            else assertEquals(listOf("dns-tailnet"), lookups(c, "host.$a"))
            assertTrue(c.rules("dns").takeWhile { it.str("action") == "reject" }
                .any { JsonPrimitive("ts.net").toString() in it.toString() })
        }
    }

    @Test fun extraAloneNeverEnablesHomeOrAnExit() {
        val i = input(first = false)
        val c = config(i)
        assertFalse(i.setup.directOnly)
        assertFalse(Compiler.TS_TAG in c.toString())
        assertNull(Compiler.tailscaleRouting(i))
        assertTrue(c.rules("dns").any { "ts.net" in it.list("domain_suffix") && it.str("action") == "reject" })
        val route = Route("named", tsExit = "node", tsTailnet = other.id)
        val named = Compiler.Input(i.setup.copy(routes = listOf(route), defaultRoute = route.id), emptyMap(),
            "app.example", false, "state/tailscale", "cache")
        assertTrue(route.id in Compiler.refused(named))
        assertNull(Compiler.tailscaleRouting(named))
        assertFalse(Compiler.TS_TAG in config(named).toString())
    }

    @Test fun onlyDualModeRefusesPeerDnsAtStartup() {
        val i = Compiler.Input(Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(tailscale = true)),
            emptyMap(), "app.example", false, "state/tailscale", "cache", "one.ts.net")
        assertTrue(i.engineConfig() == Compiler.compile(i))
        assertEquals("one.ts.net", Compiler.searchDomain(i))
        val rules = Json.parseToJsonElement(input().engineConfig()).jsonObject.rules("dns")
        assertEquals("reject", rules.first().str("action"))
        assertEquals(listOf(Compiler.TS_TAG, "ts-b"), rules.first().list("inbound"))
    }

    // Follow the first matching rule, recording every resolver selected before a terminal answer.
    private fun lookups(c: JsonObject, name: String, type: String = "A"): List<String> {
        fun matches(r: JsonObject): Boolean {
            val names = r.list("domain") + r.list("domain_suffix")
            val hit = if (r.str("type") == "logical") {
                val parts = r["rules"]!!.jsonArray.map { matches(it.jsonObject) }
                if (r.str("mode") == "and") parts.all { it } else parts.any { it }
            } else "inbound" !in r && "package_name" !in r &&
                ("query_type" !in r || type in r.list("query_type")) &&
                (names.isEmpty() || name in r.list("domain") || r.list("domain_suffix").any {
                    if (it.startsWith(".")) name.endsWith(it) else Sites.under(name, it)
                })
            return hit != (r.str("invert") == "true")
        }
        val calls = mutableListOf<String>()
        for (r in c.rules("dns").filter(::matches)) {
            r.str("server")?.let(calls::add)
            if (r.str("action") != "evaluate") {
                if (calls.isEmpty()) assertEquals("reject", r.str("action"))
                return calls
            }
        }
        return calls + c.getValue("dns").jsonObject.str("final")!!
    }

    private fun live(s: Setup, suffix: String? = "one.ts.net") = Json.parseToJsonElement(
        Compiler.Input(s, emptyMap(), "app.example", false, "state/tailscale", "cache", suffix).engineConfig()).jsonObject

    @Test fun nasStaysBlockedWithAndWithoutTheSecondAccount() {
        val s = input().setup.copy(sites = mapOf("nas.one.ts.net" to BLOCK))
        for (h in listOf(s.home, s.home.copy(tailnets = emptyList()))) {
            val c = live(s.copy(home = h))
            assertTrue(lookups(c, "nas.one.ts.net").isEmpty())
            assertEquals(if (h.tailnets.isEmpty()) listOf("dns-tailnet") else emptyList(), lookups(c, "other.one.ts.net"))
        }
    }

    private val unsafe = listOf("com", "net", "org", "dev", "co.uk", "arpa", "in-addr.arpa", "ip6.arpa")
    private val reviewed = other.copy(state = TailnetState.Confirmed, reserved = listOf(address),
        identity = TailnetIdentity(other.controlUrl!!, "network", "user"))

    private val firstServer = "https://controlplane.tailscale.com"
    private fun pair(s: Setup): Setup {
        val dns = s.home.tsDns ?: TailnetDns(firstServer, "first", "a", emptyList())
        val account = s.home.tailnets.single().copy(homeIdentity = TailnetIdentity(dns.controlUrl, dns.tailnet, dns.user))
        return s.copy(home = s.home.copy(tsDns = dns, tailnets = listOf(account)))
    }

    @Test fun browserCanReachEitherControlServerThroughOldAndCurrentNameClaims() {
        val host = "login.lab.example"
        val server = "https://$host:8443/path"
        val lab = TailnetIdentity(server, host, "lab")
        val official = TailnetIdentity(firstServer, "team", "member")
        val stale = listOf("LAB.EXAMPLE.", host, "tailscale.com", "private.example")
        for (labFirst in listOf(false, true)) for (state in TailnetState.entries) {
            val (one, two) = if (labFirst) lab to official else official to lab
            val account = reviewed.copy(controlUrl = two.server, identity = two, homeIdentity = one,
                state = if (labFirst) TailnetState.Confirmed else state,
                firstSignedOut = labFirst && state == TailnetState.SignedOutBlocked,
                firstReviewPending = labFirst && state == TailnetState.Pending,
                suffix = if (labFirst) "team.ts.net" else host, suffixHistory = stale,
                firstDomains = stale, firstDns = stale, searchDomains = stale,
                splitDns = stale.map { TsDnsRoute(it, emptyList()) })
            val s = input(account).setup
            val h = s.home.copy(tsControlUrl = one.server, tailscale = !account.firstSignedOut,
                tsDns = TailnetDns(one.server, one.network, one.user, emptyList()))
            val setup = s.copy(home = h, prefs = Prefs(tailnetDns = true))
            val suffix = if (labFirst) host else "team.ts.net"
            val c = live(setup, suffix)
            val (dns, routes) = RoutingProbe.compiled(setup.copy(routes = listOf(Route("provider")),
                defaultRoute = "provider"), suffix)
            for (name in listOf(host, "lab.example", "controlplane.tailscale.com", "login.tailscale.com")) {
                assertEquals("$labFirst $state $name", listOf("local"), lookups(c, name, "TXT"))
                assertTrue(lookups(c, name).isNotEmpty())
                // A browser may still be using a cached fake address after sign-out.
                assertEquals("fake", RoutingProbe.lookup(dns, "app.browser", name, "A"))
                assertEquals("r-provider", RoutingProbe.dial(routes, dns, "app.browser", name, kept = "fake", port = 8443).first)
            }
            assertTrue(lookups(c, "device.lab.example").isEmpty())
            assertEquals("reject", RoutingProbe.dial(routes, dns, "app.browser", "device.lab.example", kept = "fake").first)
            assertTrue(lookups(c, "device.private.example").isEmpty())
            assertTrue(lookups(c, "device.other.ts.net").isEmpty())
        }
    }

    @Test fun customControlUnderTsNetDoesNotOpenAnyOtherTsNetName() {
        val name = "login.private.ts.net"
        val c = live(input(other.copy(controlUrl = "https://$name")).setup)
        assertTrue(lookups(c, name).isNotEmpty())
        assertTrue(lookups(c, "private.ts.net").isNotEmpty())
        assertTrue(lookups(c, "device.private.ts.net").isEmpty())
    }

    @Test fun publicEndingsAndReverseRootsNeverEnterDualRefusals() {
        for (account in listOf(other, reviewed)) {
            val a = account.copy(suffix = "CO.UK.", searchDomains = unsafe + "legit.example",
                splitDns = unsafe.map { TsDnsRoute(it, emptyList()) }, firstDomains = unsafe)
            val h = input(a).setup.home.copy(tsDns = TailnetDns("https://controlplane.tailscale.com", "", "", a.splitDns))
            val c = live(input(a).setup.copy(home = h, prefs = Prefs(tailnetDns = true)))
            for (name in listOf("www.google.com", "bbc.co.uk", "10.1.2.3.in-addr.arpa", "0.ip6.arpa"))
                assertEquals(name, listOf("local"), lookups(c, name, "TXT"))
            for (section in listOf("route", "dns")) assertTrue(c.rules(section).filter { it.str("action") == "reject" }.flatMap { it.list("domain_suffix") }.none { it in unsafe })
            if (account == reviewed) assertTrue(lookups(c, "host.legit.example").isEmpty())
        }
    }

    private val binding = TsBinding("ts-b", 1, 1, null, null, emptySet())
    private fun report(ips: List<String>) = TsAccountStatus(binding, "Running",
        groups = listOf(TsGroup("", "", ips.map { TsPeer(it, "", "", "", listOf(it), true, false, false, false, 0) })))

    @Test fun pendingLoginCannotLearnNamesOrErasePriorReservations() {
        val dns = TsDns.Live(TailnetDns(other.controlUrl!!, "network", "user", emptyList()), "new.example",
            unsafe + "search.example", setOf("split.example", "co.uk"))
        val status = report(emptyList()).copy(suffix = "new-status.example", dns = dns, dnsReady = true)
        val account = other.copy(suffix = "own.example", suffixHistory = listOf("status.example"),
            splitDns = emptyList(), searchDomains = emptyList())
        for (state in listOf(TailnetState.Pending, TailnetState.SignedOutBlocked)) {
            val saved = input(account.copy(state = state)).setup
            assertSame(saved, status.copy(dns = null, dnsReady = false).reserveIn(saved))
            assertSame(saved, status.reserveIn(saved))
            val c = live(saved)
            assertTrue(lookups(c, "host.own.example").isEmpty())
            assertTrue(lookups(c, "host.status.example").isEmpty())
            for (name in listOf("search.example", "split.example", "bbc.co.uk", "www.google.com"))
                assertEquals(listOf("local"), lookups(c, name, "TXT"))
        }
    }

    @Test fun confirmedPeersNeverChangeEitherCompiledConfig() {
        val s = input(reviewed).setup
        val before = live(s)
        for (tag in listOf(Compiler.TS_TAG, "ts-b")) for (n in 1..50) {
            val status = report((1..n).map { "100.72.1.$it" }).copy(binding = TsBinding(tag, 1, 1, null, null, emptySet()))
            val saved = status.reserveIn(s)
            assertSame(s, saved)
            assertEquals(n, status.newAddressCount(s.home))
            assertTrue(before == live(saved))
        }
        assertTrue(before.rules("route").takeWhile { it["outbound"] == null }
            .any { "100.64.0.0/10" in it.list("ip_cidr") && it.str("action") == "reject" })
    }

    @Test fun firstAccountOnlyKeepsReviewedUndisputedAddresses() {
        val first = TailnetIdentity(other.controlUrl!!, "first", "a")
        val own = "100.72.0.8/32"
        val shared = "100.72.0.10/32"
        val account = reviewed.copy(homeIdentity = first, disputed = listOf(shared))
        val h = input(account).setup.home.copy(tsControlUrl = first.server, tsDualList = listOf(own, shared, address),
            tsDns = TailnetDns(first.server, first.network, first.user, emptyList()))
        val s = input(account).setup.copy(home = h)
        val c = live(s)
        val set = c.getValue("route").jsonObject.getValue("rule_set").jsonArray.single().jsonObject
        val guard = set.getValue("rules").jsonArray.single().jsonObject
        assertEquals("and", guard.str("mode"))
        val terms = guard["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("100.64.0.0/10", "fd7a:115c:a1e0::/48"), terms.first().list("ip_cidr"))
        assertEquals("true", terms.last().str("invert"))
        assertEquals(listOf(own), terms.last().list("ip_cidr"))
        assertTrue(c.rules("route").takeWhile { it["outbound"] == null }.any {
            it.str("action") == "reject" && set.str("tag") in it.list("rule_set")
        })
        for (tag in listOf(Compiler.TS_TAG, "ts-b")) {
            val status = report((1..50).map { "100.72.1.$it" }).copy(binding = TsBinding(tag, 1, 1, null, null, emptySet()))
            assertTrue(c == live(status.reserveIn(s)))
        }
    }

    @Test fun pendingAlwaysClosesBothRangesButKeepsTypedHomeSubnets() {
        val s = input(other.copy(splitDns = emptyList(), searchDomains = emptyList())).setup
        val setup = s.copy(home = s.home.copy(subnets = listOf("192.168.3.0/24", "100.72.0.0/16")))
        val installed = live(setup)
        val rules = installed.rules("route")
        val first = rules.first { "ip_cidr" in it }
        assertEquals("reject", first.str("action"))
        assertEquals(listOf("100.64.0.0/10", "fd7a:115c:a1e0::/48"), first.list("ip_cidr"))
        assertEquals(listOf("192.168.3.0/24"), rules.filter { it.str("outbound") == Compiler.TS_TAG }
            .flatMap { it.list("ip_cidr") }.distinct())
        assertTrue(lookups(installed, "host.one.ts.net").isEmpty())
        val status = report((0..5000).map { "100.72.${it / 256}.${it % 256}" })
        assertSame(setup, status.reserveIn(setup))
        assertEquals(installed, live(setup))
        assertTrue(lookups(installed, "0.16.72.100.in-addr.arpa", "PTR").isEmpty())
        assertTrue(lookups(installed, "1.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa", "PTR").isEmpty())
    }

    private fun withRule(server: String) = live(pair(input(reviewed).setup).let {
        it.copy(home = it.home.copy(tsDualList = listOf("100.72.0.8/32")),

        prefs = Prefs(dnsRules = listOf(DnsRule("rule.example", server, "ts")))) })

    @Test fun userDnsResolveIsImmediatelyFollowedByReservationCheck() {
        val rules = withRule("100.72.0.8").rules("route")
        val n = rules.indexOfFirst { it.str("action") == "resolve" && it.str("server") == "dns-rule-0" }
        assertTrue(n >= 0)
        assertEquals("reject", rules[n + 1].str("action"))
        assertTrue("tailnet-reserved" in rules[n + 1].list("rule_set"))
    }

    @Test fun oldStandInsCannotResolveProtectedNames() {
        val rules = withRule("100.72.0.8").rules("route")
        val resolve = rules.indexOfFirst { it.str("action") == "resolve" }
        assertTrue(resolve > 0)
        assertTrue(rules.take(resolve).any { it.str("action") == "reject" &&
            it.list("domain_suffix").containsAll(listOf("extra.example", "ts.net")) })
    }

    @Test fun reservedRuleServerHasNoTransportOrFallback() {
        val c = withRule(address.substringBefore('/'))
        assertTrue(lookups(c, "host.rule.example", "TXT").isEmpty())
        assertFalse("dns-rule-0" in c.toString())
    }

    @Test fun firstSplitNamesArePrivateEvenWithTailnetRulesOff() {
        val s = input().setup
        val dns = TailnetDns("https://controlplane.tailscale.com", "", "", listOf(TsDnsRoute("first.example", emptyList())))
        val c = live(s.copy(home = s.home.copy(tsDns = dns), prefs = Prefs(tailnetDns = false)))
        assertTrue(lookups(c, "host.first.example", "TXT").isEmpty())
    }

    @Test fun blockedExitAloneCannotCreateFirstProbeUser() {
        val r = Route("exit", tsExit = "node")
        val s = input(first = false).setup.copy(routes = listOf(r), defaultRoute = r.id)
        assertTrue(s.tailscale)
        val c = config(Compiler.Input(s, emptyMap(), "app.example", false, "state/ts", "cache",
            probe = 12345 to "fixture", blocked = setOf(r.id)))
        assertFalse(Compiler.TS_TAG in c.getValue("inbounds").toString())
    }

    @Test fun stoppedReportCannotReserve() {
        val s = input().setup
        assertSame(s, report(listOf("100.72.1.1")).copy(backendState = "Stopped").reserveIn(s))
    }

    @Test fun signedOutAccountCannotReserve() {
        val s = input(other.copy(state = TailnetState.SignedOutBlocked)).setup
        assertSame(s, report(listOf("100.72.1.1")).reserveIn(s))
    }

    @Test fun websiteBlocksAndExceptionsPrecedeMagicDns() {
        for (state in listOf(TailnetState.Pending, TailnetState.SignedOutBlocked)) {
            val s = input(other.copy(state = state)).setup.copy(sites = mapOf(
                "exact.one.ts.net" to BLOCK, "parent.one.ts.net" to BLOCK, "yes.parent.one.ts.net" to DIRECT,
                "no.yes.parent.one.ts.net" to BLOCK, "yes.extra.example" to DIRECT))
            val c = live(s)
            for (host in listOf("exact.one.ts.net", "parent.one.ts.net", "no.parent.one.ts.net",
                "no.yes.parent.one.ts.net", "yes.extra.example"))
                assertEquals(host, emptyList<String>(), lookups(c, host))
            assertTrue(lookups(c, "yes.parent.one.ts.net").isEmpty())
            val opened = live(pair(s.copy(home = s.home.copy(tailnets = listOf(reviewed)))))
            assertEquals(listOf("dns-tailnet"), lookups(opened, "yes.parent.one.ts.net"))
            assertTrue(lookups(opened, "no.yes.parent.one.ts.net").isEmpty())
        }
    }

    @Test fun bothReportsKeepAllPrivateNamesAcrossSignOutInEitherOrder() {
        for ((a, b) in listOf("one" to "two", "two" to "one")) {
            var s = input(reviewed).setup
            for ((tag, id) in listOf(Compiler.TS_TAG to a, "ts-b" to b)) {
                val domains = (0..TsDns.MAX_ROUTES).map { "split$it.$id.example" } +
                    listOf("rev.$id.in-addr.arpa", "$id.ts.net", ".")
                val routes = domains.joinToString { """{"domain":"$it"}""" }
                val control = if (id == a) "https://controlplane.tailscale.com" else other.controlUrl
                val dns = TsDns.report("""{"available":true,"controlURL":"$control","tailnet":"$id","selfUser":"self","magicDNSSuffix":"$id.ts.net",
                    "routes":[$routes],"searchDomains":["search.$id.example","$id.ts.net"]}""")!!
                assertEquals(TsDns.MAX_ROUTES, dns.rules.routes.size)
                if (id == a) s = pair(TsDns.publish(s, dns.rules, "Running", true))
                s = TsAccountStatus(TsBinding(tag, 1, 1, null, null, emptySet()), "Running", dns = dns).reserveIn(s)
            }
            for (off in listOf(false, true)) {
                val h = if (!off) s.home else s.home.copy(tsDns = null, tailscale = false,
                    tailnets = s.home.tailnets.map { it.copy(state = TailnetState.SignedOutBlocked) })
                val c = live(s.copy(home = h), if (off) null else "$a.ts.net")
                for (id in listOf(a, b)) {
                    for (n in (0..TsDns.MAX_ROUTES).map { "split$it.$id.example" } +
                        listOf("rev.$id.in-addr.arpa", "search.$id.example"))
                        assertEquals(n, if (!off && id == a && !TsDns.isReverse(n)) listOf("dns-tailnet") else emptyList(),
                            lookups(c, "host.$n", "TXT"))
                }
                assertEquals(if (off) emptyList() else listOf("dns-tailnet"), lookups(c, "host.$a.ts.net"))
                assertTrue(lookups(c, "host.$b.ts.net").isEmpty())
                assertEquals(listOf("local"), lookups(c, "public.example", "TXT"))
            }
        }
    }

    private val resolverCases = listOf(
        LEFT, "$RIGHT:53", "fd7a:115c:a1e0::3", "[FD7A:115C:A1E0::4]:53",
        "https://$LEFT/dns-query", "tls://$RIGHT:853", "quic://[FD7A:115C:A1E0::5]:853", "http://$LEFT:80/dns-query",
        "::ffff:$LEFT", "::$RIGHT", "[::ffff:6448:8]:53", "https://[::6448:9]/dns-query",
        "https://[::ffff:$RIGHT]:443/dns-query", "tls://[fd7a:115c:a1e0::3]", "https://$LEFT/dns-query?dns=x",
        "0:0:0:0:0:ffff:6448:8", "100.64.0.0", "100.127.255.255", DnsRules.TAILNET_DNS,
        "resolver.example", "https://resolver.example/dns-query", "", "?", "bad:53", "https://", "   ",
        "HTTPS://$LEFT/dns-query", "1682448392", "0x64480008", "100.72.8", "100.072.000.008",
        "https://user@$LEFT/dns-query", "https://%31%30%30.72.0.8/", "[fe80::1%25eth0]:53",
        "fd7a:115c:a1e0::53",
        "192.0.2.1:bad", "192.0.2.1:65536", "192.0.2.1/32", "[2001:db8::1]junk", "https://192.0.2.1:",
        "https://192.0.2.1@resolver.example/query", "192.0.2.999", "2001:db8:::1", "192.0.2.001",
    ).associateWith { true } + listOf(
        "HTTPS://192.0.2.1/dns-query", "100.63.255.255", "100.128.0.0:53", "192.168.1.53", "2001:db8::1", "[2001:db8::1]:53",
        "https://[2001:db8::1]:443/dns-query", "tls://192.0.2.1:853", "quic://192.0.2.1",
        "http://192.0.2.1/dns-query", "::ffff:192.0.2.1", "[::192.0.2.1]:53", "fd7a:115c:a1e1::1",
    ).associateWith { false }

    private fun magicResolver(address: String, approved: Boolean): Setup {
        val h = reviewedHome().copy(tsSuffixAllowed = "home.example".takeIf { approved })
        val dns = TsDns.report("""{"available":true,"controlURL":"${h.tsControlUrl}","tailnet":"first","selfUser":"a","magicDNSSuffix":"home.example",
            "routes":[{"domain":"home.example","resolvers":[{"addr":"$address"}]}]}""")!!
        return TsAccountStatus(TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()), "Running", dns = dns)
            .reserveIn(input().setup.copy(home = h.copy(tsDns = h.tsDns!!.copy(routes = dns.rules.routes))))
    }

    @Test fun reportedMagicAloneDoesNotExemptTheBuiltInResolver() {
        for (addr in listOf(DnsRules.TAILNET_DNS, "[fd7a:115c:a1e0::53]:53")) {
            val s = magicResolver(addr, false)
            assertTrue(addr, "home.example" in s.home.tailnets.single().firstPeerDns)
            assertTrue(lookups(live(s, "home.example"), "x.home.example", "TXT").isEmpty())
        }
    }

    @Test fun approvedMagicAcceptsBothBuiltInResolversLiveAndSaved() {
        for (addr in listOf(DnsRules.TAILNET_DNS, "[fd7a:115c:a1e0::53]:53", "https://[FD7A:115C:A1E0:0:0:0:0:53]/")) {
            val s = magicResolver(addr, true)
            assertFalse(addr, "home.example" in s.home.tailnets.single().firstPeerDns)
            assertEquals(addr, listOf("dns-tailnet"), lookups(live(s, "home.example"), "x.home.example", "TXT"))
        }
    }

    @Test fun liveResolverFormsAreCheckedBeforeSavingInEitherOrder() {
        for (home in listOf(reviewedHome(), reviewedHome(RIGHT, LEFT))) {
            val routes = resolverCases.keys.mapIndexed { i, addr ->
                """{"domain":"d$i.example","resolvers":[{"addr":"$addr"}]}"""
            } + """{"domain":"home.example","resolvers":[{"addr":"https://[::ffff:100.100.100.100]/dns-query"}]}"""
            val dns = TsDns.report("""{"available":true,"controlURL":"${home.tsControlUrl}","tailnet":"first","selfUser":"a","magicDNSSuffix":"home.example",
                "routes":[${routes.joinToString()}]}""")!!
            val saved = TsAccountStatus(TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()), "Running", dns = dns)
                .reserveIn(Setup(home = home.copy(tsSuffixAllowed = "home.example"))).home.tailnets.single()
            resolverCases.entries.forEachIndexed { i, (addr, blocked) ->
                assertEquals(addr, blocked, "d$i.example" in saved.firstPeerDns)
            }
            assertFalse("home.example" in saved.firstPeerDns)
            // Compile just the live reservations, without any of the displayed resolver rows.
            val setup = input().setup.copy(home = home.copy(tailnets = listOf(saved), tsSuffixAllowed = "home.example"))
            val config = live(setup, "home.example")
            resolverCases.entries.forEachIndexed { i, (addr, blocked) ->
                assertEquals(addr, if (blocked) emptyList() else listOf("dns-tailnet"), lookups(config, "x.d$i.example", "TXT"))
            }
            assertEquals(listOf("dns-tailnet"), lookups(config, "x.home.example", "TXT"))
            assertTrue(lookups(live(setup.copy(home = setup.home.copy(tsSuffixAllowed = null)), "home.example"),
                "x.home.example", "TXT").isEmpty())
        }
    }

    @Test fun savedResolverFormsAreCheckedAtCompileInEitherOrder() {
        for (home in listOf(reviewedHome(), reviewedHome(RIGHT, LEFT))) {
            val routes = resolverCases.keys.mapIndexed { i, addr ->
                TsDnsRoute("d$i.example", listOf(TsDnsServer(addr, false, false)))
            } + TsDnsRoute("home.example", listOf(TsDnsServer("[::ffff:100.100.100.100]:53", false, false)))
            val s = input().setup.copy(home = home.copy(tsSuffixAllowed = "home.example",
                tsDns = home.tsDns!!.copy(routes = routes)))
            val config = live(s, "home.example")
            resolverCases.entries.forEachIndexed { i, (addr, blocked) ->
                assertEquals(addr, if (blocked) emptyList() else listOf("dns-tailnet"), lookups(config, "x.d$i.example", "TXT"))
            }
            assertEquals(listOf("dns-tailnet"), lookups(config, "x.home.example", "TXT"))
            assertTrue(lookups(live(s.copy(home = s.home.copy(tsSuffixAllowed = null)), "home.example"),
                "x.home.example", "TXT").isEmpty())
        }
    }

    @Test fun peerResolversAreRefusedRegardlessOfOwnership() {
        for (home in listOf(reviewedHome(), reviewedHome(RIGHT, LEFT))) {
            val resolvers = listOf(LEFT, RIGHT, UNKNOWN, SHARED, "fd7a:115c:a1e0::3", "[FD7A:115C:A1E0::4]:53", "$LEFT:53")
            val routes = resolvers.mapIndexed { n, ip -> TsDnsRoute("peer$n.example", listOf(TsDnsServer(ip, false, false))) } +
                TsDnsRoute("lan.example", listOf(TsDnsServer("192.168.1.53", true, false))) +
                TsDnsRoute("public.example", listOf(TsDnsServer("203.0.113.53", false, false))) +
                TsDnsRoute("home.example", listOf(TsDnsServer(DnsRules.TAILNET_DNS, true, false)))
            val account = home.tailnets.single().copy(firstDns = routes.map { it.names })
            val s = input().setup.copy(home = home.copy(tsSuffixAllowed = "home.example", tailnets = listOf(account),
                tsDns = home.tsDns!!.copy(routes = routes)))
            val c = live(s, "home.example")
            for (name in listOf("lan", "public", "home"))
                assertEquals(listOf("dns-tailnet"), lookups(c, "host.$name.example", "TXT"))
            for (n in resolvers.indices) assertTrue(resolvers[n], lookups(c, "host.peer$n.example", "TXT").isEmpty())
        }
    }

    @Test fun livePeerResolverChangeClosesEvenBeyondBothDisplayCaps() = withStore { store, reopen, _ ->
        val s = pair(input(reviewed).setup)
        assertTrue(store.update { s })
        val otherRoutes = (1..TsDns.MAX_ROUTES).joinToString { """{"domain":"a$it.example"}""" }
        val lan = """{"addr":"192.168.1.53","tailnet":true}"""
        val servers = List(TsDns.MAX_SERVERS) { lan }.joinToString()
        fun update(last: String): Boolean {
            val dns = TsDns.report("""{"available":true,"controlURL":"$firstServer","tailnet":"first","selfUser":"a",
                "routes":[$otherRoutes,{"domain":"a.example","resolvers":[$servers,{"addr":"$last"}]},
                {"domain":"z.example","resolvers":[$lan,{"addr":"$last"}]}],"searchDomains":["z.example"]}""")!!
            assertEquals(TsDns.MAX_SERVERS, dns.rules.routes.single { it.names == "a.example" }.servers.size)
            assertTrue(dns.rules.routes.none { it.names == "z.example" })
            val status = report(emptyList()).copy(binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()), dns = dns)
            var held = false
            assertTrue(status.saveRefusals(store) { held = true })
            assertTrue(store.update { TsDns.publish(it, dns.rules, "Running", true) })
            return held
        }
        for (ip in listOf("192.168.1.54", LEFT, "192.168.1.54")) {
            assertTrue("hold while changing to $ip", update(ip))
            val c = live(reopen().setup.value)
            for (name in listOf("a.example", "z.example"))
                assertEquals(if (ip == LEFT) emptyList() else listOf("dns-tailnet"), lookups(c, "host.$name", "TXT"))
        }
    }

    @Test fun confirmedRulesSwitchAndRecoveryKeepOnlyApprovedMagicWhenOff() {
        val s = pair(input(reviewed.copy(firstDns = listOf("search.example.org"), searchDomains = emptyList())).setup)
        val rules = s.home.tsDns!!.copy(routes = listOf(TsDnsRoute("split.example", emptyList())))
        val on = s.copy(home = s.home.copy(tsDns = rules))
        val off = on.copy(prefs = on.prefs.copy(tailnetDns = false))
        val running = Compiler.Input(on, emptyMap(), "app.example", false, "state/ts", "cache", "one.ts.net")
        val recovered = FakePool.ruled(running, off)
        assertFalse(recovered.setup.prefs.tailnetDns)
        for (setup in listOf(on, off, recovered.setup, on)) {
            val c = live(setup)
            assertEquals(listOf("dns-tailnet"), lookups(c, "nas.one.ts.net", "TXT"))
            for (name in listOf("split.example", "search.example.org"))
                assertEquals(name, if (setup.prefs.tailnetDns) listOf("dns-tailnet") else emptyList(),
                    lookups(c, "host.$name", "TXT"))
        }
    }

    @Test fun approvedChildOverridesOnlyItsOwnRetiredParent() {
        for (home in listOf(reviewedHome(), reviewedHome(RIGHT, LEFT))) {
            val parent = "dept.example"
            val child = "sub.$parent"
            val account = home.tailnets.single().copy(firstDomains = listOf(parent, child, "old.$child"), firstDns = listOf(child))
            for (conflict in listOf(null, parent, child, "extra.$child")) {
                val extra = account.copy(searchDomains = listOfNotNull(conflict))
                val c = live(input().setup.copy(home = home.copy(tailnets = listOf(extra))))
                for (name in listOf(parent, "other.$parent", "old.$child") + listOfNotNull(conflict))
                    assertTrue(name, lookups(c, "host.$name", "TXT").isEmpty())
                val blocked = conflict != null && Sites.under(child, conflict)
                assertEquals(if (blocked) emptyList() else listOf("dns-tailnet"), lookups(c, "host.$child", "TXT"))
            }
        }
    }

    @Test fun firstSplitAndSearchUseHomeUnlessAlsoClaimedByExtra() {
        val s = pair(input(reviewed.copy(searchDomains = listOf("both.example", "sub.first.example"))).setup)
        val rules = s.home.tsDns!!.copy(routes = listOf("first.example", "both.example", "other.ts.net").map { TsDnsRoute(it, emptyList()) })
        val status = report(emptyList()).copy(binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()),
            dns = TsDns.Live(rules, "one.ts.net", listOf("search.first.example", "home.example"), rules.routes.map { it.names }.toSet()))
        val saved = status.reserveIn(s.copy(home = s.home.copy(tsDns = rules)))
        val c = live(saved)
        for (domain in listOf("first.example", "home.example", "one.ts.net"))
            assertEquals(listOf("dns-tailnet"), lookups(c, "host.$domain"))
        for (domain in listOf("both.example", "sub.first.example", "other.ts.net", "extra.example"))
            assertTrue(lookups(c, "host.$domain").isEmpty())
    }

    @Test fun damagedAccountRetainsItsLearnedNameRefusals() {
        val saved = Json.readLocalSetup("""{"home":{"tailnets":[{"id":"b","label":"Other","identity":false,
            "suffix":"extra.example","suffixHistory":["previous.example"],"firstDomains":["first.example"],
            "searchDomains":["search.example"],"splitDns":[{"names":"split.example"}]}]}}""") {}
        val c = live(saved.copy(routes = emptyList(), defaultRoute = DIRECT))
        for (name in listOf("extra", "previous", "first", "search", "split"))
            assertTrue(name, lookups(c, "host.$name.example", "TXT").isEmpty())
    }

    @Test fun reverseOfReservedAddressesNeverNeedsDnsStatus() {
        for (state in listOf(TailnetState.Pending, TailnetState.SignedOutBlocked)) {
            val c = live(input(other.copy(state = state, disputed = listOf("100.72.0.10/32"))).setup)
            for (ip in listOf(9, 10, 11)) assertTrue(lookups(c, "$ip.0.72.100.in-addr.arpa", "PTR").isEmpty())
        }
    }

    @Test fun reviewedAccountKeepsUncappedNamesAcrossSignOut() {
        val i = input(reviewed).setup
        val domains = (0..TsDns.MAX_ROUTES).map { "private$it.example" } + listOf(".", "72.100.in-addr.arpa")
        val live = TsDns.Live(TailnetDns(other.controlUrl!!, "", "", emptyList()), "new.example",
            listOf("query.example"), domains.toSet())
        val report = TsAccountStatus(binding, "Running", dns = live)
        val reserved = report.reserveIn(i)
        assertSame(reserved, report.reserveIn(reserved))
        val saved = reserved.home.tailnets.single()
        assertEquals(listOf(address), saved.reserved)
        assertEquals(TailnetState.Confirmed, saved.state)
        val c = config(input(saved.copy(state = TailnetState.SignedOutBlocked)))
        val refused = c.rules("dns").takeWhile { it.str("action") == "reject" }.flatMap { it.list("domain_suffix") }
        assertTrue(refused.containsAll(domains - "."))
        assertTrue(refused.containsAll(listOf("extra.example", "new.example", "query.example")))
        assertFalse("." in refused)
        assertFalse("ts-b" in c.getValue("endpoints").toString())
    }

    private fun withStore(test: (Store, () -> Store, java.io.File) -> Unit) {
        val dir = kotlin.io.path.createTempDirectory("review").toFile()
        try {
            val key = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            fun open() = Store(dir) { key }
            test(open(), ::open, dir)
        } finally { dir.deleteRecursively() }
    }

    @Test fun unfinishedReviewUsesLiveRawListsAndOneDurableConfirmation() = withStore { store, reopen, dir ->
        val s = input().setup
        val dns = TailnetDns(firstServer, "first", "a", emptyList())
        val h = s.home.copy(tsDns = dns)
        assertTrue(store.update { s.copy(home = h) })
        val unfinished = VpnState().tailnetReview(reopen().setup.value.home)!!
        assertTrue(unfinished.notFinished)
        assertEquals("b", unfinished.forgetId)
        assertNull(unfinished.review)
        val a = report(listOf("100.72.0.8", "100.72.0.9")).copy(dnsReady = true,
            binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()),
            dns = TsDns.Live(dns, null, emptyList(), emptySet()))
        val peer = TsPeer("", "", "", "", listOf("100.72.0.9", "100.72.0.10", "bad"), false, false, false, false, 0)
        val b = report(emptyList()).copy(groups = listOf(TsGroup("", "", listOf(peer))), dnsReady = true,
            dns = TsDns.Live(TailnetDns(other.controlUrl!!, "second", "b", emptyList()), null, emptyList(), emptySet()))
        val state = VpnState().withAccounts(mapOf(Compiler.TS_TAG to a, "ts-b" to b))
        val review = state.tailnetReview(h)!!.review!!
        assertEquals(listOf(address), review.disputed)
        assertEquals(listOf("100.72.0.8/32"), review.homeDevices)
        assertEquals(listOf("100.72.0.10/32"), review.extraDevices)
        assertEquals(TsChange.Changed, state.confirmReview(store, review.copy(disputed = emptyList())))
        assertTrue(dir.resolve("setup.bin.tmp").mkdir())
        assertEquals(TsChange.SaveFailed, state.confirmReview(store, review))
        assertTrue(state.tailnetReview(store.setup.value.home)!!.notFinished)
        assertEquals(TsChange.Done, state.confirmReview(store, review))
        val saved = reopen().setup.value
        assertFalse(state.tailnetReview(saved.home)!!.notFinished)
        val rules = live(saved).rules("route")
        for ((tag, ips) in listOf(Compiler.TS_TAG to review.homeDevices, "ts-b" to review.extraDevices)) {
            assertTrue(rules.any { it.str("outbound") == tag && it.list("ip_cidr") == ips })
        }
        assertTrue(rules.none { it.str("outbound") != null && address in it.list("ip_cidr") })
    }

    @Test fun firstInstallAlreadyRefusesNamesFromTheReview() = withStore { store, reopen, _ ->
        val dns = TailnetDns(firstServer, "first", "a", listOf(TsDnsRoute("both.example", emptyList())))
        val pending = input(other.copy(suffix = null, splitDns = emptyList(), searchDomains = emptyList())).setup.let {
            it.copy(home = it.home.copy(tsDns = dns))
        }
        assertTrue(store.update { pending })
        val first = report(listOf(LEFT)).copy(binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()),
            dnsReady = true, dns = TsDns.Live(dns, null, emptyList(), setOf("both.example")))
        val liveDns = TsDns.Live(TailnetDns(other.controlUrl!!, "second", "b", emptyList()), "extra.example",
            listOf("search.example"), setOf("work.example", "both.example"))
        val extra = report(listOf(RIGHT)).copy(dnsReady = true, dns = liveDns, suffix = "status.example")
        fun state(b: TsAccountStatus) = VpnState(engine = 1).withAccounts(mapOf(Compiler.TS_TAG to first, "ts-b" to b))
        val shown = state(extra.copy(dns = liveDns.copy(searchDomains = emptyList()))).tailnetReview(pending.home)!!.review!!
        assertNotNull(state(extra).publishStatus(extra, 1, pending, null, null, null, null, false))
        val changed = extra.copy(dns = liveDns.copy(rules = liveDns.rules.copy(user = "replacement")))
        assertEquals(TsChange.Changed, state(changed).confirmReview(store, shown))
        assertEquals(pending, store.setup.value)
        assertEquals(TsChange.Done, state(extra).confirmReview(store, shown))
        val saved = reopen().setup.value
        val applied = applyingSetup(pending, pending, saved.home, store.setup.value.home)
        requireGrants(applied, saved.home)
        val config = live(applied)
        for ((tag, ip) in listOf(Compiler.TS_TAG to LEFT, "ts-b" to RIGHT))
            assertTrue(config.rules("route").any { it.str("outbound") == tag && "$ip/32" in it.list("ip_cidr") })
        for (name in listOf("both", "work", "search", "extra", "status"))
            assertTrue(name, lookups(config, "host.$name.example", "TXT").isEmpty())
        assertNull(state(extra).publishStatus(extra, 1, saved, null, null, null, null, false))
    }

    @Test fun serviceAppliesTheReviewEvenWhenDnsArrivesBeforeReload() = withStore { store, reopen, _ ->
        val dns = TailnetDns(firstServer, "first", "a", emptyList())
        val pending = input(other.copy(splitDns = emptyList(), searchDomains = emptyList())).setup.let {
            it.copy(home = it.home.copy(tsDns = dns))
        }
        assertTrue(store.update { pending })
        val first = report(listOf(LEFT)).copy(binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()),
            dnsReady = true, dns = TsDns.Live(dns, null, emptyList(), emptySet()))
        val extra = report(listOf(RIGHT)).copy(dnsReady = true,
            dns = TsDns.Live(TailnetDns(other.controlUrl!!, "second", "b", emptyList()), null, emptyList(), emptySet()))
        val state = VpnState().withAccounts(mapOf(Compiler.TS_TAG to first, "ts-b" to extra))
        assertEquals(TsChange.Done, state.confirmReview(store, state.tailnetReview(pending.home)!!.review!!))
        val reviewed = store.setup.value
        val update = extra.copy(dns = extra.dns!!.copy(splitDomains = setOf("work.example"), searchDomains = listOf("private.example")))
        var held = false
        assertTrue(update.saveRefusals(store) { held = true })
        assertTrue(held)
        val saved = reopen().setup.value
        for (request in listOf(reviewed, saved)) {
            val applied = applyingSetup(pending, request, saved.home, reviewed.home)
            requireGrants(applied, saved.home)
            val config = live(applied)
            for ((tag, ip) in listOf(Compiler.TS_TAG to LEFT, "ts-b" to RIGHT))
                assertTrue(config.rules("route").any { it.str("outbound") == tag && "$ip/32" in it.list("ip_cidr") })
            assertTrue(lookups(config, "host.work.example").isEmpty())
            assertTrue(lookups(config, "host.private.example").isEmpty())
        }
        val renamed = saved.home.copy(tailnets = listOf(saved.home.tailnets.single().copy(label = "Changed")))
        val updated = applyingSetup(pending, saved, renamed, reviewed.home)
        assertEquals("Changed", updated.home.tailnets.single().label)
        val collision = report(listOf(LEFT)).reserveIn(saved)
        val restricted = applyingSetup(pending, reviewed, collision.home, reviewed.home)
        assertTrue(restricted.home.tsDualList.isEmpty())
        assertEquals(listOf("$RIGHT/32"), restricted.home.tailnets.single().confirmed)
    }

    @Test fun blockingSwapKeepsExactlyTheEligibleExclusionsAndRechecksAfterEstablish() {
        val original = listOf("app.direct", "app.self")
        var current = original
        val swaps = mutableListOf<List<String>>()
        fun swap(may: () -> List<String>) = swapBlockingTunnel("app.self", { current }, may) {
            swaps += it
            current = it
            true
        }
        assertTrue(swap { original })
        assertEquals(listOf(original), swaps)
        assertTrue(swap { if (swaps.size == 1) original else listOf("app.self") })
        assertEquals(listOf(original, original, listOf("app.self")), swaps)
    }

    @Test fun privateSingleLabelSuffixIsReservedButPublicEndingsAreIgnored() {
        fun answer(end: String): List<String> {
            val dns = TsDns.report("""{"available":true,"controlURL":"https://control.example","magicDNSSuffix":"$end","routes":[]}""")
            val s = report(emptyList()).copy(dns = dns).reserveIn(input(reviewed).setup)
            return lookups(live(s), "host.$end", "TXT")
        }
        assertTrue(answer("corp").isEmpty())
        for (end in listOf("com", "dev", "nl", "co.uk")) assertEquals(listOf("local"), answer(end))
    }

    @Test fun collisionHoldsTrafficBeforeSaveWhileLifecycleIsBusyInEitherOrder() {
        for (first in listOf(false, true)) withStore { store, reopen, _ ->
            val start = pair(input(reviewed.copy(confirmed = listOf(address), reserved = emptyList())).setup)
            val own = "100.72.0.8/32"
            val s = start.copy(home = start.home.copy(tsDualList = listOf(own)))
            assertTrue(store.update { s })
            val old = live(s)
            val ip = if (first) address else own
            val tag = if (first) Compiler.TS_TAG else "ts-b"
            val status = report(listOf(ip.substringBefore('/'))).copy(binding = TsBinding(tag, 1, 1, null, null, emptySet()),
                dns = if (first) TsDns.Live(s.home.tsDns!!, null, emptyList(), emptySet()) else null)
            assertTrue(old.rules("route").any { it["outbound"] != null && ip in it.list("ip_cidr") })
            var held = false
            // Hold the service's real lifecycle mutex. No install or provider callback can run.
            kotlinx.coroutines.runBlocking {
                kotlinx.coroutines.withTimeout(5_000) {
                    checkNotNull(UnbraidVpn.whileStopped {
                        assertTrue(status.saveRefusals(store) {
                            assertEquals(s.home, store.setup.value.home)
                            held = true
                        })
                        assertTrue(held)
                    })
                }
            }
            val saved = reopen().setup.value
            assertTrue(tailnetRefusal(s, saved.home))
            assertTrue(ip in saved.home.tailnets.single().disputed)
            assertFalse(ip in saved.home.tsDualList || ip in saved.home.tailnets.single().confirmed)
            val next = live(verifiedSetup(s, saved, saved.home))
            assertTrue(next.rules("route").none { ip in it.list("ip_cidr") && it["outbound"] != null })
            assertFalse(next == old)
        }
    }

    @Test fun suffixRotationSurvivesSignOutFailedWriteRestartAndFilterBootstrap() = withStore { store, reopen, dir ->
        val s = input(reviewed).setup
        assertTrue(store.update { s })
        fun changed(status: String, dns: String) = report(emptyList()).copy(suffix = status,
            dns = TsDns.Live(TailnetDns(other.controlUrl!!, "", "", emptyList()), dns, emptyList(), emptySet()))
        val report = changed("office.example", "other.example")
        assertTrue(dir.resolve("setup.bin.tmp").mkdir())
        var holds = 0
        assertFalse(report.saveRefusals(store) { holds++ })
        assertTrue(report.saveRefusals(store) { fail() })
        assertTrue(changed("new.example", "co.uk").saveRefusals(store) { holds++ })
        assertEquals(2, holds)
        val saved = reopen().setup.value
        for (setup in listOf(saved, verifiedSetup(s, saved, saved.home),
            saved.copy(home = saved.home.copy(tailnets = saved.home.tailnets.map { it.copy(state = TailnetState.SignedOutBlocked) })))) {
            for (name in listOf("office.example", "other.example", "new.example", "extra.example")) {
                val calls = mutableListOf<String>()
                val filter = Filter(Filters.OWN, "tls://dns.$name", direct = true)
                val i = Compiler.Input(setup.copy(prefs = Prefs(filter = filter)), emptyMap(), "app.example", false, "state/ts", "cache")
                val c = Json.parseToJsonElement(Compiler.forEngine(i) { _, host -> calls += host; emptyList() }).jsonObject
                assertTrue(calls.isEmpty())
                assertTrue(lookups(c, "host.$name").isEmpty())
            }
            assertEquals(listOf("local"), lookups(live(setup), "bbc.co.uk", "TXT"))
        }
    }

    @Test fun failedEditAndRotationKeepOnlyUserRulesAndSafeRefusals() {
        val s = input().setup
        val before = Compiler.Input(s, emptyMap(), "app.example", false, "state/ts", "cache")
        val user = DnsRule("mine.example", "100.72.0.9", "ts")
        val routes = (unsafe + "private.example").map { TsDnsRoute(it, listOf(TsDnsServer("100.72.0.8", true, false))) }
        val saved = s.copy(home = s.home.copy(tsDns = TailnetDns(firstServer, "first", "a", routes)),
            prefs = Prefs(tailnetDns = true, dnsRules = listOf(user)))
        var last = before
        for (move in listOf(false, true)) {
            val restored = FakePool.restoreInput(last, if (move) 1 else null, 0, 12345 to "fixture", null, null,
                false, false, move, { verifiedSetup(last.setup, it, saved.home) }) { emptySet() }
            val restricted = FakePool.blockedProton(FakePool.blockedPlain(restored, saved), emptyMap(), emptyMap(), emptyMap())
            last = FakePool.ruled(restricted, saved)
            assertEquals(listOf(user.copy(via = "")), last.setup.prefs.dnsRules)
            val c = config(last)
            for (name in listOf("host.private.example", "host.mine.example")) assertTrue(lookups(c, name, "TXT").isEmpty())
            for (name in listOf("bbc.co.uk", "1.2.3.4.in-addr.arpa", "0.ip6.arpa")) {
                assertEquals(listOf("local"), lookups(c, name, "TXT"))
            }
        }
    }

    @Test fun speedTestStartRejectsAnExtraTagBeforeOpeningTheTest() {
        val previous = UnbraidVpn.tags
        try {
            UnbraidVpn.tags = mapOf("exit" to "ts-b")
            assertFalse(SpeedTest.start("exit"))
        } finally { UnbraidVpn.tags = previous }
    }

    @Test fun combinedLegCannotMoveToAnExtraTag() {
        SpeedTest.checkLegTag("r-route", false) { false }
        SpeedTest.checkLegTag(Compiler.TS_TAG, true) { true }
        assertThrows(Exception::class.java) { SpeedTest.checkLegTag("ts-b", false) { true } }
    }

    @Test fun stateReadChecksTheAccountBeforeRegisteringOrOpening() {
        val calls = mutableListOf<String>()
        fun read(home: Home, tag: String) = home.readAccountState(tag, 7, { calls += it }) { id, n ->
            calls += "$id/$n"
            ""
        }
        val home = input().setup.home
        assertThrows(IllegalStateException::class.java) { read(home, "ts-other") }
        assertThrows(IllegalStateException::class.java) { read(input(other.copy(state = TailnetState.SignedOutBlocked)).setup.home, "ts-b") }
        assertTrue(calls.isEmpty())
        read(home, "ts-b")
        read(home, Compiler.TS_TAG)
        assertEquals(listOf("ts-b", "ts-b/7", "home-ts/7"), calls)
    }

    @Test fun restoreDropsEveryOldTailnetTag() {
        val tags = mapOf("a" to Compiler.TS_TAG, "b" to "ts-b", "regular" to "r-vpn")
        assertEquals(mapOf("regular" to "r-vpn"), tags.withoutTailnetTags())
    }

    @Test fun extraNeverRepresentsAFirstAccountSpeedTest() {
        assertFalse(SpeedTest.combinedRouteReady("r", null, "ts-b", null))
        assertEquals("ts-b", Collector.exitOf("ts-b", "r", mapOf("r" to "ts-b"), node = "node:fixture"))
    }
}
