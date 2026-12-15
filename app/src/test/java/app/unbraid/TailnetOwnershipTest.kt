package app.unbraid

import app.unbraid.data.*
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.tailnetExclusions
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.stats.SpeedTest
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

internal const val LEFT = "100.72.0.8"
internal const val RIGHT = "100.72.0.9"
internal const val UNKNOWN = "100.72.0.11"
internal const val SHARED = "100.72.0.10"
internal const val SECOND = "ts-b2"

internal fun reviewedHome(left: String = LEFT, right: String = RIGHT): Home {
    val server = "https://control.example"
    val a = TailnetIdentity(server, "first", "a")
    val b = TailnetAccount("b2", "Second", server, TailnetState.Confirmed,
        TailnetIdentity(server, "second", "b"), listOf("$right/32"), disputed = listOf("$SHARED/32"), homeIdentity = a)
    return Home(tailscale = true, tsControlUrl = server, tsDns = TailnetDns(server, "first", "a", emptyList()),
        tsDualList = listOf("$left/32"), tailnets = listOf(b))
}

class TailnetOwnershipTest {
    @Test fun dualDeviceAnswersExpirePromptlyAndOldSignedOutRecordsStayBlocked() {
        val saved = h.copy(tsSuffixAllowed = "home.example")
        val dns = RoutingProbe.compiled(base.copy(home = saved), "home.example").first
        val evaluate = dns.getValue("rules").jsonArray.map { it.jsonObject }.first {
            it["server"]?.jsonPrimitive?.content == "dns-tailnet" && it["action"]?.jsonPrimitive?.content == "evaluate"
        }
        assertEquals(1, evaluate["rewrite_ttl"]?.jsonPrimitive?.int)
        val old = saved.blockFirst().let { it.copy(tailnets = listOf(it.tailnets.single().copy(firstDomains = emptyList()))) }
        val blocked = RoutingProbe.compiled(base.copy(home = old), null).first
        assertEquals("reject", RoutingProbe.lookup(blocked, "app.test", "device.home.example", "A"))
    }

    @Test fun signOutRefusesDeviceNamesInEitherOrderWithoutALiveSuffix() {
        val saved = h.copy(tsSuffixAllowed = "home.example", tailnets = listOf(b.copy(suffix = "other.example")))
        for (first in listOf(true, false)) {
            var setup = base.copy(home = saved)
            for (left in listOf(first, !first)) {
                setup = TailnetRemoval(setup, left, false).blocked
                val dns = RoutingProbe.compiled(setup, null).first
                fun lookup(name: String) = RoutingProbe.lookup(dns, "app.test", name, "A")
                assertEquals("reject", lookup("device.other.example"))
                if (setup.home.tailnets.single().firstSignedOut) {
                    assertEquals("reject", lookup("device.home.example"))
                } else {
                    val live = RoutingProbe.compiled(setup, "home.example").first
                    assertEquals("dns-tailnet", RoutingProbe.lookup(live, "app.test", "device.home.example", "A", addresses = listOf(LEFT)))
                }
            }
        }
    }

    private val h = reviewedHome()
    private val b = h.tailnets.single()
    private val base = Setup(routes = emptyList(), defaultRoute = DIRECT, home = h)
    private fun input(s: Setup = base, lockdown: Boolean = false) =
        Compiler.Input(s, emptyMap(), "app.example", lockdown, "state/ts", "cache", probe = 12345 to "fixture")
    private fun config(i: Compiler.Input) = Json.parseToJsonElement(Compiler.compile(i)).jsonObject
    private fun JsonObject.values(key: String) = this[key]?.jsonArray.orEmpty().map { it.jsonPrimitive.content }
    private fun dial(s: Setup, vararg answers: String, raw: Boolean = false, network: String = "tcp",
                     app: String = "app.test", name: String = "host.example", probe: String? = null): String {
        val c = config(input(s))
        return RoutingProbe.dial(c.getValue("route").jsonObject, c.getValue("dns").jsonObject, app, name,
            kept = "fake", answer = answers.toList(), raw = if (raw) answers.single() else null,
            network = network, probe = probe).first
    }

    @Test fun everyAddressMustBelongToTheSameOwner() {
        val more = "100.72.0.15"
        val s = base.copy(home = h.copy(tsDualList = h.tsDualList + "$more/32"))
        for (ip in listOf(RIGHT, UNKNOWN, SHARED, "203.0.113.1", "192.168.1.1", "fd7a:115c:a1e0::1")) {
            for (answer in listOf(listOf(LEFT, ip), listOf(ip, LEFT)))
                assertEquals(answer.toString(), "reject", dial(s, *answer.toTypedArray()))
        }
        assertEquals(Compiler.TS_TAG, dial(s, LEFT, more))
        assertEquals(SECOND, dial(s, RIGHT, RIGHT))
        assertEquals("direct", dial(s, "203.0.113.1", "203.0.113.2"))
    }

    @Test fun rawAndResolvedRefuseUnreviewedDisputedDownAndUnsupportedTraffic() {
        for (raw in listOf(true, false)) {
            for (ip in listOf(LEFT, RIGHT, UNKNOWN, SHARED, "fd7a:115c:a1e0::1")) {
                assertEquals("reject", dial(base, ip, raw = raw, network = "icmp"))
                val expected = when (ip) { LEFT -> Compiler.TS_TAG; RIGHT -> SECOND; else -> "reject" }
                for (net in listOf("tcp", "udp")) assertEquals(expected, dial(base, ip, raw = raw, network = net))
                val pending = b.copy(state = TailnetState.Pending, homeIdentity = null, identity = null)
                assertEquals("reject", dial(base.copy(home = h.copy(tailnets = listOf(pending))), ip, raw = raw))
            }
            for (changed in listOf(b.copy(controlUrl = "https://changed.example"),
                b.copy(reserved = b.confirmed), b.copy(disputed = b.confirmed)))
                assertEquals("reject", dial(base.copy(home = h.copy(tailnets = listOf(changed))), RIGHT, raw = raw))
            assertEquals("reject", dial(base.copy(home = h.copy(tsDualList = b.confirmed)), RIGHT, raw = raw))
            assertEquals("reject", dial(base.copy(home = h.copy(tailscale = false)), LEFT, raw = raw))
            assertEquals(SECOND, dial(base.copy(home = h.copy(tailscale = false)), RIGHT, raw = raw))
        }
    }

    @Test fun signingOutOrChangingIdentityOnlyWithdrawsThatAccountsGrants() {
        for (home in listOf(h, reviewedHome(RIGHT, LEFT))) {
            val account = home.tailnets.single()
            val own = home.tsDualList.single().removeSuffix("/32")
            val extra = account.confirmed.single().removeSuffix("/32")
            for (changed in listOf(account.copy(state = TailnetState.SignedOutBlocked),
                account.copy(controlUrl = "https://changed.example"),
                account.copy(state = TailnetState.Pending, previouslyConfirmed = true, identity = null,
                    confirmed = emptyList(), reserved = account.confirmed))) {
                val s = base.copy(home = home.copy(tailnets = listOf(changed), tsSuffixAllowed = "home.example"))
                for (raw in listOf(true, false)) {
                    assertEquals(Compiler.TS_TAG, dial(s, own, raw = raw))
                    assertEquals("reject", dial(s, extra, raw = raw))
                }
                val dns = RoutingProbe.compiled(s, "home.example").first
                assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "app.test", "nas.home.example", "A", addresses = listOf(own)))
            }
            val changed = home.copy(tsDns = home.tsDns!!.copy(user = "replacement"))
            assertEquals(SECOND, dial(base.copy(home = changed), extra))
            assertEquals("reject", dial(base.copy(home = changed), own))
        }
    }

    @Test fun tailnetDnsReturnsEmptyIpv6AndRefusesNameConflictsFirst() {
        val home = h.copy(tsSuffixAllowed = "home.example", tailnets = listOf(b.copy(suffix = "private.home.example")))
        val dns = RoutingProbe.compiled(base.copy(home = home), "home.example").first
        fun query(name: String) = RoutingProbe.lookup(dns, "app.test", name, "AAAA", addresses = listOf("fd7a:115c:a1e0::3"))
        assertEquals("reject", query("host.private.home.example"))
        assertEquals("empty", query("host.home.example"))
    }

    @Test fun userMayAskTheFirstAccountsOwnResolver() {
        val s = base.copy(prefs = Prefs(dnsRules = listOf(DnsRule("zone.example", DnsRules.TAILNET_DNS, "ts"))))
        val dns = config(input(s)).getValue("dns").jsonObject
        fun query(ip: String, type: String) = RoutingProbe.lookup(dns, "app.test", "nas.zone.example", type, addresses = listOf(ip))
        assertEquals("fake", query(LEFT, "A"))
        assertEquals("reject", query(RIGHT, "A"))
        assertEquals("empty", query(LEFT, "AAAA"))
    }

    @Test fun deviceDnsCannotBypassNameRefusals() {
        val (dns, route) = RoutingProbe.compiled(base, null)
        for (ip in listOf(LEFT, RIGHT)) for (network in listOf("tcp", "udp")) {
            val action = RoutingProbe.dial(route, dns, "app.test", "host.example", raw = ip, network = network, port = 53).first
            assertEquals(if (network == "tcp") "reject" else "hijack-dns", action)
        }
    }

    @Test fun restoreCountsAndBoundsEveryDeviceList() {
        val claims = (0 until 5000).map { "100.72.${it / 256}.${it % 256}/32" }
        for (n in 0..3) {
            fun with(list: List<String>) = base.copy(home = when (n) {
                0 -> h.copy(tsDualList = list)
                1 -> h.copy(tailnets = listOf(b.copy(confirmed = list)))
                2 -> h.copy(tailnets = listOf(b.copy(reserved = list)))
                else -> h.copy(tailnets = listOf(b.copy(disputed = list)))
            })
            assertTrue(RestoreTraffic.size(with(claims)) >= RestoreTraffic.size(with(emptyList())) + claims.size)
            assertEquals(TailnetProblem.TooManyDevices, with(claims).home.tailnetProblem())
            assertFalse(with(claims).validTailnets())
        }
    }

    @Test fun localNamesAndTheirResolversCannotBorrowTheOtherAccount() {
        fun rule(ip: String) = base.copy(prefs = Prefs(dnsRules = listOf(DnsRule("host.example", ip, "ts"))))
        assertEquals(Compiler.TS_TAG, dial(rule(LEFT), LEFT))
        assertEquals("reject", dial(rule(LEFT), RIGHT))
        assertEquals("reject", dial(rule(LEFT), LEFT, RIGHT))
        assertEquals("reject", dial(rule(RIGHT), LEFT))
        assertFalse("dns-rule-0" in Compiler.compile(input(rule(RIGHT))))
        val dns = config(input(rule(LEFT))).getValue("dns").jsonObject
        fun lookup(vararg ips: String) = RoutingProbe.lookup(dns, "app.test", "host.example", "A", addresses = ips.toList())
        assertEquals("fake", lookup(LEFT))
        assertEquals("reject", lookup(RIGHT))
        assertEquals("reject", lookup(LEFT, RIGHT))
        assertEquals("reject", lookup(RIGHT, LEFT))
    }

    @Test fun aWireGuardEditCannotTakeEitherClaim() {
        for (ip in listOf(LEFT, RIGHT)) {
            val wg = WgPeer("", "", listOf("$ip/32"), "", endpoint = "", allowedIps = emptyList())
            for (peer in listOf(wg, wg.copy(allowedIps = listOf("100.72.0.0/24")))) {
                val changed = base.copy(home = h.copy(wg = peer, pauseOnWifi = true))
                assertEquals(TailnetClaims.Reason.WireGuard, TailnetClaims.reason(ip, home = peer))
                assertEquals(TailnetProblem.WireGuard, changed.home.tailnetProblem())
                assertFalse(changed.validTailnets())
            }
        }
    }

    @Test fun blockedAndUnidentifiedOwnersStayBlockedBeforeGrants() {
        val s = base.copy(apps = mapOf("blocked" to BLOCK))
        for (app in listOf("blocked", "")) for (ip in listOf(LEFT, RIGHT))
            for (raw in listOf(true, false)) assertEquals("reject", dial(s, ip, app = app, raw = raw))
    }

    @Test fun realAnswersAreCheckedBeforeTheAppCanPickAnAddress() {
        val s = base.copy(home = h.copy(tsSuffixAllowed = "home.example"))
        val (dns, _) = RoutingProbe.compiled(s, "home.example")
        fun lookup(vararg ips: String) = RoutingProbe.lookup(dns, "app.test", "device.home.example", "A", addresses = ips.toList())
        assertEquals("dns-tailnet", lookup(LEFT))
        for (ip in listOf(RIGHT, UNKNOWN, SHARED, "203.0.113.1")) {
            assertEquals("reject", lookup(ip, LEFT))
            assertEquals("reject", lookup(LEFT, ip))
        }
        assertEquals("reject", lookup(RIGHT))
    }

    @Test fun filterPinsRespectOwnersAndCannotSelectOnePartOfAMixedAnswer() {
        fun filter(host: String, vararg ips: String): JsonObject? {
            val s = base.copy(prefs = Prefs(filter = Filter(Filters.OWN, host, direct = true)))
            val c = Json.parseToJsonElement(Compiler.forEngine(input(s)) { _, _ -> ips.toList() }).jsonObject
            return c.getValue("dns").jsonObject.getValue("servers").jsonArray.map { it.jsonObject }
                .singleOrNull { it["tag"] == JsonPrimitive("dns-filter") }
        }
        assertEquals(JsonPrimitive(SECOND), filter(RIGHT)?.get("detour"))
        assertEquals(SECOND, Compiler.homeVia(base.copy(home = h.copy(tailscale = false)), Filters.own(RIGHT)!!))
        assertNull(Compiler.homeVia(base, Filters.own(UNKNOWN)!!))
        assertEquals(JsonPrimitive(Compiler.TS_TAG), filter(LEFT)?.get("detour"))
        assertNull(filter(UNKNOWN))
        for (ip in listOf(RIGHT, LEFT, UNKNOWN, "fd7a:115c:a1e0::10")) {
            assertNull(filter("tls://dns.example", "203.0.113.1", ip))
            assertNull(filter("tls://dns.example", ip, "203.0.113.1"))
        }
    }

    @Test fun claimedHostsStayInsideEvenWithLanBypassAndWhileDown() {
        for (state in TailnetState.entries) for (lan in listOf(true, false)) for (lock in listOf(true, false)) {
            val s = base.copy(home = h.copy(tailnets = listOf(b.copy(state = state, reserved = listOf("$UNKNOWN/32")))),
                apps = mapOf("outside" to DIRECT), prefs = Prefs(lan = lan))
            val tun = config(input(s, lock)).getValue("inbounds").jsonArray.first().jsonObject
            for (ip in listOf(LEFT, RIGHT, UNKNOWN, SHARED)) {
                assertTrue("$ip/32" in tun.values("route_address"))
                assertFalse("$ip/32" in tun.values("route_exclude_address"))
            }
            assertEquals(!lock, "outside" in tun.values("exclude_package"))
            assertEquals(!lock, "outside" in input(s, lock).excludedApps)
        }
    }

    @Test fun filteredDirectAndSharedOwnersStayInside() {
        val s = base.copy(apps = mapOf("outside" to DIRECT, "kept" to DIRECT, "filtered" to DIRECT),
            prefs = Prefs(filter = Filter("quad9", apps = mapOf("filtered" to true))))
        val i = Compiler.Input(s, emptyMap(), "app.example", false, "state/ts", "cache", blockedKin = setOf("kept"))
        assertEquals(listOf("outside"), i.excludedApps)
        assertEquals(listOf("outside"), i.tailnetExclusions(listOf(i.selfPackage, "outside")))
        assertTrue(i.tailnetExclusions(listOf(i.selfPackage)).isEmpty())
        assertTrue(input(base.copy(home = Home())).tailnetExclusions(listOf("outside")).isEmpty())
        assertEquals(i.excludedApps + i.selfPackage, config(i).getValue("inbounds").jsonArray.first().jsonObject.values("exclude_package"))
    }

    @Test fun dualExitsAreRefusedEvenForTheFirstAccount() {
        val r = Route("exit", tsExit = LEFT)
        assertEquals(TailnetProblem.ExitConfigured, base.copy(routes = listOf(r)).addTailnetProblem())
        assertEquals(TailnetProblem.DualExit, base.tailnetExitProblem(r))
        val i = input(base.copy(routes = listOf(r), defaultRoute = r.id))
        assertTrue(r.id in Compiler.refused(i))
        assertNull(Compiler.tailscaleRouting(i)?.exit)
        assertFalse("exit_node\"" in Compiler.compile(i))
        assertFalse(Compiler.TS_TAG in config(i).getValue("inbounds").toString())
        val before = UnbraidVpn.running
        val tags = UnbraidVpn.tags
        try {
            UnbraidVpn.running = base
            UnbraidVpn.tags = mapOf(r.id to Compiler.TS_TAG)
            assertFalse(SpeedTest.start(r.id))
        } finally {
            UnbraidVpn.running = before
            UnbraidVpn.tags = tags
        }
    }

    @Test fun grantedHostsStillRefusePingsAndResolvedProbes() {
        for (ip in listOf(LEFT, RIGHT)) {
            assertEquals("reject", dial(base, ip, raw = true, network = "icmp"))
            assertEquals("reject", dial(base, ip, network = "icmp"))
            assertEquals("reject", dial(base, ip, probe = "direct"))
        }
        assertEquals("direct", dial(base, "192.0.2.3", probe = "direct"))
    }

    @Test fun aPinnedProbeOrCompanionCannotUseEitherAccount() {
        val companion = "org.example.proxy"
        val r = Route("proxy", socks5 = Socks5Profile("Proxy", "127.0.0.1", 1080, companion, "a".repeat(64)))
        for (home in listOf(h, reviewedHome(RIGHT, LEFT))) {
            val s = base.copy(home = home, routes = listOf(r), apps = mapOf(companion to DIRECT, "client" to r.id))
            assertTrue(companion in input(s).socksCompanions)
            for (ip in listOf(LEFT, RIGHT, UNKNOWN)) for (raw in listOf(true, false)) {
                assertEquals("reject", dial(s, ip, raw = raw, app = companion))
                assertEquals("reject", dial(s, ip, raw = raw, probe = "direct"))
            }
        }
    }
}
