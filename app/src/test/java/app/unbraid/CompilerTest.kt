package app.unbraid

import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Home
import app.unbraid.data.Link
import app.unbraid.data.Manual
import app.unbraid.data.Nord
import app.unbraid.data.OwnServer
import app.unbraid.data.OvpnLink
import app.unbraid.data.TsLink
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.data.Location
import app.unbraid.data.NordApi
import app.unbraid.data.Prefs
import app.unbraid.data.Filter
import app.unbraid.data.Filters
import app.unbraid.data.PROTECT
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.Socks5Link
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsLink
import app.unbraid.data.SsProfile
import app.unbraid.data.WgConf
import app.unbraid.ui.withVia
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.LinkPicker
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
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
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class CompilerTest {
    private val key = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private fun sv(n: String) = Server("$n #1", "$n.nordvpn.com", "10.9.${n.hashCode() and 0xff}.${n.hashCode() shr 8 and 0xff}", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10)

    /** Example setup: NL default, US for A, IT for B, X+Y direct, home over Tailscale. */
    private val example = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"), hue = 1), Route("it", Location("nord", 106, "IT", "Italy"), hue = 2)),
        defaultRoute = "nl",
        apps = mapOf("com.a" to "us", "com.b" to "it", "com.x" to DIRECT, "com.y" to DIRECT),
        home = Home(tailscale = true, subnets = listOf("192.168.178.0/24")),
    )

    private fun links(s: Setup): Map<String, Link> = s.activeRoutes.associate { r ->
        r.id to when {
            r.wg != null -> WgLink(sv(r.id), r.wg!!)
            r.tsExit != null -> TsLink(sv(r.id))
            r.nbExit != null -> app.unbraid.data.NbLink(sv(r.id))
            else -> WgLink(sv(r.id), Nord.peer(sv(r.id), key))
        }
    }

    private fun compile(s: Setup, lockdown: Boolean = false, links: Map<String, Link> = links(s), tsSuffix: String? = null, blocked: Set<String> = emptySet(), login: Boolean = false, tsName: String? = null): JsonObject {
        val out = Compiler.compile(Compiler.Input(s, links - blocked, "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db", tsSuffix, blocked = blocked, tsLoginPending = login, tsName = tsName))
        File("build/compiled").apply { mkdirs() }.resolve("${s.hashCode()}-$lockdown-${blocked.sorted()}-$login.json").writeText(out)
        return Json.parseToJsonElement(out).jsonObject.also { c ->
            assertRefusesOtherBlocks(c)
            // A name read out of the traffic could choose the route: no setup compiled here may ask for one.
            assertTrue(c.rules().none { it["action"] == JsonPrimitive("sniff") })
        }
    }

    private fun JsonObject.rules() = this["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
    private fun JsonObject.endpointTags() = this["endpoints"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
    private fun JsonObject.excluded() = this["inbounds"]!!.jsonArray[0].jsonObject["exclude_package"]!!.jsonArray.map { it.jsonPrimitive.content }

    private val socks = Route("socks", socks5 = Socks5Profile("Companion", "127.0.0.1", 10808,
        "com.proxy", "a".repeat(64), "listener-user", "listener-password"))

    private fun socksInput(setup: Setup, lockdown: Boolean = false, bridge: Boolean = true, bridgeUdp: Boolean = false) =
        Compiler.Input(setup, mapOf(socks.id to Socks5Link(sv(socks.id))), "app.unbraid",
            lockdown, "/tmp/ts", "/tmp/cache.db", socksBridges = if (bridge)
                mapOf(socks.id to Compiler.SocksBridge(22331, "bridge-user", "bridge-password", bridgeUdp)) else emptyMap())

    @Test fun socksUsesOnlyTheTcpBridgeAndGivesItsCompanionPriority() {
        val setup = Setup(routes = listOf(socks), defaultRoute = DIRECT,
            apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT), sites = mapOf("upstream.example" to DIRECT))
        val input = socksInput(setup)
        val raw = Compiler.compile(input)
        val config = Json.parseToJsonElement(raw).jsonObject
        val outbound = config["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it["type"] == JsonPrimitive("socks") }
        assertEquals(JsonPrimitive(22331), outbound["server_port"])
        assertEquals(JsonPrimitive("bridge-user"), outbound["username"])
        assertEquals(JsonPrimitive("bridge-password"), outbound["password"])
        assertNull(outbound["udp_over_tcp"])
        assertEquals(setOf("r-socks"), Compiler.tcpOnly(raw))
        assertFalse(raw.contains("10808"))
        assertFalse(raw.contains("listener-password"))
        assertEquals(setOf("com.proxy"), input.socksCompanions)
        assertFalse("com.proxy" in config.excluded())
        val dns = config["dns"]!!.jsonObject
        val resolver = dns["servers"]!!.jsonArray.map { it.jsonObject }.single { it["tag"] == JsonPrimitive("dns-r-socks") }
        assertEquals(JsonPrimitive("tcp"), resolver["type"])
        assertEquals(JsonPrimitive("r-socks"), resolver["detour"])
        val companion = JsonArray(listOf(JsonPrimitive("com.proxy")))
        val dnsRules = dns["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(JsonPrimitive("local"), dnsRules.first { it["package_name"] == companion }["server"])
        assertTrue(dnsRules.indexOfFirst { it["package_name"] == companion } < dnsRules.indexOfFirst { it["server"] == JsonPrimitive("fake") })
        val routeRules = config.rules()
        assertTrue(routeRules.any {
            it["package_name"] == JsonArray(listOf(JsonPrimitive("com.target"))) &&
                it["network"] == JsonPrimitive("udp") && it["action"] == JsonPrimitive("reject")
        })
        val direct = routeRules.indexOfFirst { it["package_name"] == companion && it["outbound"] == JsonPrimitive("direct") }
        val website = routeRules.indexOfFirst { it["domain"] != null || it["domain_suffix"] != null }
        assertTrue(direct >= 0 && website > direct)
    }

    @Test fun socksUdpRequiresBothOptInAndACapableBridgeButKeepsTcpDns() {
        val enabled = socks.copy(socks5 = socks.socks5!!.copy(allowUdp = true))
        val setup = Setup(routes = listOf(enabled), defaultRoute = DIRECT,
            apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT))
        val raw = Compiler.compile(socksInput(setup, bridgeUdp = true))
        val config = Json.parseToJsonElement(raw).jsonObject
        val outbound = config["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it["type"] == JsonPrimitive("socks") }
        assertNull(outbound["network"])
        assertEquals(JsonPrimitive(true), outbound["udp_over_tcp"])
        assertTrue(Compiler.tcpOnly(raw).isEmpty())
        val resolver = config["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
            .single { it["tag"] == JsonPrimitive("dns-r-socks") }
        assertEquals(JsonPrimitive("tcp"), resolver["type"])
        val target = JsonArray(listOf(JsonPrimitive("com.target")))
        assertTrue(config.rules().any { it["package_name"] == target && it["outbound"] == JsonPrimitive("r-socks") })
        assertFalse(config.rules().any {
            it["package_name"] == target && it["network"] == JsonPrimitive("udp") && it["action"] == JsonPrimitive("reject")
        })
        for (input in listOf(socksInput(setup), socksInput(setup.copy(routes = listOf(socks)), bridgeUdp = true))) {
            assertEquals(setOf(socks.id), input.unavailableSocks)
            val refused = Json.parseToJsonElement(Compiler.compile(input)).jsonObject
            assertTrue(refused.rules().any { it["package_name"] == target && it["action"] == JsonPrimitive("reject") })
            assertFalse(refused["outbounds"]!!.jsonArray.any { it.jsonObject["type"] == JsonPrimitive("socks") })
        }
    }

    @Test fun unavailableOrUnsafeSocksIsRefusedWithoutAnOutbound() {
        val setup = Setup(routes = listOf(socks), defaultRoute = DIRECT,
            apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT))
        for (input in listOf(
            socksInput(setup, bridge = false),
            socksInput(setup, lockdown = true),
            socksInput(setup.copy(apps = setup.apps - "com.proxy")),
            socksInput(setup.copy(sites = mapOf("example.com" to socks.id))),
        )) {
            assertEquals(setOf(socks.id), input.unavailableSocks)
            if (input.socksBridges.isNotEmpty()) assertTrue(input.socksCompanions.isEmpty())
            val raw = Compiler.compile(input)
            assertFalse(raw.contains("bridge-password"))
            val rules = Json.parseToJsonElement(raw).jsonObject.rules()
            assertTrue(rules.any { it["package_name"] == JsonArray(listOf(JsonPrimitive("com.target"))) && it["action"] == JsonPrimitive("reject") })
        }
    }

    /** A proxy route that can't be used yet leaves the same apps outside the tunnel, so Android swaps tunnels without a gap. */
    @Test fun aProxyRouteComingOrGoingMovesNoAppOutOfTheTunnel() {
        val setup = Setup(routes = listOf(socks), defaultRoute = DIRECT,
            apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT, "com.direct" to DIRECT))
        val (up, down) = listOf(true, false).map { bridge ->
            Json.parseToJsonElement(Compiler.compile(socksInput(setup, bridge = bridge))).jsonObject }
        fun outside(c: JsonObject) = c["inbounds"]!!.jsonArray.map { it.jsonObject }.single { it["type"]!!.jsonPrimitive.content == "tun" }["exclude_package"]
        assertEquals(outside(up), outside(down))
        assertTrue("com.proxy" !in outside(down)!!.jsonArray.map { it.jsonPrimitive.content })
        assertTrue(down.rules().any { it["package_name"] == JsonArray(listOf(JsonPrimitive("com.target"))) && it["action"] == JsonPrimitive("reject") })
        assertTrue(down.rules().any { r -> r["package_name"] == JsonArray(listOf(JsonPrimitive("com.proxy"))) && r["outbound"]?.jsonPrimitive?.content == "direct" })
    }

    private fun JsonObject.final() = this["route"]!!.jsonObject["final"]!!.jsonPrimitive.content
    private fun JsonObject.dnsRules() = this["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
    private fun JsonObject.refuses() = this["action"] == JsonPrimitive("reject")
    private fun JsonObject.unnamed() = this["type"] == JsonPrimitive("logical") && this["rules"]!!.jsonArray.map { it.jsonObject }.any { it["package_name_regex"] != null && it["invert"] == JsonPrimitive(true) }

    /** A proxy as the default, its own app the only exception: nothing without a name, no ping and no UDP gets past it. */
    @Test fun aProxyDefaultCarriesOrRefusesEverythingItsAppIsTheOnlyWayOut() {
        val setup = Setup(routes = listOf(socks), defaultRoute = socks.id, apps = mapOf("com.proxy" to DIRECT))
        for (udp in listOf(false, true)) {
            val input = socksInput(setup.copy(routes = listOf(socks.copy(socks5 = socks.socks5!!.copy(allowUdp = udp)))), bridgeUdp = udp)
            val c = Json.parseToJsonElement(Compiler.compile(input)).jsonObject
            val rules = c.rules()
            assertEquals("r-socks", c.final())
            assertEquals(setOf("com.proxy"), input.socksCompanions)
            assertEquals(listOf("app.unbraid"), c.excluded()) // its app stays inside: no tunnel swap when it changes
            val last = rules.indexOfFirst { it["action"] == JsonPrimitive("resolve") && "package_name" !in it }
            val before = rules.take(last)
            assertTrue(before.any { it.refuses() && it.unnamed() })
            // After the home rules saw the name: a home box is reached by name too.
            assertTrue(rules.drop(last).any { it.refuses() && it["network"] == JsonPrimitive("icmp") })
            assertEquals(!udp, rules.drop(last).any { it.refuses() && it["network"] == JsonPrimitive("udp") && "package_name" !in it })
            // Its own app first, straight out with the phone's DNS; the names of everything else through the proxy.
            val own = rules.indexOfFirst { it["outbound"] == JsonPrimitive("direct") && it["package_name"] == JsonArray(listOf(JsonPrimitive("com.proxy"))) }
            assertTrue(own in 0 until before.indexOfFirst { it.refuses() && it.unnamed() })
            assertEquals(1, rules.count { it["outbound"] == JsonPrimitive("direct") && "ip_cidr" !in it })
            assertEquals("dns-r-socks", rules[last]["server"]!!.jsonPrimitive.content)
            assertEquals("dns-r-socks", c["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content)
            assertTrue(c.dnsRules().any { it.refuses() && it.unnamed() })
            // An app sharing the proxy app's user id is refused before its rules, for connections and names alike, signed choices or not.
            val denied = { r: JsonObject -> r.refuses() && "@unverified" in r["package_name"]?.toString().orEmpty() }
            assertTrue(rules.indexOfFirst(denied) in 0 until own)
            assertEquals(0, c.dnsRules().indexOfFirst(denied))
            assertTrue(c.dnsRules().none { it["server"] == JsonPrimitive("local") && it["package_name"] != JsonArray(listOf(JsonPrimitive("com.proxy"))) && "domain_suffix" !in it })
        }
    }

    /** A connection or lookup of the phone as the rules see it. [pkgs] empty: Android names no app. [ip] null: a looked-up name. [resolver]: Android's own, for Private DNS. */
    private class Flow(val pkgs: List<String>, val network: String, val ip: String?, val port: Int, val type: String = "", val resolver: Boolean = false)

    /** Whether [rule] takes [f]; [resolved]: a resolve came before. Every key must be known here, so a new kind of rule fails the test. */
    private fun takes(rule: JsonObject, f: Flow, resolved: Boolean, dns: Boolean): Boolean {
        fun texts(k: String) = rule[k]!!.let { if (it is JsonArray) it.map { x -> x.jsonPrimitive.content } else listOf(it.jsonPrimitive.content) }
        if (rule["type"] == JsonPrimitive("logical")) {
            val parts = rule["rules"]!!.jsonArray.map { takes(it.jsonObject, f, resolved, dns) }
            return (if (rule["mode"] == JsonPrimitive("or")) parts.any { it } else parts.all { it }) != (rule["invert"] == JsonPrimitive(true))
        }
        val ok = rule.keys.filter { it !in setOf("action", "outbound", "server", "no_drop", "invert", "rewrite_ttl", "rcode", "method", "answer", "strategy") }.all { k ->
            when (k) {
                "inbound" -> "tun" in texts(k)
                "package_name" -> texts(k).any(f.pkgs::contains)
                "package_name_regex" -> f.pkgs.isNotEmpty().also { assertEquals(listOf("."), texts(k)) }
                "user_id" -> f.resolver.also { assertEquals(listOf("1051"), texts(k)) }
                "network" -> f.network in texts(k)
                "port" -> "${f.port}" in texts(k)
                "protocol" -> texts(k) == listOf("dns") && f.port == 53
                "query_type" -> dns && f.type in texts(k)
                "domain", "domain_suffix" -> false // an ordinary name: a saved website's or a home network's rule comes first by the user's choice
                "auth_user" -> false
                // A public address; a looked-up name has none until it is resolved.
                "ip_cidr" -> (f.ip != null || resolved) && texts(k).any { it == "0.0.0.0/0" }
                else -> throw AssertionError("rule key $k is new here: $rule")
            }
        }
        return ok != (rule["invert"] == JsonPrimitive(true))
    }

    /**
     * Over every mix of settings: what an app on a proxy default, or one Android can't name, sends to the internet or looks
     * up goes through the proxy or nowhere. The app's own choices (websites, home, LAN) are left out on purpose.
     */
    @Test fun nothingOnAProxyDefaultLeavesAnotherWayWhateverElseIsSet() {
        val fritz = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.178.0/24"))
        val filters = listOf(Filter(), Filter("quad9", routes = true), Filter(Filters.OWN, "tls://dns.example.org", routes = true), Filter(Filters.OWN, "1.1.1.1", routes = true, direct = true),
            Filter("quad9", direct = true), Filter("quad9", routes = true, directApps = true, apps = mapOf("com.proxy" to false)), Filter(Filters.OWN, "192.168.178.53", routes = true))
        var checked = 0; var through = 0
        for (bits in 0 until (1 shl 12)) for (filter in filters) {
            fun on(i: Int) = bits shr i and 1 == 1
            val udp = on(0); val bridge = on(1); val lockdown = on(2)
            val px = socks.copy(socks5 = socks.socks5!!.copy(allowUdp = udp))
            val nl = Route("nl", Location("nord", 153, "NL", "Netherlands")); val ts = Route("ts", tsExit = "100.101.102.103", hue = 4)
            val setup = Setup(routes = listOf(px, nl, ts), defaultRoute = px.id,
                apps = buildMap {
                    put("com.proxy", DIRECT)
                    if (on(3)) put("com.blocked", app.unbraid.data.BLOCK)
                    if (on(4)) put("com.vpn", "nl")
                    if (on(5)) put("com.direct", DIRECT)
                    if (on(6)) put("com.exit", "ts")
                },
                sites = buildMap { if (on(7)) { put("direct.example", DIRECT); put("blocked.example", app.unbraid.data.BLOCK); put("vpn.example", "nl") } },
                home = Home(tailscale = on(8), subnets = if (on(8)) listOf("192.168.1.0/24") else emptyList(), wg = fritz.takeIf { on(9) }),
                prefs = Prefs(lan = on(10), blockLan = on(11), filter = filter))
            val used = setup.activeRoutes.filter { it.socks5 == null }
            val input = Compiler.Input(setup, links(setup.copy(routes = used)).filterKeys { k -> used.any { it.id == k } } + (px.id to Socks5Link(sv(px.id))), "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db",
                if (on(8)) "tail1234.ts.net" else null, socksBridges = if (bridge) mapOf(px.id to Compiler.SocksBridge(22331, "bridge-user", "bridge-password", udp)) else emptyMap())
            val c = Json.parseToJsonElement(Compiler.compile(input)).jsonObject
            val servers = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
            // A resolver is fine when it hands out stand-ins or is asked through the proxy, its own name included.
            fun safe(tag: String, depth: Int = 0): Boolean = servers.getValue(tag).let { s ->
                s["type"] == JsonPrimitive("fakeip") || depth < 4 && s["detour"] == JsonPrimitive("r-socks") &&
                    s["domain_resolver"].let { r -> r == null || safe(if (r is JsonObject) r["server"]!!.jsonPrimitive.content else r.jsonPrimitive.content, depth + 1) }
            }
            val what = "bits=${bits.toString(2)} filter=$filter"
            assertTrue(what, "com.follower" !in c.excluded() && c.excluded().all { it == "app.unbraid" || it == "com.direct" || it == "com.proxy" && px.id in input.unavailableSocks })
            val owners = listOf(listOf("com.follower"), emptyList(), listOf("android", "com.system"), listOf("com.proxy", "com.sibling", "@unverified"))
            for ((o, resolver) in owners.map { it to false } + (emptyList<String>() to true)) {
                for (net in listOf("tcp", "udp", "icmp")) for (ip in listOf("8.8.4.4", null)) for (port in listOf(443, 853, 53)) {
                    val f = Flow(o, net, ip, port, resolver = resolver); var resolved = false
                    var end: JsonObject? = null
                    for (r in c.rules()) {
                        if (!takes(r, f, resolved, false)) continue
                        if (r["action"] == JsonPrimitive("resolve")) { if (ip == null) assertTrue("$what looks up with ${r["server"]}", safe(r["server"]!!.jsonPrimitive.content)); resolved = true; continue }
                        if (r["action"] == JsonPrimitive("sniff")) continue
                        end = r; break
                    }
                    val out = end?.get("outbound")?.jsonPrimitive?.content ?: if (end == null) c.final() else null
                    val action = end?.get("action")?.jsonPrimitive?.content
                    assertTrue("$what $o $net $ip:$port -> $end final=${c.final()}", out == "r-socks" || out == null && action in setOf("reject", "hijack-dns"))
                    if (out == "r-socks") { through++; assertTrue(what, bridge && !lockdown && (net == "tcp" || net == "udp" && udp) && o.isNotEmpty() && "@unverified" !in o) }
                    checked++
                }
                for (type in listOf("A", "AAAA", "HTTPS", "SVCB", "TXT", "MX", "PTR", "ANY")) {
                    val r = c.dnsRules().firstOrNull { takes(it, Flow(o, "udp", null, 53, type), false, true) }
                    if (r != null && r["server"] == null) assertTrue("$what $o $type $r", r["action"] in listOf(JsonPrimitive("reject"), JsonPrimitive("predefined")))
                    else assertTrue("$what $o $type -> $r", safe(r?.get("server")?.jsonPrimitive?.content ?: c["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content))
                    checked++
                }
            }
        }
        assertTrue("$checked checked, $through through the proxy", checked > 2_000_000 && through > 50_000)
        println("proxy default: $checked checked, $through through the proxy")
    }

    /** A proxy default that can't be used leaves the apps on it offline, names included: no other way out, only its own app. */
    @Test fun anUnusableProxyDefaultIsOffline() {
        val setup = Setup(routes = listOf(socks), defaultRoute = socks.id, apps = mapOf("com.proxy" to DIRECT))
        val noDirect = setup.copy(apps = emptyMap())
        val unconfirmed = setup.copy(routes = listOf(socks.copy(socks5 = socks.socks5!!.copy(needsConfirmation = true))))
        for (input in listOf(socksInput(setup, bridge = false), socksInput(setup, lockdown = true), socksInput(noDirect), socksInput(unconfirmed), socksInput(setup, bridgeUdp = true))) {
            val c = Json.parseToJsonElement(Compiler.compile(input)).jsonObject
            assertEquals(setOf(socks.id), input.unavailableSocks)
            assertTrue(c.rules().last().let { it.refuses() && it.keys == setOf("action", "no_drop") })
            assertTrue(c.dnsRules().last().let { it.refuses() && it.keys == setOf("action") })
            assertFalse("bridge-password" in c.toString())
            val direct = c.rules().filter { it["outbound"] == JsonPrimitive("direct") && "ip_cidr" !in it }
            assertTrue(direct.all { it["package_name"] == JsonArray(listOf(JsonPrimitive("com.proxy"))) })
        }
    }

    /** A DNS filter inside NetBird's networks is asked through NetBird, so a proxy route can't be used with it, as with any home network. */
    @Test fun aProxyIsRefusedWithADnsFilterInsideNetbird() {
        val nb = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = key)
        val setup = Setup(routes = listOf(socks), defaultRoute = DIRECT, apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT), home = nb,
            prefs = app.unbraid.data.Prefs(filter = app.unbraid.data.Filter(app.unbraid.data.Filters.OWN, "100.101.0.53", routes = true)))
        fun unavailable(s: Setup, network: String) = Compiler.Input(s, mapOf(socks.id to Socks5Link(sv(socks.id))), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db",
            socksBridges = mapOf(socks.id to Compiler.SocksBridge(22331, "bridge-user", "bridge-password", false)), nbNets = Compiler.NbNets(network)).unavailableSocks
        assertEquals(setOf(socks.id), unavailable(setup, "100.101.0.0/16"))
        assertEquals(emptySet<String>(), unavailable(setup, "100.102.0.0/16"))
        // Home access off: the address isn't asked through NetBird.
        assertEquals(emptySet<String>(), unavailable(setup.copy(home = nb.copy(netbird = false)), "100.101.0.0/16"))
    }

    /** The tailnet's DNS rules reach the engine's config. */
    @Test fun theTailnetsDnsRulesChangeTheConfig() {
        val rules = TailnetDns("https://controlplane.tailscale.com", "example.com", "u", listOf(TsDnsRoute("corp.example", listOf(TsDnsServer("100.64.0.2", true, false))), TsDnsRoute(".", emptyList(), false)))
        fun raw(s: Setup) = Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "tail1234.ts.net"))
        assertNotEquals(raw(example), raw(example.copy(home = example.home.copy(tsDns = rules))))
    }

    /**
     * NetBird: one endpoint, its own network before the tailnet's (it is a part of 100.64.0.0/10) and its routed private
     * networks after it, every name under its domains answered by it, and an exit-node route riding the endpoint.
     */
    @Test fun netbird() {
        val nbHome = example.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbSetupKey = "SETUP-KEY", nbPrivateKey = key)
        val s = example.copy(home = nbHome, routes = example.routes + Route("nbx", nbExit = "exit-home", nbName = "box", hue = 3), apps = example.apps + ("com.n" to "nbx"))
        fun run(s: Setup, nets: Compiler.NbNets = Compiler.NbNets("100.101.0.0/16", listOf("192.168.77.0/24", "8.8.8.0/24"))) =
            Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", nbNets = nets))).jsonObject
        val c = run(s)
        val ep = c["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it.str("type") == "netbird" }
        assertEquals(Compiler.NB_TAG, ep.str("tag")); assertEquals("https://nb.example.org", ep.str("management_url")); assertEquals("SETUP-KEY", ep.str("setup_key"))
        // The device key comes from the app's sealed setup; NetBird gets no file to keep it in.
        assertEquals(key, ep.str("private_key")); assertNull(ep["config_path"]); assertEquals("exit-home", ep.str("exit_node"))
        // A blocked NetBird route (a Via it can't use) never names the node: the one that runs does.
        val blockedFirst = s.copy(routes = listOf(Route("nbA", nbExit = "exit-a", nbName = "a", via = example.routes.first().id)) + s.routes, apps = s.apps + ("com.a" to "nbA"))
        val runs = Json.parseToJsonElement(Compiler.compile(Compiler.Input(blockedFirst, links(blockedFirst) - "nbA", "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blocked = setOf("nbA"),
            nbNets = Compiler.NbNets("100.101.0.0/16")))).jsonObject
        assertEquals("exit-home", runs["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it.str("type") == "netbird" }.str("exit_node"))
        // Only the running one is published as riding NetBird; an app the signer check drops takes its route out too.
        assertEquals(setOf("nbx"), Compiler.netbirdRoutes(Compiler.Input(blockedFirst, links(blockedFirst) - "nbA", "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blocked = setOf("nbA"))))
        assertEquals(setOf("nbx"), Compiler.netbirdRoutes(Compiler.Input(blockedFirst.copy(apps = blockedFirst.apps - "com.a"), links(blockedFirst), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db")))
        // Private networks only; a public routed network never captures internet traffic.
        val rules = c.rules()
        val byAddress = rules.filter { "ip_cidr" in it && it["outbound"]?.jsonPrimitive?.content in listOf(Compiler.NB_TAG, Compiler.TS_TAG) }.take(3)
        assertEquals(listOf(Compiler.NB_TAG, Compiler.TS_TAG, Compiler.NB_TAG), byAddress.map { it.str("outbound") })
        assertEquals(listOf("""["100.101.0.0/16"]""", """["192.168.77.0/24"]"""), byAddress.filter { it.str("outbound") == Compiler.NB_TAG }.map { it["ip_cidr"].toString() })
        // The exit route's app goes to the endpoint; its tunnel gets no inbound connections.
        assertTrue(rules.any { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.n") && it["outbound"]?.jsonPrimitive?.content == Compiler.NB_TAG })
        assertTrue(rules.first()["inbound"]!!.jsonArray.any { it.jsonPrimitive.content == Compiler.NB_TAG })
        // Every name under NetBird's domains is NetBird's: one it doesn't know has no address, and is asked nowhere else.
        val dnsRule = c["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.single { it.str("server") == "dns-netbird" && "domain_suffix" in it }
        assertEquals(listOf("netbird.cloud", "netbird.selfhosted"), dnsRule["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(Compiler.NB_TAG, c.dnsServers()["dns-netbird"]!!.str("endpoint"))
        // A DNS filter on a NetBird peer is asked through NetBird, ahead of the tailnet sharing 100.64.0.0/10; one named
        // by a peer's name is looked up with NetBird's DNS.
        fun filter(v: String) = run(s.copy(prefs = Prefs(filter = Filter(Filters.OWN, v, routes = true, directApps = true)))).dnsServers()
        filter("100.101.0.53").let { d -> for (t in listOf("dns-r-nl", "dns-filter")) assertEquals(t, Compiler.NB_TAG, d[t]!!.str("detour")) }
        filter("tls://box.netbird.selfhosted").let { d -> assertEquals(Compiler.NB_TAG, d["dns-r-nl"]!!.str("detour")); assertEquals("dns-netbird", d["dns-r-nl"]!!.str("domain_resolver")) }
        // Home toggle off: the endpoint still runs for the exit route, but no app reaches the peers or their names.
        val exitOnly = run(s.copy(home = nbHome.copy(netbird = false)))
        assertTrue(Compiler.NB_TAG in exitOnly.endpointTags())
        assertTrue(exitOnly.rules().none { it["outbound"]?.jsonPrimitive?.content == Compiler.NB_TAG && "ip_cidr" in it })
        assertFalse("dns-netbird" in exitOnly.dnsServers())
        // Not signed in: no endpoint at all; plain HTTP management is refused.
        assertFalse(Compiler.NB_TAG in run(example.copy(home = example.home.copy(netbird = true))).endpointTags())
        assertFalse(Compiler.NB_TAG in run(example.copy(home = nbHome.copy(nbPrivateKey = null))).endpointTags())
        // Registered: its setup key is gone and the device key alone signs in.
        val registered = run(s.copy(home = nbHome.copy(nbSetupKey = null)))["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it.str("type") == "netbird" }
        assertNull(registered["setup_key"]); assertEquals(key, registered.str("private_key"))
        // A damaged key is refused here, before the engine could quote it in an error.
        assertThrows(IllegalArgumentException::class.java) { run(s.copy(home = nbHome.copy(nbPrivateKey = "not-a-key"))) }
        assertThrows(IllegalArgumentException::class.java) { run(s.copy(home = nbHome.copy(nbManagementUrl = "http://nb.example.org"))) }
        // The name chosen for this phone is what it signs in with.
        assertEquals("unbraid", ep.str("hostname"))
        assertEquals("my-phone", run(s.copy(home = nbHome.copy(nbHost = "my-phone")))["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it.str("type") == "netbird" }.str("hostname"))
        // Local names through NetBird: a server there is asked through it, names NetBird answers itself by its own DNS (also
        // before any peer is known), and a rule of yours the same way.
        val named = s.copy(prefs = Prefs(dnsRules = listOf(app.unbraid.data.DnsRule("lan", "192.168.77.1", "nb"))), home = nbHome.copy(nbDns = listOf(
            app.unbraid.data.TsDnsRoute("corp.example", listOf(app.unbraid.data.TsDnsServer("100.101.0.53:53", true, false))), app.unbraid.data.TsDnsRoute("own.example", emptyList()))))
        val local = run(named)
        fun server(name: String) = local["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.first { r -> (r["domain_suffix"] ?: r["domain"]).toString().contains("\"$name\"") && "server" in r }.str("server")!!
        for ((name, ip) in listOf("lan" to "192.168.77.1", "corp.example" to "100.101.0.53")) local.dnsServers()[server(name)]!!.let { assertEquals(ip, it.str("server")); assertEquals(Compiler.NB_TAG, it.str("detour")) }
        assertEquals("dns-netbird", server("own.example")); assertTrue("dns-netbird" in local.dnsServers())
        // Its own record is that name alone; a wildcard one the names under it.
        val records = run(s.copy(home = nbHome.copy(nbDns = listOf(app.unbraid.data.TsDnsRoute("*.dev.example", emptyList()), app.unbraid.data.TsDnsRoute("own.example", emptyList())))))
        val asked = records["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.filter { it.str("server") == "dns-netbird" }
        assertEquals(setOf("""["own.example"]"""), asked.mapNotNull { it["domain"]?.toString() }.toSet())
        assertEquals(setOf("""[".dev.example"]"""), asked.mapNotNull { it["domain_suffix"]?.toString() }.toSet() - """["netbird.cloud","netbird.selfhosted"]""")
        // One exit node at a time: the other route's app is refused.
        val two = s.copy(routes = s.routes + Route("nby", nbExit = "exit-other", hue = 4), apps = s.apps + ("com.m" to "nby"))
        assertFalse("exit-other" in run(two).toString())
        assertTrue(run(two).rules().any { r -> r["package_name"]?.jsonArray?.any { it.jsonPrimitive.content == "com.m" } == true && r.str("action") == "reject" })
    }

    /** Each new domain table hands out fake IPs from its block of the pool and refuses the others, before any exit is chosen. */
    @Test fun aFakeIpFromAnotherBlockIsRefused() = Compiler.FAKE_RANGES.indices.forEach { h ->
        val raw = Compiler.compile(Compiler.Input(example, links(example), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", fakeBlock = h))
        File("build/compiled").apply { mkdirs() }.resolve("fakeblock-$h.json").writeText(raw)
        val c = Json.parseToJsonElement(raw).jsonObject
        val fake = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]?.jsonPrimitive?.content == "fake" }
        assertEquals(Compiler.FAKE_RANGES[h], fake["inet4_range"]!!.jsonPrimitive.content)
        val rules = c.rules()
        val refuse = rules.indexOfFirst { it["ip_cidr"]?.jsonArray?.map { r -> r.jsonPrimitive.content } == Compiler.FAKE_RANGES - Compiler.FAKE_RANGES[h] }
        assertEquals("reject", rules[refuse]["action"]!!.jsonPrimitive.content)
        assertEquals("true", rules[refuse]["no_drop"]!!.jsonPrimitive.content) // refused every time, never silently dropped
        assertTrue(rules.take(refuse).all { it["action"]?.jsonPrimitive?.content == "hijack-dns" || it["inbound"] != null && it["action"]?.jsonPrimitive?.content == "reject" })
    }

    /** New tables walk through all eight blocks; a reload keeps its block; older versions' halves start in the other half. */
    @Test fun fakeBlocksRotateAndMigrate() {
        assertEquals(listOf(1, 2, 3, 4, 5, 6, 7, 0), (0 until 8).map { Compiler.nextBlock(it, open = false) })
        assertEquals(5, Compiler.nextBlock(5, open = true))
        // Half 0 was 198.18.0.0/16 (blocks 0 to 3), half 1 was 198.19.0.0/16 (blocks 4 to 7).
        assertEquals(4, Compiler.nextBlock(Compiler.blockAfterHalf(0), open = false))
        assertEquals(0, Compiler.nextBlock(Compiler.blockAfterHalf(1), open = false))
        assertEquals(4, Compiler.nextBlock(Compiler.blockAfterHalf(null), open = false))
    }

    /** Eight equal blocks that tile 198.18.0.0/15 exactly. */
    @Test fun fakeBlocksTileTheBenchmarkRange() {
        val starts = Compiler.FAKE_RANGES.map { r -> assertTrue(r.endsWith("/18")); r.removeSuffix("/18").split('.').fold(0L) { a, o -> a shl 8 or o.toLong() } }
        val base = (198L shl 24) or (18L shl 16)
        assertEquals((0 until 8).map { base + it * 16384L }, starts)
    }

    /** Health checks look their STUN servers up through each tunnel's own DNS server, read back from the config. */
    @Test fun eachTunnelsDnsServerIsKnown() {
        val raw = Compiler.compile(Compiler.Input(example, links(example), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", probe = 40000 to "pw"))
        val dns = Compiler.probeDns(raw)
        for (t in listOf("r-nl", "r-us", "r-it")) assertEquals(t, "dns-r-${t.removePrefix("r-")}", dns[t])
        val servers = Json.parseToJsonElement(raw).jsonObject["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        for ((t, d) in dns.filterKeys { it.startsWith("r-") }) assertEquals(t, servers.single { it["tag"]!!.jsonPrimitive.content == d }["detour"]!!.jsonPrimitive.content)
    }

    @Test fun twoRoutesOnOneNetbirdExitCanTestUnderTheirOwnNames() {
        val home = example.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = key)
        val s = example.copy(home = home, routes = example.routes + listOf(Route("a", nbExit = "box"), Route("b", nbExit = "box")),
            apps = example.apps + mapOf("com.one" to "a", "com.two" to "b"))
        val raw = Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", probe = 40000 to "pw"))
        val c = Json.parseToJsonElement(raw).jsonObject
        val tag = Compiler.NB_TAG
        val users = listOf(tag, "$tag/a", "$tag/b")
        val probe = c["inbounds"]!!.jsonArray.map { it.jsonObject }.single { it.str("tag") == Compiler.PROBE }
        assertTrue(probe["users"]!!.jsonArray.map { it.jsonObject.str("username") }.containsAll(users))
        val rules = c.rules().filter { it["auth_user"]?.jsonArray?.first()?.jsonPrimitive?.content == tag }
        assertEquals(tag, rules.single { it["outbound"] != null }.str("outbound"))
        for (rule in rules) assertEquals(users, rule["auth_user"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("dns-r-a", Compiler.probeDns(raw)[tag])
    }

    /** A new probe pair always changes the config (so every engine start gets one), the same pair never. */
    @Test fun theProbePairIsPartOfTheConfig() {
        fun raw(p: Pair<Int, String>?) = Compiler.compile(Compiler.Input(example, links(example), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", null, p))
        val a = raw(41001 to "pw-one")
        assertEquals(a, raw(41001 to "pw-one"))
        assertTrue(a != raw(41001 to "pw-two"))
        assertTrue(a != raw(41002 to "pw-one"))
        val probe = Json.parseToJsonElement(a).jsonObject["inbounds"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]?.jsonPrimitive?.content == Compiler.PROBE }
        assertEquals("127.0.0.1", probe["listen"]!!.jsonPrimitive.content)
        assertTrue(probe["users"]!!.jsonArray.all { it.jsonObject["password"]!!.jsonPrimitive.content == "pw-one" })
        assertTrue(Json.parseToJsonElement(raw(null)).jsonObject["inbounds"]!!.jsonArray.none { it.jsonObject["tag"]?.jsonPrimitive?.content == Compiler.PROBE })
    }

    @Test fun exampleRoutesEachAppToItsExit() {
        val c = compile(example)
        assertEquals(listOf("r-nl", "r-us", "r-it", "home-ts"), c.endpointTags())
        assertEquals("r-nl", c["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        val routed = c.rules().filter { it["outbound"] != null && it["package_name"] != null }
            .associate { it["outbound"]!!.jsonPrimitive.content to it["package_name"]!!.jsonArray.map { p -> p.jsonPrimitive.content } }
        assertEquals(mapOf("r-it" to listOf("com.b"), "r-us" to listOf("com.a")), routed)
        assertEquals(listOf("com.x", "com.y", "app.unbraid"), c.excluded())
    }

    @Test fun homeBeatsLanAndAppRules() {
        val rules = compile(example).rules()
        val home = rules.indexOfFirst { it["outbound"]?.jsonPrimitive?.content == "home-ts" }
        val lan = rules.indexOfFirst { it["outbound"]?.jsonPrimitive?.content == "direct" && it["ip_cidr"] != null }
        val app = rules.indexOfFirst { it["package_name"] != null }
        assertTrue(home in 0 until lan && lan < app)
        assertTrue(rules[home]["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content }.contains("192.168.178.0/24"))
    }

    private fun JsonObject.dnsServers() = this["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
    private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content

    /** An own DNS server that lives at home is asked through the home tunnel, on VPN routes and on Direct; any other as before. */
    @Test fun filterAtHomeGoesThroughTheHomeTunnel() {
        fun own(v: String, s: Setup = example, suffix: String? = null) = compile(s.copy(prefs = Prefs(filter = Filter(Filters.OWN, v, routes = true, directApps = true))), tsSuffix = suffix).dnsServers()
        val routes = listOf("dns-r-nl", "dns-r-us", "dns-r-it")
        // A tailnet address, or one in a home subnet behind Tailscale: every route and Direct ask through Tailscale, over UDP.
        for (ip in listOf("100.101.1.2", "192.168.178.5")) own(ip).let { d ->
            for (t in routes + "dns-filter") { assertEquals("$ip $t", "home-ts", d[t]!!.str("detour")); assertEquals(ip, d[t]!!.str("server")); assertEquals("udp", d[t]!!.str("type")) }
            assertTrue(d.keys.none { it.startsWith("boot-") })
        }
        // Not at home: each route's own tunnel and straight out, as before. So is a tailnet address while the tailnet is off.
        for ((ip, s) in listOf("192.168.1.5" to example, "1.1.1.1" to example, "100.101.1.2" to example.copy(home = Home()))) own(ip, s).let { d ->
            assertEquals(ip, listOf("r-nl", "r-us", "r-it"), routes.map { d[it]!!.str("detour") }); assertNull(ip, d["dns-filter"]!!["detour"])
        }
        // The home WireGuard tunnel for an address in its networks, before the tailnet.
        val wg = Home(tailscale = true, wg = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24", "100.64.0.0/10")))
        for (ip in listOf("192.168.1.5", "100.101.1.2")) own(ip, example.copy(home = wg)).let { d -> for (t in routes + "dns-filter") assertEquals("$ip $t", "home-wg", d[t]!!.str("detour")) }
        // A name the tailnet's DNS answers is looked up there and reached through Tailscale; any other name through the route.
        own("tls://box.tail1234.ts.net", suffix = "tail1234.ts.net").let { d ->
            for (t in routes + "dns-filter") { assertEquals("home-ts", d[t]!!.str("detour")); assertEquals("dns-tailnet", d[t]!!.str("domain_resolver")) }
            assertTrue(d.keys.none { it.startsWith("boot-") }); assertTrue("dns-tailnet" in d)
        }
        own("tls://dns.example.org").let { d -> assertEquals("r-nl", d["dns-r-nl"]!!.str("detour")); assertEquals("boot-r-nl", d["dns-r-nl"]!!.str("domain_resolver")) }
        // On another control server only the suffix the user allowed counts, never ts.net.
        val hs = example.copy(home = example.home.copy(tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "hs.example.org"))
        assertEquals("r-nl", own("tls://box.tail1234.ts.net", hs, "hs.example.org")["dns-r-nl"]!!.str("detour"))
        assertEquals("home-ts", own("tls://box.hs.example.org", hs, "hs.example.org")["dns-r-nl"]!!.str("detour"))
        assertEquals("home-ts", own("100.101.1.2", hs)["dns-r-nl"]!!.str("detour"))
        // The allowed suffix itself is the tailnet's to answer too, ahead of a rule whose ending covers it.
        val apex = hs.copy(prefs = Prefs(filter = Filter(Filters.OWN, "tls://hs.example.org", routes = true), dnsRules = listOf(DnsRule("example.org", "192.168.178.5", "ts"))))
        assertEquals("dns-tailnet", compile(apex, tsSuffix = "hs.example.org").dnsServers()["dns-r-nl"]!!.str("domain_resolver"))
        // A suffix made of digits never turns a public address into a tailnet name.
        val digits = example.copy(home = example.home.copy(tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "1.1"))
        assertEquals("r-nl", own("1.1.1.1", digits, "1.1")["dns-r-nl"]!!.str("detour"))
        // The home WireGuard tunnel alone, with the tailnet off.
        assertEquals("home-wg", own("192.168.1.5", example.copy(home = wg.copy(tailscale = false)))["dns-r-nl"]!!.str("detour"))
    }

    /** unbraid's filter: over HTTPS by address and TLS name, through each route's tunnel; Direct scopes go straight to it. */
    @Test fun filterScopes() {
        val quad9 = Filter("quad9")
        // Chosen but on nothing: everything as before.
        val none = compile(example.copy(prefs = Prefs(filter = quad9)))
        assertEquals("udp", none.dnsServers()["dns-r-nl"]!!.str("type"))
        assertFalse("dns-filter" in none.dnsServers())
        assertEquals(listOf("com.x", "com.y", "app.unbraid"), none.excluded())
        // VPN routes: each route's resolver is the filter, through its own tunnel, by address with its TLS name.
        val routes = compile(example.copy(prefs = Prefs(filter = quad9.copy(routes = true))))
        routes.dnsServers()["dns-r-us"]!!.let {
            assertEquals("https", it.str("type")); assertEquals("9.9.9.9", it.str("server")); assertEquals("r-us", it.str("detour")); assertEquals("/dns-query", it.str("path"))
            assertEquals("dns.quad9.net", it["tls"]!!.jsonObject.str("server_name")); assertNull(it["domain_resolver"])
        }
        // Apps set to Direct pass through unbraid, out directly, their lookups to the filter (one app kept outside).
        for (lockdown in listOf(false, true)) {
            val c = compile(example.copy(prefs = Prefs(filter = quad9.copy(directApps = true, apps = mapOf("com.y" to false)))), lockdown)
            val ctx = "lockdown=$lockdown"
            assertEquals(ctx, if (lockdown) listOf("app.unbraid") else listOf("com.y", "app.unbraid"), c.excluded())
            assertNull(ctx, c.dnsServers()["dns-filter"]!!["detour"])
            val dnsRule = c["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.first { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.x") }
            assertEquals(ctx, "dns-filter", dnsRule.str("server"))
            val out = c.rules().first { it.str("outbound") != null && it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.x") }
            assertEquals(ctx, "direct", out.str("outbound"))
            // Kept outside: only under lockdown does it pass through, with the phone's DNS.
            assertEquals(ctx, lockdown, c.rules().any { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.y") && it.str("server") == "local" })
        }
        // Direct default: apps following it ask the filter, straight out.
        val d = example.copy(defaultRoute = DIRECT, apps = mapOf("com.a" to "us"), prefs = Prefs(filter = quad9.copy(direct = true)))
        assertEquals("dns-filter", compile(d)["dns"]!!.jsonObject.str("final"))
        assertEquals("local", compile(d.copy(prefs = Prefs(filter = quad9)))["dns"]!!.jsonObject.str("final"))
        // An app set to Direct with its lookups unfiltered keeps the phone's DNS under lockdown, where it passes through,
        // also when the Direct default asks the filter; one set to pass through asks the filter.
        val both = d.copy(apps = mapOf("com.a" to "us", "com.x" to DIRECT, "com.y" to DIRECT), prefs = Prefs(filter = quad9.copy(direct = true, apps = mapOf("com.y" to true))))
        for (lockdown in listOf(false, true)) {
            val c = compile(both, lockdown)
            val of = { pkg: String -> c["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.firstOrNull { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf(pkg) }?.str("server") }
            assertEquals("lockdown=$lockdown", if (lockdown) "local" else null, of("com.x"))
            assertEquals("lockdown=$lockdown", lockdown, c.rules().any { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.x") && it.str("server") == "local" })
            assertEquals("lockdown=$lockdown", "dns-filter", of("com.y"))
            assertEquals("lockdown=$lockdown", if (lockdown) listOf("app.unbraid") else listOf("com.x", "app.unbraid"), c.excluded())
        }
        // NextDNS needs a profile; an own server by name is looked up first, through the same tunnel.
        assertNull(Filter("nextdns").server())
        assertEquals("/abc123", Filter("nextdns", "abc123").server()!!.path)
        val own = compile(example.copy(prefs = Prefs(filter = Filter(Filters.OWN, "tls://dns.example.org", routes = true)))).dnsServers()
        assertEquals("tls", own["dns-r-nl"]!!.str("type")); assertEquals("boot-r-nl", own["dns-r-nl"]!!.str("domain_resolver"))
        assertEquals(own.keys.filter { it.startsWith("boot-") }.size, own.values.mapNotNull { it.str("domain_resolver") }.toSet().size); assertEquals(853, own["dns-r-nl"]!!["server_port"]!!.jsonPrimitive.content.toInt())
        assertEquals(Compiler.NORD_TP, own["boot-r-nl"]!!.str("server")); assertEquals("r-nl", own["boot-r-nl"]!!.str("detour"))
        for (bad in listOf("http://x.org", "https://x.org:99999/q", "tls://x.org/path", "dns.example.org", "1.2.3", "https://a b", "https://x.org/q%", "https://x.org/q%GG")) assertNull(bad, Filters.own(bad))
        assertEquals("/a%2Fb", Filters.own("https://x.org/a%2Fb")!!.path)
        // An older custom DNS server becomes this filter on VPN routes, the same resolver as before.
        assertEquals(Filter(Filters.OWN, "1.1.1.1", routes = true), example.copy(prefs = Prefs(customDns = listOf("1.1.1.1"))).migrated().prefs.filter)
    }

    @Test fun lockdownRoutesDirectAppsInsteadOfExcluding() {
        val c = compile(example, lockdown = true)
        assertEquals(listOf("app.unbraid"), c.excluded())
        assertTrue(c.rules().any { it["outbound"]?.jsonPrimitive?.content == "direct" && it["package_name"] != null })
    }

    /** Home subnets are used as Android reads them (host bits cleared), so the LAN exclusion never cancels one; bad ones go. */
    @Test fun homeSubnetsAreCanonical() {
        assertEquals("192.168.0.0/16", Compiler.canonical("192.168.1.0/16"))
        assertEquals("10.0.0.0/8", Compiler.canonical("10.42.1.9/8"))
        assertEquals("10.1.2.3/32", Compiler.canonical("10.1.2.3"))
        for (bad in listOf("10.0.0.1/33", "1.2.3", "1.2.3.4.5", "256.1.1.1/8", "a.b.c.d", "10.0.0.0/8/8", " ", "１.2.3.4")) assertEquals(bad, null, Compiler.canonical(bad))
        val s = example.copy(home = Home(tailscale = true, subnets = listOf("192.168.1.0/16", "192.168.0.0/16", "10.0.0.1/33", "8.8.8.0/24")))
        val c = compile(s)
        val tun = c["inbounds"]!!.jsonArray[0].jsonObject
        assertEquals(listOf("0.0.0.0/0", "192.168.0.0/16"), tun["route_address"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertFalse(tun["route_exclude_address"]!!.jsonArray.any { it.jsonPrimitive.content == "192.168.0.0/16" })
        assertEquals(listOf("100.64.0.0/10", "192.168.0.0/16"), c.rules().first { it["outbound"]?.jsonPrimitive?.content == "home-ts" }["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content })
        // A home WireGuard tunnel's ranges too, and its interface's own subnet when it lists no private ranges.
        val fritz = WgConf.parse(FRITZ, "Home")
        val wg = compile(example.copy(home = Home(wg = fritz.copy(allowedIps = listOf("192.168.1.0/16", "10.0.0.1/33")))))
        assertEquals(listOf("192.168.0.0/16"), wg.rules().first { it["outbound"]?.jsonPrimitive?.content == "home-wg" }["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content })
        val wgTun = wg["inbounds"]!!.jsonArray[0].jsonObject
        assertTrue(wgTun["route_address"]!!.jsonArray.any { it.jsonPrimitive.content == "192.168.0.0/16" })
        assertFalse(wgTun["route_exclude_address"]!!.jsonArray.any { it.jsonPrimitive.content == "192.168.0.0/16" })
        assertEquals(listOf("10.7.0.0/24"), Compiler.homeCidrs(fritz.copy(allowedIps = listOf("0.0.0.0/0"), address = listOf("10.7.0.5/24", "bad", "1.2.3.4/33"))))
        assertEquals(listOf("192.168.1.0/24"), Compiler.homeCidrs(fritz.copy(allowedIps = listOf("010.0.0.0/8", "192.168.1.9/24"))))
    }

    /** A Headscale host is an address only when it truly is one: a name that starts with a digit stays a name. */
    @Test fun controlHostAddressOrName() {
        fun login(url: String): JsonObject {
            val s = example.copy(home = Home(tsControlUrl = url), routes = example.routes + Route("ts", tsExit = "100.101.102.103", hue = 4), apps = example.apps + ("com.n" to "ts"))
            return compile(s, login = true).rules().first { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.n") && it["outbound"]?.jsonPrimitive?.content == "direct" && (it["domain"] != null || it["ip_cidr"] != null) }
        }
        assertEquals("1hs.example.com", login("https://1hs.example.com")["domain"]!!.jsonArray.single().jsonPrimitive.content)
        assertEquals("10.1.2.3/32", login("https://10.1.2.3:8443")["ip_cidr"]!!.jsonArray.single().jsonPrimitive.content)
        assertEquals("010.1.2.3", login("https://010.1.2.3")["domain"]!!.jsonArray.single().jsonPrimitive.content)
        assertEquals("fd7a:115c::1/128", login("https://[fd7a:115c::1]")["ip_cidr"]!!.jsonArray.single().jsonPrimitive.content)
    }

    /** Connections a VPN server or tailnet peer opens are refused first; only the phone's apps get DNS answered. */
    @Test fun tunnelsNeverOpenConnectionsIntoThePhone() {
        val home = example.copy(home = example.home.copy(wg = WgConf.parse(FRITZ, "Home")))
        val rules = compile(home).rules()
        val first = rules.first()
        assertEquals("reject", first["action"]!!.jsonPrimitive.content)
        assertEquals(compile(home).endpointTags().toSet(), first["inbound"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet())
        assertTrue(first.keys == setOf("inbound", "action")) // every protocol, TCP and UDP alike
        rules.filter { it["action"]?.jsonPrimitive?.content == "hijack-dns" }.also { assertEquals(2, it.size) }
            .forEach { assertEquals(listOf("tun"), it["inbound"]!!.jsonArray.map { t -> t.jsonPrimitive.content }) }
        assertTrue(compile(Setup(routes = emptyList(), defaultRoute = DIRECT), links = emptyMap()).rules().none { it["action"]?.jsonPrimitive?.content == "reject" && it["inbound"] != null })
        // WireGuard, two OpenVPN routes sharing one endpoint and Shadowsocks, with the probe: every endpoint once, no outbound or probe.
        val ss = SsProfile("s", "h.example", 8388, "aes-256-gcm", "pw")
        val mixed = example.copy(routes = example.routes + ovpnRoute("o1", "u") + ovpnRoute("o2", "u") + Route("s", ss = ss),
            apps = example.apps + mapOf("com.o1" to "o1", "com.o2" to "o2", "com.s" to "s"))
        val raw = Compiler.compile(Compiler.Input(mixed, links(mixed) + mapOf("o1" to OvpnLink(sv("o1"), mixed.route("o1")!!.ovpn!!), "o2" to OvpnLink(sv("o2"), mixed.route("o2")!!.ovpn!!), "s" to SsLink(sv("s"), ss)),
            "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", probe = 40000 to "pw"))
        File("build/compiled").apply { mkdirs() }.resolve("ingress-mixed.json").writeText(raw)
        val c = Json.parseToJsonElement(raw).jsonObject
        val refused = c.rules().first()["inbound"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(c.endpointTags(), refused)
        assertEquals(listOf("r-nl", "r-us", "r-it", "r-o1", "home-ts"), refused)
    }

    /** A route without a tunnel refuses its apps' connections and lookups; the other routes keep running. */
    @Test fun aBlockedRouteRefusesItsAppsOnly() = listOf(false, true).forEach { lockdown ->
        val c = compile(example, lockdown, blocked = setOf("us"))
        assertEquals(listOf("r-nl", "r-it", "home-ts"), c.endpointTags())
        assertFalse(c.toString().contains("r-us"))
        val refused = c.rules().single { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.a") }
        assertEquals("reject", refused["action"]!!.jsonPrimitive.content)
        val dns = c["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals("reject", dns.single { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.a") }["action"]!!.jsonPrimitive.content)
        assertTrue(c.rules().any { it["outbound"]?.jsonPrimitive?.content == "r-it" })
        assertEquals("r-nl", c["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
    }

    /** A blocked default refuses everything not sent elsewhere, after the home and LAN rules, and never resolves it locally. */
    @Test fun aBlockedDefaultRefusesTheRest() = listOf(false, true).forEach { lockdown ->
        val c = compile(example, lockdown, blocked = setOf("nl"))
        val rules = c.rules()
        assertEquals(mapOf("action" to "reject", "no_drop" to "true"), rules.last().mapValues { it.value.jsonPrimitive.content })
        assertTrue(rules.indexOfFirst { it["outbound"]?.jsonPrimitive?.content == "home-ts" } < rules.size - 1)
        assertTrue(rules.any { it["outbound"]?.jsonPrimitive?.content == "r-us" } && rules.any { it["outbound"]?.jsonPrimitive?.content == "r-it" })
        assertEquals(lockdown, rules.any { it["outbound"]?.jsonPrimitive?.content == "direct" && it["package_name"] != null })
        assertEquals("reject", c["dns"]!!.jsonObject["rules"]!!.jsonArray.last().jsonObject["action"]!!.jsonPrimitive.content)
        assertFalse(c.toString().contains("r-nl"))
        assertEquals("direct", c["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
    }

    /** A default route the setup no longer has is refused with its own message, never run as Direct or as another route. */
    @Test fun missingDefaultRefuses() {
        val noRouteLeft = example.copy(defaultRoute = "gone", apps = mapOf("com.x" to DIRECT), home = Home())
        val withOthers = example.copy(defaultRoute = "gone")
        for (s in listOf(noRouteLeft, withOthers)) {
            val e = assertThrows(Compiler.MissingDefault::class.java) { compile(s) }
            assertEquals(Compiler.MISSING_DEFAULT, e.message)
            assertEquals(Compiler.MISSING_DEFAULT, app.unbraid.vpn.Redact.message(e, "fallback"))
        }
        // Direct chosen as the default is a real choice and still runs.
        assertEquals("direct", compile(example.copy(defaultRoute = DIRECT, home = Home()))["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
    }

    /** An app set to a route the setup no longer has is refused, connections and lookups, instead of following the default. */
    @Test fun appOnMissingRouteIsBlocked() = listOf(false, true).forEach { lockdown ->
        for (default in listOf("nl", DIRECT)) {
            val s = example.copy(defaultRoute = default, apps = example.apps + ("com.g" to "gone"))
            assertEquals(setOf("gone"), Compiler.missing(s))
            val c = compile(s, lockdown)
            val mine = { o: JsonObject -> o["package_name"]?.jsonArray?.map { it.jsonPrimitive.content } == listOf("com.g") }
            assertEquals(listOf(mapOf("package_name" to "[\"com.g\"]", "action" to "\"reject\"", "no_drop" to "true")),
                c.rules().filter(mine).map { r -> r.mapValues { it.value.toString() } })
            val dns = c["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
            assertEquals("reject", dns.single(mine)["action"]!!.jsonPrimitive.content)
            assertFalse(c.toString().contains("r-gone"))
            assertFalse(c.excluded().contains("com.g"))
            // The other apps keep their routes.
            assertTrue(c.rules().any { it["outbound"]?.jsonPrimitive?.content == "r-us" })
        }
    }

    /** While settings can't be read, every app's connections and lookups are refused; nothing reaches the direct outbound. */
    @Test fun blockAllRefusesEverything() = Compiler.FAKE_RANGES.indices.forEach { b ->
        val raw = Compiler.blockAll("app.unbraid", "/tmp/cache.db", b)
        File("build/compiled").apply { mkdirs() }.resolve("blockall-$b.json").writeText(raw)
        val c = Json.parseToJsonElement(raw).jsonObject
        assertEquals(listOf("app.unbraid"), c.excluded())
        val tun = c["inbounds"]!!.jsonArray.single().jsonObject
        assertNull(tun["route_exclude_address"]) // no LAN or other range left outside the VPN
        assertTrue(c["endpoints"]!!.jsonArray.isEmpty())
        assertEquals(listOf("direct"), c["outbounds"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content })
        // No rule sends anything anywhere; the last one refuses whatever is left, so the final outbound is never reached.
        val rules = c.rules()
        assertTrue(rules.none { it["outbound"] != null })
        assertEquals(mapOf("action" to "reject", "no_drop" to "true"), rules.last().mapValues { it.value.jsonPrimitive.content })
        assertTrue(rules.all { it["action"]?.jsonPrimitive?.content in setOf("reject", "hijack-dns", "resolve") })
        // Lookups: names get a fake address (which is then refused), everything else is refused; nothing is asked upstream.
        val dns = c["dns"]!!.jsonObject
        assertEquals(setOf("fakeip", "local"), dns["servers"]!!.jsonArray.map { it.jsonObject["type"]!!.jsonPrimitive.content }.toSet())
        assertEquals(mapOf("action" to "\"reject\""), dns["rules"]!!.jsonArray.last().jsonObject.mapValues { it.value.toString() })
        assertEquals(Compiler.FAKE_RANGES[b], dns["servers"]!!.jsonArray.first().jsonObject["inet4_range"]!!.jsonPrimitive.content)
        assertFalse(raw.contains("probe"))
    }

    @Test fun unusedRoutesDoNotConnect() {
        val c = compile(example.copy(apps = mapOf("com.a" to "us")))
        assertEquals(listOf("r-nl", "r-us", "home-ts"), c.endpointTags())
    }

    @Test fun directDefaultTunnelsOnlyAssignedApps() {
        val c = compile(example.copy(defaultRoute = DIRECT, home = Home()))
        assertEquals("direct", c["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        assertEquals(listOf("r-us", "r-it"), c.endpointTags())
    }

    @Test fun nothingActiveIsAllDirect() {
        val c = compile(Setup(routes = emptyList(), defaultRoute = DIRECT), links = emptyMap())
        assertTrue(c["endpoints"]!!.jsonArray.isEmpty())
    }

    @Test fun threatProtectionAndCustomDns() {
        fun dnsOf(c: JsonObject) = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.first { it["tag"]!!.jsonPrimitive.content == "dns-r-nl" }["server"]!!.jsonPrimitive.content
        assertEquals(Compiler.NORD_TP, dnsOf(compile(example)))
        assertEquals(Compiler.NORD_DNS, dnsOf(compile(example.copy(opts = mapOf("nord" to mapOf(PROTECT to "off"))))))
        // A save from before the move keeps the user's choice, now on NordVPN's page.
        val old = example.copy(prefs = Prefs(threatProtection = false)).migrated()
        assertEquals("off", old.opt("nord", PROTECT))
        assertEquals(Compiler.NORD_DNS, dnsOf(compile(old)))
        assertEquals(old, old.migrated())
        // A NordVPN route that kept another provider's blocking flag follows the NordVPN page, as it did; new setups aren't migrated.
        val kept = example.copy(prefs = Prefs(threatProtection = false), routes = example.routes.map { if (it.id == "nl") it.copy(filter = true) else it }).migrated()
        assertEquals(Compiler.NORD_DNS, dnsOf(compile(kept)))
        val fresh = example.copy(version = app.unbraid.data.VERSION, routes = example.routes.map { if (it.id == "nl") it.copy(filter = false) else it })
        assertEquals(fresh, fresh.migrated())
        // One route can turn it off for itself.
        assertEquals(Compiler.NORD_DNS, dnsOf(compile(example.copy(routes = example.routes.map { if (it.id == "nl") it.copy(filter = false) else it }))))
        assertEquals("9.9.9.9", dnsOf(compile(example.copy(prefs = Prefs(customDns = listOf("9.9.9.9"))).migrated())))
    }

    @Test fun lanBypassesTheTunnelButHomeSubnetsStayRouted() {
        val tun = compile(example)["inbounds"]!!.jsonArray[0].jsonObject
        assertTrue(tun["route_exclude_address"]!!.jsonArray.any { it.jsonPrimitive.content == "192.168.0.0/16" })
        assertTrue(tun["route_address"]!!.jsonArray.any { it.jsonPrimitive.content == "192.168.178.0/24" })
        assertFalse(compile(example.copy(prefs = Prefs(lan = false)))["inbounds"]!!.jsonArray[0].jsonObject.containsKey("route_exclude_address"))
    }

    @Test fun lockdownKeepsLanInsideTheTunnel() {
        val tun = compile(example, lockdown = true)["inbounds"]!!.jsonArray[0].jsonObject
        assertFalse(tun.containsKey("route_exclude_address"))
    }

    /** With a Tailscale exit carrying traffic, its login must not ride that exit; otherwise those sites follow each app. */
    @Test fun tailscaleLoginGoesDirectOnlyWithAnExitNode() {
        fun direct(s: Setup, login: Boolean = true) = compile(s, login = login).rules().firstOrNull { it["domain_suffix"]?.toString()?.contains("tailscale.com") == true }
        assertEquals(null, direct(example))
        val withExit = example.copy(routes = example.routes + Route("ts", tsExit = "100.101.102.103", hue = 4), apps = example.apps + ("com.n" to "ts"))
        // Only while a sign-in waits: once signed in, tailscale.com follows the app's exit like any site.
        assertEquals(null, direct(withExit, login = false))
        // A Headscale tailnet signs in on its own server: Tailscale's sites never skip the exit.
        assertEquals(null, direct(withExit.copy(home = withExit.home.copy(tsControlUrl = "https://hs.example.org"))))
        assertEquals("direct", direct(withExit)!!["outbound"]!!.jsonPrimitive.content)
        // Only for the apps on that exit: a browser on another VPN keeps its own exit for tailscale.com.
        assertEquals("[\"com.n\"]", direct(withExit)!!["package_name"].toString())
        assertEquals(1, compile(withExit, login = true).rules().count { it["domain_suffix"]?.toString()?.contains("tailscale.com") == true })
        // Ahead of that app's resolve through the exit, which can't answer before the exit node is signed in.
        val rules = compile(withExit, login = true).rules()
        assertTrue(rules.indexOf(direct(withExit)) < rules.indexOfFirst { it["package_name"].toString() == "[\"com.n\"]" && it["action"]?.jsonPrimitive?.content == "resolve" })
    }

    /** Ping has no owner to route by: with Direct as the default it would leave a VPN app from the phone's address. */
    @Test fun pingIsRefusedWhenItWouldBypassAnAppsVpn() {
        fun icmp(s: Setup) = compile(s).rules().filter { it["network"]?.jsonPrimitive?.content == "icmp" }
        assertEquals(emptyList<JsonObject>(), icmp(example))
        val directDefault = example.copy(defaultRoute = DIRECT)
        assertEquals("reject", icmp(directDefault).single()["action"]!!.jsonPrimitive.content)
        // LAN and home rules come first, so pinging the router or a home box still works.
        val rules = compile(directDefault).rules()
        assertTrue(rules.indexOfFirst { it["network"]?.jsonPrimitive?.content == "icmp" } > rules.indexOfFirst { it["ip_cidr"] != null })
        assertEquals(emptyList<JsonObject>(), icmp(directDefault.copy(apps = mapOf("com.x" to DIRECT))))
    }

    /** Allowed, ping goes out on the normal connection; what has no app name is still held; an app on Block still refuses it. */
    @Test fun pingGoesOutOnTheNormalConnectionWhenAllowed() {
        fun icmp(s: Setup) = compile(s).rules().filter { (it["network"] as? JsonPrimitive)?.content == "icmp" }
        val directDefault = example.copy(defaultRoute = DIRECT, prefs = Prefs(directPing = true))
        // An app on a VPN no longer holds ping back: it leaves on the phone's own connection.
        assertEquals(emptyList<JsonObject>(), icmp(directDefault))
        // A connection Android names no app for could be that app's, so TCP and UDP are still held: only ping is let out.
        val traffic = app.unbraid.data.RestoreTraffic
        fun config(s: Setup) = app.unbraid.data.RestoreTraffic.Config(compile(s).toString(), s)
        for (net in listOf("tcp", "udp"))
            assertEquals("held: $net", traffic.HELD, traffic.connect(config(directDefault), emptySet(), null, net = net)?.exit)
        // A ping to a name goes the same way: its name is looked up on the phone's connection, and the ping after it.
        assertEquals("direct", traffic.connect(config(directDefault), emptySet(), "example.org", net = "icmp")?.exit)
        // An app on Block refuses every ping, whichever way the setting is.
        val blocked = directDefault.copy(apps = mapOf("com.a" to "us", "com.b" to app.unbraid.data.BLOCK))
        assertEquals("reject", icmp(blocked).single()["action"]!!.jsonPrimitive.content)
        // The app's own reading of the rules agrees: the ping leaves on the phone's connection, and nowhere while an app is blocked.
        fun ping(s: Setup) = traffic.connect(config(s), emptySet(), null, net = "icmp")?.exit
        assertEquals("direct", ping(directDefault))
        assertEquals(traffic.HELD, ping(blocked))
        // A VPN default carries ping in its own tunnel: the setting changes no rule.
        assertEquals(compile(example), compile(example.copy(prefs = Prefs(directPing = true))))
    }

    /** A connection or lookup with no known app could be a VPN app's: with Direct as the default it is refused, never sent direct. */
    /** The hold for unreadable settings answers no lookup when its block of stand-in addresses couldn't be noted down. */
    @Test fun aHoldWithAnUnnotedBlockAnswersNoLookup() {
        val held = Json.parseToJsonElement(Compiler.blockAll("app.unbraid", "/tmp/cache.db", 3, lookups = false)).jsonObject
        assertEquals("""{"action":"reject"}""", held["dns"]!!.jsonObject["rules"]!!.jsonArray.first().toString())
        val usual = Json.parseToJsonElement(Compiler.blockAll("app.unbraid", "/tmp/cache.db", 3)).jsonObject
        assertEquals(usual["route"], held["route"])
        assertEquals(null, held["experimental"]?.jsonObject?.get("cache_file"))
        assertEquals(usual["dns"]!!.jsonObject["rules"]!!.jsonArray.size + 1, held["dns"]!!.jsonObject["rules"]!!.jsonArray.size)
    }

    @Test fun unattributedDataCannotUseADifferentVpnDefault() {
        val traffic = app.unbraid.data.RestoreTraffic
        val setup = example.copy(apps = mapOf("com.a" to "us"))
        for (assigned in listOf("us", "removed")) for (blocked in listOf(emptySet(), setOf("us"))) {
            val s = setup.copy(apps = mapOf("com.a" to assigned))
            val c = app.unbraid.data.RestoreTraffic.Config(compile(s, blocked = blocked).toString(), s)
            for (net in listOf("tcp", "udp")) for (name in listOf(null, "example.org")) {
                val step = traffic.walk(c, emptySet(), name, Compiler.ipv4("203.0.113.4")!!.first, net, null)!!
                assertEquals(traffic.HELD, step.out.exit)
                assertEquals(app.unbraid.data.RestoreTraffic.By.App, step.by)
                assertEquals("r-nl", traffic.connect(c, setOf("com.other"), name, net = net)?.exit)
                assertEquals(if (assigned == "us" && blocked.isEmpty()) "r-us" else traffic.REJECT,
                    traffic.connect(c, setOf("com.a"), name, net = net)?.exit)
            }
            assertEquals("r-nl", traffic.connect(c, emptySet(), null, net = "icmp")?.exit)
        }
    }

    @Test fun unattributedDataOnlyNeedsHoldingForInTunnelAssignments() {
        val traffic = app.unbraid.data.RestoreTraffic
        fun unknown(s: Setup, lockdown: Boolean = false, kin: Set<String> = emptySet()): String? {
            val input = Compiler.Input(s, links(s), "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db", blockedKin = kin)
            return traffic.connect(app.unbraid.data.RestoreTraffic.Config(Compiler.compile(input), s), emptySet(), null)?.exit
        }
        for (apps in listOf(emptyMap(), mapOf("com.a" to "nl"), mapOf("com.a" to DIRECT)))
            assertEquals("r-nl", unknown(example.copy(apps = apps)))
        val direct = example.copy(apps = mapOf("com.a" to DIRECT))
        assertEquals(traffic.HELD, unknown(direct, lockdown = true))
        assertEquals("r-nl", unknown(direct, lockdown = true, kin = setOf("com.a")))
        val filtered = direct.copy(prefs = direct.prefs.copy(filter = Filter(id = "quad9", directApps = true)))
        assertEquals(traffic.HELD, unknown(filtered))
        assertEquals("r-nl", unknown(filtered, kin = setOf("com.a")))
    }

    /** An app on a NetBird exit reaches NetBird's sign-in page outside it: the exit is gone once the server wants a new sign-in. */
    @Test fun netbirdsSignInPageSkipsItsOwnExit() {
        val traffic = app.unbraid.data.RestoreTraffic
        fun exit(url: String, pkg: String?, name: String, page: String? = null, blocked: Set<String> = emptySet(), browser: String? = null): String? {
            val s = example.copy(defaultRoute = "nbx", routes = example.routes + Route("nbx", nbExit = "exit-home"), apps = mapOf("com.a" to "us", "com.n" to "nbx"),
                home = example.home.copy(nbManagementUrl = url, nbPrivateKey = key, nbSignInHost = page, nbSignInApp = browser))
            return traffic.connect(app.unbraid.data.RestoreTraffic.Config(Compiler.compile(Compiler.Input(s, links(s) - blocked, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blocked = blocked)), s), setOfNotNull(pkg), name)?.exit
        }
        for (pkg in listOf("com.default", "com.n")) {
            // Only while the user has the page open: never for a server, NetBird's or yours, on its own.
            assertEquals("direct", exit("https://api.netbird.io", pkg, "login.netbird.io", page = "login.netbird.io"))
            assertEquals("direct", exit("https://nb.example.net:8443", pkg, "nb.example.net", page = "sso.example.com"))
            assertEquals(Compiler.NB_TAG, exit("https://api.netbird.io", pkg, "login.netbird.io"))
            assertEquals(Compiler.NB_TAG, exit("https://nb.example.net:8443", pkg, "nb.example.net"))
            assertEquals(Compiler.NB_TAG, exit("https://nb.example.net:8443", pkg, "login.netbird.io"))
            assertEquals(Compiler.NB_TAG, exit("https://api.netbird.io", pkg, "example.net"))
            // Your own server may send the browser to a sign-in page on another host.
            assertEquals("direct", exit("https://nb.example.net:8443", pkg, "sso.example.com", page = "sso.example.com"))
            assertEquals(Compiler.NB_TAG, exit("https://nb.example.net:8443", pkg, "sso.example.com"))
        }
        assertEquals("r-us", exit("https://api.netbird.io", "com.a", "login.netbird.io", page = "login.netbird.io")) // another exit keeps carrying it
        // The exit refused, as while this phone isn't signed in: the open page is still let through, nothing else.
        for (pkg in listOf("com.default", "com.n")) {
            assertEquals("direct", exit("https://nb.example.net:8443", pkg, "sso.example.com", page = "sso.example.com", blocked = setOf("nbx")))
            assertNotEquals("direct", exit("https://nb.example.net:8443", pkg, "example.net", page = "sso.example.com", blocked = setOf("nbx")))
            assertNotEquals("direct", exit("https://nb.example.net:8443", pkg, "sso.example.com", blocked = setOf("nbx")))
        }
        // A browser the user let out reaches whatever the page sends it on to, and only that browser does; one on another exit keeps it.
        for (blocked in listOf(emptySet(), setOf("nbx"))) {
            for (pkg in listOf("com.default", "com.n")) assertEquals("direct", exit("https://api.netbird.io", pkg, "accounts.google.com", page = "login.netbird.io", blocked = blocked, browser = pkg))
            assertNotEquals("direct", exit("https://api.netbird.io", "com.default", "accounts.google.com", page = "login.netbird.io", blocked = blocked, browser = "com.n"))
            assertNotEquals("direct", exit("https://api.netbird.io", null, "accounts.google.com", page = "login.netbird.io", blocked = blocked, browser = "com.default"))
            assertEquals("r-us", exit("https://api.netbird.io", "com.a", "accounts.google.com", page = "login.netbird.io", blocked = blocked, browser = "com.a"))
        }
        // One Android can't name the app of may be com.a's, on another route: never let out by the page's rule.
        assertNotEquals("direct", exit("https://nb.example.net:8443", null, "sso.example.com", page = "sso.example.com", blocked = setOf("nbx")))
    }

    @Test fun aVpnDefaultsOwnerGuardPreservesExplicitRouteExceptions() {
        val traffic = app.unbraid.data.RestoreTraffic
        val s = example.copy(defaultRoute = "ts", routes = example.routes + Route("ts", tsExit = "nas"),
            apps = mapOf("com.a" to "us"), sites = mapOf("example.org" to "us"))
        val raw = Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db",
            tsLoginPending = true, probe = 40000 to "pw"))
        val c = app.unbraid.data.RestoreTraffic.Config(raw, s)
        for ((addr, exit) in listOf("192.168.1.9" to "direct", "192.168.178.7" to Compiler.TS_TAG, "100.100.100.9" to Compiler.TS_TAG))
            assertEquals(exit, traffic.connect(c, emptySet(), null, address = addr)?.exit)
        assertEquals("r-us", traffic.connect(c, emptySet(), "example.org")?.exit)
        assertEquals("direct", traffic.connect(c, setOf("com.default"), "login.tailscale.com")?.exit)
        assertEquals("r-us", traffic.connect(c, setOf("com.a"), "login.tailscale.com")?.exit)
        assertEquals(traffic.HELD, traffic.connect(c, emptySet(), "login.tailscale.com")?.exit)

        val rules = Json.parseToJsonElement(raw).jsonObject.rules()
        val guard = rules.indexOfFirst { it["action"]?.jsonPrimitive?.content == "reject" && it["rules"]?.toString()?.contains("package_name_regex") == true }
        val probes = rules.withIndex().filter { it.value["auth_user"] != null }
        assertTrue(probes.isNotEmpty() && probes.all { it.index < guard })
        assertTrue(rules[guard]["rules"]!!.jsonArray.contains(Json.parseToJsonElement("""{"inbound":["tun"]}""")))
    }

    @Test fun unknownOwnerIsRefusedWhenDirectDefaultAndAnAppUsesAVpn() {
        val unknown = """{"package_name_regex":["."],"invert":true,"action":"reject"}"""
        // A lookup's: from the phone's apps only, as the tailnet's own lookups name no app either. Addresses pass (a
        // stand-in, as for every app: Android often can't name the app of an ordinary app's lookup); HTTPS and SVCB are
        // answered empty; the rest is refused. Without an app on Block these rules come last: an address asked there is
        // the engine's own question, which gets no stand-in, and is refused too.
        val who = """[{"inbound":["tun"]},{"package_name_regex":["."],"invert":true}"""
        val unknownLookups = listOf(
            """{"type":"logical","mode":"and","rules":$who,{"query_type":["HTTPS","SVCB"]}],"action":"predefined","rcode":"NOERROR"}""",
            """{"type":"logical","mode":"and","rules":$who,{"query_type":["A","AAAA"],"invert":true}],"action":"reject"}""",
            """{"type":"logical","mode":"and","rules":$who],"action":"reject"}""")
        fun rules(s: Setup) = compile(s).rules()
        fun dnsOf(c: JsonObject) = c["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.toString() }
        fun conns(s: Setup, lockdown: Boolean = false, blocked: Set<String> = emptySet()) = compile(s, lockdown, blocked = blocked).rules().count { it.toString() == unknown }
        fun lookups(s: Setup, lockdown: Boolean = false, blocked: Set<String> = emptySet()) =
            dnsOf(compile(s, lockdown, blocked = blocked)).filter { it in unknownLookups }
                .also { assertTrue(it.isEmpty() || it == unknownLookups - unknownLookups[if (app.unbraid.data.BLOCK in s.apps.values) 2 else 1]) }.isNotEmpty()
        val directDefault = example.copy(defaultRoute = DIRECT)
        assertEquals(1, conns(directDefault))
        assertTrue(lookups(directDefault))
        // After every app rule and the LAN and home rules, before the default's own lookup.
        val r = rules(directDefault)
        val at = r.indexOfFirst { it.toString() == unknown }
        assertTrue(at > r.indexOfLast { it["package_name"] != null })
        assertTrue(at > r.indexOfFirst { it["ip_cidr"]?.toString()?.contains("192.168.0.0/16") == true })
        assertEquals("""{"action":"resolve","server":"local"}""", r[at + 1].toString())
        // Lookups and the app's own probes come first and are left alone.
        assertTrue(r.indexOfFirst { it["action"]?.jsonPrimitive?.content == "hijack-dns" } < at)
        // A lookup with no known app: after the stand-in addresses and every app's own rule.
        val dns = dnsOf(compile(directDefault))
        val asked = dns.indexOf(unknownLookups[0])
        assertEquals(asked + 1, dns.indexOf(unknownLookups[2]))
        val dnsObjs = compile(directDefault)["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(asked > dnsObjs.indexOfFirst { it.str("server") == "fake" })
        assertTrue(asked > dnsObjs.indexOfLast { it["package_name"] != null })
        assertEquals("local", compile(directDefault)["dns"]!!.jsonObject.str("final"))
        val probe = RoutingProbe.compiled(directDefault, null).first
        assertEquals("fake", RoutingProbe.lookup(probe, "com.a", "example.org", "A"))
        assertEquals("dns-r-us", RoutingProbe.lookup(probe, "com.a", "example.org", "TXT"))
        assertEquals("fake", RoutingProbe.lookup(probe, "", "example.org", "A"))
        assertEquals("reject", RoutingProbe.lookup(probe, "", "example.org", "TXT"))
        assertEquals("empty", RoutingProbe.lookup(probe, "", "example.org", "HTTPS"))
        // A question the engine asks to complete a lookup skips the stand-ins: a known app's goes to its route's resolver.
        val engine = JsonObject(probe + ("rules" to JsonArray(probe["rules"]!!.jsonArray.filter { it.jsonObject["server"] != JsonPrimitive("fake") })))
        assertEquals("dns-r-us", RoutingProbe.lookup(engine, "com.a", "example.org", "A"))
        assertEquals("reject", RoutingProbe.lookup(engine, "", "example.org", "A"))
        val walked = app.unbraid.data.RestoreTraffic.compile(directDefault.copy(home = Home()), { emptySet() })!!
        assertEquals(app.unbraid.data.RestoreTraffic.HELD, app.unbraid.data.RestoreTraffic.lookup(walked, emptySet(), "example.org", "TXT")!!.out.exit)
        // An app on a route that is blocked or missing still counts (its apps are refused).
        assertEquals(1, conns(directDefault, blocked = setOf("us")))
        assertEquals(1, conns(directDefault.copy(apps = mapOf("com.a" to "gone", "com.x" to DIRECT))))
        // The Direct-default rule also covers ICMP. A VPN default uses a separate data-only rule.
        assertEquals(0, conns(example))
        assertEquals(0, conns(directDefault.copy(apps = mapOf("com.x" to DIRECT))))
        assertEquals(0, conns(directDefault.copy(apps = mapOf("com.x" to DIRECT)), lockdown = true))
        assertEquals(0, conns(directDefault.copy(apps = emptyMap())))
        // Lookups: refused whenever an app has a rule of its own, a VPN default with an app on another VPN included (its
        // TXT lookups would go to the default's resolver); not while every app goes the default's way.
        assertTrue(lookups(example))
        // There an app's TXT lookup Android names no app for would reach the default VPN's resolver, not the app's own.
        val vpnProbe = RoutingProbe.compiled(example, null).first
        assertEquals("reject", RoutingProbe.lookup(vpnProbe, "", "example.org", "TXT"))
        assertEquals("fake", RoutingProbe.lookup(vpnProbe, "", "example.org", "A"))
        assertFalse(lookups(example.copy(apps = emptyMap())))
        assertFalse(lookups(directDefault.copy(apps = mapOf("com.x" to DIRECT))))
        assertFalse(lookups(directDefault.copy(apps = emptyMap())))
        // With an app on Block, also with no app on a VPN: a lookup of no known app may be the blocked app's.
        val block = directDefault.copy(apps = mapOf("com.b" to app.unbraid.data.BLOCK))
        assertTrue(lookups(block))
        val blockProbe = RoutingProbe.compiled(block, null).first
        assertEquals("reject", RoutingProbe.lookup(blockProbe, "", "example.org", "TXT"))
        // Addresses still get a stand-in: an ordinary app's lookup Android can't name must not fail under Block.
        assertEquals("fake", RoutingProbe.lookup(blockProbe, "", "example.org", "A"))
        assertEquals("reject", RoutingProbe.lookup(blockProbe, "com.b", "example.org", "A"))
        assertEquals("local", RoutingProbe.lookup(blockProbe, "com.x", "example.org", "TXT"))
        // Blocked apps are kept off the local network too (the default): a local name of no known app is refused, as its
        // connections are; ordinary apps' are answered. Letting blocked apps reach it answers every local name.
        assertEquals("reject", RoutingProbe.lookup(blockProbe, "", "printer.lan", "A"))
        assertEquals("local", RoutingProbe.lookup(blockProbe, "com.x", "printer.lan", "A"))
        val openProbe = RoutingProbe.compiled(block.copy(prefs = block.prefs.copy(blockLan = false)), null).first
        assertEquals("local", RoutingProbe.lookup(openProbe, "", "printer.lan", "A"))
        val walkedBlock = app.unbraid.data.RestoreTraffic.compile(block.copy(home = Home()), { emptySet() })!!
        assertEquals(app.unbraid.data.RestoreTraffic.HELD, app.unbraid.data.RestoreTraffic.lookup(walkedBlock, emptySet(), "example.org", "TXT")!!.out.exit)
    }

    /**
     * Android leaves apps out of the VPN by user id: a Direct app that shares one with an app on a VPN route stays inside,
     * with no rule of its own, so the user id goes as that app does instead of taking it out.
     */
    @Test fun aDirectAppSharingAUserIdWithARoutedAppStaysInside() {
        val s = example.copy(apps = mapOf("com.a" to "us", "com.x" to DIRECT, "com.y" to DIRECT))
        val kin = { p: String -> if (p == "com.a" || p == "com.x") setOf("com.a", "com.x") else setOf(p) }
        val kept = Compiler.keptIn(s, kin)
        assertEquals(setOf("com.x"), kept)
        // A failed lookup keeps the app inside too; one with no other app on its user id (or not installed) is left out.
        assertEquals(setOf("com.x", "com.y"), Compiler.keptIn(s) { p -> if (p == "com.y") null else kin(p) })
        assertEquals(emptySet<String>(), Compiler.keptIn(s) { emptySet() })
        for (lockdown in listOf(false, true)) {
            val c = Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db", blockedKin = kept))).jsonObject
            assertEquals(if (lockdown) listOf("app.unbraid") else listOf("com.y", "app.unbraid"), c.excluded())
            assertFalse("lockdown=$lockdown", c.toString().contains("\"com.x\""))
        }
        // The engine sees the user id's apps together: com.x's connections take com.a's exit.
        val walked = app.unbraid.data.RestoreTraffic.compile(s.copy(home = Home()), kin)!!
        assertEquals("r-us", app.unbraid.data.RestoreTraffic.connect(walked, setOf("com.a", "com.x"), "example.org")!!.exit)
        // With its lookups filtered it passes through anyway, but its own filtered Direct rule would take com.a along: none either.
        val filtered = s.copy(prefs = Prefs(filter = Filter("quad9", apps = mapOf("com.x" to true))))
        assertEquals(setOf("com.x"), Compiler.keptIn(filtered, kin))
        val f = Json.parseToJsonElement(Compiler.compile(Compiler.Input(filtered, links(filtered), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blockedKin = setOf("com.x")))).jsonObject
        assertFalse(f.toString().contains("\"com.x\""))
        assertEquals(listOf("com.y", "app.unbraid"), f.excluded())
        assertEquals("r-us", app.unbraid.data.RestoreTraffic.connect(app.unbraid.data.RestoreTraffic.compile(filtered.copy(home = Home()), kin)!!, setOf("com.a", "com.x"), "example.org")!!.exit)
        // A Direct website is still looked up with the filter: the filtered app kept inside was the only one passing through.
        val site = filtered.copy(sites = mapOf("example.net" to DIRECT))
        fun siteServer(kept: Set<String>) = Json.parseToJsonElement(Compiler.compile(Compiler.Input(site, links(site), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blockedKin = kept))).jsonObject["dns"]!!
            .jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.first { it["domain"]?.toString()?.contains("example.net") == true && it["server"] != null }.str("server")
        assertEquals("dns-filter", siteServer(emptySet()))
        assertEquals("dns-filter", siteServer(setOf("com.x")))
        // Next to an app that only follows a Direct default, a filtered one keeps its filter: both go Direct anyway.
        assertEquals(emptySet<String>(), Compiler.keptIn(filtered.copy(defaultRoute = DIRECT, apps = mapOf("com.x" to DIRECT)), kin))
    }

    /** Over plain HTTP the Headscale key exchange could be faked, so such a control URL is refused, not used. */
    @Test fun headscaleNeedsHttps() {
        fun with(url: String) = example.copy(home = example.home.copy(tailscale = true, tsControlUrl = url))
        assertTrue(compile(with("https://hs.example.com")).toString().contains("https://hs.example.com"))
        assertTrue(runCatching { compile(with("http://hs.example.com")) }.exceptionOrNull() is IllegalArgumentException)
    }

    @Test fun invalidHeadscaleControlFailsWithAnEditableSettingsError() {
        for (url in listOf("https://hs.example.com/Team|East", "https://hs.example.com:",
            "https://hs.example.com:65536", "https://hs.example.com/team?region=east", "https://hs.example.com/team#id")) {
            val setup = example.copy(home = example.home.copy(tailscale = true, tsControlUrl = url))
            val input = Compiler.Input(setup, links(setup), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", tsLoginPending = true)
            val error = runCatching { Compiler.compile(input) }.exceptionOrNull()
            assertTrue(url, error is IllegalArgumentException && error.message.orEmpty().contains("Settings"))
        }
    }

    @Test fun headscaleControlKeepsThePrefixAndPort() {
        val url = "https://hs.example.com:8443/Team%20East/"
        val setup = example.copy(home = example.home.copy(tailscale = true, tsControlUrl = url))
        val endpoint = compile(setup)["endpoints"]!!.jsonArray.map { it.jsonObject }
            .single { it["type"]!!.jsonPrimitive.content == "tailscale" }
        assertEquals(url, endpoint["control_url"]!!.jsonPrimitive.content)
    }

    @Test fun officialHeadscaleClassificationIgnoresTheRootDot() {
        assertTrue(Compiler.officialTs(Home(tsControlUrl = "https://CONTROLPLANE.Tailscale.COM.")))
        assertFalse(Compiler.officialTs(Home(tsControlUrl = "https://tailscale.com.example.net.")))
    }

    /** The engine signs in with the saved key; once the service erases it, the next config has none. */
    @Test fun tailscaleKeyIsInTheConfigOnlyWhileSaved() {
        fun key(k: String?) = compile(example.copy(home = example.home.copy(tailscale = true, tsAuthKey = k)))["endpoints"]!!.jsonArray.map { it.jsonObject }
            .single { it["type"]!!.jsonPrimitive.content == "tailscale" }["auth_key"]?.jsonPrimitive?.content
        assertEquals("tskey-test", key("tskey-test"))
        assertNull(key(null))
    }

    /** The name the user gave this phone is what the tailnet shows; without one, the default. */
    @Test fun theChosenPhoneNameIsSentToTailscale() {
        fun hostname(name: String?) = compile(example.copy(home = example.home.copy(tailscale = true)), tsName = name)["endpoints"]!!.jsonArray.map { it.jsonObject }
            .single { it["type"]!!.jsonPrimitive.content == "tailscale" }["hostname"]!!.jsonPrimitive.content
        assertEquals("unbraid", hostname(null))
        assertEquals("my-phone", hostname("my-phone"))
    }

    /** Apps test "online?" with a TCP connect to 8.8.8.8:53; a hijacked TCP flow never completes, so only UDP is hijacked. */
    @Test fun onlyUdpDnsIsHijackedSoTcpPort53Connects() {
        val byPort = compile(example).rules().filter { it["port"]?.jsonPrimitive?.content == "53" }
        assertEquals(1, byPort.size)
        assertEquals("udp", byPort[0]["network"]!!.jsonPrimitive.content)
        assertEquals("hijack-dns", byPort[0]["action"]!!.jsonPrimitive.content)
    }

    /** A route asking for its provider's blocking resolver uses it; a custom DNS still wins. */
    @Test fun providerBlockingDnsPerRoute() {
        fun dns(s: Setup, id: String) = compile(s)["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
            .first { it["tag"]!!.jsonPrimitive.content == "dns-r-$id" }["server"]!!.jsonPrimitive.content
        val r = example.routes.first { it.id != example.defaultRoute }
        // Each provider's blocking resolver while on for the route or its provider page; a custom DNS server replaces it (the choice is kept for later).
        for ((provider, blocking) in mapOf("mullvad" to "100.64.0.7", "pia" to "10.0.0.244", "ivpn" to "10.0.254.2")) {
            val moved = example.copy(routes = example.routes.map { if (it.id == r.id) it.copy(loc = it.loc.copy(provider = provider)) else it })
            val on = moved.copy(routes = moved.routes.map { if (it.id == r.id) it.copy(filter = true) else it })
            assertEquals(provider, blocking, dns(on, r.id))
            assertEquals(provider, blocking, dns(moved.copy(opts = mapOf(provider to mapOf(PROTECT to "on"))), r.id))
            assertNotEquals(provider, blocking, dns(moved, r.id))
            assertEquals(provider, "1.1.1.1", dns(on.copy(prefs = on.prefs.copy(filter = Filter(Filters.OWN, "1.1.1.1", routes = true))), r.id))
            assertTrue(provider, on.route(r.id)!!.filter!!)
        }
    }

    @Test fun lanOffRemovesDirectLanRule() {
        assertFalse(compile(example.copy(prefs = Prefs(lan = false))).rules().any { it["outbound"]?.jsonPrimitive?.content == "direct" && it["ip_cidr"] != null })
    }

    private val serverResolver = Json.parseToJsonElement("""{"server":"local","strategy":"prefer_ipv4"}""")

    @Test fun customWireGuardRoute() {
        val peer = WgConf.parse(FRITZ, "Home box")
        val s = example.copy(routes = example.routes + Route("w1", wg = peer, hue = 3), apps = example.apps + ("com.c" to "w1"))
        val ep = compile(s)["endpoints"]!!.jsonArray.map { it.jsonObject }.first { it["tag"]!!.jsonPrimitive.content == "r-w1" }
        assertEquals(serverResolver, ep["domain_resolver"])
        assertEquals("abc.myfritz.net", ep["peers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content)
        assertEquals(51820, ep["peers"]!!.jsonArray[0].jsonObject["port"]!!.jsonPrimitive.content.toInt())
    }

    @Test fun homePeerResolvesBothFamiliesWithoutChangingAppDns() {
        val peer = WgConf.parse(FRITZ, "Home")
        val c = compile(example.copy(home = Home(wg = peer)))
        val endpoints = c["endpoints"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("home-wg"), endpoints.filter { "domain_resolver" in it }.map { it.str("tag") })
        assertEquals(serverResolver, endpoints.single { it.str("tag") == "home-wg" }["domain_resolver"])
        assertEquals("ipv4_only", c["dns"]!!.jsonObject.str("strategy"))
        assertEquals("local", c["route"]!!.jsonObject.str("default_domain_resolver"))
        val literal = compile(example.copy(home = Home(wg = peer.copy(endpoint = "[2001:db8::1]:51820"))))
        assertTrue(literal["endpoints"]!!.jsonArray.none { "domain_resolver" in it.jsonObject })
    }

    @Test fun tailscaleExitRouteRidesTheTailscaleEndpoint() {
        val s = example.copy(home = Home(), routes = example.routes + Route("ts", tsExit = "nas", hue = 4), apps = example.apps + ("com.n" to "ts"))
        val c = compile(s)
        val ts = c["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it["type"]!!.jsonPrimitive.content == "tailscale" }
        assertEquals("nas", ts["exit_node"]!!.jsonPrimitive.content)
        assertTrue(c.rules().any { it["outbound"]?.jsonPrimitive?.content == "home-ts" && it["package_name"]?.jsonArray?.any { p -> p.jsonPrimitive.content == "com.n" } == true })
        assertFalse(c.endpointTags().contains("r-ts"))
    }

    @Test fun tailscaleKeepsItsPortFromOneEngineToTheNext() {
        val ports = listOf(true, false).map { lan ->
            compile(Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(tailscale = true), prefs = Prefs(lan = lan)))["endpoints"]!!.jsonArray
                .map { it.jsonObject }.single { it["tag"]?.jsonPrimitive?.content == Compiler.TS_TAG }["listen_port"]!!.jsonPrimitive.int
        }
        assertEquals(ports[0], ports[1])
        assertTrue(ports[0] in 49_152..65_535)
    }

    @Test fun homeOnlyTailscaleKeepsTheLanPreferenceForATemporaryExit() {
        for (lan in listOf(true, false)) {
            val setup = Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(tailscale = true), prefs = Prefs(lan = lan))
            val endpoint = compile(setup)["endpoints"]!!.jsonArray.map { it.jsonObject }
                .single { it["tag"]?.jsonPrimitive?.content == Compiler.TS_TAG }
            assertNull(endpoint["exit_node"])
            assertEquals(JsonPrimitive(lan), endpoint["exit_node_allow_lan_access"])
        }
    }

    @Test fun aBlockedTailscaleRouteCannotChooseTheSharedExit() {
        val refused = Route("ts-refused", tsExit = "first", via = "nl")
        val allowed = Route("ts-allowed", tsExit = "second")
        for (pair in listOf(listOf(refused, allowed), listOf(allowed, refused))) {
            val setup = example.copy(
                home = Home(),
                routes = example.routes + pair,
                apps = example.apps + mapOf("com.refused" to refused.id, "com.allowed" to allowed.id),
            )
            val config = compile(setup, blocked = setOf(refused.id))
            val endpoint = config["endpoints"]!!.jsonArray.map { it.jsonObject }
                .single { it["tag"]?.jsonPrimitive?.content == Compiler.TS_TAG }
            assertEquals("second", endpoint["exit_node"]?.jsonPrimitive?.content)
            assertTrue(config.rules().any {
                it["action"]?.jsonPrimitive?.content == "reject" && it["package_name"]?.toString()?.contains("com.refused") == true
            })
            assertTrue(config.rules().any {
                it["outbound"]?.jsonPrimitive?.content == Compiler.TS_TAG && it["package_name"]?.toString()?.contains("com.allowed") == true
            })
        }
    }

    @Test fun aBlockedTailscaleExitDoesNotKeepTheEndpointOrSelectAnExitForHome() {
        val route = Route("ts-refused", tsExit = "first")
        for (homeOn in listOf(false, true)) {
            val setup = example.copy(
                home = Home(tailscale = homeOn),
                routes = example.routes + route,
                defaultRoute = route.id,
            )
            val endpoint = compile(setup, blocked = setOf(route.id))["endpoints"]!!.jsonArray
                .map { it.jsonObject }.singleOrNull { it["tag"]?.jsonPrimitive?.content == Compiler.TS_TAG }
            assertEquals(homeOn, endpoint != null)
            assertNull(endpoint?.get("exit_node"))
        }
    }

    /** Keeping an exit alive must not grant every app the separately controlled home access. */
    @Test fun tailnetAccessToggleIsIndependentOfAnActiveExit() {
        val subnets = listOf("192.168.0.0/16", "10.42.0.0/16")
        for (homeAccess in listOf(false, true)) for (default in listOf(DIRECT, "nl", "ts")) {
            for (lan in listOf(false, true)) for (lockdown in listOf(false, true)) {
                val s = example.copy(
                    home = Home(tailscale = homeAccess, subnets = subnets),
                    routes = example.routes + Route("ts", tsExit = "100.101.102.103", hue = 4),
                    defaultRoute = default,
                    apps = example.apps + ("com.n" to "ts"),
                    prefs = example.prefs.copy(lan = lan),
                )
                val c = compile(s, lockdown, tsSuffix = "tail1234.ts.net")
                val context = "home=$homeAccess default=$default lan=$lan lockdown=$lockdown"
                val homeRules = c.rules().filter { it["outbound"]?.jsonPrimitive?.content == "home-ts" && it["ip_cidr"] != null }
                assertEquals(context, homeAccess, homeRules.isNotEmpty())
                homeRules.forEach { rule ->
                    assertEquals(context, listOf("100.64.0.0/10") + subnets, rule["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content })
                }
                val dns = c["dns"]!!.jsonObject
                val tailnetDns = dns["rules"]!!.jsonArray.map { it.jsonObject }.filter { it["server"]?.jsonPrimitive?.content == "dns-tailnet" }
                assertEquals(context, homeAccess, tailnetDns.isNotEmpty())
                if (homeAccess) assertEquals(listOf("ts.net", "tail1234.ts.net"), tailnetDns.single()["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content })
                assertEquals(context, homeAccess, dns["servers"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-tailnet" })
                val tun = c["inbounds"]!!.jsonArray[0].jsonObject
                if (lan && !lockdown) {
                    assertEquals(context, listOf("0.0.0.0/0") + if (homeAccess) subnets else emptyList(), tun["route_address"]!!.jsonArray.map { it.jsonPrimitive.content })
                    assertEquals(context, !homeAccess, tun["route_exclude_address"]!!.jsonArray.any { it.jsonPrimitive.content == "192.168.0.0/16" })
                }
                val ts = c["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it["type"]!!.jsonPrimitive.content == "tailscale" }
                assertEquals(context, "100.101.102.103", ts["exit_node"]!!.jsonPrimitive.content)
                assertEquals(context, "home-ts", c.dnsServer("dns-r-ts")["detour"]!!.jsonPrimitive.content)
                assertEquals(context, when (default) { DIRECT -> "direct"; "ts" -> "home-ts"; else -> "r-nl" }, c["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
                if (default != "ts") assertTrue(context, c.rules().any { it["outbound"]?.jsonPrimitive?.content == "home-ts" && it["package_name"]?.jsonArray?.any { p -> p.jsonPrimitive.content == "com.n" } == true })
                assertTrue(context, c.rules().any { it["outbound"]?.jsonPrimitive?.content == "r-us" && it["package_name"]?.jsonArray?.any { p -> p.jsonPrimitive.content == "com.a" } == true })
            }
        }
    }

    @Test fun disablingTailnetAccessPreservesTheSeparateHomeWireGuardTunnel() {
        val s = example.copy(
            home = Home(subnets = listOf("10.42.0.0/16"), wg = WgConf.parse(FRITZ, "Home")),
            routes = example.routes + Route("ts", tsExit = "100.101.102.103", hue = 4),
            apps = example.apps + ("com.n" to "ts"),
        )
        val c = compile(s)
        assertTrue(c.rules().any { it["outbound"]?.jsonPrimitive?.content == "home-wg" && it["ip_cidr"]?.jsonArray?.any { ip -> ip.jsonPrimitive.content == "192.168.178.0/24" } == true })
        assertEquals(listOf("0.0.0.0/0", "192.168.178.0/24"), c["inbounds"]!!.jsonArray[0].jsonObject["route_address"]!!.jsonArray.map { it.jsonPrimitive.content })
    }

    @Test fun nordOpenVpnKeepsNordDnsWhileOtherOpenVpnUsesPushedDns() {
        val ovpn = javaClass.getResource("/ovpn/nord-double.udp.ovpn")!!.readText()
        val p = app.unbraid.data.Manual.parseOvpn(ovpn, "dv", "u", "p")
        val s = example.copy(home = Home(), routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("ex", Location("expressvpn", countryCode = "JP", country = "Japan"))), apps = mapOf("com.e" to "ex"))
        val c = compile(s, links = mapOf("nl" to app.unbraid.data.OvpnLink(sv("nl"), p), "ex" to app.unbraid.data.OvpnLink(sv("exx"), p.copy(username = "other"))))
        val dns = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        assertEquals("udp", dns.first { it["tag"]!!.jsonPrimitive.content == "dns-r-nl" }["type"]!!.jsonPrimitive.content)
        assertEquals("openvpn", dns.first { it["tag"]!!.jsonPrimitive.content == "dns-ovpn-r-ex" }["type"]!!.jsonPrimitive.content)
    }

    /** A NordVPN OpenVPN route (Nord's DNS) and an import of the same profile share a tunnel, in either order. */
    @Test fun nordAndImportSharingOneOpenVpnTunnelKeepPushedDns() {
        val p = app.unbraid.data.Manual.parseOvpn(javaClass.getResource("/ovpn/nord-double.udp.ovpn")!!.readText(), "dv", "u", "p")
        val nord = Route("nl", Location("nord", 153, "NL", "Netherlands")); val imp = Route("im", ovpn = p, hue = 1)
        for (order in listOf(listOf(nord, imp), listOf(imp, nord))) for (custom in listOf(emptyList(), listOf("1.1.1.1"))) {
            val s = Setup(routes = order, defaultRoute = order[0].id, apps = mapOf("com.x" to order[1].id), prefs = Prefs(filter = if (custom.isEmpty()) Filter() else Filter(Filters.OWN, custom[0], routes = true)))
            val raw = Compiler.compile(Compiler.Input(s, mapOf("nl" to OvpnLink(sv("nl"), p), "im" to OvpnLink(sv("im"), p)), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", probe = 40000 to "pw"))
            File("build/compiled").apply { mkdirs() }.resolve("ovpn-mixed-${order[0].id}-${custom.size}.json").writeText(raw)
            val c = Json.parseToJsonElement(raw).jsonObject
            val ctx = "order=${order.map { it.id }} custom=$custom"
            val ep = c["endpoints"]!!.jsonArray.single().jsonObject
            val servers = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
            val ovpn = servers.filter { it["type"]!!.jsonPrimitive.content == "openvpn" }
            if (custom.isEmpty()) {
                // The import uses the pushed DNS: one server for the tunnel, which keeps it whichever route owns the tunnel.
                assertEquals(ctx, listOf(ep["tag"]!!.jsonPrimitive.content), ovpn.map { it["endpoint"]!!.jsonPrimitive.content })
                assertFalse(ctx, ep.containsKey("route_no_pull"))
            } else {
                assertTrue(ctx, ovpn.isEmpty())
                assertEquals(ctx, "true", ep["route_no_pull"]!!.jsonPrimitive.content)
            }
            // Nord's route keeps Nord's resolver through the tunnel either way.
            assertEquals(ctx, if (custom.isEmpty()) Compiler.NORD_TP else "1.1.1.1", servers.first { it["tag"]!!.jsonPrimitive.content == "dns-r-nl" }["server"]!!.jsonPrimitive.content)
            val tags = servers.map { it["tag"]!!.jsonPrimitive.content }.toSet()
            val used = (c["dns"]!!.jsonObject["rules"]!!.jsonArray + c["route"]!!.jsonObject["rules"]!!.jsonArray).mapNotNull { it.jsonObject["server"]?.jsonPrimitive?.content }
            assertTrue(ctx, used.all { it in tags })
        }
    }

    @Test fun homeTunnelNeverCatchesAll() {
        val full = WgConf.parse(FRITZ.replace("192.168.178.0/24, ", ""), "Home") // AllowedIPs = 0.0.0.0/0 only
        assertEquals(listOf("192.168.178.0/24"), Compiler.homeCidrs(full))
        val c = compile(example.copy(home = Home(wg = full)))
        c.rules().filter { it["outbound"]?.jsonPrimitive?.content == "home-wg" }.forEach { r ->
            assertFalse(r["ip_cidr"]!!.jsonArray.any { it.jsonPrimitive.content.endsWith("/0") })
        }
    }

    @Test fun homeTunnelIgnoresPublicRanges() {
        val evil = WgConf.parse(FRITZ.replace("192.168.178.0/24, 0.0.0.0/0, ::/0", "0.0.0.0/1, 128.0.0.0/1, 10.9.0.0/16"), "Home")
        assertEquals(listOf("10.9.0.0/16"), Compiler.homeCidrs(evil))
        assertTrue(Compiler.isPrivate("192.168.178.0/24") && Compiler.isPrivate("100.100.1.0/24"))
        assertFalse(Compiler.isPrivate("0.0.0.0/1") || Compiler.isPrivate("8.8.8.0/24") || Compiler.isPrivate("10.0.0.0/7"))
    }

    @Test fun publicBoxTldIsNotLocal() {
        val dns = compile(example)["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertFalse(dns.any { r -> r["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == "box" } == true })
    }

    @Test(expected = IllegalArgumentException::class) fun wgConfWithTwoPeersIsRejected() {
        WgConf.parse(FRITZ + "\n[Peer]\nPublicKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=\nEndpoint = x:1\nAllowedIPs = 10.0.0.0/8\n", "x")
    }

    @Test(expected = IllegalArgumentException::class) fun wgConfWithBadKeyIsRejected() {
        WgConf.parse(FRITZ.replace("PrivateKey = aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=", "PrivateKey = nope"), "x")
    }

    @Test(expected = IllegalArgumentException::class) fun wgConfWithoutIpv4AllowedIpsIsRejected() {
        WgConf.parse(FRITZ.replace("AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0", "AllowedIPs = ::/0"), "x")
    }

    @Test fun nonAddressDnsFollowsTheAppsExit() {
        val rules = compile(example.copy(defaultRoute = DIRECT))["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val us = rules.first { it["package_name"]?.jsonArray?.map { p -> p.jsonPrimitive.content } == listOf("com.a") }
        assertEquals("dns-r-us", us["server"]!!.jsonPrimitive.content)
    }

    @Test fun homeAndLanRulesFollowEveryResolve() {
        val rules = compile(example).rules()
        rules.withIndex().filter { it.value["action"]?.jsonPrimitive?.content == "resolve" }.forEach { (i, _) ->
            assertEquals("home-ts", rules[i + 1]["outbound"]!!.jsonPrimitive.content)
        }
        // A rule of your own: its own resolve is followed at once by its own tunnel, never by an address rule.
        val own = compile(ruled(DnsRule("lan", "192.168.1.1", "ts"), DnsRule("corp.example", "192.168.1.2", "wg"))).rules()
        val tags = mapOf("dns-rule-0" to Compiler.TS_TAG, "dns-rule-1" to "home-wg")
        own.withIndex().filter { (_, r) -> r.str("server") in tags }.forEach { (i, r) ->
            assertEquals(tags[r.str("server")], own[i + 1]["outbound"]!!.jsonPrimitive.content)
            assertEquals(r["domain_suffix"], own[i + 1]["rules"]!!.jsonArray[0].jsonObject["domain_suffix"])
        }
    }

    @Test fun wgConfParsesFritzExport() {
        val p = WgConf.parse(FRITZ, "Home")
        assertEquals(listOf("192.168.178.201/24"), p.address)
        assertEquals(listOf("192.168.178.0/24", "0.0.0.0/0"), p.allowedIps)
        assertEquals(listOf("192.168.178.1"), p.dns)
        assertEquals("abc.myfritz.net:51820", p.endpoint)
    }

    @Test fun parsesNordRecommendations() {
        val body = javaClass.getResource("/recommendations.json")!!.readText()
        val s = NordApi.parseServers(body).single()
        assertTrue(s.host.matches(Regex("nl\\d+\\.nordvpn\\.com")))
        assertEquals("Amsterdam", s.city)
        assertEquals(44, s.publicKey.length)
    }

    // ---- shared tunnels ----

    private fun two(second: Link, first: Link = WgLink(sv("a"), Nord.peer(sv("a"), key)), s: Setup = Setup(
        routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), Route("b", Location("nord", 2, "DE", "Germany"), hue = 1)),
        defaultRoute = "a", apps = mapOf("com.b" to "b"),
    )) = compile(s, links = mapOf("a" to first, "b" to second)) to s

    @Test fun sameServerAndKeyShareOneEndpoint() {
        val (c, _) = two(WgLink(sv("a"), Nord.peer(sv("a"), key)))
        assertEquals(listOf("r-a"), c.endpointTags())
        assertTrue(c.rules().any { it["outbound"]?.jsonPrimitive?.content == "r-a" && it["package_name"]?.jsonArray?.any { p -> p.jsonPrimitive.content == "com.b" } == true })
        assertFalse(c.toString().contains("\"r-b\""))
        val dns = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.first { it["tag"]!!.jsonPrimitive.content == "dns-r-b" }
        assertEquals("r-a", dns["detour"]!!.jsonPrimitive.content)
    }

    /** A disguised tunnel goes through its own V2Ray hop; the engine accepts the result. */
    @Test fun disguisedTunnelGoesThroughV2Ray() {
        val v = app.unbraid.data.Vmess("149.22.83.102", 80, "27de860d-5601-412d-8b71-baa048a94b98")
        val peer = Nord.peer(sv("b"), "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=").copy(vmess = v)
        val (c, _) = two(WgLink(sv("b"), peer))
        val ep = c["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]!!.jsonPrimitive.content == "r-b" }
        assertEquals("v2-r-b", ep["detour"]!!.jsonPrimitive.content)
        assertNull(c["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]!!.jsonPrimitive.content == "r-a" }["detour"])
        val o = c["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]!!.jsonPrimitive.content == "v2-r-b" }
        assertEquals(listOf("vmess", "149.22.83.102", "80", v.uuid, "http"), listOf(o["type"], o["server"], o["server_port"], o["uuid"], o["transport"]!!.jsonObject["type"]).map { it!!.jsonPrimitive.content })
        // A bad id or a local address never reaches the engine.
        for (bad in listOf(v.copy(uuid = "x"), v.copy(server = "10.0.0.1"))) try { two(WgLink(sv("b"), peer.copy(vmess = bad))); fail() } catch (e: IllegalArgumentException) { }
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        val f = java.io.File.createTempFile("v2ray", ".json")
        try {
            f.writeText(c.toString())
            val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals("sing-box check: $out", 0, p.exitValue())
        } finally { f.delete() }
    }

    /** A Shadowsocks-disguised tunnel goes to the relay's own WireGuard port through its UDP hop; the engine accepts it. */
    @Test fun shadowsocksDisguisedTunnelGoesThroughItsHop() {
        val hop = app.unbraid.data.SsHop("198.51.100.7", 8388, "aes-256-gcm", "a-strong-password")
        val peer = Nord.peer(sv("b"), "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=").copy(ss = hop)
        val (c, _) = two(WgLink(sv("b"), peer))
        val ep = c["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]!!.jsonPrimitive.content == "r-b" }
        assertEquals("ss-r-b", ep["detour"]!!.jsonPrimitive.content)
        val wgPeer = ep["peers"]!!.jsonArray[0].jsonObject
        assertEquals(listOf("127.0.0.1", "51820"), listOf(wgPeer["address"], wgPeer["port"]).map { it!!.jsonPrimitive.content })
        val o = c["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it["tag"]!!.jsonPrimitive.content == "ss-r-b" }
        assertEquals(listOf("shadowsocks", "198.51.100.7", "8388", "aes-256-gcm", "udp"),
            listOf(o["type"], o["server"], o["server_port"], o["method"], o["network"]).map { it!!.jsonPrimitive.content })
        assertNull(o["plugin"])
        // A local address, a bad port, an unknown method or a blank password never reaches the engine, and no message names it.
        for (bad in listOf(hop.copy(server = "10.0.0.1"), hop.copy(port = 0), hop.copy(method = "rc4-md5"), hop.copy(password = ""))) {
            try { two(WgLink(sv("b"), peer.copy(ss = bad))); fail() } catch (e: IllegalArgumentException) { assertFalse(e.message!!.contains(hop.password)) }
        }
        // A Shadowsocks hop with a Via detour is refused too.
        val s = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), Route("b", Location("nord", 2, "DE", "Germany"), via = "a")), defaultRoute = "b")
        try { compile(s, links = mapOf("a" to WgLink(sv("a"), Nord.peer(sv("a"), key)), "b" to WgLink(sv("b"), peer))); fail() } catch (e: IllegalArgumentException) { }
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        val f = java.io.File.createTempFile("shadowsocks", ".json")
        try {
            f.writeText(c.toString())
            val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals("sing-box check: $out", 0, p.exitValue())
        } finally { f.delete() }
    }

    /** A Shadowsocks hop goes to the endpoint's own port, so a port that isn't a number is refused, never silently 51820. */
    @Test fun aDisguisedPeerNeedsANumericPort() {
        val hop = app.unbraid.data.SsHop("198.51.100.7", 8388, "aes-256-gcm", "a-password")
        val peer = Nord.peer(sv("b"), "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=").copy(ss = hop, endpoint = "1.2.3.4:x")
        try { two(WgLink(sv("b"), peer)); fail() } catch (e: IllegalArgumentException) { }
    }

    @Test fun viaRefusesANamedExitButCanAlwaysBeCleared() {
        val named = Route("b", wg = Nord.peer(sv("b"), key).copy(endpoint = "vpn.example.com:51820"))
        val s = Setup(routes = listOf(Route("a"), named), defaultRoute = "b")
        var why: String? = null
        assertEquals(s, s.withVia("b", "a", false) { why = it })
        val bad = named.copy(via = "a")
        assertEquals(s.viaProblem(bad)!!, why)
        val saved = s.copy(routes = listOf(Route("a"), bad))
        assertEquals(s, saved.withVia("b", null, false) { fail(it) })
    }

    @Test fun viaKeepsAnEntryStraightEvenForADraft() {
        val s = Setup(routes = listOf(Route("a"), Route("b"), Route("c")), defaultRoute = "b")
        val two = s.withVia("b", "a", false) { fail(it) }
        assertEquals("a", two.route("b")!!.via)
        val draft = two.copy(defaultRoute = "c", profiles = listOf(two.live.copy(name = "Away", added = listOf("a"))))
        for (old in listOf(two, draft)) {
            var why: String? = null
            assertEquals(old, old.withVia("a", "c", false) { why = it })
            assertEquals("${old.route("b")!!.name} can go through a route that goes straight to its server only", why)
        }
    }

    @Test fun viaRecomputesTheExitMtuWhenOnlyTheEntrySettingChanges() {
        val s = Setup(routes = listOf(Route("a"), Route("b", Location("mullvad"), via = "a")), defaultRoute = "b")
        val kept = links(s)
        fun mtus(entry: String, exit: String = "1400"): Map<String?, String?> {
            val next = s.copy(opts = mapOf("nord" to mapOf("mtu" to entry), "mullvad" to mapOf("mtu" to exit)))
            val c = compile(next, links = app.unbraid.vpn.LinkPicker.ported(next, kept, emptyMap()))
            return c["endpoints"]!!.jsonArray.map { it.jsonObject }.associate { it.str("tag") to it.str("mtu") }
        }
        assertEquals(mapOf("r-a" to "1280", "r-b" to "1200"), mtus("auto"))
        assertEquals(mapOf("r-a" to "1400", "r-b" to "1320"), mtus("1400"))
        assertEquals(mapOf("r-a" to "1400", "r-b" to "1280"), mtus("1400", "1280"))
    }

    /** Via: route b's tunnel goes through route a's; a runs even with no app of its own; the engine accepts it. */
    @Test fun viaGoesThroughTheEntryTunnel() {
        val s = Setup(
            routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), Route("b", Location("nord", 2, "DE", "Germany"), hue = 1, via = "a")),
            defaultRoute = "b",
        )
        assertEquals(listOf("a", "b"), s.activeRoutes.map { it.id })
        val other = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="
        val links = mapOf("a" to WgLink(sv("a"), Nord.peer(sv("a"), key)), "b" to WgLink(sv("b"), Nord.peer(sv("b"), other)))
        val picked = app.unbraid.vpn.LinkPicker.ported(s, links, emptyMap())
        assertEquals(1200, (picked["b"] as WgLink).peer.mtu)
        assertTrue((picked["a"] as WgLink).peer.mtu > 1200)
        val c = compile(s, links = picked)
        val eps = c["endpoints"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
        assertEquals("r-a", eps.getValue("r-b")["detour"]!!.jsonPrimitive.content)
        assertNull(eps.getValue("r-a")["detour"])
        assertNull(eps.getValue("r-b")["domain_resolver"])
        // The same server and key straight and through a Via are two paths: a clash, never one shared tunnel.
        val both = s.copy(routes = s.routes + Route("c", Location("nord", 2, "DE", "Germany"), hue = 2), apps = mapOf("x" to "c"))
        assertEquals(setOf("c"), Compiler.clashes(both, links + ("c" to links.getValue("b"))))
        // A disguised tunnel and a plain one on the same key and server are never one tunnel: the later one gives way.
        val disguised = (links.getValue("a") as WgLink).let { it.copy(peer = it.peer.copy(vmess = app.unbraid.data.Vmess("203.0.113.1", 443, "00000000-0000-0000-0000-000000000000"))) }
        val twin = s.copy(routes = s.routes.map { it.copy(via = null) } + Route("d", Location("nord", 3, "FR", "France"), hue = 3), defaultRoute = "a", apps = mapOf("x" to "d"))
        assertEquals(setOf("d"), Compiler.clashes(twin, mapOf("a" to links.getValue("a"), "b" to links.getValue("b"), "d" to disguised)))
        // The checks: no entry, itself, a chain of three, a Tailscale exit, OpenVPN.
        assertNull(s.viaProblem(s.route("b")!!))
        // An imported server on IPv6 can't be reached through the entry, which carries IPv4 only.
        val v6 = Route("v6", wg = WgPeer("v6", "k", listOf("10.0.0.2/32"), "p", endpoint = "[2001:db8::1]:51820", allowedIps = listOf("0.0.0.0/0")), via = "a")
        assertEquals("v6 needs an IPv4 server address to go through another route", s.copy(routes = s.routes + v6).viaProblem(v6))
        // A NetBird exit is never an entry and never goes through one, as a Tailscale exit.
        val nb = s.copy(routes = s.routes + Route("n", nbExit = "exit-home", nbName = "box"))
        val viaNb = s.route("b")!!.copy(via = "n")
        assertEquals("${viaNb.name} can't go through a NetBird exit node", nb.viaProblem(viaNb))
        assertEquals("Via works for WireGuard routes only", nb.viaProblem(Route("n2", nbExit = "exit-home", via = "a")))
        // The limit sheet offers no shared server for a Via of that provider: a route and its entry would meet there.
        assertTrue(java.io.File("src/main/java/app/unbraid/ui/Ui.kt").readText().contains("takeIf { a -> !paired && UnbraidVpn.running"))
        // Saved in a format older builds refuse: they would send b straight to its server.
        assertEquals(4, s.stamped.version)
        assertEquals(2, s.copy(routes = s.routes.map { it.copy(via = null) }, version = app.unbraid.data.VERSION).stamped.version)
        // PIA sets its key up with the server itself; a WireGuard config naming its server by host name; a Shadowsocks plugin entry.
        val pia = s.copy(routes = listOf(s.routes[0], Route("b", Location("pia", country = "Germany"), via = "a")))
        assertTrue(pia.viaProblem(pia.route("b")!!)!!.contains("contacts its server directly"))
        // Refused before any provider is asked: PIA's set-up never reaches the exit.
        val r = app.unbraid.vpn.LinkPicker.pick(pia, emptyMap(), null, emptyMap(), mapOf("pia" to "{}", "nord" to "{}"), emptyMap()) { if (it == "pia") error("PIA was asked") else null }
        assertTrue(r.blocked.getValue("b").message!!.contains("contacts its server directly"))
        val named = s.copy(routes = listOf(s.routes[0], Route("b", wg = Nord.peer(sv("b"), key).copy(endpoint = "vpn.example.com:51820"), via = "a")))
        assertTrue(named.viaProblem(named.route("b")!!) != null)
        val ssEntry = s.copy(routes = listOf(Route("a", ss = app.unbraid.data.SsProfile("s", "198.51.100.4", 8388, "aes-256-gcm", "p", plugin = "obfs-local")), s.routes[1]))
        assertTrue(ssEntry.viaProblem(ssEntry.route("b")!!) != null)
        for (bad in listOf(s.route("b")!!.copy(via = "gone"), s.route("b")!!.copy(via = "b"))) assertTrue(s.copy(routes = listOf(s.routes[0], bad)).viaProblem(bad) != null)
        val chain = s.copy(routes = listOf(s.routes[0].copy(via = "b"), s.routes[1]))
        assertTrue(chain.viaProblem(chain.route("b")!!) != null)
        val ts = s.copy(routes = listOf(Route("a", tsExit = "100.64.0.1"), s.routes[1]))
        assertTrue(ts.viaProblem(ts.route("b")!!) != null)
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        val f = java.io.File.createTempFile("via", ".json")
        try {
            f.writeText(c.toString())
            val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals("sing-box check: $out", 0, p.exitValue())
        } finally { f.delete() }
    }

    /** A Shadowsocks-disguised tunnel and a plain one on the same key and server are never one tunnel: the later gives way. */
    @Test fun shadowsocksAndPlainTunnelsToOneRelayNeverShare() {
        val other = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="
        val s = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), Route("b", Location("nord", 2, "DE", "Germany"), via = "a")), defaultRoute = "b")
        val links = mapOf("a" to WgLink(sv("a"), Nord.peer(sv("a"), key)), "b" to WgLink(sv("b"), Nord.peer(sv("b"), other)))
        val disguised = (links.getValue("a") as WgLink).let { it.copy(peer = it.peer.copy(ss = app.unbraid.data.SsHop("203.0.113.1", 8388, "aes-256-gcm", "a-password"))) }
        val twin = s.copy(routes = s.routes.map { it.copy(via = null) } + Route("d", Location("nord", 3, "FR", "France"), hue = 3), defaultRoute = "a", apps = mapOf("x" to "d"))
        assertEquals(setOf("d"), Compiler.clashes(twin, mapOf("a" to links.getValue("a"), "b" to links.getValue("b"), "d" to disguised)))
    }

    /** A route whose Via entry isn't connected (signed out, say) is blocked, never sent straight to its server. */
    @Test fun viaWaitsForItsEntry() {
        val peer = Nord.peer(sv("b"), "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=").copy(name = "Home")
        val s = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), Route("b", wg = peer, via = "a")), defaultRoute = "b")
        val r = app.unbraid.vpn.LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertTrue(r.links.isEmpty())
        assertTrue(r.blocked.getValue("b").message!!.contains("waits for"))
        val gone = s.copy(routes = listOf(s.routes[1].copy(via = "x")))
        assertTrue(app.unbraid.vpn.LinkPicker.pick(gone, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }.blocked.containsKey("b"))
    }

    /** Junk packets: the provider page's switch reaches each of its WireGuard tunnels, and only those. */
    @Test fun junkPacketsFollowTheProviderPage() {
        val s = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands"))), defaultRoute = "a")
        val links = mapOf("a" to WgLink(sv("a"), Nord.peer(sv("a"), key)))
        fun ep(setup: Setup) = compile(setup, links = app.unbraid.vpn.LinkPicker.ported(setup, links, emptyMap()))["endpoints"]!!.jsonArray.single().jsonObject
        assertNull(ep(s)["junk"])
        val on = s.copy(opts = mapOf("nord" to mapOf(app.unbraid.data.JUNK_OPT to "on")))
        assertEquals(5, ep(on)["junk"]!!.jsonPrimitive.content.toInt())
    }

    @Test fun junkPacketsFollowAnOwnServerAcrossRunningRoutes() {
        val peer = Nord.peer(sv("a"), key)
        val own = OwnServer("s", wg = peer)
        val other = OwnServer("t", wg = Nord.peer(sv("c"), key))
        val off = Setup(routes = listOf(Route("a", wg = peer, own = "s"), Route("b", wg = peer, own = "s"), Route("c", wg = other.wg, own = "t")),
            servers = listOf(own, other), defaultRoute = "a", apps = mapOf("com.b" to "b", "com.c" to "c"))
        val on = off.copy(servers = listOf(own.copy(junkPackets = true), other))
        var keep = emptyMap<String, Link>()
        var applied: Setup? = null
        for (s in listOf(off, on, off)) {
            val picked = LinkPicker.pick(s, keep, applied, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
            assertTrue(picked.blocked.isEmpty())
            val links = LinkPicker.ported(s, picked.links, emptyMap())
            assertEquals(mapOf("a" to "r-a", "b" to "r-a", "c" to "r-c"), Compiler.shared(s, links))
            val c = compile(s, links = links)
            assertEquals("r-a", c.final())
            val endpoints = c["endpoints"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
            assertEquals(if (s == on) JsonPrimitive(5) else null, endpoints.getValue("r-a")["junk"])
            assertNull(endpoints.getValue("r-c")["junk"])
            keep = picked.links
            applied = s
        }
    }

    /**
     * The features together: a Via exit with a quantum-safe key and junk packets, and a disguised tunnel beside it, pass
     * the patched engine's check. A disguise with a Via is refused instead.
     */
    @Test fun featuresTogetherPassTheEngine() {
        val other = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="
        val psk = "cHJlc2hhcmVkLXByZXNoYXJlZC1wcmVzaGFyZWQtMTI="
        val v = app.unbraid.data.Vmess("149.22.83.102", 80, "27de860d-5601-412d-8b71-baa048a94b98")
        val s = Setup(
            routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), Route("b", Location("nord", 2, "DE", "Germany"), hue = 1, via = "a"),
                Route("c", Location("nord", 3, "FR", "France"), hue = 2)),
            defaultRoute = "b", apps = mapOf("x" to "c"), opts = mapOf("nord" to mapOf(app.unbraid.data.JUNK_OPT to "on")),
        )
        val links = mapOf("a" to WgLink(sv("a"), Nord.peer(sv("a"), key)), "b" to WgLink(sv("b"), Nord.peer(sv("b"), other).copy(presharedKey = psk)))
        val picked = app.unbraid.vpn.LinkPicker.ported(s, links, emptyMap()) +
            ("c" to WgLink(sv("c"), Nord.peer(sv("c"), "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=").copy(vmess = v)))
        val c = compile(s, links = picked)
        val eps = c["endpoints"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
        val b = eps.getValue("r-b")
        assertEquals(listOf("r-a", "5", psk), listOf(b["detour"], b["junk"], b["peers"]!!.jsonArray[0].jsonObject["pre_shared_key"]).map { it!!.jsonPrimitive.content })
        assertEquals("v2-r-c", eps.getValue("r-c")["detour"]!!.jsonPrimitive.content)
        try { compile(s, links = picked + ("b" to (picked.getValue("b") as WgLink).let { it.copy(peer = it.peer.copy(vmess = v)) })); fail() } catch (e: IllegalArgumentException) { }
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        val f = java.io.File.createTempFile("together", ".json")
        try {
            f.writeText(c.toString())
            val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals("sing-box check: $out", 0, p.exitValue())
        } finally { f.delete() }
    }

    @Test fun importedAmneziaSettingsReachOneTunnelAndMustAllMatch() {
        val fields = mapOf("Jc" to "2", "Jmin" to "31", "Jmax" to "57", "I1" to "<t>", "I2" to "<r 4>",
            "I3" to "<rd 7>", "I4" to "<rc 6>", "I5" to "<b cafe>",
            "S1" to "40", "S2" to "31", "S3" to "19", "S4" to "19",
            "H1" to "14275981-14276012", "H2" to "3772225336-3772225400", "H3" to "43847", "H4" to "4294967295",
            "HeaderProtectionKey" to key, "ContentPaddingAddition" to "10-100", "RekeyAfterTime" to "100-120",
            "RekeyTimeout" to "3-7", "RejectAfterTime" to "150-180", "KeepaliveTimeout" to "5-15", "MaxHandshakeAttempts" to "15-20",
            "RandomTrailers" to "on", "DisableCookies" to "on", "PersistentKeepalive" to "25-35")
        val peer = Nord.peer(sv("a"), key).copy(amnezia = fields)
        val s = Setup(routes = listOf(Route("a", wg = peer), Route("b", wg = peer)), defaultRoute = "a", apps = mapOf("com.b" to "b"))
        fun links(other: WgPeer) = mapOf("a" to WgLink(sv("a"), peer), "b" to WgLink(sv("a"), other))
        val same = links(peer.copy(amnezia = fields.entries.reversed().associate { it.key to it.value }))
        val ep = compile(s, links = app.unbraid.vpn.LinkPicker.ported(s, same, emptyMap()))["endpoints"]!!.jsonArray.single().jsonObject
        assertEquals(fields, ep["amnezia"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content })
        assertNull(ep["junk"])
        assertNull(ep["peers"]!!.jsonArray.single().jsonObject["persistent_keepalive_interval"])
        assertEquals("1261", ep["mtu"]!!.jsonPrimitive.content)
        val via = s.copy(routes = listOf(s.routes.first(), s.routes.last().copy(via = "a")))
        val inner = app.unbraid.vpn.LinkPicker.ported(via, same, emptyMap()).getValue("b") as WgLink
        assertEquals(1200 - 19, inner.peer.mtu)
        for (k in fields.keys) assertEquals(k, setOf("b"), Compiler.clashes(s, links(peer.copy(amnezia = fields - k))))
    }

    @Test fun differentKeyOrServerIsNotShared() {
        val other = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="
        assertEquals(listOf("r-a", "r-b"), two(WgLink(sv("a"), Nord.peer(sv("a"), other))).first.endpointTags())
        assertEquals(listOf("r-a", "r-b"), two(WgLink(sv("b"), Nord.peer(sv("b"), key))).first.endpointTags())
    }

    /** Sharing follows what the engine's WireGuard device is built from, never the provider label. */
    @Test fun wireGuardSharingFollowsTheRealSettings() {
        val peer = Nord.peer(sv("a"), key)
        val imported = Route("b", wg = peer.copy(name = "mine"))
        fun tags(second: WgPeer, r: Route = imported) = compile(Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands")), r), defaultRoute = "a", apps = mapOf("com.b" to "b")),
            links = mapOf("a" to WgLink(sv("a"), peer), "b" to WgLink(sv("a"), second))).endpointTags()
        // A provider route and an import of the same config share one tunnel.
        assertEquals(listOf("r-a"), tags(peer))
        // Another server or another client key is another tunnel.
        assertEquals(listOf("r-a", "r-b"), tags(peer.copy(endpoint = "10.9.9.9:51820")))
        assertEquals(listOf("r-a", "r-b"), tags(peer.copy(privateKey = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=")))
        // The same key on the same server with another preshared key, addresses (also their order) or MTU clashes;
        // the compiler refuses it outright, and LinkPicker blocks such a route before it gets there.
        val two = peer.copy(address = listOf("10.5.0.2/32", "10.6.0.2/32"))
        for (other in listOf(peer.copy(presharedKey = key), peer.copy(address = listOf("10.5.0.9/32")), peer.copy(mtu = 1200))) {
            try { tags(other); fail("ran two tunnels for one identity: $other") } catch (e: IllegalArgumentException) { assertFalse(e.message!!.contains(key)) }
        }
        val s2 = Setup(routes = listOf(Route("a", wg = two), Route("b", wg = two.copy(address = two.address.reversed()), hue = 1)), defaultRoute = "a", apps = mapOf("com.b" to "b"))
        assertEquals(setOf("b"), Compiler.clashes(s2, mapOf("a" to WgLink(sv("a"), two), "b" to WgLink(sv("a"), two.copy(address = two.address.reversed())))))
        // Nor as both a route and the home tunnel.
        val s = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands"))), defaultRoute = "a", home = Home(wg = peer))
        assertEquals(setOf("a"), Compiler.clashes(s, mapOf("a" to WgLink(sv("a"), peer))))
    }

    @Test fun tunnelMtuComesFromThePortedPeerAtMost1420() {
        val peer = Nord.peer(sv("a"), key)
        fun mtu(m: Int) = compile(Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands"))), defaultRoute = "a"),
            links = mapOf("a" to WgLink(sv("a"), peer.copy(mtu = m))))["endpoints"]!!.jsonArray[0].jsonObject.str("mtu")
        assertEquals("1400", mtu(1400))
        assertEquals("1420", mtu(1500))
        val home = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands"))), defaultRoute = "a", home = Home(wg = peer.copy(endpoint = "10.1.1.1:51820", mtu = 1420)))
        assertEquals("1280", compile(home, links = mapOf("a" to WgLink(sv("a"), peer)))["endpoints"]!!.jsonArray.map { it.jsonObject }.first { it.str("tag") == "home-wg" }.str("mtu"))
    }

    private fun ovpnRoute(id: String, user: String) = Route(id, ovpn = Manual.parseOvpn(javaClass.getResource("/ovpn/expressvpn.ovpn")!!.readText(), id, user, "pw"))

    @Test fun sameOpenVpnRemoteAndUserShareOneEndpoint() {
        val a = ovpnRoute("a", "u"); val b = ovpnRoute("b", "u"); val c = ovpnRoute("c", "other")
        val s = Setup(routes = listOf(a, b, c), defaultRoute = "a", apps = mapOf("com.b" to "b", "com.c" to "c"))
        val out = compile(s, links = s.routes.associate { it.id to OvpnLink(sv(it.id), it.ovpn!!) })
        assertEquals(listOf("r-a", "r-c"), out.endpointTags())
        // One DNS server per tunnel, which the engine requires; every reference names one that exists.
        val servers = out["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("r-a", "r-c"), servers.filter { it["type"]!!.jsonPrimitive.content == "openvpn" }.map { it["endpoint"]!!.jsonPrimitive.content })
        val tags = servers.map { it["tag"]!!.jsonPrimitive.content }.toSet()
        val used = (out["dns"]!!.jsonObject["rules"]!!.jsonArray + out["route"]!!.jsonObject["rules"]!!.jsonArray).mapNotNull { it.jsonObject["server"]?.jsonPrimitive?.content } + out["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content
        assertTrue(used.toString(), used.all { it in tags })
        assertTrue(used.contains("dns-ovpn-r-a"))
    }

    @Test fun serverCheckOnlyLetsItsLoopbackUserReachTheChosenServer() {
        val relay = Manual.parseRelay("vless://12345678-1234-4234-8234-1234567890ab@relay.example:443?security=tls&type=ws")
        val s = OwnServer("one", relay = relay)
        val json = Compiler.serverCheck(s, Filter(), 22331 to "test", "/tmp/check.db")
        val c = Json.parseToJsonElement(json).jsonObject
        val proxy = c.getValue("inbounds").jsonArray.single().jsonObject
        assertEquals("mixed", proxy.str("type"))
        assertEquals("127.0.0.1", proxy.str("listen"))
        assertEquals("22331", proxy.str("listen_port"))
        val user = proxy.getValue("users").jsonArray.single().jsonObject
        assertEquals("test", user.str("password"))
        assertEquals(Compiler.CHECK, user.str("username"))
        assertEquals(mapOf(Compiler.CHECK to "dns-r-check"), Compiler.probeDns(json))
        assertEquals(Compiler.CHECK, c.dnsServer("dns-r-check").str("detour"))
        assertFalse("fake" in c.dnsServers())
        assertEquals(Compiler.CHECK, c["route"]!!.jsonObject.str("final"))
        val rules = c.rules()
        assertEquals(listOf("resolve", Compiler.CHECK, "reject"), rules.map { it.str("action") ?: it.str("outbound") })
        assertTrue(rules.take(2).all { it.str("inbound") == Compiler.PROBE })
        assertEquals("true", c["log"]!!.jsonObject.str("disabled"))
        assertEquals("/tmp/check.db", c["experimental"]!!.jsonObject["cache_file"]!!.jsonObject.str("path"))
        val outbound = c["outbounds"]!!.jsonArray.single { it.jsonObject.str("tag") == Compiler.CHECK }
        assertEquals(JsonObject(Manual.relayOutbound(Compiler.CHECK, relay) + ("domain_resolver" to serverResolver)), outbound)
        assertThrows(IllegalArgumentException::class.java) { Compiler.serverCheck(s.copy(keyless = true), Filter(), 1 to "test", "check") }
        assertThrows(IllegalArgumentException::class.java) { Compiler.serverCheck(OwnServer("p", socks5 = socks.socks5), Filter(), 1 to "test", "check") }
    }

    @Test fun serverChecksKeepJunkPacketsPushedDnsAndTheRouteFilter() {
        fun check(s: OwnServer, filter: Filter = Filter()) =
            Json.parseToJsonElement(Compiler.serverCheck(s, filter, 22331 to "test", "/tmp/check.db")).jsonObject
        val wg = OwnServer("wg", wg = Nord.peer(sv("wg"), key), junkPackets = true)
        val c = check(wg, Filter("quad9", routes = true))
        assertEquals(JsonPrimitive(5), c["endpoints"]!!.jsonArray.single().jsonObject["junk"])
        assertEquals("dns.quad9.net", c.dnsServer("dns-r-check")["tls"]!!.jsonObject.str("server_name"))
        assertEquals(Compiler.CHECK, c.dnsServer("dns-r-check").str("detour"))
        val ovpn = check(OwnServer("ovpn", ovpn = ovpnRoute("one", "user").ovpn))
        assertEquals(Compiler.CHECK, ovpn.dnsServer("dns-ovpn-r-check").str("endpoint"))
    }

    @Test fun quicAndAnyTlsCarryDnsAndCannotBeUsedWithVia() {
        for (scheme in listOf("hysteria2", "anytls", "tuic")) {
            val login = if (scheme == "tuic") "12345678-1234-4234-8234-1234567890ab:test" else "test"
            val p = Manual.parseRelay("$scheme://$login@server.example:443#Home")
            val route = Route("a", own = "s", relay = p)
            val setup = Setup(routes = listOf(route, Route("other")), servers = listOf(OwnServer("s", relay = p)), defaultRoute = "a")
            val picked = app.unbraid.vpn.LinkPicker.pick(setup, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
            assertTrue(route.checksInternet)
            assertNotNull(setup.viaProblem(Route("other", via = "a")))
            assertNotNull(setup.viaProblem(route.copy(via = "other")))
            val c = compile(setup, true, picked.links)
            val expected = JsonObject(Manual.relayOutbound("r-a", p) + ("domain_resolver" to serverResolver))
            assertEquals(expected, c["outbounds"]!!.jsonArray.single { it.jsonObject.str("type") == scheme })
            assertEquals("tcp", c.dnsServer("dns-r-a").str("type"))
            assertEquals("r-a", c.dnsServer("dns-r-a").str("detour"))
        }
    }

    @Test fun serverLinksShareOnlyTheSameTransportAndSecurity() {
        val link = "vless://12345678-1234-4234-8234-1234567890ab@relay.example:443?security=tls&type=ws&fp=chrome&path=/one"
        val p = Manual.parseRelay(link)
        val routes = listOf(Route("a", relay = p), Route("b", relay = p.copy(name = "Other")))
        val setup = Setup(routes = routes, defaultRoute = "a", apps = mapOf("com.test" to "b"))
        val picked = app.unbraid.vpn.LinkPicker.pick(setup, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertTrue(picked.blocked.isEmpty())
        assertTrue(routes.all { it.imported && it.checksInternet })
        assertEquals(0, app.unbraid.data.Limits.tunnels(setup, "nord"))
        assertEquals(mapOf("a" to "r-a", "b" to "r-a"), Compiler.shared(setup, picked.links))
        for (lockdown in listOf(false, true)) {
            val c = compile(setup, lockdown, picked.links)
            val expected = JsonObject(Manual.relayOutbound("r-a", p) + ("domain_resolver" to serverResolver))
            assertEquals(expected, c["outbounds"]!!.jsonArray.single { it.jsonObject.str("type") == "vless" })
            assertEquals("tcp", c.dnsServer("dns-r-a").str("type"))
            assertEquals("r-a", c.dnsServer("dns-r-b").str("detour"))
            assertEquals("9.9.9.9", c.dnsServer("dns-r-a").str("server"))
        }
        assertEquals(Compiler.relayKey(p), Compiler.relayKey(Manual.parseRelay("$link&allowInsecure=0&alpn=#Different")))
        for (other in listOf("$link?ed=2048", link.replace("/one", "/two"), link.replace("chrome", "firefox"), "$link&sni=other.test",
            "$link&host=cdn.test", link.replace("12345678", "22345678"), link.replace("ws", "httpupgrade"))) {
            assertNotEquals(Compiler.relayKey(p), Compiler.relayKey(Manual.parseRelay(other)))
        }
        assertNotNull(setup.viaProblem(Route("other", via = "a")))
    }

    @Test fun shadowsocksRoutesWithOtherPluginOptionsAreNotShared() {
        val p = SsProfile("a", "h.example", 8388, "aes-256-gcm", "pw", "v2ray-plugin", "tls;host=a.example")
        fun key(q: SsProfile) = Compiler.linkKey(Route("a", ss = q), SsLink(sv("a"), q))
        assertEquals(key(p), key(p.copy(name = "b")))
        assertNotEquals(key(p), key(p.copy(mux = "smux")))
        assertNotEquals(key(p), key(p.copy(pluginOpts = "host=a.example")))
        assertNotEquals(key(p), key(p.copy(plugin = null, pluginOpts = null)))
    }

    private val ssPlain = SsProfile("s", "h.example", 8388, "aes-256-gcm", "pw")
    private fun ssSetup(p: SsProfile, prefs: Prefs = Prefs(lan = false)) = Setup(routes = listOf(Route("s", ss = p)), defaultRoute = "s", home = Home(), prefs = prefs)
    private fun ssCompile(p: SsProfile, prefs: Prefs = Prefs(lan = false)) = compile(ssSetup(p, prefs), links = mapOf("s" to SsLink(sv("s"), p)))

    @Test fun shadowTlsOnlyDialsTheServerAndNeverCarriesUdp() {
        val shadow = app.unbraid.data.ShadowTls("cover.example", "outer", "firefox")
        val p = ssPlain.copy(server = "server.example", plugin = "shadow-tls", shadow = shadow)
        val c = ssCompile(p)
        val out = c["outbounds"]!!.jsonArray.map { it.jsonObject }
        val outer = out.single { it.str("type") == "shadowtls" }
        val inner = out.single { it.str("type") == "shadowsocks" }
        assertEquals("shadow-r-s", outer.str("tag"))
        assertEquals("3", outer.str("version"))
        assertEquals("outer", outer.str("password"))
        assertEquals(serverResolver, outer["domain_resolver"])
        assertEquals(Json.parseToJsonElement("""{"enabled":true,"server_name":"cover.example","utls":{"enabled":true,"fingerprint":"firefox"}}"""), outer["tls"])
        assertEquals("r-s", inner.str("tag"))
        assertEquals("shadow-r-s", inner.str("detour"))
        assertEquals(ssPlain.password, inner.str("password"))
        assertFalse("plugin" in inner || "domain_resolver" in inner)
        assertEquals(setOf("r-s"), Compiler.tcpOnly(c.toString()))
        assertEquals("tcp", c.dnsServer("dns-r-s").str("type"))
        assertTrue(c.rules().any { it.refuses() && it.str("network") == "udp" && "package_name" !in it && "user_id" !in it })
        val s = ssSetup(p).copy(defaultRoute = DIRECT, sites = mapOf("example.com" to "s"), apps = mapOf("com.example" to "s"))
        val rules = compile(s, links = mapOf("s" to SsLink(sv("s"), p))).rules().filter { it.refuses() && it.str("network") == "udp" }
        assertTrue(rules.any { "package_name" in it })
        assertTrue(rules.any { "domain" in it })
        assertNotNull(s.viaProblem(Route("other", via = "s")))
        fun key(q: SsProfile) = Compiler.linkKey(Route("s", ss = q), SsLink(sv("s"), q))
        assertNotEquals(key(p), key(p.copy(shadow = shadow.copy(password = "another"))))
        assertNotEquals(key(p), key(p.copy(shadow = shadow.copy(fingerprint = "chrome"))))
    }

    /** A plugin carries TCP only, so lookups go over TCP through the route and no UDP is handed to the server past the plugin. */
    @Test fun shadowsocksRouteWithAPluginResolvesOverTcp() = listOf("obfs-local" to "obfs=http;obfs-host=a.example", "v2ray-plugin" to "tls;host=a.example").forEach { (plugin, opts) ->
        val p = ssPlain.copy(plugin = plugin, pluginOpts = opts)
        val c = ssCompile(p)
        c.dnsServers()["dns-r-s"]!!.let { assertEquals(plugin, "tcp", it.str("type")); assertEquals(plugin, "r-s", it.str("detour")); assertEquals("9.9.9.9", it.str("server")) }
        val out = c["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it.str("tag") == "r-s" }
        assertEquals(plugin, "tcp", out.str("network"))
        assertEquals(plugin, plugin, out.str("plugin"))
        assertEquals(serverResolver, out["domain_resolver"])
        // A filter by address on VPN routes is asked over TCP too; one by name is looked up over TCP first.
        val plainFilter = ssCompile(p, Prefs(lan = false, filter = Filter(Filters.OWN, "1.1.1.1", routes = true))).dnsServers()
        assertEquals("tcp", plainFilter["dns-r-s"]!!.str("type")); assertEquals("r-s", plainFilter["dns-r-s"]!!.str("detour"))
        val named = ssCompile(p, Prefs(lan = false, filter = Filter(Filters.OWN, "tls://dns.example.org", routes = true))).dnsServers()
        assertEquals("tls", named["dns-r-s"]!!.str("type"))
        assertEquals("tcp", named["boot-r-s"]!!.str("type")); assertEquals("r-s", named["boot-r-s"]!!.str("detour"))
        // The same plugin route as an app's exit, with a plain route beside it: only the plugin route changes.
        val mixed = Setup(routes = listOf(Route("s", ss = p), Route("t", ss = ssPlain.copy(server = "t.example"))), defaultRoute = "t", apps = mapOf("com.s" to "s"), home = Home(), prefs = Prefs(lan = false))
        val m = compile(mixed, links = mapOf("s" to SsLink(sv("s"), p), "t" to SsLink(sv("t"), ssPlain.copy(server = "t.example"))))
        assertEquals("tcp", m.dnsServers()["dns-r-s"]!!.str("type")); assertEquals("udp", m.dnsServers()["dns-r-t"]!!.str("type"))
        assertNull(m["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it.str("tag") == "r-t" }["network"])
        // Health checks read which tunnels carry TCP only, and send no UDP through those.
        assertEquals(setOf("r-s"), Compiler.tcpOnly(m.toString()))
        assertEquals(setOf("r-s"), Compiler.tcpOnly(c.toString()))
    }

    /** Its server may refuse UDP, which the link doesn't say. Apps' own UDP still goes to it. */
    @Test fun aServerLinkRouteLooksUpOverTcpAndKeepsUdp() = listOf("vless://12345678-1234-4234-8234-1234567890ab@relay.example:443?security=tls",
        "trojan://mockpass@relay.example:443", "hysteria2://mockpass@relay.example:443").forEach { link ->
        val p = app.unbraid.data.Manual.parseRelay(link)
        val s = Setup(routes = listOf(Route("s", relay = p)), defaultRoute = "s", home = Home(), prefs = Prefs(lan = false))
        val c = compile(s, links = mapOf("s" to app.unbraid.data.RelayLink(sv("s"), p)))
        c.dnsServers()["dns-r-s"]!!.let { assertEquals(link, "tcp", it.str("type")); assertEquals(link, "r-s", it.str("detour")) }
        assertTrue(link, Compiler.tcpOnly(c.toString()).isEmpty())
    }

    @Test fun aWebsiteOnATcpOnlyRouteRefusesUdp() {
        val sites = mapOf("example.com" to "s", "api.example.com" to DIRECT)
        fun rules(p: SsProfile) = compile(ssSetup(p).copy(defaultRoute = DIRECT, sites = sites),
            links = mapOf("s" to SsLink(sv("s"), p))).rules().filter { "domain" in it }
        val plugin = rules(ssPlain.copy(plugin = "obfs-local", pluginOpts = "obfs=http;obfs-host=a.example"))
        val reject = plugin.single { it.str("network") == "udp" }
        assertTrue(reject.refuses())
        assertEquals(JsonPrimitive(true), reject["no_drop"])
        assertEquals(JsonArray(listOf(JsonPrimitive("example.com"))), reject["domain"])
        assertEquals(JsonArray(listOf(JsonPrimitive(".example.com"))), reject["domain_suffix"])
        assertTrue(plugin.indexOfFirst { it.str("outbound") == "direct" } in 0 until plugin.indexOf(reject))
        // After its lookup, as the home and LAN rules between them still take the name's UDP there; right before its exit.
        assertTrue(plugin.indexOfFirst { it.str("server") == "dns-r-s" } in 0 until plugin.indexOf(reject))
        assertEquals("r-s", plugin[plugin.indexOf(reject) + 1].str("outbound"))
        assertTrue(rules(ssPlain).none { it.str("network") == "udp" })
    }

    @Test fun shadowsocksWithoutAPluginKeepsUdpAndResolvesTheServerByName() {
        assertEquals(
            """{"log":{"level":"warn","timestamp":false},"dns":{"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/18"},{"type":"local","tag":"local"},{"type":"udp","tag":"dns-r-s","server":"9.9.9.9","detour":"r-s"}],"rules":[{"domain_suffix":["pub.3gppnetwork.org","wo.vzwwo.com"],"domain_regex":["(^|\\.)epdg(pub|[-0-9][^.]*)?\\.[^.]+\\."],"server":"dns-r-s"},{"query_type":["A","AAAA"],"server":"fake","rewrite_ttl":1}],"final":"dns-r-s","strategy":"ipv4_only","optimistic":{"enabled":true,"timeout":"1h"},"timeout":"5s","cache_capacity":4096},"inbounds":[{"type":"tun","tag":"tun","address":["172.19.0.1/30"],"mtu":9000,"auto_route":true,"strict_route":true,"stack":"gvisor","udp_timeout":"30m","exclude_package":["app.unbraid"]}],"endpoints":[],"outbounds":[{"type":"direct","tag":"direct"},{"type":"shadowsocks","tag":"r-s","server":"h.example","server_port":8388,"method":"aes-256-gcm","password":"pw","domain_resolver":{"server":"local","strategy":"prefer_ipv4"}}],"route":{"rules":[{"inbound":["tun"],"protocol":"dns","action":"hijack-dns"},{"inbound":["tun"],"port":53,"network":"udp","action":"hijack-dns"},{"ip_cidr":["198.18.64.0/18","198.18.128.0/18","198.18.192.0/18","198.19.0.0/18","198.19.64.0/18","198.19.128.0/18","198.19.192.0/18"],"action":"reject","no_drop":true},{"action":"resolve","server":"dns-r-s"}],"final":"r-s","auto_detect_interface":true,"default_domain_resolver":"local"},"experimental":{"cache_file":{"enabled":true,"path":"/tmp/cache.db","store_fakeip":true}}}""",
            ssCompile(ssPlain).toString(),
        )
        val plainFilter = ssCompile(ssPlain, Prefs(lan = false, filter = Filter(Filters.OWN, "1.1.1.1", routes = true))).dnsServers()
        assertEquals("udp", plainFilter["dns-r-s"]!!.str("type"))
        assertEquals(emptySet<String>(), Compiler.tcpOnly(ssCompile(ssPlain).toString()))
        for (ip in listOf("203.0.113.1", "2001:db8::1")) {
            assertTrue(ssCompile(ssPlain.copy(server = ip))["outbounds"]!!.jsonArray.none { "domain_resolver" in it.jsonObject })
        }
    }

    // ---- WireGuard keys ----

    private fun keyError(f: (WgLink) -> WgLink): String {
        val s = Setup(routes = listOf(Route("a", Location("nord", 1, "NL", "Netherlands"))), defaultRoute = "a")
        try { compile(s, links = mapOf("a" to f(WgLink(sv("a"), Nord.peer(sv("a"), key))))) } catch (e: IllegalArgumentException) { return e.message!! }
        fail("expected a rejection"); error("unreachable")
    }

    @Test fun malformedWireGuardKeysAreRejectedWithoutQuotingThem() {
        val secret = "this-is-not-a-key-but-looks-like-one-0123456789"
        val msg = keyError { it.copy(peer = it.peer.copy(privateKey = secret)) }
        assertEquals("Invalid WireGuard key for Netherlands", msg)
        assertFalse(msg.contains(secret))
        keyError { it.copy(peer = it.peer.copy(publicKey = "AAAA")) }
        keyError { it.copy(peer = it.peer.copy(presharedKey = "c2hvcnQ=")) }
        keyError { it.copy(peer = it.peer.copy(privateKey = "")) }
    }

    // ---- OpenVPN DNS ----

    private fun ovpnSetup(prefs: Prefs = Prefs()) = Setup(routes = listOf(ovpnRoute("x", "u")), defaultRoute = "x", prefs = prefs)
    private fun JsonObject.dnsServer(tag: String) = this["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.first { it["tag"]!!.jsonPrimitive.content == tag }

    @Test fun openVpnResolvesNamedRemotesAtTheEndpoint() {
        val s = ovpnSetup()
        val r = s.routes.single()
        val p = r.ovpn!!
        fun endpoint(remotes: String): JsonObject {
            val profile = p.copy(config = p.config.replace(Regex("(?m)^remote .*"), remotes))
            val c = compile(s.copy(routes = listOf(r.copy(ovpn = profile))), links = mapOf(r.id to OvpnLink(sv(r.id), profile)))
            return c["endpoints"]!!.jsonArray.single().jsonObject
        }
        val mixed = endpoint("remote 203.0.113.1 1194 udp\nremote vpn.example 1194 udp")
        assertEquals(serverResolver, mixed["domain_resolver"])
        assertTrue(mixed["servers"]!!.jsonArray.none { "domain_resolver" in it.jsonObject })
        assertNull(endpoint("remote 203.0.113.1 1194 udp")["domain_resolver"])
        assertNull(endpoint("remote vpn.example 1194 udp4")["domain_resolver"])
    }

    @Test fun openVpnRoutesUseThePushedDnsButIgnorePushedRoutes() {
        val s = ovpnSetup()
        val c = compile(s, links = mapOf("x" to OvpnLink(sv("x"), s.routes[0].ovpn!!)))
        val dns = c.dnsServer("dns-ovpn-r-x")
        assertEquals("openvpn", dns["type"]!!.jsonPrimitive.content)
        // A server that pushes no DNS is answered through the same tunnel, never not at all.
        assertEquals("9.9.9.9", dns["fallback_server"]!!.jsonPrimitive.content)
        assertEquals("r-x", dns["endpoint"]!!.jsonPrimitive.content)
        val ep = c["endpoints"]!!.jsonArray[0].jsonObject
        assertEquals(serverResolver, ep["domain_resolver"])
        assertFalse(ep.containsKey("route_no_pull"))
        val ignored = ep["pull_filters"]!!.jsonArray.map { it.jsonObject }.filter { it["action"]!!.jsonPrimitive.content == "ignore" }.map { it["text"]!!.jsonPrimitive.content }
        assertTrue(ignored.containsAll(listOf("route ", "route-ipv6 ", "redirect-gateway")))
        // First match wins in the engine, so the app's ignores must come before any filter from the profile.
        val first = ep["pull_filters"]!!.jsonArray.first().jsonObject
        assertEquals("ignore" to "route ", first["action"]!!.jsonPrimitive.content to first["text"]!!.jsonPrimitive.content)
        assertFalse(ignored.any { it.startsWith("dhcp-option") || it.startsWith("dns") })
    }

    @Test fun openVpnUsesTheProfileDnsAsItsFallback() {
        fun config(lines: String, prefs: Prefs = Prefs()): JsonObject {
            val s = ovpnSetup(prefs)
            val r = s.routes.single()
            val p = r.ovpn!!.let { it.copy(config = it.config + "\n" + lines) }
            return compile(s.copy(routes = listOf(r.copy(ovpn = p))), links = mapOf(r.id to OvpnLink(sv(r.id), p)))
        }
        val dhcp = "dhcp-option DNS 10.8.0.1"
        val plain = config(dhcp)
        assertEquals("10.8.0.1", plain.dnsServer("dns-ovpn-r-x")["fallback_server"]!!.jsonPrimitive.content)
        assertFalse("route_no_pull" in plain["endpoints"]!!.jsonArray.single().jsonObject)
        val numbered = "$dhcp\ndns server 2 address 10.8.0.2\ndns server 1 address fd00::1 10.8.0.3"
        fun fallback(option: String) = config("$numbered\ndns server 1 $option").dnsServer("dns-ovpn-r-x")["fallback_server"]!!.jsonPrimitive.content
        for (mode in listOf("no", "optional", "NO")) assertEquals("10.8.0.3", fallback("dnssec $mode"))
        for (option in listOf("dnssec yes", "transport DoT", "resolve-domains corp.example")) assertEquals("10.8.0.2", fallback(option))
        val named = config("$numbered\nroute-nopull", Prefs(filter = Filter(Filters.OWN, "tls://dns.internal.example", routes = true)))
        assertEquals("10.8.0.3", named.dnsServer("boot-r-x")["fallback_server"]!!.jsonPrimitive.content)
        assertEquals("true", named["endpoints"]!!.jsonArray.single().jsonObject["route_no_pull"]!!.jsonPrimitive.content)
        assertEquals("tls", named.dnsServer("dns-r-x")["type"]!!.jsonPrimitive.content)
        val chosen = config(dhcp, Prefs(filter = Filter(Filters.OWN, "1.1.1.1", routes = true)))
        assertEquals("1.1.1.1", chosen.dnsServer("dns-r-x")["server"]!!.jsonPrimitive.content)
    }

    /** An own filter server by name, on an imported OpenVPN route, is looked up with the DNS that tunnel pushes. */
    @Test fun ownFilterByNameOnOpenVpnUsesPushedDns() {
        val s = ovpnSetup(Prefs(filter = Filter(Filters.OWN, "tls://dns.internal.example", routes = true)))
        val c = compile(s, links = mapOf("x" to OvpnLink(sv("x"), s.routes[0].ovpn!!)))
        assertEquals("openvpn", c.dnsServer("boot-r-x")["type"]!!.jsonPrimitive.content)
        // Two routes on that one tunnel share one lookup server: the engine allows one OpenVPN DNS server per endpoint.
        val two = s.copy(routes = s.routes + s.routes[0].copy(id = "y"), apps = mapOf("com.y" to "y"))
        val c2 = compile(two, links = mapOf("x" to OvpnLink(sv("x"), s.routes[0].ovpn!!), "y" to OvpnLink(sv("x"), s.routes[0].ovpn!!)))
        assertEquals(1, c2["dns"]!!.jsonObject["servers"]!!.jsonArray.count { it.jsonObject["type"]!!.jsonPrimitive.content == "openvpn" })
        assertEquals("tls", c.dnsServer("dns-r-x")["type"]!!.jsonPrimitive.content)
        assertFalse(c["endpoints"]!!.jsonArray[0].jsonObject.containsKey("route_no_pull"))
    }

    @Test fun customDnsKeepsOpenVpnOnItsOwnResolverAndNoPull() {
        val s = ovpnSetup(Prefs(filter = Filter(Filters.OWN, "1.1.1.1", routes = true)))
        val c = compile(s, links = mapOf("x" to OvpnLink(sv("x"), s.routes[0].ovpn!!)))
        assertEquals("udp", c.dnsServer("dns-r-x")["type"]!!.jsonPrimitive.content)
        assertEquals("true", c["endpoints"]!!.jsonArray[0].jsonObject["route_no_pull"]!!.jsonPrimitive.content)
    }

    // ---- tailnet DNS ----

    @Test fun unattributedAppLookupsCannotReachTailnetDnsWhileAnAppIsBlocked() {
        val block = app.unbraid.data.BLOCK
        val headscale = example.home.copy(tsControlUrl = "https://control.example.org", tsSuffixAllowed = "corp.example")
        for ((home, suffix) in listOf(example.home to "ts.net", headscale to "corp.example")) {
            for (blockLan in listOf(false, true)) {
                val s = example.copy(home = home, prefs = example.prefs.copy(blockLan = blockLan), apps = example.apps + ("com.barred" to block))
                val raw = compile(s, tsSuffix = suffix)
                val dns = raw["dns"]!!.jsonObject
                val preview = app.unbraid.data.RestoreTraffic.Config(raw.toString(), s)
                for (name in listOf(suffix, "printer.$suffix")) for (type in listOf("A", "AAAA", "HTTPS", "SVCB", "TXT", "PTR")) {
                    assertEquals("$name $type", "reject", RoutingProbe.lookup(dns, "", name, type))
                    assertEquals(app.unbraid.data.RestoreTraffic.HELD, app.unbraid.data.RestoreTraffic.lookup(preview, emptySet(), name, type)?.out?.exit)
                }
            }
        }
    }

    @Test fun knownAppsAndEngineLookupsKeepTheirTailnetDnsPolicy() {
        val s = example.copy(apps = example.apps + ("com.barred" to app.unbraid.data.BLOCK),
            sites = mapOf("hidden.ts.net" to app.unbraid.data.BLOCK))
        for (blockLan in listOf(false, true)) {
            val dns = compile(s.copy(prefs = s.prefs.copy(blockLan = blockLan)))["dns"]!!.jsonObject
            for (type in listOf("A", "AAAA", "TXT", "HTTPS", "SVCB", "PTR")) {
                assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "com.a", "peer.ts.net", type))
                for (inbound in listOf("", Compiler.TS_TAG))
                    assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "", "peer.ts.net", type, inbound))
                assertEquals("reject", RoutingProbe.lookup(dns, "com.barred", "peer.ts.net", type))
                assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "hidden.ts.net", type))
                assertEquals("reject", RoutingProbe.lookup(dns, "", "hidden.ts.net", type, inbound = ""))
                assertEquals(if (blockLan) "reject" else "local", RoutingProbe.lookup(dns, "", "printer.lan", type))
            }
            assertEquals("fake", RoutingProbe.lookup(dns, "", "ts.net.example", "A"))
        }
        val unapproved = s.copy(home = example.home.copy(tsControlUrl = "https://control.example.org"))
        assertEquals("fake", RoutingProbe.lookup(compile(unapproved, tsSuffix = "corp.example")["dns"]!!.jsonObject, "", "host.corp.example", "A"))
        val exitOnly = s.copy(home = Home(), defaultRoute = "ts", routes = s.routes + Route("ts", tsExit = "nas"))
        assertEquals("fake", RoutingProbe.lookup(compile(exitOnly)["dns"]!!.jsonObject, "", "peer.ts.net", "A"))
        val dns = compile(example)["dns"]!!.jsonObject
        assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "", "peer.ts.net", "TXT"))
    }

    @Test fun tailnetSuffixIsRoutedToTailscaleDns() {
        fun suffixes(suffix: String?, home: Home = example.home): List<String> {
            val s = example.copy(home = home)
            val i = Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", suffix)
            val rules = Json.parseToJsonElement(Compiler.compile(i)).jsonObject["dns"]!!.jsonObject["rules"]!!.jsonArray
            return rules.map { it.jsonObject }.firstOrNull { it["server"]?.jsonPrimitive?.content == "dns-tailnet" }?.get("domain_suffix")?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        }
        // Tailscale's own server: its ts.net names, never another domain it reports.
        assertEquals(listOf("ts.net"), suffixes(null))
        assertEquals(listOf("ts.net", "tail1234.ts.net"), suffixes("Tail1234.ts.net."))
        for (bad in listOf("corp.example", "com", "co.uk", "ts.net", "bad\" domain", "-x.ts.net", "a..ts.net", "x".repeat(64) + ".ts.net")) assertEquals(bad, listOf("ts.net"), suffixes(bad))
        // Headscale: no ts.net, and its suffix only once allowed (a switch in Settings), exactly that one.
        val hs = example.home.copy(tsControlUrl = "https://hs.example.org")
        assertEquals(emptyList<String>(), suffixes("corp.example", hs))
        assertEquals(listOf("corp.example"), suffixes("corp.example", hs.copy(tsSuffixAllowed = "corp.example")))
        assertEquals(emptyList<String>(), suffixes("com", hs.copy(tsSuffixAllowed = "corp.example")))
        assertEquals(listOf("ts.net", "tail9.ts.net"), suffixes("tail9.ts.net", example.home.copy(tsControlUrl = "https://controlplane.tailscale.com")))
    }

    @Test fun tailscaleExitNodeTakesAnIpAndKeepsItsName() {
        val s = example.copy(home = Home(), routes = example.routes + Route("ts", tsExit = "100.101.102.103", tsName = "nas", hue = 4), apps = example.apps + ("com.n" to "ts"))
        val ts = compile(s)["endpoints"]!!.jsonArray.map { it.jsonObject }.single { it["type"]!!.jsonPrimitive.content == "tailscale" }
        assertEquals("100.101.102.103", ts["exit_node"]!!.jsonPrimitive.content)
        assertEquals("nas", s.route("ts")!!.name)
    }

    /** A config's own PersistentKeepalive is kept (0 = none); without one, and for provider servers, 25 s. */
    @Test fun keepaliveFollowsTheConfig() {
        fun keepalive(text: String) = compile(example.copy(home = Home(wg = WgConf.parse(text, "Home")))).let { c ->
            c["endpoints"]!!.jsonArray.map { it.jsonObject }.first { it["tag"]!!.jsonPrimitive.content == "home-wg" }["peers"]!!.jsonArray[0].jsonObject["persistent_keepalive_interval"]!!.jsonPrimitive.content
        }
        assertEquals("25", keepalive(FRITZ))
        assertEquals("15", keepalive(FRITZ.replace("PersistentKeepalive = 25", "PersistentKeepalive = 15")))
        assertEquals("0", keepalive(FRITZ.replace("PersistentKeepalive = 25", "PersistentKeepalive = off")))
        assertEquals("25", keepalive(FRITZ.replace("PersistentKeepalive = 25", "")))
        assertEquals(null, WgConf.parse(FRITZ.replace("PersistentKeepalive = 25", ""), "x").keepalive)
        assertThrows(IllegalArgumentException::class.java) { WgConf.parse(FRITZ.replace("PersistentKeepalive = 25", "PersistentKeepalive = soon"), "x") }
        val provider = compile(example)["endpoints"]!!.jsonArray.map { it.jsonObject }.first { it["type"]!!.jsonPrimitive.content == "wireguard" }
        assertEquals("25", provider["peers"]!!.jsonArray[0].jsonObject["persistent_keepalive_interval"]!!.jsonPrimitive.content)
    }

    // ---- local-name DNS rules ----

    @Test fun aRuleAnswersItsNamesThroughItsTunnelOnly() {
        val rule = DnsRule("lan", "192.168.1.1", "ts")
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(dnsRules = listOf(rule)),
        )
        val raw = compile(s)
        val dns = raw["dns"]!!.jsonObject
        val server = raw.dnsServers()["dns-rule-0"]!!
        assertEquals("udp", server.str("type"))
        assertEquals("192.168.1.1", server.str("server"))
        // No port of its own (53 is the default), so a rule's server is never read as the filter by its port.
        assertNull(server.str("server_port"))
        assertEquals(Compiler.TS_TAG, server.str("detour"))

        val asked = mutableListOf<String>()
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A") { srv, _, _ ->
            asked += srv; RoutingProbe.Answer.Address
        })
        assertEquals(listOf("dns-rule-0"), asked)
        assertEquals("dns-rule-0", RoutingProbe.lookup(dns, "com.a", "printer.lan", "TXT"))
        assertEquals("empty", RoutingProbe.lookup(dns, "com.a", "printer.lan", "HTTPS"))
        assertEquals("empty", RoutingProbe.lookup(dns, "com.a", "printer.lan", "SVCB"))
        // Timeout / tunnel down fails closed, never falls through to fake or local.
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A") { _, _, _ -> RoutingProbe.Answer.Timeout })

        // Names outside the rule keep their usual DNS without touching the rule's server.
        asked.clear()
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "example.com", "A") { srv, _, _ ->
            asked += srv; RoutingProbe.Answer.Address
        })
        assertTrue(asked.isEmpty())
        assertEquals("dns-r-us", RoutingProbe.lookup(dns, "com.a", "example.com", "TXT"))

        // Overlap with home WireGuard: the rule's chosen via ("ts") still decides the detour, not homeVia's wg-first order.
        val overlap = s.copy(home = s.home.copy(wg = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))))
        assertEquals(Compiler.TS_TAG, compile(overlap).dnsServers()["dns-rule-0"]!!.str("detour"))

        // RestoreTraffic still parses the compiled config cleanly, and walks a rule's names too: its own server answered
        // them, and the connection is the rule's own tunnel's.
        val preview = app.unbraid.data.RestoreTraffic.Config(raw.toString(), s)
        assertNotNull(app.unbraid.data.RestoreTraffic.lookup(preview, setOf("com.a"), "printer.lan", "A"))
        assertNotNull(app.unbraid.data.RestoreTraffic.lookup(preview, setOf("com.a"), "printer.lan", "TXT"))
        assertEquals(Compiler.TS_TAG, app.unbraid.data.RestoreTraffic.connect(preview, setOf("com.a"), "printer.lan")!!.exit)
    }

    @Test fun aNameTheHomeServerDoesNotKnowStaysUnknown() {
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))),
        )
        val dns = compile(s)["dns"]!!.jsonObject
        val out = RoutingProbe.lookup(dns, "com.a", "missing.lan", "A") { _, _, _ -> RoutingProbe.Answer.Nxdomain }
        assertEquals("nxdomain", out)
    }

    /** A name the rule's server says doesn't exist, or has no address of this kind, gets no stand-in. */
    @Test fun aNameTheRuleServerDoesNotKnowIsHandedOnAsNxdomain() {
        val s = example.copy(home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")), prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))))
        val dns = compile(s)["dns"]!!.jsonObject
        assertEquals("nxdomain", RoutingProbe.lookup(dns, "com.a", "gone.lan", "A") { _, _, _ -> RoutingProbe.Answer.Nxdomain })
        assertEquals("empty", RoutingProbe.lookup(dns, "com.a", "v4only.lan", "AAAA") { _, _, _ -> RoutingProbe.Answer.Empty })
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A") { _, _, _ -> RoutingProbe.Answer.Address })
    }

    @Test fun aRuleWithoutItsTunnelRefusesItsNames() {
        val rule = DnsRule("lan", "192.168.1.1", "ts")
        val off = example.copy(
            home = Home(tailscale = false, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(lan = true, dnsRules = listOf(rule)),
        )
        val exitOnly = off.copy(routes = off.routes + Route("ts", tsExit = "nas"), defaultRoute = "ts")
        for (s in listOf(off, exitOnly)) {
            val raw = compile(s)
            assertNull(raw.dnsServers()["dns-rule-0"])
            val dns = raw["dns"]!!.jsonObject
            for (type in listOf("A", "AAAA", "TXT", "HTTPS", "SVCB")) {
                assertEquals(type, "reject", RoutingProbe.lookup(dns, "com.a", "printer.lan", type))
            }
        }
    }

    @Test fun aRuleBeatsTheLocalNetworkResolver() {
        val rule = DnsRule("lan", "192.168.1.1", "ts")
        val placeable = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(lan = true, dnsRules = listOf(rule)),
        )
        val dnsOn = compile(placeable)["dns"]!!.jsonObject
        assertEquals("fake", RoutingProbe.lookup(dnsOn, "com.a", "printer.lan", "A"))
        assertEquals("dns-rule-0", RoutingProbe.lookup(dnsOn, "com.a", "printer.lan", "TXT"))
        assertEquals("local", RoutingProbe.lookup(dnsOn, "com.a", "box.fritz.box", "A"))

        val dnsOff = compile(placeable.copy(home = Home(tailscale = false)))["dns"]!!.jsonObject
        assertEquals("reject", RoutingProbe.lookup(dnsOff, "com.a", "printer.lan", "A"))
        assertEquals("reject", RoutingProbe.lookup(dnsOff, "com.a", "printer.lan", "TXT"))
    }

    @Test fun blockStillWinsOverARule() {
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            apps = example.apps + ("com.barred" to app.unbraid.data.BLOCK),
            sites = mapOf("blocked.lan" to app.unbraid.data.BLOCK),
            prefs = Prefs(lan = true, blockLan = false, dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))),
        )
        val dns = compile(s)["dns"]!!.jsonObject
        for (type in listOf("A", "AAAA", "TXT", "HTTPS", "SVCB", "PTR")) {
            assertEquals("barred $type", "reject", RoutingProbe.lookup(dns, "com.barred", "printer.lan", type))
            assertEquals("unattributed $type", "reject", RoutingProbe.lookup(dns, "", "printer.lan", type))
            assertEquals("blocked site $type", "reject", RoutingProbe.lookup(dns, "com.a", "blocked.lan", type))
        }
        // Engine-originated lookups (no TUN inbound) still reach the rule.
        assertEquals("dns-rule-0", RoutingProbe.lookup(dns, "", "printer.lan", "TXT", inbound = ""))
    }

    @Test fun aSocksCompanionNeverAsksARuleName() {
        val setup = Setup(
            routes = listOf(socks),
            defaultRoute = DIRECT,
            apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT),
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))),
        )
        val dns = Json.parseToJsonElement(Compiler.compile(socksInput(setup))).jsonObject["dns"]!!.jsonObject
        for (type in listOf("A", "AAAA", "TXT", "HTTPS", "SVCB")) {
            assertEquals(type, "reject", RoutingProbe.lookup(dns, "com.proxy", "printer.lan", type))
        }
        // Non-rule names still go to local for the companion.
        assertEquals("local", RoutingProbe.lookup(dns, "com.proxy", "example.com", "A"))
        assertEquals("local", RoutingProbe.lookup(dns, "com.proxy", "example.com", "TXT"))
    }

    @Test fun theLongerRuleWins() {
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(dnsRules = listOf(
                DnsRule("lan", "192.168.1.1", "ts"),
                DnsRule("media.lan", "192.168.1.2", "ts"),
            )),
        )
        val raw = compile(s)
        val dns = raw["dns"]!!.jsonObject
        assertEquals("192.168.1.1", raw.dnsServers()["dns-rule-0"]!!.str("server"))
        assertEquals("192.168.1.2", raw.dnsServers()["dns-rule-1"]!!.str("server"))

        val asked = mutableListOf<String>()
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "tv.media.lan", "A") { srv, _, _ ->
            asked += srv; RoutingProbe.Answer.Address
        })
        assertEquals(listOf("dns-rule-1"), asked)
        assertEquals("dns-rule-1", RoutingProbe.lookup(dns, "com.a", "tv.media.lan", "TXT"))
        assertEquals("dns-rule-1", RoutingProbe.lookup(dns, "com.a", "media.lan", "TXT"))
        // Unknown under media.lan stays unknown (never falls through to the shorter lan rule).
        assertEquals("nxdomain", RoutingProbe.lookup(dns, "com.a", "ghost.media.lan", "A") { _, _, _ -> RoutingProbe.Answer.Nxdomain })

        asked.clear()
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A") { srv, _, _ ->
            asked += srv; RoutingProbe.Answer.Address
        })
        assertEquals(listOf("dns-rule-0"), asked)
        assertEquals("dns-rule-0", RoutingProbe.lookup(dns, "com.a", "printer.lan", "TXT"))
    }

    @Test fun aRuleServerOutsideItsTunnelIsRefused() {
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.50.1", "ts"))),
        )
        val raw = compile(s)
        assertNull(raw.dnsServers()["dns-rule-0"])
        val dns = raw["dns"]!!.jsonObject
        for (type in listOf("A", "AAAA", "TXT", "HTTPS", "SVCB")) {
            assertEquals(type, "reject", RoutingProbe.lookup(dns, "com.a", "printer.lan", type))
        }
    }

    /** A rule that goes through the home WireGuard answers nothing while there is none: never another resolver's answer. */
    @Test fun aWireGuardRuleWithoutHomeWireGuardRefusesItsNames() {
        val s = example.copy(prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.178.10", "wg"))))
        assertNull(s.home.wg)
        val raw = compile(s)
        assertNull(raw.dnsServers()["dns-rule-0"])
        val dns = raw["dns"]!!.jsonObject
        for (type in listOf("A", "AAAA", "TXT", "HTTPS", "SVCB")) {
            assertEquals(type, "reject", RoutingProbe.lookup(dns, "com.a", "printer.lan", type))
        }
        // With the home WireGuard there, the same rule answers its names through it.
        val withWg = s.copy(home = s.home.copy(wg = WgConf.parse(FRITZ, "Home")))
        val raw2 = compile(withWg)
        assertEquals("home-wg", raw2.dnsServers()["dns-rule-0"]!!.str("detour"))
        assertEquals("dns-rule-0", RoutingProbe.lookup(raw2["dns"]!!.jsonObject, "com.a", "printer.lan", "TXT"))
    }

    /** A rule's names go to the rule's own server and its stand-in, never to the filter's resolver, though the filter is on. */
    @Test fun ruleNamesNeverReachTheFilter() {
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(filter = Filter("quad9", routes = true), dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))),
        )
        val raw = compile(s)
        val dns = raw["dns"]!!.jsonObject
        // The filter does answer other names on the routes, so the check is not empty.
        assertEquals("9.9.9.9", raw.dnsServers()["dns-r-us"]!!.str("server"))
        assertEquals("dns-r-us", RoutingProbe.lookup(dns, "com.a", "example.com", "TXT"))

        val asked = mutableListOf<String>()
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A") { srv, _, _ ->
            asked += srv; RoutingProbe.Answer.Address
        })
        assertEquals(listOf("dns-rule-0"), asked)
        assertEquals("dns-rule-0", RoutingProbe.lookup(dns, "com.a", "printer.lan", "TXT"))
        // Whichever app asks, and whatever the type: a rule's name never meets the filter.
        for (app in listOf("com.a", "com.x", "")) for (type in listOf("A", "AAAA", "TXT", "PTR")) {
            assertNotEquals("$app $type", "dns-filter", RoutingProbe.lookup(dns, app, "printer.lan", type))
        }
    }

    /** A Headscale suffix a user rule's ending covers stays with the tailnet; the rule answers the names beside it. */
    @Test fun aHeadscaleSuffixStaysWithTheTailnet() {
        val s = example.copy(
            home = Home(tailscale = true, tsControlUrl = "https://hs.example.com", tsSuffixAllowed = "hs.example.com",
                wg = WgConf.parse(FRITZ, "Home")),
            prefs = Prefs(dnsRules = listOf(DnsRule("example.com", "192.168.178.10", "wg"))),
        )
        val dns = compile(s, tsSuffix = "hs.example.com")["dns"]!!.jsonObject
        for (type in listOf("A", "TXT")) {
            assertEquals(type, "dns-tailnet", RoutingProbe.lookup(dns, "com.a", "nas.hs.example.com", type))
            assertEquals(type, "dns-tailnet", RoutingProbe.lookup(dns, "com.a", "hs.example.com", type))
        }
        val asked = mutableListOf<String>()
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "x.example.com", "A") { srv, _, _ ->
            asked += srv; RoutingProbe.Answer.Address
        })
        assertEquals(listOf("dns-rule-0"), asked)
        assertEquals("dns-rule-0", RoutingProbe.lookup(dns, "com.a", "x.example.com", "TXT"))
    }

    // ---- local-name rules: the connection side ----

    /**
     * The example with a home network both tunnels reach (a rule's server lies in it, inside the LAN too) and [rules] of
     * your own: what a rule's names do to connections.
     */
    private fun ruled(vararg rules: DnsRule, sites: Map<String, String> = emptyMap(), apps: Map<String, String> = example.apps, lan: Boolean = true) =
        example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"), wg = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))),
            apps = apps, sites = sites, prefs = Prefs(lan = lan, dnsRules = rules.toList()),
        )

    /**
     * A name a rule answers goes only into that rule's tunnel: never its app's route, a website's, the home network's by
     * address or the LAN's straight out, though the address its server gives lies in the LAN and in both home networks.
     */
    @Test fun aRuleNameConnectsOnlyThroughItsTunnel() {
        for ((via, tag) in listOf("ts" to Compiler.TS_TAG, "wg" to "home-wg")) {
            val at = "via=$via"
            val s = ruled(DnsRule("lan", "192.168.1.1", via), sites = mapOf("printer.lan" to "it"))
            val (dns, route) = RoutingProbe.compiled(s, null)
            // The app's (com.a, on the US route) lookup gets a stand-in that carries the name.
            assertEquals(at, "fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A"))
            assertEquals(at, tag, RoutingProbe.connect(route, dns, "com.a", "printer.lan"))
            // Kept from an earlier table: resolved again at the rule's own server only, and dialled there.
            val asked = mutableListOf<String>()
            assertEquals(at, tag to listOf("192.168.1.20"), RoutingProbe.dial(route, dns, "com.a", "printer.lan", kept = "fake", resolved = asked))
            assertEquals(at, listOf("dns-rule-0"), asked)
            // A connection Android names no app for goes the same way.
            assertEquals(at, tag, RoutingProbe.connect(route, dns, "", "printer.lan", kept = "fake"))
            // With the local network not answering, a website for the very name applies: the rule still wins.
            val (offDns, offRoute) = RoutingProbe.compiled(s.copy(prefs = s.prefs.copy(lan = false)), null)
            assertEquals(at, tag, RoutingProbe.connect(offRoute, offDns, "com.a", "printer.lan", kept = "fake"))
        }
    }

    /** The route rule of a rule of your own: its names resolved at its own server, then only its own tunnel, adjacent. */
    @Test fun aRuleResolveIsFollowedByItsTunnelOnly() {
        val rules = compile(ruled(DnsRule("lan", "192.168.1.1", "ts"), DnsRule("corp.example", "192.168.1.2", "wg"))).rules()
        for (n in 0..1) {
            val i = rules.indexOfFirst { it.str("server") == "dns-rule-$n" }
            assertEquals("resolve", rules[i].str("action"))
            assertEquals("ipv4_only", rules[i].str("strategy"))
            assertEquals(JsonPrimitive(true), rules[i]["disable_optimistic_cache"])
            assertNull("a rule's address is never stale", rules[i]["disable_cache"])
            // Then its tunnel, for the names AND the addresses that tunnel carries, then the rest of the names refused.
            val (names, within) = rules[i + 1]["rules"]!!.jsonArray.map { it.jsonObject }
            assertEquals("and", rules[i + 1].str("mode"))
            assertEquals(rules[i]["domain_suffix"], names["domain_suffix"])
            assertEquals(if (n == 0) listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10") else listOf("192.168.1.0/24"), within["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals(if (n == 0) Compiler.TS_TAG else "home-wg", rules[i + 1].str("outbound"))
            assertNull(rules[i + 1]["action"])
            assertEquals(rules[i]["domain_suffix"], rules[i + 2]["domain_suffix"])
            assertEquals("reject", rules[i + 2].str("action"))
            assertEquals(JsonPrimitive(true), rules[i + 2]["no_drop"])
        }
        // The longer name's rule comes first, whatever the order the rules were saved in.
        assertTrue(rules.indexOfFirst { it.str("server") == "dns-rule-1" } < rules.indexOfFirst { it.str("server") == "dns-rule-0" })
    }

    /**
     * A name under a rule of yours connects through the rule's tunnel only to an address that tunnel carries (the
     * home WireGuard's AllowedIPs; every private range for Tailscale without an exit node). Any other answer, such
     * as the public address a home server gives for www.example.com, is refused at once: never sent in to hang there,
     * never another route (the LAN, the app's, the default).
     */
    @Test fun aRuleNameItsTunnelCantCarryIsRefusedAtOnce() {
        for ((via, tag) in listOf("ts" to Compiler.TS_TAG, "wg" to "home-wg")) {
            val (dns, route) = RoutingProbe.compiled(ruled(DnsRule("example.com", "192.168.1.1", via)), null)
            for (app in listOf("com.a", "")) {
                val at = "via=$via app=$app"
                assertEquals(at, tag to listOf("192.168.1.20"), RoutingProbe.dial(route, dns, app, "www.example.com", kept = "fake", answer = listOf("192.168.1.20")))
                assertEquals(at, "reject" to emptyList<String>(), RoutingProbe.dial(route, dns, app, "www.example.com", kept = "fake", answer = listOf("203.0.113.10")))
                // A private address outside the home ranges: Tailscale may carry it (a subnet route of the tailnet), the home WireGuard can't.
                val lan = listOf("192.168.0.5")
                assertEquals(at, if (via == "ts") tag to lan else "reject" to emptyList(), RoutingProbe.dial(route, dns, app, "www.example.com", kept = "fake", answer = lan))
            }
            // The tailnet is Tailscale's to carry, never the home WireGuard's.
            assertEquals(via, if (via == "ts") tag else "reject", RoutingProbe.dial(route, dns, "com.a", "www.example.com", kept = "fake", answer = listOf("100.101.1.2")).first)
        }
    }

    /** The tailnet's rules asked through Tailscale: only the tailnet and its subnets connect, a public answer is refused at once. */
    @Test fun aTailnetRuleNameOutsideTheTailnetIsRefusedAtOnce() {
        val (dns, route) = RoutingProbe.compiled(tailnet(ts("corp.example", res("100.64.0.53", true))), null)
        for (inside in listOf("100.64.1.2", "192.168.1.20"))
            assertEquals(inside, Compiler.TS_TAG to listOf(inside), RoutingProbe.dial(route, dns, "com.a", "x.corp.example", kept = "fake", answer = listOf(inside)))
        assertEquals("reject" to emptyList<String>(), RoutingProbe.dial(route, dns, "com.a", "x.corp.example", kept = "fake", answer = listOf("203.0.113.10")))
    }

    /**
     * A tailnet rule whose server sits on a subnet route the tailnet advertises (the engine accepts them all) connects there
     * through Tailscale though the user listed no Home subnets: Tailscale carries every private address. Public: refused.
     */
    @Test fun aTailnetRuleOnAnUnlistedSubnetRouteConnectsThroughTailscale() {
        val base = ruled().let { it.copy(home = it.home.copy(subnets = emptyList())) }
        val (dns, route) = RoutingProbe.compiled(tailnet(ts("corp.example.com", res("10.0.0.53", true)), base = base), null)
        val inside = listOf("10.0.0.20")
        assertEquals(Compiler.TS_TAG to inside, RoutingProbe.dial(route, dns, "com.a", "x.corp.example.com", kept = "fake", answer = inside))
        assertEquals("reject" to emptyList<String>(), RoutingProbe.dial(route, dns, "com.a", "x.corp.example.com", kept = "fake", answer = listOf("203.0.113.10")))
    }

    /**
     * A rule whose tunnel carries every address connects whatever the answer, as before answers were checked against the tunnel: a tailnet rule asked of a public
     * server through the default route's tunnel, a home WireGuard peer that routes everything, Tailscale with an exit node.
     */
    @Test fun aRuleWhoseTunnelCarriesEverythingConnectsAnyAnswer() {
        val public = listOf("203.0.113.10")
        val (d, r) = RoutingProbe.compiled(tailnet(ts("corp.example", res("8.8.8.8"))), null)
        assertEquals("r-nl" to public, RoutingProbe.dial(r, d, "com.a", "x.corp.example", kept = "fake", answer = public))
        val wg = ruled(DnsRule("example.com", "192.168.1.1", "wg")).let { it.copy(home = it.home.copy(wg = it.home.wg!!.copy(allowedIps = listOf("0.0.0.0/0")))) }
        val exit = ruled(DnsRule("example.com", "192.168.1.1", "ts"), apps = example.apps + ("com.n" to "ts"))
            .let { it.copy(routes = it.routes + Route("ts", tsExit = "100.101.102.103", hue = 4)) }
        for ((s, tag) in listOf(wg to "home-wg", exit to Compiler.TS_TAG)) {
            val (dns, route) = RoutingProbe.compiled(s, null)
            assertEquals(tag, tag to public, RoutingProbe.dial(route, dns, "com.a", "www.example.com", kept = "fake", answer = public))
        }
    }

    /** A rule that can't run refuses its names' connections too: never the LAN, a route's resolver, a stand-in or the default. */
    @Test fun aRuleWithoutItsTunnelRefusesConnections() {
        val off = ruled(DnsRule("lan", "192.168.1.1", "ts"), lan = false).let { it.copy(home = it.home.copy(tailscale = false)) }
        val exitOnly = off.copy(routes = off.routes + Route("ts", tsExit = "nas"), defaultRoute = "ts")
        for (s in listOf(off, exitOnly)) {
            val at = "tailscale=${s.home.tailscale} default=${s.defaultRoute}"
            val (dns, route) = RoutingProbe.compiled(s, null)
            assertEquals(at, "none", RoutingProbe.connect(route, dns, "com.a", "printer.lan")) // the lookup itself is refused
            assertEquals(at, "reject", RoutingProbe.connect(route, dns, "com.a", "printer.lan", kept = "fake"))
            assertEquals(at, "reject", RoutingProbe.connect(route, dns, "", "printer.lan", kept = "fake"))
        }
    }

    /** A rule that can't run refuses the names under it even where a working rule above it would answer them. */
    @Test fun unplaceableChildBeatsWorkingParent() {
        val s = ruled(DnsRule("lan", "192.168.1.1", "ts"), DnsRule("media.lan", "192.168.50.1", "ts"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "tv.media.lan", "A"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "tv.media.lan", kept = "fake"))
        // The rule above it still answers its own names.
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A"))
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "printer.lan", kept = "fake"))
    }

    /** A blocked website's names stay refused where a rule answers them; one with a route of its own is no exception to that. */
    @Test fun aBlockedWebsiteUnderARuleStaysBlocked() {
        val s = ruled(DnsRule("example", "192.168.1.1", "ts"), sites = mapOf("ads.example" to app.unbraid.data.BLOCK, "ok.ads.example" to "it"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "x.ads.example", "A"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "x.ads.example", kept = "fake"))
        // Its routed exception is left out of the refusal, and goes by the rule of its name.
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "ok.ads.example", kept = "fake"))
    }

    /** A website a rule answers under a blocked one can itself have a blocked website under it. */
    @Test fun nestedWebsiteRulesKeepTheirOrder() {
        val s = ruled(DnsRule("home.example.org", "192.168.1.1", "ts"), sites = mapOf(
            "example.org" to app.unbraid.data.BLOCK, "home.example.org" to DIRECT, "ads.home.example.org" to app.unbraid.data.BLOCK))
        val (dns, route) = RoutingProbe.compiled(s, null)
        for (name in listOf("example.org", "ads.home.example.org", "x.ads.home.example.org")) {
            assertEquals(name, "reject", RoutingProbe.lookup(dns, "com.a", name, "A"))
            assertEquals(name, "reject", RoutingProbe.connect(route, dns, "com.a", name, kept = "fake"))
        }
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "box.home.example.org"))
    }

    @Test fun nestedBlocksKeepTheSameLookupAndConnectionRulesAsThePairwiseScan() {
        val block = app.unbraid.data.BLOCK
        val hidden = "dns.deep.root.example"
        val sites = mapOf(
            "root.example" to block, "deep.root.example" to block, // two ancestors in one run
            "api.deep.root.example" to "it", "cdn.deep.root.example" to "us", hidden to "us",
            "ads.api.deep.root.example" to block, "ok.ads.api.deep.root.example" to "us",
            "deny.ok.ads.api.deep.root.example" to block, "near.x.notroot.example" to "it",
        )
        val s = ruled(DnsRule(hidden, "192.168.1.1", "ts"), sites = sites, apps = emptyMap())
        val routed = Sites.runs(Sites.applied(s)).filter { it.first != block }.flatMap { it.second } + hidden
        fun array(names: List<String>) = JsonArray(names.map(::JsonPrimitive))
        fun match(names: List<String>) = mapOf("domain" to array(names), "domain_suffix" to array(names.map { ".$it" }))
        val old = Sites.runs(sites).filter { it.first == block }.map { (_, names) ->
            val own = routed.filter { r -> names.any { r.endsWith(".$it") } }
            val denied = if (names.size == 1) match(names) else mapOf("domain_suffix" to array(names))
            val fields = if (own.isEmpty()) denied else mapOf(
                "type" to JsonPrimitive("logical"), "mode" to JsonPrimitive("and"),
                "rules" to JsonArray(listOf(JsonObject(denied), JsonObject(match(own) + ("invert" to JsonPrimitive(true))))),
            )
            JsonObject(fields + ("action" to JsonPrimitive("reject")))
        }
        val c = compile(s)
        assertEquals(JsonArray(old).toString(), JsonArray(c.dnsRules().take(old.size)).toString())
        val connections = JsonArray(old.map { JsonObject(it + ("no_drop" to JsonPrimitive(true))) }).toString()
        assertTrue(c.rules().windowed(old.size).any { JsonArray(it).toString() == connections })
    }

    /** A website under a blocked one whose route can't run is no exception: a rule above it never lifts the block. */
    @Test fun aBlockedWebsitesUnrunnableExceptionStaysRefused() {
        val s = ruled(DnsRule("example", "192.168.1.1", "ts"), sites = mapOf("ads.example" to app.unbraid.data.BLOCK, "ok.ads.example" to "gone"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "ok.ads.example", kept = "fake"))
    }

    /** An app on Block never reaches a rule's server, nor does a connection Android names no app for while one is blocked. */
    @Test fun aBlockedAppNeverReachesARuleName() {
        val s = ruled(DnsRule("lan", "192.168.1.1", "ts"), apps = example.apps + ("com.barred" to app.unbraid.data.BLOCK))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "com.barred", "printer.lan", "A"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.barred", "printer.lan", kept = "fake"))
        // What Android names no app for may be the blocked app's: refused before the rule's tunnel.
        assertEquals("reject", RoutingProbe.connect(route, dns, "", "printer.lan", kept = "fake"))
        // Every other app still reaches it.
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "printer.lan", kept = "fake"))
    }

    /** A proxy companion's own connection to a rule's name is refused: the phone's resolver may not answer one for it. */
    @Test fun aSocksCompanionNeverConnectsToARuleName() {
        val setup = Setup(
            routes = listOf(socks), defaultRoute = DIRECT, apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT),
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))),
        )
        val c = Json.parseToJsonElement(Compiler.compile(socksInput(setup))).jsonObject
        val dns = c["dns"]!!.jsonObject
        val route = c["route"]!!.jsonObject
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.proxy", "printer.lan", kept = "fake"))
        // Any other name still goes straight out for it, its own resolver answering.
        assertEquals("direct", RoutingProbe.connect(route, dns, "com.proxy", "example.com", kept = "fake"))
        // Nor to a name under NetBird's domain, kept from before NetBird was on.
        val nb = Json.parseToJsonElement(Compiler.compile(socksInput(setup.copy(prefs = Prefs(), home = Home(netbird = true, nbManagementUrl = "https://api.netbird.io", nbPrivateKey = app.unbraid.data.WgKeys.generate().private))))).jsonObject
        assertEquals("reject", RoutingProbe.connect(nb["route"]!!.jsonObject, nb["dns"]!!.jsonObject, "com.proxy", "nas.netbird.cloud", kept = "fake"))
        assertEquals("direct", RoutingProbe.connect(nb["route"]!!.jsonObject, nb["dns"]!!.jsonObject, "com.proxy", "example.com", kept = "fake"))
    }

    /** A tailnet suffix under a rule stays with the tailnet at the connection too: a stand-in an app kept for its names is refused. */
    @Test fun aKeptTailnetStandInUnderARuleIsRefused() {
        val s = example.copy(
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"), tsControlUrl = "https://hs.example.com",
                tsSuffixAllowed = "hs.example.com", wg = WgConf.parse(FRITZ, "Home")),
            prefs = Prefs(lan = true, dnsRules = listOf(DnsRule("example.com", "192.168.178.10", "wg"))),
        )
        val (dns, route) = RoutingProbe.compiled(s, "hs.example.com")
        // The rule never answers a tailnet name (the tailnet's own lookup rule comes first), so a stand-in an app kept
        // for one is refused: the app looks the name up again, it never reaches it through the rule's tunnel.
        assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "com.a", "host.hs.example.com", "A"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "host.hs.example.com", kept = "fake"))
        // A name beside the suffix still goes by the rule's tunnel.
        assertEquals("home-wg", RoutingProbe.connect(route, dns, "com.a", "nas.example.com", kept = "fake"))
        // Without rules of your own the app's exit never gets the name either.
        val (plain, exits) = RoutingProbe.compiled(s.copy(prefs = s.prefs.copy(dnsRules = emptyList())), "hs.example.com")
        assertEquals("reject", RoutingProbe.connect(exits, plain, "com.a", "host.hs.example.com", kept = "fake"))
    }

    /** A name a rule answers is never refused as a website's stale stand-in, though a local ending covers it too. */
    @Test fun aKeptStandInForARuleNameIsNotRetired() {
        val s = ruled(DnsRule("fritz.box", "192.168.1.1", "ts"), sites = mapOf("nas.fritz.box" to "it"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "nas.fritz.box", "A"))
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "nas.fritz.box", kept = "fake"))
        // Without that rule, the same stand-in an app kept is refused.
        val (bareDns, bareRoute) = RoutingProbe.compiled(s.copy(prefs = s.prefs.copy(dnsRules = emptyList())), null)
        assertEquals("reject", RoutingProbe.connect(bareRoute, bareDns, "com.a", "nas.fritz.box", kept = "fake"))
    }

    /**
     * The refusal of a website the tailnet or the local network answers (a stand-in kept for its names is stale) takes
     * the whole ending away, a rule's own names aside: one rule, the retired endings AND NOT the names a rule answers.
     */
    @Test fun retiredSiblingStillRejects() {
        val s = ruled(DnsRule("nas.fritz.box", "192.168.1.1", "ts"), sites = mapOf("fritz.box" to "it", "box.lan" to "us"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "nas.fritz.box", kept = "fake"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "box.lan", kept = "fake"))
        // The saved website `fritz.box` is retired whole: a stand-in an app kept for a name under it, named by no rule,
        // is refused, though the rule under it goes by its own tunnel.
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "cam.fritz.box", kept = "fake"))
        // Looked up now, that name gets the local network's own answer: no stand-in carries it any more.
        assertEquals("local", RoutingProbe.lookup(dns, "com.a", "cam.fritz.box", "A"))
        // The one rule behind it: the retired endings, and the names a rule of yours answers taken back out of them.
        val retiredRule = route["rules"]!!.jsonArray.map { it.jsonObject }
            .single { r -> r.str("type") == "logical" && r.str("action") == "reject" && r.str("no_drop") == "true" }
        val parts = retiredRule["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("box.lan", "fritz.box"), parts[0]["domain"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("true", parts[1].str("invert"))
        assertEquals(listOf("nas.fritz.box"), parts[1]["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content })
    }

    /** A website saved while a lookup answered elsewhere keeps refusing an address an app kept for it, rules or not. */
    @Test fun aStaleWebsiteStandInIsStillRefused() {
        val s = ruled(DnsRule("corp.example", "192.168.1.1", "ts"), sites = mapOf("wiki.corp.office.lan" to "us", "box.tail1.ts.net" to "us"))
        val (dns, route) = RoutingProbe.compiled(s, "tail1.ts.net")
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "wiki.corp.office.lan", kept = "fake"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "box.tail1.ts.net", kept = "fake"))
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "nas.corp.example", kept = "fake"))
    }

    /** With rules of your own only the tunnel's own DNS address is refused over TCP: 8.8.8.8:53 goes out as anything does. */
    @Test fun onlyInternalTcpDnsIsRefused() {
        assertEquals("172.19.0.2", Compiler.TUN_DNS)
        val config = compile(ruled(DnsRule("lan", "192.168.1.1", "ts")))
        val rules = config.rules()
        val tcp = rules.filter { it.str("network") == "tcp" }
        assertEquals(1, tcp.size)
        assertEquals("53", tcp[0].str("port"))
        assertEquals("reject", tcp[0].str("action"))
        assertEquals(JsonPrimitive(true), tcp[0]["no_drop"])
        // Its address, and no other: what a program tests "am I online?" with leaves as any other connection.
        assertEquals(listOf(listOf("172.19.0.2/32")), tcp.map { r -> r["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content } })
        // Its address is the peer beside the engine's own, in the same /30: the tunnel the config hands to Android.
        val tun = config["inbounds"]!!.jsonArray[0].jsonObject["address"]!!.jsonArray.single().jsonPrimitive.content
        assertEquals("172.19.0.1/30", tun)
        val (own, prefix) = tun.split('/')
        assertEquals(Compiler.TUN_PREFIX.toString(), prefix)
        assertEquals(own.substringBeforeLast('.') + "." + (own.substringAfterLast('.').toInt() + 1), Compiler.TUN_DNS)
        // Before the lookups are taken over.
        assertTrue(rules.indexOf(tcp[0]) < rules.indexOfFirst { it.str("action") == "hijack-dns" })
        // A setup without rules has no such rule: the TCP to port 53 goes out as before.
        assertTrue(compile(example).rules().none { it.str("network") == "tcp" })
    }

    /** A rule's server that answers nothing fails the connection: no later rule, no default, decides it instead. */
    @Test fun aRuleServerDownRefusesTheConnection() {
        val (dns, route) = RoutingProbe.compiled(ruled(DnsRule("lan", "192.168.1.1", "ts")), null)
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "printer.lan", kept = "fake"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "printer.lan", kept = "fake", down = setOf("dns-rule-0")))
    }

    /** The example with every kind of rule a config can hold, but for rules of your own: what a setup without them must keep. */
    private val golden = example.copy(
        home = Home(tailscale = true, subnets = listOf("192.168.178.0/24"), wg = WgConf.parse(FRITZ, "Home")),
        sites = mapOf("box.fritz.box" to "us", "blog.example" to app.unbraid.data.BLOCK, "vpn.example" to "it", "nested.blog.example" to "us"),
        prefs = Prefs(lan = true, blockLan = false),
    )

    /** A setup without rules of your own compiles exactly as it did before rules could route a connection. */
    /**
     * The engine takes every new shape rules bring: a working and an unplaceable rule, one per tunnel, a blocked website
     * with a routed exception under a rule, a blocked app, the tailnet's own names, and a SOCKS companion.
     */
    @Test fun theEngineAcceptsConfigsWithRules() {
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        val s = ruled(DnsRule("lan", "192.168.1.1", "ts"), DnsRule("media.lan", "192.168.50.1", "ts"), DnsRule("nas.fritz.box", "192.168.1.1", "wg"),
            sites = mapOf("ads.example" to app.unbraid.data.BLOCK, "ok.ads.example" to "it", "fritz.box" to "it"), apps = example.apps + ("com.blocked" to app.unbraid.data.BLOCK))
        val socks = Setup(routes = listOf(socks), defaultRoute = DIRECT, apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT),
            home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")), prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts"))))
        val both = example.copy(home = example.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = key, nbSuffixAllowed = "example.org"))
        for ((name, raw) in listOf("rules" to Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db")), "socks" to Compiler.compile(socksInput(socks)),
            "both" to Compiler.compile(Compiler.Input(both, links(both), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", nbNets = Compiler.NbNets("100.101.0.0/16"))))) {
            val f = java.io.File.createTempFile("rules", ".json")
            try {
                f.writeText(raw)
                val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
                assertEquals("$name: sing-box check: $out", 0, p.exitValue())
            } finally { f.delete() }
        }
    }

    @Test fun noRulesCompileAsBefore() {
        val raw = Compiler.compile(Compiler.Input(golden, links(golden), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        // Tailscale's own port is drawn once per run of the app.
        assertEquals(javaClass.getResource("/no-rules.json")!!.readText(), raw.replaceFirst(Regex("\"listen_port\":\\d{5},"), ""))
    }

    // ---- the tailnet's DNS rules ----

    /** [base] with the tailnet's [routes], a copy from Tailscale's own control server (the one the example is set to). */
    private fun tailnet(vararg routes: TsDnsRoute, base: Setup = ruled()) =
        base.copy(home = base.home.copy(tsDns = TailnetDns("https://controlplane.tailscale.com", "example.com", "u", routes.toList())))
    private fun res(addr: String, tailnet: Boolean = false) = TsDnsServer(addr, tailnet, false)
    private fun ts(names: String, vararg servers: TsDnsServer) = TsDnsRoute(names, servers.toList())
    /** The rule servers of [c]: address -> the tunnel it is asked through. */
    private fun ruleServers(c: JsonObject) = c.dnsServers().values.filter { it.str("tag")!!.startsWith("dns-rule-") }.associate { it.str("server") to it.str("detour") }

    /** A tailnet rule's names are asked at its server through Tailscale and connect only there: never the app's route or a website's. */
    @Test fun aTailnetRuleAnswersAndConnectsThroughTheTailnetOnly() {
        for (addr in listOf("100.64.0.53", "100.64.0.53:53")) {
            val s = tailnet(ts("corp.example", res(addr, tailnet = true)), base = ruled(sites = mapOf("wiki.corp.example" to "it")))
            assertEquals(addr, mapOf("100.64.0.53" to Compiler.TS_TAG), ruleServers(compile(s)))
            val (dns, route) = RoutingProbe.compiled(s, null)
            assertEquals(addr, "fake", RoutingProbe.lookup(dns, "com.a", "wiki.corp.example", "A"))
            assertEquals(addr, "dns-rule-0", RoutingProbe.lookup(dns, "com.a", "wiki.corp.example", "TXT"))
            val asked = mutableListOf<String>()
            assertEquals(addr, Compiler.TS_TAG to listOf("192.168.1.20"), RoutingProbe.dial(route, dns, "com.a", "wiki.corp.example", kept = "fake", resolved = asked))
            assertEquals(addr, listOf("dns-rule-0"), asked)
            assertEquals(addr, Compiler.TS_TAG, RoutingProbe.connect(route, dns, "", "corp.example", kept = "fake"))
        }
    }

    /** For a tailnet rule too, the carve-out for an unallowed MagicDNS domain included: no such name is handed on, never a stand-in. */
    @Test fun aNameATailnetRulesServerDoesNotKnowIsHandedOnAsNxdomain() {
        val plain = tailnet(ts("corp.example", res("100.64.0.53", true)))
        val hs = tailnet(ts("example.net", res("100.64.0.53", true)), base = ruled().let { it.copy(home = it.home.copy(tsControlUrl = "https://hs.example.com", tsSuffixAllowed = null)) })
            .let { it.copy(home = it.home.copy(tsDns = it.home.tsDns!!.copy(controlUrl = "https://hs.example.com"))) }
        for ((s, suffix, name) in listOf(Triple(plain, null, "gone.corp.example"), Triple(hs, "hs.example.net", "gone.example.net"))) {
            val (dns, _) = RoutingProbe.compiled(s, suffix)
            assertEquals(name, "nxdomain", RoutingProbe.lookup(dns, "com.a", name, "A") { _, _, _ -> RoutingProbe.Answer.Nxdomain })
            assertEquals(name, "empty", RoutingProbe.lookup(dns, "com.a", name, "AAAA") { _, _, _ -> RoutingProbe.Answer.Empty })
            assertEquals(name, "fake", RoutingProbe.lookup(dns, "com.a", name, "A") { _, _, _ -> RoutingProbe.Answer.Address })
        }
    }

    /** Your own rule wins over the tailnet's for its own names and every name under them; the tailnet's others still apply. */
    @Test fun yourOwnRuleBeatsTheTailnetsForItsNamesAndThoseUnderThem() {
        val s = tailnet(ts("corp.example", res("100.64.0.53", true)), ts("eu.corp.example", res("100.64.0.54", true)), ts("other.example", res("100.64.0.55", true)),
            base = ruled(DnsRule("corp.example", "192.168.1.1", "wg")))
        assertEquals(mapOf("192.168.1.1" to "home-wg", "100.64.0.55" to Compiler.TS_TAG), ruleServers(compile(s)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        for ((name, want) in listOf("corp.example" to ("home-wg" to "dns-rule-0"), "x.eu.corp.example" to ("home-wg" to "dns-rule-0"), "x.other.example" to (Compiler.TS_TAG to "dns-rule-1"))) {
            val asked = mutableListOf<String>()
            assertEquals(name, want.first, RoutingProbe.dial(route, dns, "com.a", name, kept = "fake", resolved = asked).first)
            assertEquals(name, listOf(want.second), asked)
        }
    }

    /** Otherwise the longest ending answers, whether it is yours or the tailnet's. */
    @Test fun theLongestEndingAnswersAcrossYourRulesAndTheTailnets() {
        val s = tailnet(ts("corp.example", res("100.64.0.53", true)), ts("eu.corp.example", res("100.64.0.54", true)),
            base = ruled(DnsRule("printer.corp.example", "192.168.1.1", "wg")))
        val (dns, route) = RoutingProbe.compiled(s, null)
        for ((name, want) in listOf("a.printer.corp.example" to ("home-wg" to "dns-rule-0"), "www.corp.example" to (Compiler.TS_TAG to "dns-rule-1"), "x.eu.corp.example" to (Compiler.TS_TAG to "dns-rule-2"))) {
            val asked = mutableListOf<String>()
            assertEquals(name, want.first, RoutingProbe.dial(route, dns, "com.a", name, kept = "fake", resolved = asked).first)
            assertEquals(name, listOf(want.second), asked)
            assertEquals(name, want.second, RoutingProbe.lookup(dns, "com.a", name, "TXT"))
        }
    }

    /**
     * A public server outside the tailnet is asked through the default route's tunnel, and the names connect there,
     * whatever the app's route. With a Direct or blocked default, or a private address outside the tailnet, the names are
     * refused: never the phone's own network. The first server that can be used is taken, in the admin's order.
     */
    @Test fun anOutsideServerIsAskedThroughTheDefaultRouteOrRefused() {
        val s = tailnet(ts("corp.example", res("8.8.8.8")))
        assertEquals(mapOf("8.8.8.8" to "r-nl"), ruleServers(compile(s)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "A"))
        assertEquals("r-nl", RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake"))
        for ((at, refused) in listOf("direct" to (s.copy(defaultRoute = DIRECT) to emptySet()), "blocked" to (s to setOf("nl")),
                "private" to (tailnet(ts("corp.example", res("192.168.5.5"))) to emptySet()))) {
            val (d, r) = RoutingProbe.compiled(refused.first, null, refused.second)
            assertEquals(at, "reject", RoutingProbe.lookup(d, "com.a", "x.corp.example", "A"))
            assertEquals(at, "reject", RoutingProbe.lookup(d, "com.a", "x.corp.example", "TXT"))
            assertEquals(at, "reject", RoutingProbe.connect(r, d, "com.a", "x.corp.example", kept = "fake"))
        }
        val later = tailnet(ts("corp.example", res("2001:4860:4860::8888"), res("8.8.8.8"), res("100.64.0.53", true)), base = ruled().copy(defaultRoute = DIRECT))
        assertEquals(mapOf("100.64.0.53" to Compiler.TS_TAG), ruleServers(compile(later)))
    }

    /** A damaged server entry before a usable one leaves its route unusable: the names are refused, never asked of the next. */
    @Test fun aDamagedServerRefusesItsRouteNeverTheNextOne() {
        val s = tailnet(ts("corp.example", res(""), res("100.64.0.53", true)), ts("ok.example", res("100.64.0.54", true), res("")))
        assertEquals(mapOf("100.64.0.54" to Compiler.TS_TAG), ruleServers(compile(s)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "A"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake"))
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "x.ok.example", kept = "fake"))
    }

    /** A tailnet server the app can't use (IPv6, a name, another port) refuses its route: the names never go to a later public server through the default route. */
    @Test fun anUnusableTailnetServerRefusesItsRouteNeverALaterPublicOne() {
        for (addr in listOf("fd7a:115c:a1e0::53", "100.64.0.53:5353", "dns.corp.example")) {
            val s = tailnet(ts("corp.example", res(addr, true), res("8.8.8.8")))
            assertEquals(addr, emptyMap<String?, String?>(), ruleServers(compile(s)))
            val (dns, route) = RoutingProbe.compiled(s, null)
            assertEquals(addr, "reject", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "A"))
            assertEquals(addr, "reject", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "TXT"))
            assertEquals(addr, "reject", RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake"))
        }
    }

    /** One outside the tailnet the app can't use is still passed over for the next (the first usable server). */
    @Test fun anUnusableOutsideServerIsPassedOverForTheTailnetOne() {
        for (addr in listOf("2001:4860:4860::8888", "8.8.8.8:5353", "dns.example", "192.168.5.5")) {
            val s = tailnet(ts("corp.example", res(addr), res("100.64.0.53", true)))
            assertEquals(addr, mapOf("100.64.0.53" to Compiler.TS_TAG), ruleServers(compile(s)))
            val (dns, route) = RoutingProbe.compiled(s, null)
            assertEquals(addr, Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake"))
        }
    }

    /**
     * A copy whose sign-in is in doubt refuses every name it would answer: none of its servers is set up, not the one out
     * on the default route either, so those names are refused rather than resolved anywhere. Your own rule for the same
     * names still wins, as it does with a confirmed copy.
     */
    @Test fun anUnconfirmedCopyRefusesItsNames() {
        val s = tailnet(ts("corp.example", res("100.64.0.53", true)), ts("pub.example", res("8.8.8.8")),
            base = ruled(DnsRule("corp.example", "192.168.1.1", "wg")))
            .let { it.copy(home = it.home.copy(tsDns = it.home.tsDns!!.copy(confirmed = false))) }
        assertEquals(mapOf("192.168.1.1" to "home-wg"), ruleServers(compile(s)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "x.pub.example", "A"))
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "x.pub.example", "TXT"))
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "x.pub.example", kept = "fake"))
        assertEquals("home-wg", RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake"))
        // Confirmed again, the copy's names are answered by its own server and the default route's, as they were.
        val confirmed = s.copy(home = s.home.copy(tsDns = s.home.tsDns!!.copy(confirmed = true)))
        assertEquals(setOf("192.168.1.1", "8.8.8.8"), ruleServers(compile(confirmed)).keys)
        assertEquals("fake", RoutingProbe.lookup(RoutingProbe.compiled(confirmed, null).first, "com.a", "x.pub.example", "A"))
    }

    /** An admin's explicit reverse-lookup rule (with resolvers) is refused at lookup and connection, never on the default route. */
    @Test fun anExplicitReverseLookupRuleIsRefusedNeverOnTheDefaultRoute() {
        val v4 = TsDnsRoute("10.in-addr.arpa", listOf(res("100.64.0.53", true)), applies = false)
        val v6 = TsDnsRoute("8.b.d.0.1.0.0.2.ip6.arpa", listOf(res("8.8.8.8")), applies = false)
        val s = tailnet(v4, v6)
        assertEquals(emptyMap<String?, String?>(), ruleServers(compile(s)))
        for ((at, setup) in listOf("vpn default" to s, "direct default" to s.copy(defaultRoute = DIRECT))) {
            val (dns, route) = RoutingProbe.compiled(setup, null)
            for (name in listOf("1.0.0.10.in-addr.arpa", "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")) {
                for (app in listOf("com.other", "com.a")) {
                    assertEquals("$at $app $name PTR", "reject", RoutingProbe.lookup(dns, app, name, "PTR"))
                    assertEquals("$at $app $name A", "reject", RoutingProbe.lookup(dns, app, name, "A"))
                    assertEquals("$at $app $name connect", "reject", RoutingProbe.connect(route, dns, app, name, kept = "fake"))
                }
            }
        }
        // With the switch off, reverse lookups go as usual on the default route again.
        val (offDns, offRoute) = RoutingProbe.compiled(s.copy(prefs = s.prefs.copy(tailnetDns = false)), null)
        assertEquals("dns-r-nl", RoutingProbe.lookup(offDns, "com.other", "1.0.0.10.in-addr.arpa", "PTR"))
        assertEquals("r-nl", RoutingProbe.connect(offRoute, offDns, "com.other", "1.0.0.10.in-addr.arpa", kept = "fake"))
    }

    /** A route Tailscale answers itself (no servers) is asked of the tailnet's own DNS, explicitly, and connects through Tailscale. */
    @Test fun aRouteTailscaleAnswersItselfGoesToTheTailnetsDns() {
        val s = tailnet(TsDnsRoute("corp.example", emptyList()))
        val c = compile(s)
        assertEquals(emptyMap<String?, String?>(), ruleServers(c))
        assertTrue(c.dnsRules().any { it.str("action") == "evaluate" && it.str("server") == "dns-tailnet" })
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "A"))
        assertEquals("dns-tailnet", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "TXT"))
        val asked = mutableListOf<String>()
        assertEquals(Compiler.TS_TAG to listOf("100.100.1.1"), RoutingProbe.dial(route, dns, "com.a", "x.corp.example", kept = "fake", resolved = asked))
        assertEquals(listOf("dns-tailnet"), asked)
    }

    /**
     * Without a copy that applies, the config is exactly the one without the tailnet's rules: the switch off, Reach your
     * tailnet off, a copy from another control server, and routes only listed (the root, a name a rule can't have), the
     * tailnet's own names (ts.net, the MagicDNS domain), reverse lookups (a copy saved before they were dropped) or names your own rule covers.
     */
    @Test fun withoutACopyThatAppliesTheConfigIsAsWithout() {
        fun raw(s: Setup, suffix: String = "tail1234.ts.net") = Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", suffix))
        val base = ruled(DnsRule("lan", "192.168.1.1", "ts"))
        val s = tailnet(ts("corp.example", res("100.64.0.53", true)), base = base)
        assertNotEquals(raw(base), raw(s))
        assertEquals(raw(base), raw(s.copy(prefs = s.prefs.copy(tailnetDns = false))))
        val off = base.copy(home = base.home.copy(tailscale = false))
        assertEquals(raw(off), raw(s.copy(home = s.home.copy(tailscale = false))))
        val hs = base.copy(home = base.home.copy(tsControlUrl = "https://hs.example.com"))
        assertEquals(raw(hs), raw(s.copy(home = s.home.copy(tsControlUrl = "https://hs.example.com"))))
        assertEquals(raw(base), raw(tailnet(TsDnsRoute(".", listOf(res("100.64.0.53", true)), false), TsDnsRoute(".", emptyList(), false),
            TsDnsRoute("localhost", listOf(res("100.64.0.53", true)), false), TsDnsRoute("tail1234.ts.net", emptyList()), TsDnsRoute("other.ts.net", emptyList()), TsDnsRoute("100.100.in-addr.arpa", emptyList()),
            ts("lan", res("100.64.0.53", true)), ts("printer.lan", res("100.64.0.54", true)), base = base)))
        // A Headscale's MagicDNS domain the user didn't allow stays with its usual lookup.
        val hsMagic = tailnet(TsDnsRoute("hs.example.net", emptyList()), base = hs).let { it.copy(home = it.home.copy(tsDns = it.home.tsDns!!.copy(controlUrl = "https://hs.example.com"))) }
        assertEquals(raw(hs, "hs.example.net"), raw(hsMagic, "hs.example.net"))
        assertNotEquals(raw(hs), raw(hsMagic))
    }

    /** Tailscale down or waiting for a sign-in: a tailnet rule's names fail, never asked elsewhere or connected another way. */
    @Test fun aTailnetRulesNamesFailWhileTailscaleIsDown() {
        val s = tailnet(ts("corp.example", res("100.64.0.53", true)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "com.a", "x.corp.example", "A") { _, _, _ -> RoutingProbe.Answer.Timeout })
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake", down = setOf("dns-rule-0")))
        assertEquals("reject", RoutingProbe.connect(route, dns, "", "x.corp.example", kept = "fake", down = setOf("dns-rule-0")))
        // Waiting for a sign-in changes nothing for them: still the rule's server through Tailscale only.
        assertEquals(mapOf("100.64.0.53" to Compiler.TS_TAG), ruleServers(compile(s, login = true)))
    }

    /** The engine takes every shape the tailnet's rules bring: through Tailscale, Tailscale's own, the default route's, refused. */
    @Test fun theEngineAcceptsConfigsWithTailnetRules() {
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        val s = tailnet(ts("corp.example", res("100.64.0.53:53", true)), TsDnsRoute("self.example", emptyList()), ts("pub.example", res("8.8.8.8")),
            ts("bad.example", res("")), TsDnsRoute(".", emptyList(), false), base = ruled(DnsRule("lan", "192.168.1.1", "ts"), apps = example.apps + ("com.blocked" to app.unbraid.data.BLOCK)))
        // And a Headscale's unallowed MagicDNS domain carved out of a tailnet rule above it (logical rules).
        val hs = tailnet(ts("example.net", res("100.64.0.53", true)), base = ruled().let { it.copy(home = it.home.copy(tsControlUrl = "https://hs.example.com")) })
            .let { it.copy(home = it.home.copy(tsDns = it.home.tsDns!!.copy(controlUrl = "https://hs.example.com"))) }
        for ((setup, suffix) in listOf(s to "tail1234.ts.net", hs to "hs.example.net")) {
            val f = java.io.File.createTempFile("tailnet", ".json")
            try {
                f.writeText(Compiler.compile(Compiler.Input(setup, links(setup), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", suffix)))
                val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
                assertEquals("$suffix: sing-box check: $out", 0, p.exitValue())
            } finally { f.delete() }
        }
    }

    // ---- tailnet rules: edge cases ----

    /** Headscale: a tailnet rule above the MagicDNS domain the user hasn't allowed leaves its names their usual way. */
    @Test fun anUnallowedMagicDomainUnderATailnetRuleKeepsItsUsualWay() {
        val hs = ruled().let { it.copy(home = it.home.copy(tsControlUrl = "https://hs.example.com", tsSuffixAllowed = null)) }
        val s = tailnet(ts("example.net", res("100.64.0.53", true)), base = hs).let { it.copy(home = it.home.copy(tsDns = it.home.tsDns!!.copy(controlUrl = "https://hs.example.com"))) }
        val (dns, route) = RoutingProbe.compiled(s, "hs.example.net")
        // The admin's rule answers its other names, through Tailscale only.
        assertEquals("dns-rule-0", RoutingProbe.lookup(dns, "com.a", "www.example.net", "TXT"))
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "www.example.net", kept = "fake"))
        // The MagicDNS names go as without the rule: a stand-in, the app's own route, its own resolver for other types.
        val (plainDns, plainRoute) = RoutingProbe.compiled(hs, "hs.example.net")
        for (type in listOf("A", "TXT")) assertEquals(type, RoutingProbe.lookup(plainDns, "com.a", "nas.hs.example.net", type), RoutingProbe.lookup(dns, "com.a", "nas.hs.example.net", type))
        assertEquals(RoutingProbe.connect(plainRoute, plainDns, "com.a", "nas.hs.example.net", kept = "fake"), RoutingProbe.connect(route, dns, "com.a", "nas.hs.example.net", kept = "fake"))
        assertNull(app.unbraid.data.DnsRules.answer("nas.hs.example.net", s, reported = "hs.example.net"))
        assertEquals("example.net", app.unbraid.data.DnsRules.answer("www.example.net", s, reported = "hs.example.net")!!.rule.names)
    }

    /** An outside server on a default that looks names up over TCP (a plugin, a proxy) is asked over TCP too. */
    @Test fun anOutsideServerOnATcpOnlyDefaultIsAskedOverTcp() {
        val p = ssPlain.copy(plugin = "obfs-local", pluginOpts = "obfs=http;obfs-host=a.example")
        val ss = ssSetup(p, Prefs(lan = false)).let { it.copy(home = Home(tailscale = true)) }.let { tailnet(ts("corp.example", res("8.8.8.8")), base = it) }
        val c = compile(ss, links = mapOf("s" to SsLink(sv("s"), p)))
        c.dnsServers().values.single { it.str("server") == "8.8.8.8" }.let { assertEquals("tcp", it.str("type")); assertEquals("r-s", it.str("detour")) }
        val proxy = tailnet(ts("corp.example", res("8.8.8.8")), base = Setup(routes = listOf(socks), defaultRoute = socks.id, apps = mapOf("com.proxy" to DIRECT), home = Home(tailscale = true)))
        val sc = Json.parseToJsonElement(Compiler.compile(socksInput(proxy))).jsonObject
        assertEquals("tcp", sc.dnsServers().values.single { it.str("server") == "8.8.8.8" }.str("type"))
    }

    /** An outside server on a Tailscale-exit default is asked through Tailscale (its exit node), and its names connect there. */
    @Test fun anOutsideServerOnATailscaleExitDefaultGoesThroughTheExit() {
        val s = tailnet(ts("corp.example", res("8.8.8.8"))).let { it.copy(routes = it.routes + Route("ts", tsExit = "nas"), defaultRoute = "ts") }
        assertEquals(mapOf("8.8.8.8" to Compiler.TS_TAG), ruleServers(compile(s)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals(Compiler.TS_TAG, RoutingProbe.connect(route, dns, "com.a", "x.corp.example", kept = "fake"))
    }

    /** With only the tailnet's rules, a blocked app's unattributed lookups and a proxy companion still never reach their names. */
    @Test fun tailnetRulesKeepTheBlockedAppAndCompanionRefusals() {
        val s = tailnet(ts("corp.example", res("100.64.0.53", true)), base = ruled(apps = example.apps + ("com.blocked" to app.unbraid.data.BLOCK)))
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("reject", RoutingProbe.lookup(dns, "", "x.corp.example", "A"))
        assertEquals("reject", RoutingProbe.lookup(dns, "com.blocked", "x.corp.example", "A"))
        val proxy = tailnet(ts("corp.example", res("100.64.0.53", true)), base = Setup(routes = listOf(socks), defaultRoute = DIRECT,
            apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT), home = Home(tailscale = true)))
        val c = Json.parseToJsonElement(Compiler.compile(socksInput(proxy))).jsonObject
        val names = JsonArray(listOf(JsonPrimitive("corp.example")))
        for (rules in listOf(c.dnsRules(), c.rules())) assertTrue(rules.any { it["domain_suffix"] == names && it.str("action") == "reject" && it["package_name"] == JsonArray(listOf(JsonPrimitive("com.proxy"))) })
        assertEquals("reject", RoutingProbe.connect(route, dns, "com.blocked", "x.corp.example", kept = "fake"))
    }

    // ---- home WireGuard: pause on trusted Wi-Fi ----

    /** Pause on trusted Wi-Fi puts a direct rule gated on the trusted marker right before every home-wg rule, never the real Wi-Fi name. */
    @Test fun pauseAddsADirectRuleBeforeTheHomeTunnel() {
        val fritz = WgConf.parse(FRITZ, "Home")
        val s = example.copy(home = Home(wg = fritz, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")))
        val raw = Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        assertFalse("Home Wi-Fi" in raw)
        val rules = Json.parseToJsonElement(raw).jsonObject.also { assertRefusesOtherBlocks(it) }.rules()
        val wgAt = rules.indices.filter { rules[it].str("outbound") == "home-wg" }
        assertTrue(wgAt.size > 1) // top network block and after every resolve
        for (i in wgAt) {
            assertTrue(i > 0)
            val pause = rules[i - 1]
            assertEquals(rules[i]["ip_cidr"], pause["ip_cidr"])
            assertEquals(listOf(Compiler.TRUSTED_WIFI), pause["wifi_ssid"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals("direct", pause.str("outbound"))
        }
        assertEquals(wgAt.size, rules.count { "wifi_ssid" in it })
    }

    /** With the pause switch off, saved Wi-Fi names leave the compiled JSON byte-identical to having no pause fields set. */
    @Test fun pauseOffLeavesTheConfigUnchanged() {
        fun raw(h: Home) = example.copy(home = h).let { s ->
            Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        }
        val fritz = WgConf.parse(FRITZ, "Home")
        val plain = raw(Home(wg = fritz))
        val withNamesOff = raw(Home(wg = fritz, pauseOnWifi = false, trustedWifi = listOf("Home Wi-Fi", "Office")))
        assertEquals(plain, withNamesOff)
        assertFalse("wifi_ssid" in withNamesOff)
        assertFalse(Compiler.TRUSTED_WIFI in withNamesOff)
    }

    /** Wherever the address rules come again, the pause rule sits right before the home tunnel, the tailnet's ranges after it. */
    @Test fun pauseRuleFollowsEveryResolve() {
        val fritz = WgConf.parse(FRITZ, "Home")
        val s = example.copy(sites = mapOf("shop.example" to "us"),
            home = example.home.copy(wg = fritz, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")))
        assertTrue(s.home.tailscale)
        val rules = compile(s).rules()
        val wgAt = rules.indices.filter { rules[it].str("outbound") == "home-wg" }
        // The top block, the website's own route, an app group for each of two routes, and the default.
        assertTrue("$wgAt", wgAt.size >= 5)
        for (i in wgAt) {
            assertTrue(i >= 2)
            val pause = rules[i - 1]
            assertEquals(rules[i]["ip_cidr"], pause["ip_cidr"])
            assertEquals(listOf(Compiler.TRUSTED_WIFI), pause["wifi_ssid"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals("direct", pause.str("outbound"))
            // The tailnet's own ranges still follow the home tunnel's, never between them.
            assertEquals(Compiler.TS_TAG, rules[i + 1].str("outbound"))
        }
        assertEquals(wgAt.size, rules.count { "wifi_ssid" in it })
        // What the addresses are decided after, so every one of those places is covered above.
        val after = wgAt.map { rules[it - 2] }
        assertTrue("$after", after.any { it["domain_suffix"] != null && it.str("server") == "dns-r-us" })
        assertTrue("$after", after.any { it["package_name"] != null && it.str("server") == "dns-r-us" })
        assertTrue("$after", after.any { it["package_name"] == null && it["domain_suffix"] == null && it.str("action") == "resolve" })
    }

    /** With the pause switch on, an empty trusted list compiles exactly as a filled one: the rule follows the switch alone. */
    @Test fun anEmptyListKeepsTheRuleSoAddingANameNeedsNoReload() {
        fun raw(h: Home) = example.copy(home = h).let { s ->
            Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        }
        val fritz = WgConf.parse(FRITZ, "Home")
        val none = raw(Home(wg = fritz, pauseOnWifi = true))
        assertTrue(Compiler.TRUSTED_WIFI in none)
        // Adding the first name or removing the last leaves the config byte for byte as it was, so no reload follows.
        assertEquals(none, raw(Home(wg = fritz, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))))
        assertEquals(none, raw(Home(wg = fritz, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi", "Office"))))
        assertEquals(none, raw(Home(wg = fritz, pauseOnWifi = true, trustedWifi = emptyList())))
        // No home WireGuard peer, no home ranges: nothing to send straight on the Wi-Fi.
        assertFalse("wifi_ssid" in raw(Home(pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))))
    }

    /** [ruled] with the pause on over a trusted Wi-Fi: the servers of the home tunnel are asked straight there. */
    private fun paused(vararg rules: DnsRule) =
        ruled(*rules).let { s -> s.copy(home = s.home.copy(pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))) }

    /** On either kind of network a paused rule's name is asked of one server only: its twin there, its own elsewhere. */
    @Test fun pausedRuleResolvesOnce() {
        val s = paused(DnsRule("lan", "192.168.1.1", "wg"), DnsRule("corp.example", "192.168.1.2", "wg"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        for ((name, trusted, at) in listOf(Triple("printer.lan", true, "dns-rule-0-lan"), Triple("printer.lan", false, "dns-rule-0"),
            Triple("nas.corp.example", true, "dns-rule-1-lan"), Triple("nas.corp.example", false, "dns-rule-1"))) {
            val asked = mutableListOf<String>()
            assertEquals("$name $trusted: one server answers", "fake",
                RoutingProbe.lookup(dns, "com.a", name, "A", trustedWifi = trusted) { srv, _, _ -> asked += srv; RoutingProbe.Answer.Address })
            assertEquals("$name $trusted: asked once", listOf(at), asked)
            val resolved = mutableListOf<String>()
            RoutingProbe.dial(route, dns, "com.a", name, kept = "fake", resolved = resolved, trustedWifi = trusted)
            assertEquals("$name $trusted: resolved once", listOf(at), resolved)
        }
        // With the pause off, the one rule both kinds of network share.
        val off = s.copy(home = s.home.copy(pauseOnWifi = false))
        val (plainDns, plainRoute) = RoutingProbe.compiled(off, null)
        for (trusted in listOf(true, false)) {
            val resolved = mutableListOf<String>()
            RoutingProbe.dial(plainRoute, plainDns, "com.a", "printer.lan", kept = "fake", resolved = resolved, trustedWifi = trusted)
            assertEquals("$trusted", listOf("dns-rule-0"), resolved)
        }
    }

    /**
     * What the pause sends straight for a rule's name is a logical AND of the name, the home ranges and the trusted
     * marker, never a plain rule: beside the names an address would be either-or (sing-box), so a name answering with a
     * public address too would take it onto the local network. A public answer stays the tunnel's, as without the pause.
     */
    @Test fun aMixedAnswerNeverGoesDirect() {
        val s = paused(DnsRule("lan", "192.168.1.1", "wg"))
        val direct = compile(s).rules().single { r -> r.str("outbound") == "direct" && r["rules"]?.jsonArray.orEmpty().any { it.jsonObject["wifi_ssid"] != null } }
        assertEquals("and", direct.str("mode"))
        assertNull("never a plain rule", direct["ip_cidr"])
        val children = direct["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(JsonArray(listOf(JsonPrimitive("lan"))), children.single { it["domain_suffix"] != null }["domain_suffix"])
        assertEquals(JsonArray(listOf(JsonPrimitive("192.168.1.0/24"))), children.single { it["ip_cidr"] != null }["ip_cidr"])
        assertEquals(JsonArray(listOf(JsonPrimitive(Compiler.TRUSTED_WIFI))), children.single { it["wifi_ssid"] != null }["wifi_ssid"])
        // The engine narrows what that rule dials to the home answers; a public answer is left to the rule's tunnel,
        // which carries no such address, so the connection is refused, exactly as it is with the pause off.
        val (dns, route) = RoutingProbe.compiled(s, null)
        assertEquals("fake", RoutingProbe.lookup(dns, "com.a", "printer.lan", "A", trustedWifi = true))
        for (trusted in listOf(true, false)) {
            val (exit, dialled) = RoutingProbe.dial(route, dns, "com.a", "printer.lan", kept = "fake", answer = listOf("203.0.113.5"), trustedWifi = trusted)
            assertEquals("$trusted: never direct", "reject", exit)
            assertEquals("$trusted: nothing dialled", emptyList<String>(), dialled)
        }
    }

    /** With the pause switch off, a rule of the home tunnel compiles byte for byte as with no pause fields set at all. */
    @Test fun pauseOffLeavesDnsRulesUnchanged() {
        val fritz = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))
        fun raw(h: Home) = example.copy(home = h, prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "wg")))).let { s ->
            Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        }
        val plain = raw(example.home.copy(wg = fritz))
        assertEquals(plain, raw(example.home.copy(wg = fritz, pauseOnWifi = false, trustedWifi = listOf("Home Wi-Fi", "Office"))))
        // Not one line of the twin: neither its server nor its tag, nor the trusted marker.
        assertFalse("dns-rule-0-lan" in plain)
        assertFalse(Compiler.TRUSTED_WIFI in plain)
    }

    /** With the pause switch on, an empty trusted list keeps the twin too: naming a network leaves the config as it is. */
    @Test fun anEmptyListKeepsTheDnsTwinsSoAddingANameNeedsNoReload() {
        val fritz = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))
        fun raw(h: Home) = example.copy(home = h, prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "wg")))).let { s ->
            Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        }
        val none = raw(Home(wg = fritz, pauseOnWifi = true))
        assertTrue(none, "dns-rule-0-lan" in none)
        assertTrue(none, Compiler.TRUSTED_WIFI in none)
        // Adding the first name or removing the last leaves the config byte for byte as it was, so no reload follows.
        assertEquals(none, raw(Home(wg = fritz, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))))
        assertEquals(none, raw(Home(wg = fritz, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi", "Office"))))
        assertEquals(none, raw(Home(wg = fritz, pauseOnWifi = true, trustedWifi = emptyList())))
    }

    // ---- a DNS filter whose name a rule answers ----

    @Test fun aLocalFilterNameNeverGoesToAProviderResolver() {
        val own = Route("own", wg = homeLan.copy(allowedIps = listOf("0.0.0.0/0")))
        val s = example.copy(routes = example.routes + own, apps = example.apps + ("com.example.own" to own.id))
        for (name in listOf("nas.lan", "dns.fritz.box", "dns.local", "dns.home.arpa", "dns.internal")) {
            val filter = Filter(Filters.OWN, "tls://$name", routes = true, directApps = true)
            val dns = compile(s.copy(prefs = Prefs(filter = filter, lan = false))).dnsServers()
            assertEquals(name, "dns-none", dns.getValue("dns-r-nl").str("domain_resolver"))
            assertEquals(name, if (name == "dns.internal") "boot-r-own" else "dns-none",
                dns.getValue("dns-r-own").str("domain_resolver"))
            assertEquals(name, "local", dns.getValue("dns-filter").str("domain_resolver"))
            assertEquals(name, "hosts", dns.getValue("dns-none").str("type"))
            assertEquals(name, """{"$name":[]}""", dns.getValue("dns-none")["predefined"].toString())
            assertEquals(name, if (name == "dns.internal") setOf("boot-r-own") else emptySet<String>(),
                dns.keys.filter { it.startsWith("boot-") }.toSet())
        }
        val rule = DnsRule("lan", "192.168.1.1", "wg")
        val prefs = Prefs(filter = Filter(Filters.OWN, "tls://nas.lan", routes = true), dnsRules = listOf(rule))
        val dns = compile(example.copy(home = Home(wg = homeLan), prefs = prefs)).dnsServers()
        val resolver = dns.getValue("dns-r-nl").str("domain_resolver")!!
        assertEquals("192.168.1.1", dns.getValue(resolver).str("server"))
        assertEquals("home-wg", dns.getValue(resolver).str("detour"))
    }

    /** [ruled], with a DNS filter reached by name on each route and for Direct traffic. */
    private fun ruledFilter(vararg rules: DnsRule, home: Home? = null) = ruled(*rules).let { s ->
        s.copy(home = home ?: s.home, prefs = s.prefs.copy(filter = Filter(Filters.OWN, "tls://dns.corp.example", routes = true, directApps = true)))
    }
    private val filterServers = listOf("dns-r-nl", "dns-r-us", "dns-r-it", "dns-filter")

    /** The filter's own name is looked up by the rule that answers it and reached as that rule goes: never by a route's resolver or the phone's. */
    @Test fun aFilterARuleNamesIsLookedUpByThatRule() {
        for ((via, tunnel) in listOf("ts" to "home-ts", "wg" to "home-wg")) {
            // The most specific rule, whatever the order.
            val d = compile(ruledFilter(DnsRule("example", "192.168.1.9", if (via == "ts") "wg" else "ts"), DnsRule("corp.example", "192.168.1.1", via))).dnsServers()
            for (t in filterServers) {
                assertEquals("$via $t", tunnel, d[t]!!.str("detour"))
                d[d[t]!!.str("domain_resolver")!!]!!.let { assertEquals("$via $t", "192.168.1.1", it.str("server")); assertEquals("$via $t", tunnel, it.str("detour")) }
            }
            assertTrue(d.keys.none { it.startsWith("boot-") || it == "dns-none" })
        }
    }

    /** A rule for other names, or one under the filter's own, leaves the filter looked up in each route's tunnel, as without rules. */
    @Test fun aRuleForOtherNamesLeavesTheFilterAsItWas() {
        val without = compile(ruledFilter()).dnsServers()
        assertEquals(listOf("boot-r-nl", "boot-r-us", "boot-r-it", "local"), filterServers.map { without[it]!!.str("domain_resolver") })
        for (names in listOf("lan", "x.dns.corp.example", "orp.example"))
            assertEquals(names, without, compile(ruledFilter(DnsRule(names, "192.168.1.1", "wg"))).dnsServers().filterKeys { it in without })
    }

    /** A rule that can't run refuses the filter's name as it refuses it to every app: no other resolver is asked for it. */
    @Test fun aFilterWhoseRuleCantRunIsNotLookedUpElsewhere() {
        val s = ruledFilter(DnsRule("corp.example", "192.168.1.1", "ts"), home = Home())
        val d = compile(s).dnsServers()
        for (t in filterServers) assertEquals(t, "dns-none", d[t]!!.str("domain_resolver"))
        assertEquals("hosts", d["dns-none"]!!.str("type"))
        assertEquals("""{"dns.corp.example":[]}""", d["dns-none"]!!["predefined"].toString())
        assertTrue(d.keys.none { it.startsWith("boot-") })
        // A broader rule that can run doesn't take the name over from the one that can't.
        val broader = s.copy(prefs = s.prefs.copy(dnsRules = listOf(DnsRule("corp.example", "192.168.1.1", "ts"), DnsRule("example", "192.168.1.9", "wg"))), home = Home(wg = ruled().home.wg))
        compile(broader).dnsServers().let { b -> for (t in filterServers) assertEquals(t, "dns-none", b[t]!!.str("domain_resolver")) }
        // Not there at all when the filter isn't used.
        assertFalse("dns-none" in compile(s.copy(prefs = s.prefs.copy(filter = Filter(Filters.OWN, "tls://dns.corp.example")))).dnsServers())
    }

    /** The tailnet's own rules name it too: through the tailnet, or, for a public server, looked up through the default route and then reached as before. */
    @Test fun aFilterATailnetRuleNamesIsLookedUpByIt() {
        fun ts(server: TsDnsServer) = example.home.copy(tsDns = TailnetDns("https://controlplane.tailscale.com", "example.com", "u", listOf(TsDnsRoute("corp.example", listOf(server)))))
        compile(ruledFilter(home = ts(TsDnsServer("100.64.0.2", true, false)))).dnsServers().let { d ->
            for (t in filterServers) { assertEquals(t, "home-ts", d[t]!!.str("detour")); assertEquals(t, "100.64.0.2", d[d[t]!!.str("domain_resolver")!!]!!.str("server")) }
        }
        // One the tailnet answers itself is asked there; a copy whose sign-in is in doubt refuses the name.
        val self = example.home.copy(tsDns = TailnetDns("https://controlplane.tailscale.com", "example.com", "u", listOf(TsDnsRoute("corp.example", emptyList()))))
        compile(ruledFilter(home = self)).dnsServers().let { d -> for (t in filterServers) { assertEquals(t, "home-ts", d[t]!!.str("detour")); assertEquals(t, "dns-tailnet", d[t]!!.str("domain_resolver")) } }
        val doubt = ts(TsDnsServer("100.64.0.2", true, false)).let { it.copy(tsDns = it.tsDns!!.copy(confirmed = false)) }
        compile(ruledFilter(home = doubt)).dnsServers().let { d -> for (t in filterServers) assertEquals(t, "dns-none", d[t]!!.str("domain_resolver")) }
        compile(ruledFilter(home = ts(TsDnsServer("8.8.4.4", false, false)))).dnsServers().let { d ->
            assertEquals(listOf("r-nl", "r-us", "r-it", null), filterServers.map { d[it]!!.str("detour") })
            for (t in filterServers) d[d[t]!!.str("domain_resolver")!!]!!.let { assertEquals(t, "8.8.4.4", it.str("server")); assertEquals(t, "r-nl", it.str("detour")) }
        }
    }

    /** A filter a home rule names stays in the home tunnel on a trusted Wi-Fi too: its name may have an address the pause leaves out, or a public one. */
    @Test fun aFilterAHomeRuleNamesStaysInTheTunnelOnTrustedWifi() {
        val home = ruled().home.copy(pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))
        for (server in listOf("192.168.1.1" to home, "9.9.9.9" to home.copy(wg = home.wg!!.copy(allowedIps = listOf("0.0.0.0/0"))))) {
            val d = compile(ruledFilter(DnsRule("corp.example", server.first, "wg"), home = server.second)).dnsServers()
            for (t in filterServers) {
                assertEquals(t, "home-wg", d[t]!!.str("detour")); assertEquals(t, "dns-rule-0", d[t]!!.str("domain_resolver"))
                assertFalse(t, "$t-lan" in d)
            }
            assertEquals("home-wg", d["dns-rule-0"]!!.str("detour"))
            // The rule's own server keeps its twin for apps' lookups, where it lives at home.
            assertEquals(server.first == "192.168.1.1", "dns-rule-0-lan" in d)
        }
    }

    /** A proxy server can't use a filter a rule puts in the home network, as with one that lives there. */
    @Test fun aProxyCantUseAFilterARuleNamesAtHome() {
        val s = ruledFilter(DnsRule("corp.example", "192.168.1.1", "wg")).let { it.copy(routes = it.routes + socks, defaultRoute = socks.id, apps = mapOf("com.proxy" to DIRECT)) }
            .let { it.copy(prefs = it.prefs.copy(filter = it.prefs.filter.copy(directApps = false))) }
        assertEquals("A proxy server can't use a DNS filter in your home network", Compiler.socksPolicyProblem(s, socks, "app.unbraid", false, emptySet()))
        assertNull(Compiler.socksPolicyProblem(s.copy(prefs = s.prefs.copy(dnsRules = emptyList())), socks, "app.unbraid", false, emptySet()))
    }

    // ---- a DNS filter at home: pause on trusted Wi-Fi ----

    /** The example setup with a filter of your own at [ip], asked on each route and by Direct traffic, in [home]. */
    private fun homeFiltered(ip: String, home: Home = example.home.copy(wg = homeLan)) =
        example.copy(prefs = Prefs(filter = Filter(Filters.OWN, ip, routes = true, directApps = true)), home = home)

    /** A home peer whose ranges hold the filter server 192.168.1.5. */
    private val homeLan = WgConf.parse(FRITZ, "Home").copy(allowedIps = listOf("192.168.1.0/24"))

    /** The home peer above, with the pause on over a trusted Wi-Fi: the switch alone pauses the tunnel for good. */
    private val pausedHome = example.home.copy(wg = homeLan, pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi"))

    /** A filter that lives in the home ranges is asked through the home tunnel, and straight on the network on a trusted Wi-Fi. */
    @Test fun aHomeFilterIsAskedStraightOnTrustedWifi() {
        val d = compile(homeFiltered("192.168.1.5", pausedHome)).dnsServers()
        val tags = listOf("dns-r-nl", "dns-r-us", "dns-r-it", "dns-filter")
        // Off the trusted Wi-Fi nothing changed: the filter through the home tunnel, as any connection to its address goes.
        for (t in tags) { assertEquals(t, "home-wg", d[t]!!.str("detour")); assertEquals("192.168.1.5", d[t]!!.str("server")) }
        // On it, the same filter asked straight on the network: a twin with no tunnel, plain DNS as a filter out on the internet is.
        for (t in tags) d["$t-lan"]!!.let { twin ->
            assertEquals(t, "192.168.1.5", twin.str("server"))
            assertNull(t, twin["detour"])
            assertEquals(t, "udp", twin.str("type"))
            assertEquals(t, "53", twin.str("server_port"))
        }
        assertEquals(tags.size, d.keys.count { it.endsWith("-lan") })
        // The app's own tests still know each tunnel's server: a gated resolve keeps its probe user in the first sub-rule.
        val s = homeFiltered("192.168.1.5", pausedHome)
        val raw = Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", probe = 40000 to "pw"))
        for (t in listOf("r-nl", "r-us", "r-it")) assertEquals(t, "dns-$t", Compiler.probeDns(raw)[t])
        // The switch off, or a filter out on the internet: no twin at all, only the tunnel reaches that one.
        assertTrue(compile(homeFiltered("192.168.1.5")).dnsServers().keys.none { it.endsWith("-lan") })
        assertTrue(compile(homeFiltered("1.1.1.1", pausedHome)).dnsServers().keys.none { it.endsWith("-lan") })
    }

    /** The browser the user let out for a Tailscale sign-in goes direct only while Tailscale waits, only when it is on the exit node, and alone; websites with a rule keep it. */
    @Test fun onlyTheBrowserLetOutForASignInGoesDirect() {
        val exit = example.copy(routes = example.routes + Route("t", tsExit = "100.101.102.103"), apps = example.apps + ("com.browser" to "t") + ("com.mail" to "t"), sites = mapOf("shop.example" to "it"))
        fun rules(s: Setup, app: String? = "com.browser", pending: Boolean = true) = Json.parseToJsonElement(Compiler.compile(
            Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", tsLoginPending = pending, tsLoginApp = app))).jsonObject.rules().map { it.toString() }
        val out = """{"package_name":["com.browser"],"outbound":"direct"}"""
        val rules = rules(exit)
        assertEquals(1, rules.count { it == out })
        assertTrue(rules.indexOf(out) < rules.indexOf("""{"package_name":["com.browser","com.mail"],"outbound":"home-ts"}"""))
        assertTrue(rules.indexOfFirst { "shop.example" in it && "r-it" in it } in 0 until rules.indexOf(out))
        assertEquals(1, rules(exit.copy(defaultRoute = "t", apps = example.apps)).count { it == out })
        // Not once signed in, not for a browser on another route, blocked or Direct, and not when nobody said yes.
        assertTrue(listOf(rules(exit, pending = false), rules(exit.copy(apps = exit.apps + ("com.browser" to "it"))), rules(exit, app = null),
            rules(exit.copy(apps = exit.apps + ("com.browser" to app.unbraid.data.BLOCK))), rules(exit.copy(apps = exit.apps - "com.browser"))).all { out !in it })
    }

    /** Wi-Fi Calling's gateway gets its real address, asked where the default's other lookups go; a stand-in only where a website rule of the user's covers it. */
    @Test fun wifiCallingFindsItsGateway() {
        val name = "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org"
        fun ask(s: Setup, app: String, lockdown: Boolean = false, type: String = "A") = RoutingProbe.lookup(compile(s, lockdown)["dns"]!!.jsonObject, app, name, type)
        for (lockdown in listOf(false, true)) {
            assertEquals("dns-r-nl", ask(example, "com.android.phone", lockdown))
            assertEquals("local", ask(example.copy(defaultRoute = DIRECT), "com.android.phone", lockdown))
            // An app with a route of its own never asks the default's resolver, nor does a lookup that may be its.
            for (s in listOf(example, example.copy(defaultRoute = DIRECT))) { assertEquals("fake", ask(s, "com.a", lockdown)); assertEquals("fake", ask(s, "", lockdown)) }
        }
        assertEquals("dns-r-nl", ask(example.copy(apps = emptyMap()), ""))
        // A blocked app is refused; so is what Android names no app for, as it may be the blocked one's: a stand-in as before.
        val blocked = example.copy(apps = example.apps + ("com.blocked" to app.unbraid.data.BLOCK))
        assertEquals("reject", ask(blocked, "com.blocked")); assertEquals("fake", ask(blocked, "")); assertEquals("dns-r-nl", ask(blocked, "com.android.phone"))
        for (covers in listOf("3gppnetwork.org", "mnc004.mcc204.pub.3gppnetwork.org")) assertEquals(covers, "fake", ask(example.copy(sites = mapOf(covers to "it")), "com.android.phone"))
        // A blocked default asks nobody, and any other name keeps its stand-in.
        assertEquals("fake", RoutingProbe.lookup(compile(example, blocked = setOf("nl"))["dns"]!!.jsonObject, "com.android.phone", name, "A"))
        assertEquals("fake", RoutingProbe.lookup(compile(example)["dns"]!!.jsonObject, "com.android.phone", "www.example.org", "A"))
    }

    /** Two carriers whose gateway has a name of their own: that name gets its real address, no other of theirs. */
    @Test fun wifiCallingFindsAGatewayWithTheCarriersOwnName() {
        fun ask(s: Setup, name: String, app: String = "com.android.phone") = RoutingProbe.lookup(compile(s)["dns"]!!.jsonObject, app, name, "A")
        val own = listOf("epdg.epc.att.net", "wo.vzwwo.com")
        for (name in own) {
            assertEquals(name, "dns-r-nl", ask(example, name))
            assertEquals(name, "fake", ask(example, name, "com.a")); assertEquals(name, "fake", ask(example, name, ""))
        }
        for (other in listOf("att.net", "www.att.net", "vzwwo.com", "notwo.vzwwo.com")) assertEquals(other, "fake", ask(example, other))
        // A website rule for one carrier's name leaves the others' gateways found.
        val ruled = example.copy(sites = mapOf("att.net" to "it"))
        assertEquals("fake", ask(ruled, "epdg.epc.att.net"))
        for (name in listOf("wo.vzwwo.com", "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org")) assertEquals(name, "dns-r-nl", ask(ruled, name))
    }

    /** A gateway is known by a part of its name that starts with "epdg", whoever the carrier is; nothing that only looks alike is. */
    @Test fun wifiCallingFindsAnyCarriersGateway() {
        fun ask(s: Setup, name: String, app: String = "com.android.phone", type: String = "A") = RoutingProbe.lookup(compile(s)["dns"]!!.jsonObject, app, name, type)
        val gateways = listOf("epdg.carrier.example", "epdg.mobile.carrier.example", "sos.epdg.epc.carrier.example", "epdg01.carrier.example", "epdg-lc.gslb.carrier.example", "epdgpub.carrier.example")
        for (name in gateways) {
            assertEquals(name, "dns-r-nl", ask(example, name)); assertEquals(name, "local", ask(example.copy(defaultRoute = DIRECT), name))
            assertEquals(name, "fake", ask(example, name, "com.a")); assertEquals(name, "fake", ask(example, name, ""))
        }
        for (other in listOf("epdg.example", "www.epdg.example", "epdgroup.example", "www.epdgroup.example", "www.epdgroup.co.example", "myepdg.carrier.example", "carrier.example", "epdg"))
            assertEquals(other, "fake", ask(example, other))
        // A website rule of the user's keeps every name under it, gateways too, and leaves the other carriers' found.
        val ruled = example.copy(sites = mapOf("carrier.example" to "it", "epdg.blocked.example" to app.unbraid.data.BLOCK))
        for (name in gateways) assertEquals(name, "fake", ask(ruled, name))
        assertEquals("reject", ask(ruled, "epdg.blocked.example")); assertEquals("dns-r-nl", ask(ruled, "epdg.other.example"))
        // Your own Tailscale server keeps its stand-in whatever its name: its sign-in page's way out goes by that name.
        val server = Home(tailscale = true, tsControlUrl = "https://epdg.tailnet.example")
        assertEquals("fake", ask(example.copy(home = server), "epdg.tailnet.example")); assertEquals("dns-r-nl", ask(example.copy(home = server), "epdg.other.example"))
        assertEquals("only the server's own name", "dns-r-nl", ask(example.copy(home = Home(tailscale = true, tsControlUrl = "https://carrier.example")), "epdg.carrier.example"))
        // One website on a route under a carrier's names leaves the rest of that carrier's names found.
        val one = example.copy(sites = mapOf("mnc004.mcc204.pub.3gppnetwork.org" to "it"))
        assertEquals("fake", ask(one, "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org")); assertEquals("dns-r-nl", ask(one, "epdg.epc.mnc001.mcc222.pub.3gppnetwork.org"))
    }

    /** A server name the user added gets its real address, that name alone, with every limit the recognised ones have. */
    @Test fun wifiCallingFindsAServerTheUserAdded() {
        val name = "wifi.carrier.example"
        val s = example.copy(prefs = example.prefs.copy(callingNames = listOf(name)))
        fun ask(s: Setup, n: String = name, app: String = "com.android.phone", type: String = "A") = RoutingProbe.lookup(compile(s)["dns"]!!.jsonObject, app, n, type)
        assertEquals("fake", ask(example)); assertEquals("dns-r-nl", ask(s)); assertEquals("local", ask(s.copy(defaultRoute = DIRECT)))
        for (other in listOf("a.wifi.carrier.example", "carrier.example", "xwifi.carrier.example")) assertEquals(other, "fake", ask(s, other))
        for (known in listOf("wo.vzwwo.com", "epdg.carrier.example", "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org")) assertEquals(known, "dns-r-nl", ask(s, known))
        assertEquals("fake", ask(s, app = "com.a")); assertEquals("fake", ask(s, app = ""))
        assertEquals("fake", ask(s.copy(sites = mapOf("carrier.example" to "it")))); assertEquals("reject", ask(s.copy(sites = mapOf(name to app.unbraid.data.BLOCK))))
        assertEquals("fake", RoutingProbe.lookup(compile(s, blocked = setOf("nl"))["dns"]!!.jsonObject, "com.android.phone", name, "A"))
        // Its row says so: a website rule decides, the most specific one.
        val both = s.copy(sites = mapOf("carrier.example" to "it", name to app.unbraid.data.BLOCK))
        assertEquals("Your rule for $name blocks this name", app.unbraid.data.CallingNames.held(name, both))
        assertEquals("Your rule for carrier.example comes first", app.unbraid.data.CallingNames.held(name, both.copy(sites = both.sites - name)))
        assertNull(app.unbraid.data.CallingNames.held(name, s))
    }

    /** Tailscale's own range is no home network's: with the pause on, nothing in it goes straight onto a trusted Wi-Fi. */
    @Test fun aTailnetAddressNeverGoesOntoTrustedWifi() {
        val home = pausedHome.copy(wg = homeLan.copy(allowedIps = listOf("192.168.1.0/24", "100.101.0.0/16")))
        val s = homeFiltered("100.101.0.5", home).let { it.copy(prefs = it.prefs.copy(dnsRules = listOf(DnsRule("corp.example", "100.101.0.6", "wg"), DnsRule("lan", "192.168.1.1", "wg")))) }
        val config = compile(s)
        val direct = config["route"]!!.jsonObject["rules"]!!.jsonArray.filter { "wifi_ssid" in it.toString() && it.jsonObject.str("outbound") == "direct" }
        assertTrue(direct.isNotEmpty()); assertTrue(direct.none { "100.101." in it.toString() })
        assertTrue(direct.any { "192.168.1.0/24" in it.toString() })
        // Nor is a server there asked straight: the filter and the rule keep to the tunnel, the home's own rule has its twin.
        val twins = config.dnsServers().filterKeys { it.endsWith("-lan") }.values.map { it.str("server") }
        assertEquals(listOf("192.168.1.1"), twins)
        for (t in listOf("dns-r-nl", "dns-filter")) assertEquals("home-wg", config.dnsServers()[t]!!.str("detour"))
    }

    /** On either kind of network every lookup and every resolve names one server: the twin there, the filter's own elsewhere. */
    @Test fun everyResolveHasOneServerPerWifiState() {
        val s = homeFiltered("192.168.1.5", pausedHome).copy(sites = mapOf("shop.example" to "it"))
        val (dns, route) = RoutingProbe.compiled(s, null)
        // An app on a route, the default route's apps, Direct traffic the filter applies to, and a website's own route.
        for ((app, name, own) in listOf(
            Triple("com.a", "elsewhere.example", "dns-r-us"),
            Triple("com.other", "elsewhere.example", "dns-r-nl"),
            Triple("com.x", "elsewhere.example", "dns-filter"),
            Triple("com.a", "shop.example", "dns-r-it"),
        )) for ((trusted, at) in listOf(true to "$own-lan", false to own)) {
            assertEquals("$app $name $trusted: the lookup is asked once", at, RoutingProbe.lookup(dns, app, name, "TXT", trustedWifi = trusted))
            val resolved = mutableListOf<String>()
            RoutingProbe.dial(route, dns, app, name, kept = "fake", resolved = resolved, trustedWifi = trusted)
            assertEquals("$app $name $trusted: resolved once", listOf(at), resolved)
        }
    }

    /**
     * A Direct default whose lookups ask the filter: `final` can't choose by Wi-Fi, so the same choice stands as the last
     * two rules before it, one per state and one only — the twin with no tunnel on a trusted Wi-Fi, the filter's own server
     * elsewhere, never the phone's.
     */
    @Test fun aFilteredDirectDefaultChoosesItsServerByWifi() {
        val s = example.copy(defaultRoute = DIRECT, prefs = Prefs(filter = Filter(Filters.OWN, "192.168.1.5", direct = true)), home = pausedHome)
        val dns = compile(s)["dns"]!!.jsonObject
        assertEquals("dns-filter", dns.str("final"))
        // The pair: gated on the trusted marker alone, and on any network but it.
        val (trusted, other) = dns["rules"]!!.jsonArray.map { it.jsonObject }.takeLast(2)
        val marks = { r: JsonObject -> r["rules"]!!.jsonArray.single().jsonObject }
        assertEquals("dns-filter-lan", trusted.str("server"))
        assertEquals(JsonArray(listOf(JsonPrimitive(Compiler.TRUSTED_WIFI))), marks(trusted)["wifi_ssid"])
        assertNull("the trusted state alone", marks(trusted).str("invert"))
        assertEquals("dns-filter", other.str("server"))
        assertEquals(JsonArray(listOf(JsonPrimitive(Compiler.TRUSTED_WIFI))), marks(other)["wifi_ssid"])
        assertEquals("true", marks(other).str("invert"))
        // One server per state, and it is the pair's: an app that follows the default is never left to the phone's DNS.
        assertEquals("the pair alone names the filter", 2, dns["rules"]!!.jsonArray.map { it.jsonObject }.filter { "pub.3gppnetwork.org" !in it.toString() }.count { it.str("server") in setOf("dns-filter", "dns-filter-lan") })
        for (trusted in listOf(true, false)) {
            val at = if (trusted) "dns-filter-lan" else "dns-filter"
            assertEquals("$trusted", at, RoutingProbe.lookup(dns, "com.other", "elsewhere.example", "TXT", trustedWifi = trusted))
        }
    }

    /**
     * A filter out on the internet keeps no twin: with the pause on, the config is byte for byte the one without it, the
     * home ranges' own pause rule (B3) aside. Only a tunnel reaches such a server, so a Wi-Fi can't change how it is asked.
     */
    @Test fun aFilterOnTheInternetIsUnchangedByThePause() {
        fun raw(h: Home) = homeFiltered("1.1.1.1", h).let { s ->
            Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        }
        // Everything but the address rules the pause adds itself.
        fun rest(c: String) = Json.parseToJsonElement(c).jsonObject.let { o ->
            val route = o["route"]!!.jsonObject
            JsonObject(o + ("route" to JsonObject(route + ("rules" to JsonArray(route["rules"]!!.jsonArray.filter { "wifi_ssid" !in it.jsonObject }))))).toString()
        }
        val plain = raw(example.home.copy(wg = homeLan))
        val paused = raw(pausedHome)
        assertNotEquals(plain, paused) // the pause does reach the home ranges' own rule
        assertEquals(rest(plain), rest(paused))
        assertFalse("-lan" in paused)
        assertFalse("dns-filter-lan" in paused)
    }

    /** With the pause switch off, a filter at home compiles byte for byte as with no pause fields set at all. */
    @Test fun pauseOffLeavesTheFilterUnchanged() {
        fun raw(h: Home) = homeFiltered("192.168.1.5", h).let { s ->
            Compiler.compile(Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        }
        val plain = raw(example.home.copy(wg = homeLan))
        assertEquals(plain, raw(example.home.copy(wg = homeLan, pauseOnWifi = false, trustedWifi = listOf("Home Wi-Fi", "Office"))))
        // Not one line of a twin: neither its server nor its tag, nor the trusted marker.
        assertFalse("-lan" in plain)
        assertFalse(Compiler.TRUSTED_WIFI in plain)
    }

    // Taildrop receive: both engine options only with Reach your tailnet and this phone's switch on, an exit or not.
    private val withTsExit = example.copy(routes = example.routes + Route("ts", tsExit = "100.101.102.103", hue = 4), apps = example.apps + ("com.n" to "ts"))
    private fun tdRaw(s: Setup, td: app.unbraid.data.TaildropSnapshot? = null) = Compiler.compile(
        if (td == null) Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "corp.ts.net")
        else Compiler.Input(s, links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "corp.ts.net", taildrop = td))
    private fun tsEndpoint(json: String) = Json.parseToJsonElement(json).jsonObject["endpoints"]!!.jsonArray.map { it.jsonObject }
        .single { it["type"]!!.jsonPrimitive.content == "tailscale" }

    @Test fun taildropOffKeepsConfigByteIdentical() {
        val exitOnly = withTsExit.copy(home = Home())
        for (s in listOf(example, withTsExit, exitOnly)) {
            val before = tdRaw(s)
            assertEquals(before, tdRaw(s, app.unbraid.data.TaildropSnapshot(false, 7)))
            assertFalse("taildrop" in before)
        }
        // An exit node alone never receives, whatever the switch says.
        assertEquals(tdRaw(exitOnly), tdRaw(exitOnly, app.unbraid.data.TaildropSnapshot(true, 3)))
    }

    @Test fun taildropConfigNeedsReachAndOptIn() {
        val on = app.unbraid.data.TaildropSnapshot(true, 2)
        for (s in listOf(example, withTsExit)) {
            val ts = tsEndpoint(tdRaw(s, on))
            assertEquals(true, ts["taildrop_receive"]!!.jsonPrimitive.content.toBoolean())
            assertEquals(1073741824L, ts["taildrop_min_free_bytes"]!!.jsonPrimitive.content.toLong())
            // Nothing else about the endpoint moves.
            assertEquals(tsEndpoint(tdRaw(s)), JsonObject(ts - "taildrop_receive" - "taildrop_min_free_bytes"))
        }
        val exitOnly = tsEndpoint(tdRaw(withTsExit.copy(home = Home()), on))
        assertNull(exitOnly["taildrop_receive"]); assertNull(exitOnly["taildrop_min_free_bytes"])
    }

    // Reached from the tailnet: one more address of the tunnel and the endpoint's option, only with Reach your tailnet.
    private fun self(ip6: String? = "fd7a:115c:a1e0::5") = Compiler.Inbound.of("100.64.0.5", ip6, "node1", 7, 1)!!
    private fun inRaw(s: Setup, inbound: Compiler.Inbound?, lockdown: Boolean = false, blocked: Set<String> = emptySet()) = Compiler.compile(
        Compiler.Input(s, links(s) - blocked, "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db", "corp.ts.net", probe = 2 to "pw", blocked = blocked, inbound = inbound))

    @Test fun inboundOffKeepsConfigByteIdentical() {
        // An exit node alone, or a home tunnel alone, never lets the tailnet in, whatever the switch says.
        for (s in listOf(withTsExit.copy(home = Home()), example.copy(home = Home(wg = homeLan)), example.copy(home = example.home.copy(tailscale = false)))) {
            assertEquals(inRaw(s, null), inRaw(s, self()))
            assertFalse("\"inbound\":true" in inRaw(s, self()))
        }
    }

    /**
     * Over every mix of settings: the config with the switch on is the one with it off, and exactly these changes: connections
     * use IPv4. With it on or off the tunnel has nothing of IPv6, which openTun checks, whatever the home networks list.
     */
    @Test fun inboundChangesTheTunnelAndTheEndpointOnly() {
        fun JsonObject.with(vararg kv: Pair<String, kotlinx.serialization.json.JsonElement>) = JsonObject(this + kv)
        fun texts(vararg t: String) = JsonArray(t.map(::JsonPrimitive))
        val routed = mutableSetOf<String>()
        for (bits in 0 until (1 shl 8)) {
            fun on(i: Int) = bits shr i and 1 == 1
            // A home tunnel whose ranges are IPv6 alone goes by its own addresses, one of which is IPv6 too.
            val wg = homeLan.copy(address = listOf("fd00:3::2/64", "10.9.0.2/24"), allowedIps = listOf("::/0", "fd00:1::/64") + if (on(7)) emptyList() else homeLan.allowedIps)
            val s = (if (on(0)) withTsExit else example).let { it.copy(
                apps = it.apps + (if (on(1)) mapOf("com.blocked" to app.unbraid.data.BLOCK) else emptyMap()),
                defaultRoute = if (on(2)) DIRECT else it.defaultRoute,
                home = it.home.copy(subnets = listOf("fd00:2::/64", "::ffff:192.168.9.0/120") + it.home.subnets, wg = wg.takeIf { on(3) }),
                prefs = Prefs(lan = on(4), blockLan = on(5), dnsRules = if (on(3)) listOf(DnsRule("lan", "100.64.0.53", "ts")) else emptyList())) }
            for (ip6 in listOf("fd7a:115c:a1e0::5", null)) for (blocked in listOf(emptySet(), setOf("us"))) {
                val what = "bits=${bits.toString(2)} $ip6 $blocked"
                val off = Json.parseToJsonElement(inRaw(s, null, on(6), blocked)).jsonObject
                val tun = off["inbounds"]!!.jsonArray[0].jsonObject
                val expected = off.with(
                    "inbounds" to JsonArray(listOf(tun.with("address" to texts("172.19.0.1/30", "100.64.0.5/32"), "mtu" to JsonPrimitive(1280))) + off["inbounds"]!!.jsonArray.drop(1)),
                    "endpoints" to JsonArray(off["endpoints"]!!.jsonArray.map { it.jsonObject }.map { if (it["type"] == JsonPrimitive("tailscale")) it.with("inbound" to JsonPrimitive(true)) else it }))
                val now = Json.parseToJsonElement(inRaw(s, self(ip6), on(6), blocked)).jsonObject
                assertEquals(what, expected, now)
                assertEquals(ip6, self(ip6).ip6) // kept for the engine, which compares the node's addresses
                for (config in listOf(off, now)) config["inbounds"]!!.jsonArray[0].jsonObject.let { t ->
                    for (key in listOf("address", "route_address", "route_exclude_address")) assertFalse("$what $key", ':' in t[key]?.toString().orEmpty())
                    assertTrue(what, t.keys.none { it.endsWith("address_set") }) // the engine would add routes from one
                    t["route_address"]?.jsonArray?.mapTo(routed) { it.jsonPrimitive.content }
                }
            }
        }
        assertEquals(setOf("0.0.0.0/0", "192.168.178.0/24", "192.168.1.0/24", "10.9.0.0/24"), routed) // the IPv4 ones of the home networks are there
    }

    /** The engine itself takes the config with the choice on, with and without IPv6, on the LAN and in lockdown, and the one with it off. */
    @Test fun theEngineAcceptsConfigsReachedFromTheTailnet() {
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        for (inbound in listOf(self(), self(null), null)) for (lan in listOf(true, false)) for (lockdown in listOf(false, true)) {
            val f = java.io.File.createTempFile("inbound", ".json")
            try {
                f.writeText(inRaw(example.copy(apps = example.apps + ("com.blocked" to app.unbraid.data.BLOCK), prefs = Prefs(lan = lan)), inbound, lockdown))
                val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
                assertEquals("${inbound?.ip4} ${inbound?.ip6} lan=$lan lockdown=$lockdown: sing-box check: $out", 0, p.exitValue())
            } finally { f.delete() }
        }
    }

    /** The engine takes the DNS address (the next one) and the broadcast address (the last one) from the first address of the list. */
    @Test fun theTunnelsOwnAddressStaysFirst() {
        for (inbound in listOf(null, self(), self(null))) {
            val first = Json.parseToJsonElement(inRaw(example, inbound)).jsonObject["inbounds"]!!.jsonArray[0].jsonObject["address"]!!.jsonArray[0].jsonPrimitive.content
            assertEquals("172.19.0.1/30", first)
            val (own, prefix) = Compiler.ipv4(first)!!
            assertEquals(Compiler.ipv4(Compiler.TUN_DNS)!!.first, own + 1)
            assertEquals(Compiler.ipv4("172.19.0.3")!!.first, own or ((1L shl (32 - prefix)) - 1))
        }
    }

    /** With the switch off again and Reach on, an app that only follows Direct still sends to the tailnet through Tailscale. */
    @Test fun afterInboundATailnetAddressStillGoesThroughTailscale() {
        for (rules in listOf(emptyList(), listOf(DnsRule("lan", "100.64.0.53", "ts")))) {
            val list = Json.parseToJsonElement(inRaw(example.copy(defaultRoute = DIRECT, apps = mapOf("com.a" to "us"), prefs = Prefs(dnsRules = rules)), null)).jsonObject.rules()
            val tailnet = list.indexOfFirst { "100.64.0.0/10" in it["ip_cidr"]?.toString().orEmpty() && it["outbound"] == JsonPrimitive(Compiler.TS_TAG) && "domain_suffix" !in it && it["type"] == null }
            val direct = list.indexOfFirst { it["outbound"] == JsonPrimitive("direct") && it["type"] == null && "domain_suffix" !in it && "inbound" !in it }
            assertTrue("$tailnet $direct", tailnet >= 0 && (direct < 0 || tailnet < direct))
        }
    }

    @Test fun onlyTailnetAddressesAreTaken() {
        fun of(ip4: String, ip6: String? = null, node: String = "n") = Compiler.Inbound.of(ip4, ip6, node, 7, 1)
        for (ip4 in listOf("", "100.63.255.255", "100.128.0.1", "10.0.0.1", "100.64.0.5/32", " 100.64.0.5", "100.64.0.5\n", "100.64.0", "fd7a:115c:a1e0::5", "example.org")) assertNull(ip4, of(ip4))
        for (node in listOf("", "a b", "a\nb")) assertNull(node, of("100.64.0.5", node = node))
        assertEquals("100.127.255.254", of("100.127.255.254")!!.ip4)
        for (ip6 in listOf("", "::1", "fd7a:115c:a1e1::5", "fe80::1", "2001:db8::1", "fd7a:115c:a1e0::5/128", "fd7a:115c:a1e0::5%tun0", "fd7a:115c:a1e0:::5", "::ffff:100.64.0.5", "::", ":", "fd7a:",
            "fd7a:115c:a1e0:1", "fd7a:115c:a1e0:1:", "fd7a:115c:a1e0:1:2:3:4:5:6", "fd7a:115c:a1e0:1:2:3:4::5", "fd7a:115c:a1e0::1::2", "fd7a:115c:a1e0::12345", "fd7a:115c:a1e0::g"))
            assertNull(ip6, of("100.64.0.5", ip6)!!.ip6)
        for (ip6 in listOf("fd7a:115c:a1e0::5", "fd7a:115c:a1e0:1:2:3:4::", "fd7a:115c:a1e0:ab12:4843:cd96:6240:1")) assertEquals(ip6, of("100.64.0.5", ip6)!!.ip6)
    }

    /** The config is built from texts alone. */
    @Test fun theCompilerLooksNoAddressUp() = assertFalse(File("src/main/java/app/unbraid/vpn/Compiler.kt").readText().contains("InetAddress"))

    companion object {
        const val FRITZ = """
[Interface]
PrivateKey = aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=
Address = 192.168.178.201/24, fd00::201/64
DNS = 192.168.178.1, fd00::1, fritz.box

[Peer]
PublicKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=
PresharedKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=
AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0
Endpoint = abc.myfritz.net:51820
PersistentKeepalive = 25
"""
    }
}
