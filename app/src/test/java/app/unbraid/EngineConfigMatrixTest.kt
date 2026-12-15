package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Filters
import app.unbraid.data.Home
import app.unbraid.data.Link
import app.unbraid.data.Location
import app.unbraid.data.Manual
import app.unbraid.data.Nord
import app.unbraid.data.OvpnLink
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Link
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsHop
import app.unbraid.data.SsLink
import app.unbraid.data.SsProfile
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.TsLink
import app.unbraid.data.WgConf
import app.unbraid.data.WgLink
import app.unbraid.data.checkedApps
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.FakePool
import app.unbraid.vpn.TsAccountStatus
import app.unbraid.vpn.TsBinding
import app.unbraid.vpn.TsDns
import app.unbraid.vpn.TsGroup
import app.unbraid.vpn.TsPeer
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.applyChoice
import app.unbraid.vpn.applyingSetup
import app.unbraid.vpn.engineConfig
import app.unbraid.vpn.forEngineStart
import app.unbraid.vpn.tailnetReview
import app.unbraid.vpn.verifiedSetup
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * Every shape [Compiler.compile] produces, handed to a real sing-box binary (`check -c`) exactly as compiled: nothing is
 * rewritten, since the engine these runs compare is built with WireGuard, OpenVPN and Tailscale. Two broken configs are
 * checked to be refused, so an engine that accepted everything would not pass. Runs only where SING_BOX names an
 * executable; each case prints one line ("MATRIX <case> ok|FAILED <first line of output>") so two binaries can be diffed.
 */
class EngineConfigMatrixTest {
    private val box = System.getenv("SING_BOX")?.let(::File)?.takeIf { it.canExecute() }
    private val key = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private val tsSuffix = "tail1234.ts.net"
    private val ansi = Regex("\u001B\\[[0-9;]*[A-Za-z]")

    private fun wg(n: Int, allowed: String = "0.0.0.0/0") = WgConf.parse("[Interface]\nPrivateKey = ${('A' + n).toString().repeat(42)}E=\nAddress = 10.9.$n.2/32\n" +
        "[Peer]\nPublicKey = ${('B' + n).toString().repeat(42)}E=\nEndpoint = 203.0.113.$n:51820\nAllowedIPs = $allowed\n", "Box $n")

    private fun sv(id: String) = Server("$id #1", "$id.nordvpn.com", "10.9.${id.hashCode() and 0xff}.${id.hashCode() shr 8 and 0xff}",
        "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10)

    @Test fun providerDnsStaysInItsOwnTunnelAndAnswersStillPassThroughOwnershipChecks() {
        val route = Route("w", wg = wg(1).copy(dns = listOf("100.64.0.7")))
        for (home in listOf(Home(), reviewedHome())) {
            val s = Setup(routes = listOf(route), defaultRoute = route.id, home = home)
            val (dns, routes) = RoutingProbe.compiled(s, null, given = links(s))
            val server = dns.getValue("servers").jsonArray.map { it.jsonObject }.singleOrNull { it["tag"] == JsonPrimitive("dns-r-w") }
            assertEquals(JsonPrimitive("100.64.0.7"), server?.get("server"))
            assertEquals(JsonPrimitive("r-w"), server?.get("detour"))
            if (home.tailnets.isNotEmpty()) for ((ip, tag) in listOf(LEFT to Compiler.TS_TAG, RIGHT to SECOND, UNKNOWN to "reject"))
                assertEquals(tag, RoutingProbe.dial(routes, dns, "app.test", "host.example", answer = listOf(ip)).first)
        }
    }

    @Test fun namedFilterBootstrapsThroughItsRouteEvenWhenDirectIsUnavailable() {
        val s = Setup(routes = listOf(nl()), defaultRoute = DIRECT, apps = mapOf("app.test" to "nl"), home = reviewedHome(),
            prefs = Prefs(filter = Filter(Filters.OWN, "tls://filter.example", routes = true, direct = true)))
        val (dns, _) = RoutingProbe.compiled(s, null, given = links(s))
        val servers = dns.getValue("servers").jsonArray.map { it.jsonObject }.associateBy { it.getValue("tag").jsonPrimitive.content }
        assertEquals(JsonPrimitive("boot-r-nl"), servers["dns-r-nl"]?.get("domain_resolver"))
        assertEquals(JsonPrimitive("r-nl"), servers["boot-r-nl"]?.get("detour"))
        assertEquals("dns-r-nl", RoutingProbe.lookup(dns, "app.test", "public.example", "TXT"))
        assertEquals("reject", RoutingProbe.lookup(dns, "other.test", "public.example", "TXT"))
        assertNull(servers["dns-filter"])
    }

    @Test fun homeWireGuardAndItsLanTwinCannotAskAReservedServer() {
        val wg = wg(1, "100.72.0.0/24")
        val s = Setup(routes = emptyList(), defaultRoute = DIRECT, home = reviewedHome().copy(wg = wg, pauseOnWifi = true),
            prefs = Prefs(dnsRules = listOf(DnsRule("zone.example", UNKNOWN, "wg"))))
        val dns = RoutingProbe.compiled(s, null).first
        for (trusted in listOf(true, false))
            assertEquals("reject", RoutingProbe.lookup(dns, "app.test", "nas.zone.example", "TXT", trustedWifi = trusted))
        assertTrue(dns.getValue("servers").jsonArray.none { it.jsonObject["server"] == JsonPrimitive(UNKNOWN) })
    }

    @Test fun pushedOpenVpnDnsIsUnavailableInDualMode() {
        val profile = Manual.parseOvpn(javaClass.getResource("/ovpn/expressvpn.ovpn")!!.readText(), "x", "u", "pw")
        val s = Setup(routes = listOf(Route("x", ovpn = profile)), defaultRoute = "x", home = reviewedHome())
        val dns = RoutingProbe.compiled(s, null, given = links(s)).first
        assertTrue(dns.getValue("servers").jsonArray.none { it.jsonObject["type"] == JsonPrimitive("openvpn") })
        assertEquals("reject", RoutingProbe.lookup(dns, "app.test", "public.example", "TXT"))
    }

    private fun nl() = Route("nl", Location("nord", 153, "NL", "Netherlands"))

    private val lab = "100.64.0.1"
    private val peers = listOf("100.75.1.9", "100.120.2.17")
    private val conflict = "100.73.3.68"
    private val v6 = "fd7a:115c:a1e0::1"

    private fun phone(reverse: Boolean, block: Boolean = false): Setup {
        val official = TailnetDns("https://controlplane.tailscale.com", tsSuffix, "userid:1", emptyList())
        val hosted = TailnetDns("https://control.example:8443", "lab.example", "userid:2", emptyList())
        val first = if (reverse) hosted else official
        val second = if (reverse) official else hosted
        fun report(tag: String, rules: TailnetDns): TsAccountStatus {
            val ips = if (rules == hosted) listOf(lab) else peers
            val devices = (ips + conflict).mapIndexed { i, ip ->
                val addresses = if (rules == hosted) listOf(ip) else listOf(ip, "fd7a:115c:a1e0::${i + 1}")
                TsPeer("node$i", "node$i", "", "", addresses, ip !in peers, false, false, false, 0)
            }
            return TsAccountStatus(TsBinding(tag, 1, 1, null, null, emptySet()), "Running",
                groups = listOf(TsGroup("", "", devices)), dnsReady = true, dns = TsDns.Live(rules, null, emptyList(), emptySet()))
        }
        val pending = Home(tailscale = true, tsControlUrl = first.controlUrl.takeIf { reverse }, tsDns = first,
            tailnets = listOf(TailnetAccount("b2", "Second", second.controlUrl.takeUnless { reverse }, browserSignIn = true)))
        val state = VpnState(tsAccounts = mapOf(Compiler.TS_TAG to report(Compiler.TS_TAG, first), SECOND to report(SECOND, second)))
        val home = state.tailnetReview(pending)!!.review!!.applyChoice(pending)!!
        assertEquals(listOf("$conflict/32"), home.tailnets.single().disputed)
        val apps = mapOf("app.video" to "al", "app.news" to "it", "app.reader" to "it",
            "app.direct" to DIRECT, "app.mail" to DIRECT, "app.music" to DIRECT) +
            if (block) mapOf("app.blocked" to BLOCK) else emptyMap()
        val sites = (1..4).associate { "site$it.example" to "it" }
        val wifi = Profile("Home", "nl", apps, sites = sites, appSigners = apps.mapValues { "fixture" })
        val before = Setup(routes = listOf(nl(), Route("it", Location("nord", 106, "IT", "Italy")),
            Route("al", Location("nord", 2, "AL", "Albania"))), home = pending, prefs = Prefs(lan = true),
            profiles = listOf(wifi, wifi.copy(name = "Mobile", defaultRoute = "al"), wifi.copy(name = "Test", defaultRoute = DIRECT)),
            perWifi = true, onWifi = mapOf("example" to wifi.name), onNet = mapOf("mobile" to "Mobile")).use(wifi.name)
        return applyingSetup(before, before, home, home)
    }

    @Test fun providerDefaultAndExceptionsReachTheConfirmedOwnerAfterWifiSwitches() {
        for (reverse in listOf(false, true)) for (block in listOf(false, true)) {
            var s = phone(reverse, block)
            val rules = AutoSwitch.rules(s)
            val wifi = rules.getValue(AutoSwitch.ruleKey("wifi", "example", true, rules)!!)
            for (p in listOf(wifi, rules.getValue("mobile"), "Test", wifi)) {
                val next = s.use(p).checkedApps { AppIdentity("fixture", emptySet()) }
                s = applyingSetup(s, next, next.home, null)
                assertEquals(p, s.profile)
                // Explicit Direct apps only enter the VPN with lockdown or filtering.
                for (lockdown in listOf(false, true)) {
                    val config = Json.parseToJsonElement(compiled(File("state"), s, s.home.tsDns?.tailnet,
                        12345 to "fixture", lockdown = lockdown)).jsonObject
                    val route = config.getValue("route").jsonObject
                    val dns = config.getValue("dns").jsonObject
                    val excluded = config.getValue("inbounds").jsonArray.first().jsonObject.getValue("exclude_package").jsonArray
                    assertEquals(!lockdown, JsonPrimitive("app.direct") in excluded)
                    fun check(app: String, ip: String, expected: String, site: Boolean = false) {
                        for (network in listOf("tcp", "udp")) {
                            val result = RoutingProbe.dial(route, dns, app, "site1.example", kept = "fake", answer = listOf(ip),
                                raw = ip.takeUnless { site }, network = network, port = 8080)
                            assertEquals("$p $app $ip $network site=$site reverse=$reverse block=$block", expected, result.first)
                        }
                    }
                    for (ip in peers + listOf(lab, conflict, "100.64.0.99", v6)) {
                        val owner = when {
                            ip !in peers && ip != lab -> "reject"
                            (ip == lab) == reverse -> Compiler.TS_TAG
                            else -> SECOND
                        }
                        for (app in listOf("app.browser", "app.news", "app.video", "app.direct")) {
                            if (JsonPrimitive(app) in excluded) continue
                            check(app, ip, owner)
                            check(app, ip, owner, site = true)
                        }
                        check("", ip, if (block) "reject" else owner)
                        if (block) check("app.blocked", ip, "reject")
                    }
                }
            }
        }
    }

    /** Exercise the real matcher without Android or live accounts. Keep the route tree intact.
     * A loopback SOCKS listener stands in for the TUN, and every outbound ends at a local sink. */
    @Test fun cliSelectsTheDeviceBeforeTheProviderDefault() {
        val cli = System.getenv("SING_BOX_CLI")?.let(::File)
        assumeTrue("SING_BOX_CLI not set", cli?.canExecute() == true)
        val loopback = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 8, loopback).use { sink ->
            val port = ServerSocket(0, 1, loopback).use { it.localPort }
            val s = phone(false)
            val config = Json.parseToJsonElement(compiled(File("state"), s, tsSuffix, 12345 to "fixture")).jsonObject
            val dns = config.getValue("dns").jsonObject.getValue("servers").jsonArray.joinToString {
                """{"type":"local","tag":${it.jsonObject.getValue("tag")}}"""
            }
            val out = (config.getValue("endpoints").jsonArray + config.getValue("outbounds").jsonArray).joinToString {
                """{"type":"socks","tag":${it.jsonObject.getValue("tag")},"server":"127.0.0.1","server_port":${sink.localPort}}"""
            }
            val local = """{"log":{"level":"debug"},"dns":{"servers":[$dns]},
                "inbounds":[{"type":"socks","tag":"tun","listen":"127.0.0.1","listen_port":$port}],
                "outbounds":[$out],"route":${config.getValue("route")}}"""
            val process = ProcessBuilder(cli!!.path, "run", "-c", "stdin").redirectErrorStream(true).start()
            try {
                val decisions = LinkedBlockingQueue<String>()
                thread(isDaemon = true) {
                    process.inputStream.bufferedReader().useLines { lines ->
                        lines.filter { "sing-box started" in it || "router: match[" in it }.forEach { decisions.add(it) }
                    }
                }
                process.outputStream.bufferedWriter().use { it.write(local) }
                assertTrue("CLI startup", decisions.poll(5, TimeUnit.SECONDS)?.contains("sing-box started") == true)
                fun check(ip: String, action: String) = Socket(loopback, port).use { socket ->
                    socket.soTimeout = 3000
                    val output = socket.getOutputStream()
                    output.write(byteArrayOf(5, 1, 0))
                    assertTrue(socket.getInputStream().readNBytes(2).contentEquals(byteArrayOf(5, 0)))
                    output.write(byteArrayOf(5, 1, 0, 1) + InetAddress.getByName(ip).address + byteArrayOf(0x1f, 0x90.toByte())) // 8080
                    val match = decisions.poll(3, TimeUnit.SECONDS)
                    assertTrue("$ip: $match", match != null && action in match)
                }
                check(lab, "route($SECOND)")
                check(peers.first(), "route(${Compiler.TS_TAG})")
                check(conflict, "tailnet-reserved => reject")
                check("100.64.0.99", "tailnet-reserved => reject")
            } finally {
                process.destroy()
                if (!process.waitFor(3, TimeUnit.SECONDS)) process.destroyForcibly()
            }
        }
    }

    /** The links the app builds for [s]: one per active route, of the kind the route is. */
    private fun links(s: Setup): Map<String, Link> = s.activeRoutes.associate { r ->
        r.id to when {
            r.wg != null -> WgLink(sv(r.id), r.wg!!)
            r.ovpn != null -> OvpnLink(sv(r.id), r.ovpn!!)
            r.ss != null -> SsLink(sv(r.id), r.ss!!)
            r.socks5 != null -> Socks5Link(sv(r.id))
            r.tsExit != null -> TsLink(sv(r.id))
            else -> WgLink(sv(r.id), Nord.peer(sv(r.id), key))
        }
    }

    private fun compiled(dir: File, s: Setup, ts: String? = null, probe: Pair<Int, String>? = null, blocked: Set<String> = emptySet(),
        socksBridges: Map<String, Compiler.SocksBridge> = emptyMap(), lockdown: Boolean = false): String {
        val input = Compiler.Input(s, links(s), "app.unbraid", lockdown, File(dir, "ts").path, File(dir, "cache.db").path,
            ts, probe, 0, blocked, socksBridges = socksBridges)
        val config = input.engineConfig()
        if (s.home.tailnets.isEmpty()) {
            // With unchanged permission, rules and probe, recovery must produce the same bytes as startup.
            val same = FakePool.ruled(input, s)
            assertTrue("Recovery changed the single-account config", same.engineConfig().forEngineStart() == config)
            val fixedProbe = probe ?: (12345 to "fixture")
            val original = Compiler.Input(s, input.links, input.selfPackage, lockdown, input.tsDir, input.cacheFile,
                ts, fixedProbe, 0, blocked, socksBridges = socksBridges)
            for (move in listOf(false, true)) {
                val restored = FakePool.restoreInput(original, 0, 0, fixedProbe, s.home.tsSuffixAllowed, ts, lockdown,
                    false, move, { verifiedSetup(s, it, s.home) }, socksBridges) { emptySet() }
                assertTrue("Restore or rotation changed the single-account config",
                    FakePool.ruled(restored, s).engineConfig().forEngineStart() == original.engineConfig())
            }
        }
        return config
    }

    private fun run(vararg args: String): String {
        val p = ProcessBuilder(box!!.path, *args).redirectErrorStream(true).start()
        return p.inputStream.bufferedReader().readText().also { p.waitFor() }
    }

    /** Websites, apps and a tunnel at once: the negatives below rename one reference of its config. */
    private fun mixed() = Setup(
        routes = listOf(nl(), Route("w", wg = wg(1))),
        defaultRoute = "w",
        apps = mapOf("com.a" to "nl", "com.b" to DIRECT, "com.c" to BLOCK),
        sites = mapOf("site.example" to "nl", "other.example" to DIRECT),
        home = Home(),
    )

    /** [config] with the [key] of one [section] rule renamed to "missing": the first whose value [prefer] likes, else the first that has one. */
    private fun renamed(config: String, section: (JsonObject) -> JsonObject, name: String, key: String, prefer: (String) -> Boolean): String {
        val o = Json.parseToJsonElement(config).jsonObject
        val body = section(o)
        val rules = body["rules"]!!.jsonArray.map { it.jsonObject }
        val at = rules.indexOfFirst { it[key]?.jsonPrimitive?.content?.let(prefer) == true }.takeIf { it >= 0 }
            ?: rules.indexOfFirst { it.containsKey(key) }
        check(at >= 0) { "no $name rule names a $key" }
        val renamed = rules.mapIndexed { n, r -> if (n == at) JsonObject(r + (key to JsonPrimitive("missing"))) else r }
        val edited = JsonObject(body + ("rules" to JsonArray(renamed)))
        return JsonObject(o + (name to edited)).toString()
    }

    private fun cases(dir: File): Map<String, () -> String> {
        val cases = linkedMapOf<String, () -> String>(
            // 1. Direct as the default, nothing routed.
            "direct-default" to { compiled(dir, Setup(defaultRoute = DIRECT, home = Home())) },
            // 2. The default route with no tunnel right now (signed out, unreachable): every connection and lookup refused.
            // A literal BLOCK default can't be compiled at all: [Setup.defaultMissing] refuses it (asserted below), and
            // the app's "nothing goes out" config is [Compiler.blockAll] (case 15).
            "blocked-default" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w", apps = mapOf("com.a" to DIRECT), home = Home()),
                    blocked = setOf("w"))
            },
            // 3. A WireGuard route as the default, with apps on Direct, Block and on a second tunnel.
            "wg-default-with-direct-and-block-apps" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1)), Route("u", wg = wg(2))), defaultRoute = "w",
                    apps = mapOf("com.a" to DIRECT, "com.b" to BLOCK, "com.c" to "u"), home = Home()))
            },
            // 4. Two routes on one server with one key: one shared tunnel.
            "wg-shared-tunnel" to {
                compiled(dir, Setup(routes = listOf(Route("a", wg = wg(1)), Route("b", wg = wg(1))), defaultRoute = "a",
                    apps = mapOf("com.b" to "b"), home = Home()))
            },
            // 5. An app (and a website) on a route the setup no longer has: refused, never the default.
            "missing-route-refused" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w",
                    apps = mapOf("com.gone" to "gone"), sites = mapOf("gone.example" to "gone"), home = Home()))
            },
            // 6. Via: one WireGuard tunnel over another route's.
            "wg-via" to {
                compiled(dir, Setup(routes = listOf(Route("a", wg = wg(1)), Route("b", wg = wg(2), via = "a")), defaultRoute = "b", home = Home()))
            },
            // 7. An imported OpenVPN profile as the default route.
            "openvpn-route" to {
                val p = Manual.parseOvpn(javaClass.getResource("/ovpn/expressvpn.ovpn")!!.readText(), "x", "u", "pw")
                compiled(dir, Setup(routes = listOf(Route("x", ovpn = p)), defaultRoute = "x", home = Home()))
            },
            // 8. Shadowsocks as the default route, and a WireGuard tunnel disguised as a Shadowsocks hop.
            "ss-route" to {
                compiled(dir, Setup(routes = listOf(Route("s", ss = SsProfile("s", "h.example", 8388, "aes-256-gcm", "pw"))),
                    defaultRoute = "s", home = Home()))
            },
            "wg-over-ss" to {
                val hop = SsHop("203.0.113.7", 8388, "aes-256-gcm", "a-password")
                compiled(dir, Setup(routes = listOf(Route("d", wg = wg(3).copy(ss = hop))), defaultRoute = "d", home = Home()))
            },
            // 9. A SOCKS5 route: the engine's connection to the app-owned companion's bridge.
            "socks5-companion" to {
                val socks = Route("socks", socks5 = Socks5Profile("Companion", "127.0.0.1", 10808, "com.proxy", "a".repeat(64),
                    "listener-user", "listener-password"))
                compiled(dir, Setup(routes = listOf(socks), defaultRoute = DIRECT,
                    apps = mapOf("com.target" to socks.id, "com.proxy" to DIRECT), sites = mapOf("upstream.example" to DIRECT), home = Home()),
                    socksBridges = mapOf(socks.id to Compiler.SocksBridge(22331, "bridge-user", "bridge-password")))
            },
            // 10. The DNS filter on a VPN route, by plain address and by name (DoT).
            "filter-plain-address" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w", apps = mapOf("com.a" to DIRECT), home = Home(),
                    prefs = Prefs(filter = Filter(Filters.OWN, "1.1.1.1", routes = true))))
            },
            "filter-dot-name" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w", apps = mapOf("com.a" to DIRECT), home = Home(),
                    prefs = Prefs(filter = Filter(Filters.OWN, "tls://dns.example.org", routes = true))))
            },
            // 11. Websites and apps together, one website blocked and one Direct.
            "sites-and-apps" to { compiled(dir, mixed()) },
            // 12. The local network kept inside and blocked for blocked apps.
            "lan-and-blocklan" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w", apps = mapOf("com.b" to BLOCK),
                    home = Home(), prefs = Prefs(lan = true, blockLan = true)))
            },
            // 13. Tailscale as the home network only, and as an exit node only.
            "tailscale-home" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w",
                    home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"))), ts = tsSuffix)
            },
            "tailscale-exit-node" to {
                compiled(dir, Setup(routes = listOf(Route("ex", tsExit = "100.64.0.9", tsName = "office-exit")), defaultRoute = "ex",
                    home = Home()), ts = tsSuffix)
            },
            // 14. Split DNS: a rule of your own through the tailnet, and the tailnet's own rules beside it.
            "split-dns-rules" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w",
                    home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"),
                        tsDns = TailnetDns("https://controlplane.tailscale.com", "example.com", "userid:1", listOf(
                            TsDnsRoute("internal.example.net", listOf(TsDnsServer("10.1.0.53", tailnet = true, withExitNode = false))),
                            TsDnsRoute("corp.example", emptyList())))),
                    prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "ts")))), ts = tsSuffix)
            },
            // 15. The config that runs while the saved settings can't be read.
            "block-all" to { Compiler.blockAll("app.unbraid", File(dir, "cache.db").path, 3) },
            "block-all-without-lookups" to { Compiler.blockAll("app.unbraid", File(dir, "cache.db").path, 3, lookups = false) },
            // 16. The probe inbounds of the app's own tests. The Input has no release/debug flag: the extra "direct" probe
            // user is added under BuildConfig.DEBUG, and this source set is the debug variant, so only its shape can be
            // compiled here. The release shape is this one without that user, which the engine accepts as it does this.
            "probe-users" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w", apps = mapOf("com.c" to "w"), home = Home()),
                    probe = 40000 to "pw")
            },
            // 17. Home WireGuard paused on trusted Wi-Fi, with lockdown on and the LAN preference off.
            "home-wg-pause-on-wifi" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w",
                    apps = mapOf("com.a" to DIRECT, "com.b" to BLOCK),
                    home = Home(wg = wg(2, allowed = "192.168.178.0/24"), pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")),
                    prefs = Prefs(lan = false)), lockdown = true)
            },
            // 18. The same pause, with one of your own DNS rules whose server lies in the home ranges: its twin server
            // (dns-rule-0-lan, no tunnel), the evaluate and resolve branches gated on the trusted Wi-Fi or its absence,
            // and the rule's home answers let out straight on the network there (names AND ip_cidr AND wifi_ssid).
            "home-wg-pause-dns-rule" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w",
                    apps = mapOf("com.a" to DIRECT, "com.b" to BLOCK),
                    home = Home(wg = wg(2, allowed = "192.168.178.0/24"), pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")),
                    prefs = Prefs(lan = false, dnsRules = listOf(DnsRule("lan", "192.168.178.1", "wg")))), lockdown = true)
            },
            // 19. A filter of your own that lives in the home ranges, asked on the routes and by Direct traffic, while the
            // home tunnel is paused on a trusted Wi-Fi: a twin of the filter with no tunnel for every route it answers
            // for (dns-r-<id>-lan, dns-filter-lan), and, `final` being unable to choose by Wi-Fi, the two catch-all rules
            // that pick between the filter's servers.
            "home-filter-pause" to {
                compiled(dir, Setup(routes = listOf(Route("w", wg = wg(1))), defaultRoute = "w", apps = mapOf("com.a" to DIRECT),
                    home = Home(wg = wg(2, allowed = "192.168.178.0/24"), pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")),
                    prefs = Prefs(filter = Filter(Filters.OWN, "192.168.178.53", routes = true, directApps = true))))
            },
        )
        return cases
    }

    private fun goldenCases(): Map<String, () -> String> {
        val dir = File("matrix")
        val configs = cases(dir).toMutableMap()
        val saved = javaClass.getResource("/tailnet-3.5.5-cases.jsonl")!!.readText().lines().filter { it.isNotBlank() } +
            javaClass.getResource("/tailnet-3.5.5.json")!!.readText()
        saved.forEachIndexed { index, text ->
            configs["saved-$index"] = {
                val setup = Json.decodeFromString(Setup.serializer(), text)
                // One saved peer has no keys or endpoint. Check the refusal, then supply the matrix peer's details.
                val peer = setup.home.wg
                val ready = if (peer != null && peer.privateKey.isEmpty()) {
                    val error = runCatching { compiled(dir, setup) }.exceptionOrNull()
                    assertTrue(error is IllegalArgumentException && error.message.orEmpty().startsWith("Invalid WireGuard key"))
                    val fixture = wg(1)
                    setup.copy(home = setup.home.copy(wg = peer.copy(privateKey = fixture.privateKey,
                        publicKey = fixture.publicKey, endpoint = fixture.endpoint)))
                } else setup
                compiled(dir, ready, ready.home.tsSuffixAllowed)
            }
        }
        return configs
    }

    /** Exact compiler output from 0d3e3724. The OpenVPN test key stays in its original fixture. */
    @Test fun singleAccountConfigsMatch355ByteForByte() {
        val tls = javaClass.getResource("/ovpn/expressvpn.ovpn")!!.readText()
            .substringAfter("<tls-auth>").substringBefore("</tls-auth>").lineSequence()
            .filter { it.isNotBlank() && !it.startsWith("#") }.joinToString("\n")
        val expected = javaClass.getResource("/compiler-3.5.5.jsonl")!!.readText()
            .replace("\"<tls-auth>\"", JsonPrimitive(tls).toString()).lines().filter { it.isNotBlank() }
        val cases = goldenCases().toSortedMap()
        assertEquals(expected.size, cases.size)
        cases.entries.forEachIndexed { index, (name, make) ->
            // Keep the entire config out of assertion failure logs.
            val config = make()
            assertTrue("Compiler output changed for $name", expected[index] == "{\"$name\":$config}")
            assertTrue("Engine start changed for $name", config == config.forEngineStart())
        }
    }

    @Test fun everyShapeTheCompilerProducesIsAcceptedByTheEngine() {
        assumeTrue("SING_BOX not set", box != null)
        val dir = kotlin.io.path.createTempDirectory("engine-matrix").toFile()
        val cases = cases(dir) + mapOf(
            "dual-provider-default" to { compiled(dir, phone(false), tsSuffix, 12345 to "fixture") },
            "dual-provider-switched" to { compiled(dir, phone(true, true).use("Mobile"), "lab.example", 12345 to "fixture") },
            "dual-control-overlap" to {
                val s = phone(false, block = true)
                val account = s.home.tailnets.single().copy(suffixHistory = listOf("control.example", "tailscale.com"))
                compiled(dir, s.copy(home = s.home.copy(tailnets = listOf(account))), tsSuffix)
            },
            "dual-unsafe-filter" to {
                val extra = app.unbraid.data.TailnetAccount("b", "Second", suffix = "extra.example")
                compiled(dir, Setup(routes = listOf(nl()), defaultRoute = DIRECT, apps = mapOf("com.example" to "nl"),
                    home = Home(tailscale = true, tailnets = listOf(extra)),
                    prefs = Prefs(filter = Filter(Filters.OWN, "tls://dns.extra.example", routes = true, direct = true)),
                    sites = mapOf("parent.one.ts.net" to BLOCK, "yes.parent.one.ts.net" to DIRECT)),
                    "one.ts.net", 12345 to "fixture")
            },
            "dual-reviewed" to {
                val control = "https://control.example"
                val first = app.unbraid.data.TailnetIdentity(control, "first", "a")
                val extra = app.unbraid.data.TailnetAccount("b", "Second", control, app.unbraid.data.TailnetState.Confirmed,
                    app.unbraid.data.TailnetIdentity(control, "second", "b"), homeIdentity = first)
                val s = Setup(defaultRoute = DIRECT, home = Home(tailscale = true, tsControlUrl = control,
                    tsDns = TailnetDns(control, "first", "a", emptyList()), tsDualList = listOf("100.72.0.8/32"), tailnets = listOf(extra.copy(confirmed = listOf("100.72.0.9/32")))))
                Compiler.Input(s, links(s), "app.unbraid", false, File(dir, "ts").path, File(dir, "cache.db").path)
                    .engineConfig()
            },
            "dual-reviewed-split-history" to {
                val home = reviewedHome()
                val extra = home.tailnets.single().copy(firstDomains = listOf("dept.example"),
                    firstDns = listOf("sub.dept.example"), searchDomains = listOf("extra.sub.dept.example"))
                val peer = TsDnsRoute("peer.example", listOf(TsDnsServer(LEFT, true, false)))
                compiled(dir, Setup(defaultRoute = DIRECT, home = home.copy(tailnets = listOf(extra),
                    tsDns = home.tsDns!!.copy(routes = listOf(peer)))))
            },
            "dual-reviewed-local-and-app" to {
                val s = Setup(routes = listOf(nl()), defaultRoute = DIRECT, apps = mapOf("org.example.app" to "nl"),
                    home = reviewedHome().copy(tsSuffixAllowed = "home.example"),
                    prefs = Prefs(dnsRules = listOf(DnsRule("zone.example", LEFT, "ts")),
                        filter = Filter(Filters.OWN, RIGHT, direct = true)))
                compiled(dir, s, ts = "home.example", probe = 12345 to "fixture")
            },
            "dual-withdrawn" to {
                val h = reviewedHome(RIGHT, LEFT)
                val signedOut = h.tailnets.single().copy(state = app.unbraid.data.TailnetState.SignedOutBlocked)
                compiled(dir, Setup(defaultRoute = DIRECT, home = h.copy(tailnets = listOf(signedOut)), prefs = Prefs(lan = false)))
            },
            "dual-openvpn-unverified-dns" to {
                val extra = app.unbraid.data.TailnetAccount("b", "Second")
                val profile = Manual.parseOvpn(javaClass.getResource("/ovpn/expressvpn.ovpn")!!.readText(), "x", "u", "pw")
                val s = Setup(routes = listOf(Route("x", ovpn = profile)), defaultRoute = "x",
                    home = Home(tailscale = true, tailnets = listOf(extra)))
                compiled(dir, s).also { raw ->
                    assertTrue("dns-ovpn-" !in raw && "fallback_server" !in raw)
                    val rules = Json.parseToJsonElement(raw).jsonObject.getValue("dns").jsonObject.getValue("rules").jsonArray
                    assertEquals("reject", rules.last().jsonObject["action"]?.jsonPrimitive?.content)
                }
            },
            "dual-named-filter" to {
                compiled(dir, Setup(routes = listOf(nl()), defaultRoute = "nl", home = reviewedHome(),
                    prefs = Prefs(filter = Filter(Filters.OWN, "tls://filter.example", routes = true))))
            },
            "dual-imported-wg-provider-dns" to {
                val extra = app.unbraid.data.TailnetAccount("b", "Second")
                val route = Route("w", wg = wg(1).copy(dns = listOf("100.72.0.9", "192.0.2.1")))
                val s = Setup(routes = listOf(route), defaultRoute = route.id,
                    home = Home(tailscale = true, tailnets = listOf(extra)))
                compiled(dir, s, probe = 12345 to "fixture").also { raw ->
                    val dns = Json.parseToJsonElement(raw).jsonObject.getValue("dns").jsonObject
                    assertTrue("100.72.0.9" in raw)
                    assertEquals("dns-r-w", dns.getValue("final").jsonPrimitive.content)
                }
            },
            "dual-pending" to {
                val extra = app.unbraid.data.TailnetAccount("b", "Second", "https://control.example",
                    suffix = "extra.example")
                compiled(dir, Setup(defaultRoute = DIRECT, home = Home(tailscale = true, tailnets = listOf(extra))), "one.ts.net")
            },
        )
        val failures = mutableListOf<String>()
        fun report(name: String, out: String, ok: Boolean) {
            val first = out.lineSequence().firstOrNull { it.isNotBlank() }?.replace(ansi, "")?.trim().orEmpty()
            println(listOf("MATRIX", name, if (ok) "ok" else "FAILED", first).filter { it.isNotEmpty() }.joinToString(" "))
            if (!ok) failures += "$name: $first"
        }

        fun checked(name: String, config: () -> String) = runCatching { config() }.fold(
            onSuccess = { text -> File(dir, "$name.json").apply { writeText(text) }.let { run("check", "-c", it.path).trim() } },
            // A shape the compiler refuses is no shape of a config: said here, never silently dropped from the matrix.
            onFailure = { e -> "the compiler refused it: ${e.message}" },
        )

        for ((name, make) in cases) {
            val out = checked(name, make)
            report(name, out, out.isEmpty())
        }
        // N1: one DNS rule names a resolver that isn't there.
        val dnsOut = checked("n1-dns-server-missing") {
            renamed(compiled(dir, mixed()), { it["dns"]!!.jsonObject }, "dns", "server", { it.startsWith("dns-r-") })
        }
        report("n1-dns-server-missing", dnsOut, dnsOut.isNotEmpty())
        // N2: one route rule names an outbound that isn't there.
        val routeOut = checked("n2-route-outbound-missing") {
            renamed(compiled(dir, mixed()), { it["route"]!!.jsonObject }, "route", "outbound", { it.startsWith("r-") })
        }
        report("n2-route-outbound-missing", routeOut, routeOut.isNotEmpty())
        // Why case 2 is a default with no tunnel rather than BLOCK: the compiler refuses a BLOCK default.
        val blockDefault = runCatching { compiled(dir, Setup(defaultRoute = BLOCK, home = Home())) }
        println("MATRIX blocked-default-is-refused-by-the-compiler ${if (blockDefault.isFailure) "ok ${blockDefault.exceptionOrNull()!!.message}" else "FAILED"}")

        assertEquals("cases the engine refused:\n" + failures.joinToString("\n"), emptyList<String>(), failures)
        assertTrue("a BLOCK default must not compile", blockDefault.isFailure)
        dir.deleteRecursively()
    }
}
