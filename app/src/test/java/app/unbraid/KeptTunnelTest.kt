package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.WgLink
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.KEEP_TUNNEL
import app.unbraid.vpn.KeptTunnel
import app.unbraid.vpn.TunSpec
import app.unbraid.vpn.TunState
import app.unbraid.vpn.rememberedNames
import java.io.File
import java.lang.reflect.Modifier
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** When an engine started again goes on with the tunnel in place ([KeptTunnel]), and when it gets a new one. */
class KeptTunnelTest {
    private val spec = TunSpec(9000, listOf("172.19.0.1" to 30), listOf("172.19.0.2"), "corp.ts.net", listOf("0.0.0.0" to 0), listOf("192.168.0.0" to 16), emptyList(), listOf("com.a", "com.b"))
    private val state = TunState(spec, mapOf("com.a" to 10001, "com.b" to 10002), 4, false, listOf("corp.ts.net", true))
    private val kept = KeptTunnel<Any>(on = true)
    private val tunnel = Any()
    private var asked = 0
    private fun take(tunnel: Any? = this.tunnel, state: TunState? = this.state, now: Long = 1_000, ours: () -> Boolean = { true }) = kept.take(tunnel, state, now) { asked++; ours() }
    /** An engine runs on [tunnel], and the next one is being started since 1000 - [ago]. */
    private fun next(ago: Long = 0) { kept.opened(tunnel, state); kept.starting(1_000 - ago) }

    @Test fun theSameTunnelStaysOverAnyNumberOfStarts() {
        kept.starting(1_000); assertFalse("nothing was built yet", take())
        repeat(20) { next(); assertTrue("start $it", take(state = state.copy(spec = spec.copy()))) }
        assertEquals(20, asked)
    }

    /** One changed value each, for every value there is: a new one that isn't in this table fails the count. */
    @Test fun everyDifferenceGetsANewTunnel() {
        val specs = listOf(spec.copy(mtu = 1280), spec.copy(addresses = spec.addresses + ("100.64.0.5" to 32)), spec.copy(dns = emptyList()), spec.copy(search = null),
            spec.copy(routes = spec.routes + ("192.168.7.0" to 24)), spec.copy(excluded = emptyList()), spec.copy(only = listOf("com.a")), spec.copy(leftOut = listOf("com.a")))
        val states = listOf(state.copy(spec = specs[0]), state.copy(ids = state.ids + ("com.b" to 10009)), state.copy(counted = 5), state.copy(lockdown = true), state.copy(names = listOf("corp.ts.net", false)))
        fun values(c: Class<*>) = c.declaredFields.count { !Modifier.isStatic(it.modifiers) && !it.isSynthetic }
        assertEquals(values(TunSpec::class.java), specs.distinct().size)
        assertEquals(values(TunState::class.java), states.distinct().size)
        // The order counts, and so does a prefix alone.
        val more = listOf(spec.copy(leftOut = spec.leftOut.reversed()), spec.copy(addresses = listOf("172.19.0.1" to 31)))
        for (s in states + (specs + more).map { state.copy(spec = it) } + state.copy(ids = state.ids - "com.b")) {
            next(); assertFalse("$s", take(state = s))
        }
        assertEquals("Android asked although it differs", 0, asked)
    }

    @Test fun aNoteServesOneStart() {
        next(); assertTrue(take()); assertFalse("a second tunnel in one start", take())
        next(); kept.starting(1_000); assertFalse("a start after one that opened no tunnel", take())
        // One that opened its tunnel and failed later closed its engine: the next may go on with that tunnel.
        next(); assertTrue(take()); next(); assertTrue(take())
    }

    /** Whatever put another tunnel in place, or none, wrote no note for it. */
    @Test fun aFailedStartLeavesNoNote() {
        next(); assertEquals("a start that goes well", 7, kept.start(1_000) { kept.opened(tunnel, state); 7 })
        kept.starting(1_000); assertTrue(take())
        for (opened in listOf(false, true)) {
            kept.opened(tunnel, state)
            val failed = runCatching { kept.start(1_000) { if (opened) kept.opened(tunnel, state); error("refused") } }
            assertEquals("refused", failed.exceptionOrNull()?.message)
            assertFalse("failed at once, tunnel opened: $opened", take())
            kept.starting(1_000); assertFalse("the start after it, tunnel opened: $opened", take())
        }
    }

    /** No config lists the only apps inside, and their user ids aren't compared: such a tunnel never stays. */
    @Test fun aListOfTheOnlyAppsInsideGetsANewTunnel() {
        val only = state.copy(spec = spec.copy(only = listOf("com.a")))
        kept.opened(tunnel, only); kept.starting(1_000)
        assertFalse(take(state = only)); assertEquals(0, asked)
    }

    @Test fun aNoteIsForItsOwnTunnelOnly() {
        next(); assertFalse(take(tunnel = Any()))
        next(); assertFalse(take(tunnel = null))
        next(); assertFalse("an engine with no input, which refuses everything", take(state = null))
        assertEquals(0, asked)
    }

    /** The engine closes the one before it within its limit or leaves it to the background: below that limit here, by its own patch. */
    @Test fun aSlowStartGetsANewTunnel() {
        next(ago = KeptTunnel.LIMIT - 1); assertTrue(take())
        next(ago = KeptTunnel.LIMIT); assertFalse(take())
        next(ago = 60_000); assertFalse(take())
        val limit = Regex("(?m)^\\+var instanceUseLimit = (\\d+) \\* time\\.Second$").findAll(File("../tools/sing-box-teardown.patch").readText()).single().groupValues[1]
        assertTrue(KeptTunnel.LIMIT <= limit.toLong() * 1000 - 100)
    }

    @Test fun switchedOffEveryStartGetsANewTunnel() {
        fun keeps(k: KeptTunnel<Any>): Boolean { k.opened(tunnel, state); k.starting(1_000); return k.take(tunnel, state, 1_000) { asked++; true } }
        val off = KeptTunnel<Any>(on = false)
        repeat(3) { assertFalse(keeps(off)) }
        assertEquals("Android asked although it's off", 0, asked)
        assertTrue(keeps(KeptTunnel(on = true)))
        assertEquals("the service's own goes by the constant", KEEP_TUNNEL, keeps(KeptTunnel()))
        assertTrue("KeptTunnel<android.os.ParcelFileDescriptor>()" in File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText())
    }

    @Test fun aStartSaysHowLongItTook() {
        kept.starting(1_000); assertEquals(312L, kept.waited(1_312))
        assertFalse(take()); assertEquals("asked for or not", 400L, kept.waited(1_400))
    }

    @Test fun androidHasTheLastWord() {
        next(); assertFalse(take { false })
        next(); assertFalse(take { throw IllegalStateException("gone") })
        next(); assertTrue(take())
    }

    @Test fun anEngineClosedOnItsOwnLeavesNoNote() {
        kept.opened(tunnel, state); kept.forget(); kept.starting(1_000); assertFalse(take())
        next(); kept.forget(); assertFalse(take())
    }

    // ---- what changes the tunnel, by the config ---------------------------------------------------

    private val key = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private fun server(id: String, n: Int = 1) = Server("$id #$n", "$id$n.example", "203.0.113.$n", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10)
    private fun links(n: Int = 1) = listOf("nl", "us").associateWith { WgLink(server(it, n), Nord.peer(server(it, n), key)) }
    private val setup = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"))), defaultRoute = "nl",
        apps = mapOf("com.a" to "us", "com.b" to DIRECT), home = Home(tailscale = true))
    private fun input(s: Setup = setup, n: Int = 1, lockdown: Boolean = false, suffix: String? = "corp.ts.net", blocked: Set<String> = emptySet(), block: Int = 3, inbound: Compiler.Inbound? = null) =
        Compiler.Input(s, links(n) - blocked, "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db", suffix, n to "pw", block, blocked, inbound = inbound)
    /** The tunnel as the engine is told of it, and what else the note holds of [i]. */
    private fun tunnel(i: Compiler.Input) = Triple(Json.parseToJsonElement(Compiler.compile(i)).jsonObject["inbounds"]!!.jsonArray.map { it.jsonObject }.single { "\"tun\"" in it["type"].toString() },
        Compiler.searchDomain(i), TunState(spec, state.ids, state.counted, i).let { it.lockdown to it.names })

    /** What people change most, and what the app does by itself, leaves the tunnel alone; the config itself does change. */
    @Test fun anOrdinaryReloadKeepsTheTunnel() {
        val ordinary = mapOf(
            "another server" to input(n = 2),
            "an app to another route" to input(setup.copy(apps = setup.apps + ("com.a" to "nl"))),
            "an app added to a route" to input(setup.copy(apps = setup.apps + ("com.c" to "us"))),
            "another default" to input(setup.copy(defaultRoute = "us")),
            "a website" to input(setup.copy(sites = mapOf("site.example" to "us"))),
            "a route with no tunnel now" to input(blocked = setOf("us")),
            "the next block of stand-in addresses" to input(block = 4),
            "a list of blocked websites" to input(setup.copy(sites = (1..50).associate { "ads$it.example" to BLOCK })),
            "a filter for apps on a route" to input(setup.copy(prefs = Prefs(filter = Filter("own", "tls://dns.example", routes = true)))),
        )
        for ((what, i) in ordinary) {
            assertNotEquals(what, Compiler.compile(input()), Compiler.compile(i))
            assertEquals(what, tunnel(input()), tunnel(i))
        }
        val noLan = setup.copy(prefs = Prefs(lan = false))
        assertEquals("an app to Block", tunnel(input(noLan)), tunnel(input(noLan.copy(apps = setup.apps + ("com.a" to BLOCK)))))
        val blocks = setup.copy(apps = setup.apps + ("com.a" to BLOCK))
        assertEquals("a second app to Block", tunnel(input(blocks)), tunnel(input(blocks.copy(apps = blocks.apps + ("com.c" to BLOCK)))))
    }

    /** All the engine is told of the tunnel: something new here has to be compared too, if Android gets it. */
    @Test fun theConfigSaysNothingElseOfTheTunnel() {
        val known = setOf("type", "tag", "address", "mtu", "auto_route", "strict_route", "stack", "udp_timeout", "route_address", "route_exclude_address", "exclude_package")
        val inbound = Compiler.Inbound.of("100.64.0.5", null, "n1", 7, 1)!!
        assertEquals(known, tunnel(input()).first.keys)
        for (i in listOf(input(inbound = inbound), input(lockdown = true), input(setup.copy(prefs = Prefs(lan = false))))) assertTrue((tunnel(i).first.keys - known).isEmpty())
    }

    @Test fun whatChangesTheTunnelGetsANewOne() {
        val inbound = Compiler.Inbound.of("100.64.0.5", null, "n1", 7, 1)!!
        val changed = mapOf(
            "an app to Direct" to input(setup.copy(apps = setup.apps + ("com.a" to DIRECT))),
            "an app off Direct" to input(setup.copy(apps = setup.apps - "com.b")),
            "the local network" to input(setup.copy(prefs = Prefs(lan = false))),
            "an app to Block, which keeps the local network inside" to input(setup.copy(apps = setup.apps + ("com.a" to BLOCK))),
            "Block connections" to input(lockdown = true),
            "a filter for apps on Direct" to input(setup.copy(prefs = Prefs(filter = Filter("own", "tls://dns.example", directApps = true)))),
            "incoming connections" to input(inbound = inbound),
        )
        for ((what, i) in changed) assertNotEquals(what, tunnel(input()).first, tunnel(i).first)
        assertNotEquals("another tailnet address", tunnel(input(inbound = inbound)).first, tunnel(input(inbound = Compiler.Inbound.of("100.64.0.6", null, "n1", 7, 2)!!)).first)
        assertEquals("the same one", tunnel(input(inbound = inbound)), tunnel(input(setup.copy(defaultRoute = "us"), inbound = inbound)))
    }

    @Test fun whatDecidesRememberedNamesGetsANewOne() {
        val rule = DnsRule("lan.example", "10.0.0.53", "ts")
        fun names(s: Setup = setup, suffix: String? = "corp.ts.net") = input(s, suffix = suffix).rememberedNames()
        for ((what, n) in mapOf("tailnet" to names(suffix = "other.ts.net"), "no tailnet" to names(suffix = null), "local network" to names(setup.copy(prefs = Prefs(lan = false))), "the local network of blocked apps" to names(setup.copy(prefs = Prefs(blockLan = false))),
            "a DNS rule" to names(setup.copy(prefs = Prefs(dnsRules = listOf(rule)))))) assertNotEquals(what, names(), n)
        assertNotEquals("a DNS rule's server", names(setup.copy(prefs = Prefs(dnsRules = listOf(rule)))), names(setup.copy(prefs = Prefs(dnsRules = listOf(rule.copy(server = "10.0.0.54"))))))
        val proxied = setup.copy(routes = setup.routes + Route("socks", socks5 = Socks5Profile("Companion", "127.0.0.1", 10808, "com.proxy", "a".repeat(64))),
            apps = setup.apps + mapOf("com.a" to "socks", "com.proxy" to DIRECT))
        assertEquals(setOf("com.proxy"), input(proxied).socksCompanions)
        assertNotEquals("a proxy app, which asks the phone's own DNS", names(), names(proxied))
        assertEquals("a filter, a website, a default", names(), names(setup.copy(prefs = Prefs(filter = Filter("own", "tls://dns.example", routes = true)), sites = mapOf("site.example" to "us"), defaultRoute = "us")))
    }

    // ---- how the service uses it ------------------------------------------------------------------

    /** The service can't run here: its own text says that every start and close goes through [KeptTunnel], and openTun asks it. */
    @Test fun theServiceAsksEverywhere() {
        val vpn = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        fun body(start: String) = vpn.substringAfter(start, "").substringBefore("\n    }\n").also { assertTrue(start, it.isNotEmpty()) }
        fun inOrder(where: String, vararg parts: String) { var at = -1; val b = body(where); for (p in parts) { val next = b.indexOf(p, at + 1); assertTrue("$where: $p", next > at); at = next } }
        assertEquals(1, Regex("\\.startOrReloadService\\(").findAll(vpn).count())
        inOrder("private fun startEngine(", "kept.start(SystemClock.elapsedRealtime()) { srv.startOrReloadService(json, OverrideOptions()) }")
        assertEquals("every start clears up after itself", 1, Regex("kept\\.start(ing)?\\(").findAll(vpn).count())
        assertEquals("three starts", 3, Regex("(?<!fun )\\bstartEngine\\(").findAll(vpn).count())
        // One closes the server that never ran an engine.
        assertEquals(2, Regex("\\.closeService\\(").findAll(vpn).count()); assertTrue("runCatching { it.closeService() }; runCatching { it.close() }; throw e" in vpn)
        inOrder("private fun closeEngine(", "kept.forget()", "server?.closeService()")
        assertEquals("the hold's end, a stop and the cleanup", 3, Regex("(?<!fun )\\bcloseEngine\\(").findAll(vpn).count())

        val open = "override fun openTun("
        inOrder(open, "prepare(this) != null", "val counted = installs.get()", "associateWith(::uidOf)", "interim == null && kept.take(it, made, ", "setUnderlyingNetworks(null)",
            "stays ?: establish(out)", "val after = out.associateWith(::uidOf)", "checkPolicy()", "if (made != null && changed.isEmpty()) kept.opened(pfd, made)", "return pfd.fd")
        assertTrue("val made = policy.input?.let { TunState(spec, ids, counted, it) }" in body(open))
        assertEquals(1, Regex("kept\\.take\\(").findAll(vpn).count()); assertEquals(1, Regex("kept\\.opened\\(").findAll(vpn).count())
        // The Builder is told nothing that isn't compared: every value comes from the list, apart from three that never change.
        val builder = body(open).substringAfter("fun builder(t: TunSpec) = ").substringBefore("\n        }\n")
        assertTrue(builder.startsWith("Builder().setSession(\"\$APP\").setMetered(false).setMtu(t.mtu).also { b ->\n"))
        val calls = builder.lines().drop(1)
        assertEquals(TunSpec::class.java.declaredFields.count { !Modifier.isStatic(it.modifiers) && !it.isSynthetic } - 1, calls.size)
        for (c in calls) {
            assertTrue(c, Regex(" {12}t\\.\\w+\\??\\.(forEach|let) \\{ .*\\bb\\.\\w+\\(.*\\).* \\}").matches(c))
            assertFalse(c, Regex("\\b(o|out|policy|setup|spec|store)\\b").containsMatchIn(c))
        }
        // What else a Builder could be told is either always the same or never said, in the whole app: a new one belongs in TunSpec.
        val app = File("src/main/java").walk().filter { it.extension == "kt" }.joinToString("\n") { it.readText() }
        fun said(name: String) = Regex("\\b$name\\b").findAll(app).count()
        for (never in listOf("setHttpProxy", "allowBypass", "allowFamily", "setBlocking", "setConfigureIntent")) assertEquals(never, 0, said(never))
        assertEquals(2, app.split("Builder().setSession(\"\$APP\").setMetered(false)").size - 1)
        assertEquals(2, said("setSession")); assertEquals(2, said("setMetered"))
        assertEquals("only as the question", 1, said("setUnderlyingNetworks")); assertTrue("setUnderlyingNetworks(null)" in vpn)
        assertEquals("one Builder here, one for the tunnel that blocks", 2, Regex("(?<![.\\w])Builder\\(\\)").findAll(vpn).count())
        assertTrue("val builder = builder(spec.copy(leftOut = excluded))" in body(open))
    }
}
