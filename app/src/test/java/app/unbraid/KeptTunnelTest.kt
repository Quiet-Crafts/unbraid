package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.WgLink
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.KEEP_TUNNEL
import app.unbraid.vpn.KeptTunnel
import app.unbraid.vpn.TunSpec
import app.unbraid.vpn.TunState
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.confirmedExit
import app.unbraid.vpn.emptyTunnel
import app.unbraid.vpn.sameConnection
import java.io.File
import java.lang.reflect.Modifier
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** When an engine started again goes on with the tunnel in place ([KeptTunnel]), and when it gets a new one. */
class KeptTunnelTest {
    private val spec = TunSpec(9000, listOf("172.19.0.1" to 30), listOf("172.19.0.2"), listOf("corp.ts.net"), listOf("0.0.0.0" to 0), listOf("192.168.0.0" to 16), emptyList(), listOf("com.a", "com.b"))
    private val state = TunState(spec, mapOf("com.a" to 10001, "com.b" to 10002), 4, false, 3)
    private val kept = KeptTunnel<Any>(on = true)
    private val tunnel = Any()
    private var asked = 0
    private fun take(tunnel: Any? = this.tunnel, state: TunState? = this.state, now: Long = 1_000, ours: () -> Boolean = { true }) = kept.take(tunnel, state, now, { asked++; ours() })
    /** An engine runs on [tunnel], and the next one is being started since 1000 - [ago]. */
    private fun next(ago: Long = 0) { ran(); kept.starting(1_000 - ago) }
    /** One start that went well, up to its tunnel. */
    private fun ran(k: KeptTunnel<Any> = kept, state: TunState = this.state, refused: Set<String> = emptySet()) { k.starting(0); k.opened(tunnel, state, refused) }

    @Test fun theSameTunnelStaysOverAnyNumberOfStarts() {
        kept.starting(1_000); assertFalse("nothing was built yet", take())
        repeat(20) { next(); assertTrue("start $it", take(state = state.copy(spec = spec.copy()))) }
        assertEquals(20, asked)
    }

    /** One changed value each, for every value there is: a new one that isn't in this table fails the count. */
    @Test fun everyDifferenceGetsANewTunnel() {
        val specs = listOf(spec.copy(mtu = 1280), spec.copy(addresses = spec.addresses + ("100.64.0.5" to 32)), spec.copy(dns = emptyList()), spec.copy(search = emptyList()),
            spec.copy(routes = spec.routes + ("192.168.7.0" to 24)), spec.copy(excluded = emptyList()), spec.copy(only = listOf("com.a")), spec.copy(leftOut = listOf("com.a")))
        val states = listOf(state.copy(spec = specs[0]), state.copy(ids = state.ids + ("com.b" to 10009)), state.copy(counted = 5), state.copy(lockdown = true), state.copy(block = 4))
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

    @Test fun theAppPreviewNeedsTheSameEngineAndNetwork() {
        val vpn = VpnState(VpnState.Phase.On, engine = 4)
        assertTrue(vpn.sameConnection(4, 21, 21, false))
        assertFalse(vpn.copy(lockdown = true).sameConnection(4, 21, 21, false))
        assertFalse(vpn.sameConnection(4, 21, 21, true))
        assertFalse(vpn.restarted(5).sameConnection(4, 21, 21, false))
        assertFalse(vpn.sameConnection(4, 21, 22, false))
        assertFalse(vpn.sameConnection(4, 21, null, false))
        assertFalse(vpn.copy(phase = VpnState.Phase.Paused).sameConnection(4, 21, 21, false))
    }

    @Test fun theAppPreviewWaitsForTheConfiguredExitAfterATest() {
        val vpn = VpnState(VpnState.Phase.On, tsRouting = Compiler.TailscaleRouting("Exit", setOf("work")))
        assertTrue(vpn.confirmedExit("work", "Exit", false, false, 1, 1))
        assertFalse(vpn.confirmedExit("work", "Other", false, false, 1, 1))
        assertFalse(vpn.confirmedExit("other", "Exit", false, false, 1, 1))
        assertFalse(vpn.confirmedExit("work", "Exit", true, false, 1, 1))
        assertFalse(vpn.confirmedExit("work", "Exit", false, true, 1, 1))
        assertFalse(vpn.confirmedExit("work", "Exit", false, false, 1, 2))
    }

    @Test fun onlyTheInstalledTunnelCanConfirmAnAppIsOutside() {
        ran()
        assertEquals(true, kept.excludes(tunnel, 10001))
        assertEquals(false, kept.excludes(tunnel, 10003))
        assertNull(kept.excludes(Any(), 10001))
        kept.starting(1_000)
        assertNull(kept.excludes(tunnel, 10001))
        assertTrue(take())
        kept.opened(tunnel, state, setOf("com.a"))
        assertNull(kept.excludes(tunnel, 10001))
    }

    @Test fun aNoteServesOneStart() {
        next(); assertTrue(take()); assertFalse("a second tunnel in one start", take())
        next(); kept.starting(1_000); assertFalse("a start after one that opened no tunnel", take())
    }

    /** Whatever put another tunnel in place, or none, wrote no note for it. */
    @Test fun aFailedStartLeavesNoNote() {
        next(); assertEquals("a start that goes well", 7, kept.start(1_000) { kept.opened(tunnel, state, emptySet()); 7 })
        kept.starting(1_000); assertTrue(take())
        for (opened in listOf(false, true)) {
            ran()
            val failed = runCatching { kept.start(1_000) { if (opened) kept.opened(tunnel, state, emptySet()); error("refused") } }
            assertEquals("refused", failed.exceptionOrNull()?.message)
            assertFalse("failed at once, tunnel opened: $opened", take())
            kept.starting(1_000); assertFalse("the start after it, tunnel opened: $opened", take())
        }
    }

    /** The engine ends by itself, or Android takes the VPN away, at any moment of a start: before the question, after it, after the tunnel is open. */
    @Test fun aStartEndedInTheMiddleLeavesNoNote() {
        for (at in 0..2) {
            next()
            if (at == 0) kept.forget()
            assertEquals("ended at $at", at > 0, take())
            if (at == 1) kept.forget()
            kept.opened(tunnel, state, emptySet())
            if (at == 2) kept.forget()
            kept.starting(1_000); assertFalse("the start after it, ended at $at", take())
            kept.opened(tunnel, state, emptySet()); kept.starting(1_000); assertTrue("and the one after that, ended at $at", take())
        }
    }

    /** What Android knows of the tunnel has to be known here: else the next start builds a new one, which tries again. */
    @Test fun aTunnelAndroidMayKnowOtherwiseIsNotNoted() {
        fun keeps(s: TunState, refused: Set<String> = emptySet()): Boolean { ran(state = s, refused = refused); kept.starting(1_000); return take(state = s) }
        assertTrue(keeps(state))
        assertFalse("its Builder refused an installed app", keeps(state, setOf("com.b")))
        assertFalse("an app left out has no user id, then and now", keeps(state.copy(ids = state.ids - "com.b")))
        assertFalse("the only apps inside, whose user ids aren't compared", keeps(state.copy(spec = spec.copy(only = listOf("com.a")))))
        assertTrue("the next one", keeps(state))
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
        fun keeps(k: KeptTunnel<Any>): Boolean { ran(k); k.starting(1_000); return k.take(tunnel, state, 1_000, { asked++; true }) }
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

    /** Each only after a yes of the one before, and none once the note is forgotten: the last one's yes is never taken back. */
    @Test fun theQuestionsAreAskedInTheirOrder() {
        for (no in 0..3) for (forget in listOf(false, true)) {
            next(); val order = ArrayList<Int>()
            val questions = Array(3) { n -> { order += n; if (n == no && forget) kept.forget(); n != no || forget } }
            assertEquals("$no, forgotten: $forget", no == 3 || forget && no == 2, kept.take(tunnel, state, 1_000, *questions))
            assertEquals("$no, forgotten: $forget", (0..minOf(no, 2)).toList(), order)
        }
    }

    /** Android's main thread may be the one that forgets, while the question is still being answered. */
    @Test fun forgettingNeverWaitsForTheQuestion() {
        next()
        assertTrue(take { val other = Thread { kept.forget() }; other.start(); other.join(5_000); !other.isAlive })
        kept.opened(tunnel, state, emptySet()); kept.starting(1_000); assertFalse(take())
    }

    @Test fun anEngineClosedOnItsOwnLeavesNoNote() {
        ran(); kept.forget(); kept.starting(1_000); assertFalse(take())
        next(); kept.forget(); assertFalse(take())
    }

    // ---- a kept tunnel starts empty -----------------------------------------------------------------

    /** A tunnel with [waiting] packets in it, whose read fails once [failsAfter] have come out. A read with nothing there would wait. */
    private inner class Filled(var waiting: Int, val failsAfter: Int = -1) {
        var takenOut = 0
        fun empty() = emptyTunnel({ waiting > 0 || takenOut == failsAfter }) {
            if (takenOut == failsAfter) error("gone")
            assertTrue("read with nothing there", waiting > 0); waiting--; takenOut++; 40
        }
        /** As the service asks: the emptying last, after what the [engine] answers. */
        fun keeps(state: TunState? = this@KeptTunnelTest.state, now: Long = 1_000, tunnel: Any? = this@KeptTunnelTest.tunnel, k: KeptTunnel<Any> = kept, engine: () -> Boolean = { true }) =
            k.take(tunnel, state, now, engine, { empty(); true })
    }

    @Test fun emptyingStopsWhenNothingIsLeft() {
        for (n in listOf(0, 1, 37, 499, 500)) Filled(n).run { assertEquals(n, empty()); assertEquals(0, waiting) }
    }

    /** Apps may go on sending: then it still ends. */
    @Test fun emptyingTakesNoMoreThanATunnelHolds() {
        val busy = Filled(100_000)
        assertEquals(500, busy.empty()); assertEquals(500, busy.takenOut)
    }

    @Test fun aTunnelThatCannotBeEmptiedIsReplaced() {
        for (after in listOf(0, 3, 10)) { next(); val t = Filled(10, failsAfter = after); assertFalse("failed after $after", t.keeps()); assertEquals(after, t.takenOut) }
        next(); assertFalse("a read that gives nothing", kept.take(tunnel, state, 1_000, { emptyTunnel({ true }) { 0 }; true }))
        next(); assertFalse("no plain answer", kept.take(tunnel, state, 1_000, { emptyTunnel({ error("not readable") }) { 40 }; true }))
    }

    /** Only once everything else has said yes, and never when a new one is built. */
    @Test fun onlyATunnelThatStaysIsEmptied() {
        val off = KeptTunnel<Any>(on = false)
        val built = mapOf<String, (Filled) -> Boolean>(
            "something differs" to { it.keeps(state = state.copy(counted = 5)) },
            "a slow start" to { it.keeps(now = 1_000 + KeptTunnel.LIMIT) },
            "another tunnel" to { it.keeps(tunnel = Any()) },
            "none in place" to { it.keeps(tunnel = null) },
            "no input" to { it.keeps(state = null) },
            "the engine says no" to { it.keeps { false } },
            "the engine can't say" to { it.keeps { error("stopping") } },
            "ended right after the engine's yes" to { it.keeps { kept.forget(); true } },
            "switched off" to { ran(off); off.starting(1_000); it.keeps(k = off) },
        )
        for ((what, stays) in built) { next(); val t = Filled(5); assertFalse(what, stays(t)); assertEquals(what, 0, t.takenOut) }
        next(); val t = Filled(5); assertTrue(t.keeps()); assertEquals(5, t.takenOut)
    }

    /** By the service's text, to its end: asked first each time, without waiting. Nothing closes the tunnel, which goes on to the engine, and a failure is passed on. */
    @Test fun theTunnelStaysOpenWhileItIsEmptied() {
        val emptied = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText().substringAfter("private fun emptied(", "").substringBefore("private fun uidOf(").trimEnd()
        assertTrue(emptied, emptied.endsWith("emptyTunnel({ Os.poll(asked, 0) > 0 && (asked[0].revents == asked[0].events || error(\"not readable\")) }) { Os.read(tunnel.fileDescriptor, packet, 0, mtu) }\n" +
            "    }.onFailure { Log.w(TAG, \"tunnel not emptied: \${logLine(it)}\") }.getOrThrow()"))
        assertFalse(emptied, Regex("[cC]lose|Stream|detach|\\.use\\b").containsMatchIn(emptied))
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
        Compiler.searchDomains(i), TunState(spec, state.ids, state.counted, i).let { it.lockdown to it.block })

    /** What people change most, and what the app does by itself, leaves the tunnel alone; the config itself does change. */
    @Test fun anOrdinaryReloadKeepsTheTunnel() {
        val ordinary = mapOf(
            "another server" to input(n = 2),
            "an app to another route" to input(setup.copy(apps = setup.apps + ("com.a" to "nl"))),
            "an app added to a route" to input(setup.copy(apps = setup.apps + ("com.c" to "us"))),
            "another default" to input(setup.copy(defaultRoute = "us")),
            "a website" to input(setup.copy(sites = mapOf("site.example" to "us"))),
            "a route with no tunnel now" to input(blocked = setOf("us")),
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

    /** A switch of profiles comes down to who stays outside, and whether anyone is on Block. */
    @Test fun aProfileWithTheSameAppsOutsideKeepsTheTunnel() {
        val away = Profile("Away", "us", mapOf("com.a" to "nl", "com.b" to DIRECT, "com.c" to "us"))
        fun switched(to: Profile): Setup = setup.copy(profiles = listOf(Profile("Home", "nl", setup.apps), to), profile = "Home").use(to.name).also { assertEquals(to.name, it.profile) }
        assertNotEquals(Compiler.compile(input()), Compiler.compile(input(switched(away))))
        assertEquals(tunnel(input()), tunnel(input(switched(away))))
        for ((what, apps) in mapOf("one more outside" to away.apps + ("com.c" to DIRECT), "none outside" to away.apps - "com.b", "one on Block" to away.apps + ("com.c" to BLOCK)))
            assertNotEquals(what, tunnel(input()), tunnel(input(switched(away.copy(apps = apps)))))
    }

    /** Android keeps the names it remembers over a new tunnel too, so a changed DNS rule alone doesn't need one. */
    @Test fun aDnsRuleKeepsTheTunnel() {
        fun rules(vararg r: DnsRule) = input(setup.copy(prefs = Prefs(dnsRules = r.toList())))
        val rule = DnsRule("lan.example", "10.0.0.53", "ts")
        assertNotEquals(Compiler.compile(rules()), Compiler.compile(rules(rule)))
        assertEquals("a new one", tunnel(rules()), tunnel(rules(rule)))
        assertEquals("another server", tunnel(rules(rule)), tunnel(rules(rule.copy(server = "10.0.0.54"))))
        assertNotEquals("the next block of stand-in addresses", tunnel(input()), tunnel(input(block = 4)))
        assertNotEquals("the tailnet's name, which Android is told", tunnel(input()), tunnel(input(suffix = "other.ts.net")))
    }

    // ---- how the service uses it ------------------------------------------------------------------

    /** The service can't run here: its own text says that every start and close goes through [KeptTunnel], and openTun asks it. */
    @Test fun theServiceAsksEverywhere() {
        val vpn = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        fun body(start: String) = vpn.substringAfter(start, "").substringBefore("\n    }\n").also { assertTrue(start, it.isNotEmpty()) }
        fun inOrder(where: String, vararg parts: String) { var at = -1; val b = body(where); for (p in parts) { val next = b.indexOf(p, at + 1); assertTrue("$where: $p", next > at); at = next } }
        assertEquals("the VPN's and a server check's own", 2, Regex("\\.startOrReloadService\\(").findAll(vpn).count())
        inOrder("private fun startEngine(", "kept.start(SystemClock.elapsedRealtime()) { srv.startOrReloadService(json, OverrideOptions()) }")
        assertEquals("every start clears up after itself", 1, Regex("kept\\.start(ing)?\\(").findAll(vpn).count())
        assertEquals("three starts", 3, Regex("(?<!fun )\\bstartEngine\\(").findAll(vpn).count())
        // One closes the server that never ran an engine, one a server check's own.
        assertEquals(3, Regex("\\.closeService\\(").findAll(vpn).count()); assertTrue("runCatching { it.closeService() }; runCatching { it.close() }; throw e" in vpn)
        inOrder("private fun closeEngine(", "kept.forget()", "server?.closeService()")
        inOrder("override fun serviceStop() {", "kept.forget()", "stoppedOutside("); inOrder("override fun onRevoke() {", "kept.forget()", "stoppedOutside(")
        assertEquals("the hold's end, a stop and the cleanup", 3, Regex("(?<!fun )\\bcloseEngine\\(").findAll(vpn).count())

        val open = "\n    override fun openTun("
        inOrder(open, "checkPolicy()", "val counted = installs.get()", "fun userIds() = out.associateWith(::uidOf)", "val ids = userIds()",
            // The user ids once more, then Android's answer, then the engine's. Emptied only after its yes, and last: then nothing else is built.
            "interim == null && kept.take(it, made, SystemClock.elapsedRealtime(), { userIds() == ids && out.all(::allowed) }, { setUnderlyingNetworks(null) }, { checkPolicy(); o.keepTunnel() },",
            "{ takenOut = emptied(it, spec.mtu); true }) }", "Log.i(TAG, \"tunnel ", "checkPolicy()", "kept.opened(stays, made, emptySet())", "return stays.fd",
            "establish(out)", "val after = userIds()", "checkPolicy()", "if (made != null && changed.isEmpty()) kept.opened(pfd, made, refused)", "return pfd.fd")
        // Under Block a tunnel that left out other apps is built once more, before it is noted: one kept as it came would
        // stay the one its apps can't receive from (issue 28).
        inOrder(open, "swapped = leftOut.isNotEmpty() && excluded != leftOut", "establish(out)", "establish(out - changed)", "if (swapped && isLockdownEnabled) {",
            "pfd = establish(leftOut).also { tun?.close(); tun = it }", "kept.opened(pfd, made, refused)")
        // And one Android swapped by itself, Block just turned on with nothing else changed, gets a new tunnel too.
        inOrder("private fun apply(", "val fresh = json != lastGood || counted != builtInstalls || input.lockdown != lastInput?.lockdown")
        assertTrue("val made = policy.input?.let { TunState(spec, ids, counted, it) }" in body(open))
        assertEquals("the engine is asked in one place", 1, Regex("\\bkeepTunnel\\(").findAll(vpn).count())
        assertEquals("and so is the emptying", 1, Regex("(?<!fun )\\bemptied\\(").findAll(vpn).count())
        assertEquals(1, Regex("kept\\.take\\(").findAll(vpn).count()); assertEquals(2, Regex("kept\\.opened\\(").findAll(vpn).count())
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
        assertEquals("only as the question, here and for the tunnel that blocks", 2, said("setUnderlyingNetworks")); assertEquals(2, vpn.split("setUnderlyingNetworks(null)").size - 1)
        // An app the Builder of this very tunnel refused is remembered, so that no such tunnel is noted.
        assertTrue(calls.any { it.trim() == "t.leftOut.forEach { if (runCatching { b.addDisallowedApplication(it) }.isFailure) refused += it }" })
        inOrder(open, "refused.clear()", "val builder = builder(spec.copy(leftOut = excluded))")
        // Of this instance of the service only: another has its own engine and tunnel.
        assertTrue("\n    private val kept = KeptTunnel<android.os.ParcelFileDescriptor>()\n" in vpn); assertFalse("KeptTunnel" in body("\n    companion object {"))
        assertEquals("one Builder here, one for the tunnel that blocks", 2, Regex("(?<![.\\w])Builder\\(\\)").findAll(vpn).count())
        assertTrue("val builder = builder(spec.copy(leftOut = excluded))" in body(open))
    }

    /** By its text: a VPN that Android took away stays away until the next connection. */
    @Test fun aVpnTakenAwayIsNotSetUpAgain() {
        val vpn = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        fun body(start: String, end: String = "\n    }\n") = vpn.substringAfter(start, "").substringBefore(end).also { assertTrue(start, it.isNotEmpty()) }
        fun inOrder(where: String, text: String, vararg parts: String) { var at = -1; for (p in parts) { val next = text.indexOf(p, at + 1); assertTrue("$where: $p", next > at); at = next } }
        assertTrue("\n    private val taken get() = revokedSession == session\n" in vpn)
        val open = body("\n    override fun openTun(")
        // A tunnel is built under the existing permission. Only Resume and Android's Always-on start prepare here.
        inOrder("openTun", open, "fun checkPolicy() {", "if (taken) error(", "        checkPolicy()", "fun establish(", "checkPolicy()", "builder.establish() ?: error(", "try { checkPolicy() }",
            "if (destroyed || taken || tunPolicy !== policy) pfd.close()", "if (stays != null && made != null) {", "checkPolicy()", "return stays.fd")
        assertEquals(1, Regex("""\bprepare\(""").findAll(vpn).count())
        inOrder("start", body("override fun onStartCommand("), "val requested = intent?.action == ACTION_RESUME || intent?.action == VpnService.SERVICE_INTERFACE",
            "val consent = !requested || vpnReady()")
        assertTrue("service(2, Intent(ACTION_RESUME))" in vpn)
        assertTrue("connect(AfterUpdate.RESUME)" in body("private fun pause("))
        assertTrue("connect(AfterUpdate.refused(" in body("private fun handle("))
        val block = body("private fun block(): Boolean {")
        inOrder("block", block, "kept.forget()", "        if (taken) return false", "            if (taken) return false", "blockingTun(out) ?: return false", "if (taken) { b.close(); return false }", "tun = b",
            "tun != null && !taken && runCatching { setUnderlyingNetworks(null) }")
        assertFalse("prepare(" in block)
        inOrder("onRevoke", body("override fun onRevoke() {"), "revokedSession = mine", "kept.forget()", "stoppedOutside(")
        // The next connection has a number of its own, whether the one taken away was still on or not.
        inOrder("connect", body("private fun connect("), "if (state.value.phase == VpnState.Phase.Off) session++", "Compiler.")
        assertTrue("\n        session++\n" in body("private fun stopEngine("))
    }
}
