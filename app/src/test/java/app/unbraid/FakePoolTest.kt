package app.unbraid

import app.unbraid.data.Filter
import app.unbraid.data.DIRECT
import app.unbraid.data.AppIdentity
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.FakePool
import app.unbraid.vpn.FakePool.Step
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import app.unbraid.data.BLOCK
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.VERSION
import app.unbraid.data.WgPeer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A compiled config refuses the fake IPs of every block but its own [block], before any rule can send a connection
 * anywhere: an address an app kept from an older table names nothing now, so it must never be routed by its address.
 * Called on every config the compiler tests build.
 */
fun assertRefusesOtherBlocks(c: JsonObject, block: Int = 0) {
    val rules = c["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
    val refuse = rules.indexOfFirst { it["ip_cidr"]?.jsonArray?.map { r -> r.jsonPrimitive.content } == Compiler.FAKE_RANGES - Compiler.FAKE_RANGES[block] }
    assertTrue("no rule refuses the other blocks", refuse >= 0)
    assertEquals("reject", rules[refuse]["action"]!!.jsonPrimitive.content)
    assertEquals(setOf("action", "ip_cidr", "no_drop"), rules[refuse].keys) // nothing narrows it to some apps or networks
    val fake = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }.single { it["type"]?.jsonPrimitive?.content == "fakeip" }
    assertEquals(Compiler.FAKE_RANGES[block], fake["inet4_range"]!!.jsonPrimitive.content)
    assertTrue(rules.take(refuse).all { it["action"]?.jsonPrimitive?.content in setOf("hijack-dns", "reject") })
    // The table lives in the cache file: without it the engine keeps the block with a table in memory, which starts
    // empty on every reload and hands out addresses apps still hold.
    val cache = c["experimental"]!!.jsonObject["cache_file"]!!.jsonObject
    assertEquals("true", cache["enabled"]?.jsonPrimitive?.content)
    assertEquals("true", cache["store_fakeip"]?.jsonPrimitive?.content)
}

class FakePoolTest {
    private val min = 60_000L

    @Test fun capacityIsWhatTheEngineHandsOutOfABlock() {
        // A /18 holds 16,384 addresses; the engine skips the network address and the one after it, and never hands out
        // the broadcast address.
        assertTrue(Compiler.FAKE_RANGES.all { it.endsWith("/18") })
        assertEquals(16_381, FakePool.CAPACITY)
    }

    /** Less than a quarter left moves: 4,095 of 16,381 is just under a quarter, 4,096 just over. */
    @Test fun lessThanAQuarterLeftIsLow() {
        assertEquals(Step.Rotate, FakePool.step(4_095, 10 * min))
        assertEquals(Step.Nothing, FakePool.step(4_096, 10 * min))
    }

    @Test fun plentyLeftOrNoEngineDoesNothing() {
        assertEquals(Step.Nothing, FakePool.step(FakePool.CAPACITY, 1_000))
        assertEquals(Step.Nothing, FakePool.step(4_096, 60 * min))
        assertEquals(Step.Nothing, FakePool.step(-1, null))
        assertEquals(Step.Nothing, FakePool.step(-1, 60 * min))
    }

    @Test fun runningLowMovesOnceTenMinutesHavePassed() {
        assertEquals(Step.Rotate, FakePool.step(4_095, 10 * min))
        assertEquals(Step.Rotate, FakePool.step(0, 10 * min + 1))
        assertEquals(Step.Rotate, FakePool.step(10, null))
    }

    @Test fun runningLowTooSoonWaitsAndSaysWhenLookupsFail() {
        assertEquals(Step.Wait, FakePool.step(4_095, 10 * min - 1))
        assertEquals(Step.Wait, FakePool.step(1, 0))
        assertEquals(Step.Exhausted, FakePool.step(0, 30_000))
    }

    /** The clock the spacing is measured on never goes back; if it did, the move must not wait for it forever. */
    @Test fun aClockThatWentBackNeverHoldsTheMoveForever() {
        assertEquals(Step.Rotate, FakePool.step(0, -1))
        assertEquals(Step.Rotate, FakePool.step(4_095, Long.MIN_VALUE))
        assertEquals(Step.Rotate, FakePool.step(4_095, Long.MAX_VALUE))
    }

    /** A low block waiting for the spacing is checked again when the spacing ends, not up to a whole interval later. */
    @Test fun theNextCheckComesWhenTheMoveIsDue() {
        assertEquals(1_000, FakePool.nextCheck(Step.Wait, 10 * min - 1_000))
        assertEquals(1_000, FakePool.nextCheck(Step.Exhausted, 10 * min - 1_000))
        assertEquals(Step.Rotate, FakePool.step(0, 10 * min - 1_000 + FakePool.nextCheck(Step.Exhausted, 10 * min - 1_000)))
        assertEquals(FakePool.EVERY, FakePool.nextCheck(Step.Wait, 0)) // far off: the usual interval
        assertEquals(FakePool.EVERY, FakePool.nextCheck(Step.Nothing, 10 * min - 1_000))
        assertEquals(FakePool.EVERY, FakePool.nextCheck(Step.Wait, null))
        assertEquals(1, FakePool.nextCheck(Step.Wait, 10 * min)) // never a sleep of 0 or less
    }

    /** At most one move per ten minutes, however long a flood keeps the block low, and a move always takes the next block. */
    @Test fun aFloodMovesAtMostOncePerSpacing() {
        var since: Long? = null
        var block = 3
        var moves = 0
        for (t in 0L until 60 * min step FakePool.EVERY) {
            if (FakePool.step(0, since?.let { t - it }) == Step.Rotate) { since = t; block = Compiler.nextBlock(block, false); moves++ }
        }
        assertEquals(6, moves)
        assertEquals(1, block) // 3 → 4 → 5 → 6 → 7 → 0 → 1
    }

    /** A reload reopens the running table only while its file is there; missing (length 0) or empty, a new block. */
    @Test fun aReloadKeepsTheTableOnlyWhileItsFileIsThere() {
        assertTrue(FakePool.keeps(true, 32_768))
        assertFalse(FakePool.keeps(true, 0)) // missing or emptied under the running engine
        assertFalse(FakePool.keeps(false, 32_768)) // no engine has it open: a new table anyway
        assertEquals(4, Compiler.nextBlock(3, FakePool.keeps(true, 0)))
        assertEquals(3, Compiler.nextBlock(3, FakePool.keeps(true, 1)))
    }

    /**
     * The size a reload decides by: a missing or empty file is 0 (a new block), one whose size can't be read is neither
     * missing nor fine and stops the reload before anything is given up. A delete that fails for any reason but "no
     * such file" fails too.
     */
    @Test fun aTableSizeThatCantBeReadIsAFailure() {
        val dir = kotlin.io.path.createTempDirectory().toFile()
        try {
            assertEquals(0L, app.unbraid.vpn.LookupTable.bytes(dir))
            java.io.File(dir, "cache.db").writeText("")
            assertEquals(0L, app.unbraid.vpn.LookupTable.bytes(dir))
            assertEquals(4, Compiler.nextBlock(3, FakePool.keeps(true, app.unbraid.vpn.LookupTable.bytes(dir))))
            java.io.File(dir, "cache.db").writeText("tbl")
            assertEquals(3, Compiler.nextBlock(3, FakePool.keeps(true, app.unbraid.vpn.LookupTable.bytes(dir))))
            val notDir = java.io.File(dir, "plain").apply { writeText("x") } // its "cache.db" is neither there nor missing
            assertTrue(runCatching { app.unbraid.vpn.LookupTable.bytes(notDir) }.isFailure)
            assertTrue(runCatching { app.unbraid.vpn.LookupTable.clear(notDir) }.isFailure)
        } finally { dir.deleteRecursively() }
    }

    /**
     * A move from block 3 whose start fails brings the last good config back on block 4, never on 3: apps may still hold
     * 3's addresses, and the move already gave its table up.
     */
    @Test fun aFailedMoveNeverGoesBackToTheOldBlock() {
        val spent = Compiler.nextBlock(3, false)
        assertEquals(4, spent)
        assertEquals(spent, FakePool.restoreBlock(3, spent))
        assertEquals(spent, restore(input(3), null, spent).fakeBlock)
        assertEquals(6, restore(input(3), 6, spent).fakeBlock) // a move names its block
        // Without a move both are the same block; a process that never spent one keeps what ran.
        assertEquals(5, FakePool.restoreBlock(5, 5))
        assertEquals(5, FakePool.restoreBlock(5, null))
        assertEquals(5, restore(input(5), null, null).fakeBlock)
    }

    private val setup = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl",
        apps = mapOf("com.b" to BLOCK), version = VERSION, home = Home(tsSuffixAllowed = "old.ts.net"))
    private fun input(block: Int, pending: Boolean = true, bridges: Map<String, Compiler.SocksBridge> = emptyMap(), lockdown: Boolean = false, s: Setup = setup) = Compiler.Input(s, emptyMap(), "app.unbraid", lockdown, "/tmp/ts", "/tmp/cache.db", "old.ts.net",
        1 to "old", block, setOf("nl"), tsLoginPending = pending, blockedKin = setOf("com.b"), socksBridges = bridges)
    private fun restore(last: Compiler.Input, block: Int?, spent: Int?, lockdown: Boolean = false, pending: Boolean = true, move: Boolean = false, kin: (Setup) -> Set<String> = { setOf("com.b") }) =
        FakePool.restoreInput(last, block, spent, 2 to "new", null, "new.ts.net", lockdown, pending, move, kin = kin)

    /**
     * A restore (also every move) runs what ran, with what may have changed since read again: a sibling of the blocked
     * app installed since is never left outside the VPN with it, Android's Block setting and tailnet DNS authority are
     * today's, and the sign-in way around the exit can only have narrowed. Everything else is exactly what ran.
     */
    @Test fun aRestoreReadsAgainWhatMayHaveChanged() {
        var askedFor: Setup? = null
        val r = restore(input(3), null, 3, lockdown = true, pending = false) { askedFor = it; setOf("com.b", "com.b.sibling") }
        assertEquals(setOf("com.b", "com.b.sibling"), r.blockedKin)
        assertEquals(r.setup, askedFor) // of the setup that runs, not of whatever is being edited
        assertTrue(r.lockdown)
        assertEquals(null, r.setup.home.tsSuffixAllowed)
        assertEquals("new.ts.net", r.tsSuffix)
        assertEquals(false, r.tsLoginPending)
        assertEquals(2 to "new", r.probe)
        // What ran stays: its routes, its links, which routes were blocked.
        assertEquals(setup.copy(home = Home()), r.setup)
        assertEquals(setOf("nl"), r.blocked)
        assertFalse(restore(input(3), null, 3, lockdown = false).lockdown) // today's, as a reload would compile it
        assertEquals(true, restore(input(3), null, 3).tsLoginPending)
        assertEquals(false, FakePool.restoreInput(input(3, pending = false), null, 3, 2 to "new", null, null, false, true, false) { emptySet() }.tsLoginPending)
    }

    /** Taildrop receive is never what last ran: a restore and a move both read this phone's switch as saved now. */
    @Test fun aRestoreReadsTheReceiveSwitchFromWhatIsSavedNow() {
        val on = app.unbraid.data.TaildropSnapshot(true, 4)
        val off = app.unbraid.data.TaildropSnapshot(false, 5)
        fun ran(td: app.unbraid.data.TaildropSnapshot) = Compiler.Input(setup, emptyMap(), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", taildrop = td)
        for (move in listOf(false, true)) {
            fun again(last: Compiler.Input, live: app.unbraid.data.TaildropSnapshot) =
                FakePool.restoreInput(last, if (move) 4 else null, 3, 2 to "new", null, null, false, false, move, taildrop = live) { emptySet() }.taildrop
            assertEquals("$move", off, again(ran(on), off)) // switched off since: stays off
            assertEquals("$move", on, again(ran(off), on)) // switched on since: as saved now
            assertEquals("$move", app.unbraid.data.TaildropSnapshot(true, 9), again(ran(on), app.unbraid.data.TaildropSnapshot(true, 9)))
        }
        // A copy made on the way (a rule held as it ran) keeps it.
        val ruled = Compiler.Input(rules(lan), emptyMap(), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", taildrop = on)
        val copy = FakePool.ruled(ruled, rules())
        assertFalse(copy === ruled)
        assertEquals(on, copy.taildrop)
    }

    /** The same for whether the tailnet may reach this phone: as saved now, never as it ran; every copy on the way keeps it. */
    @Test fun aRestoreReadsTheInboundSwitchFromWhatIsSavedNow() {
        fun at(ip: String) = Compiler.Inbound.of(ip, null, "n", 7, 1)!!
        fun ran(s: Setup, inbound: Compiler.Inbound?, links: Map<String, app.unbraid.data.Link> = emptyMap()) =
            Compiler.Input(s, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", inbound = inbound)
        val then = at("100.64.0.5"); val now = at("100.64.0.6")
        for (move in listOf(false, true)) for (last in listOf(null, then)) for (live in listOf(null, now))
            assertSame("$move", live, FakePool.restoreInput(ran(setup, last), if (move) 4 else null, 3, 2 to "new", null, null, false, false, move, inbound = live) { emptySet() }.inbound)
        assertEquals(null, FakePool.restoreInput(ran(setup, then), null, 3, 2 to "new", null, null, false, false, false) { emptySet() }.inbound) // not told: closed
        val held = FakePool.ruled(ran(rules(lan), then), rules())
        assertTrue(held.setup != rules(lan)); assertSame(then, held.inbound)
        // A route that lost its Proton account is given no tunnel: that copy keeps it too.
        val proton = Setup(routes = listOf(Route("p", Location("proton", 1, "NL", "NL", group = app.unbraid.data.PROTON_DIRECT))), defaultRoute = "p", home = Home(tailscale = true))
        val server = app.unbraid.data.Server("p", "p.example", "10.9.0.1", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 1)
        val input = ran(proton, then, mapOf("p" to app.unbraid.data.TsLink(server)))
        val dropped = FakePool.blockedProton(input, input.links, emptyMap(), emptyMap())
        assertEquals(setOf("p"), dropped.blocked); assertSame(then, dropped.inbound)
    }

    // Local-name rules after a failed change: the names of the rules saved now are answered only as saved.
    private val lan = DnsRule("lan", "100.64.0.53", "ts")
    private fun rules(vararg r: DnsRule, ts: Boolean = true) = setup.copy(home = setup.home.copy(tailscale = ts), prefs = setup.prefs.copy(dnsRules = r.toList()))
    private fun Compiler.Input.answers(names: String) = setup.prefs.dnsRules.single { it.names == names }.let { DnsRules.placeable(it, setup) }
    /** Whether the compiled [i] refuses lookups and connections for [names], with no server of its own for them. */
    private fun refuses(i: Compiler.Input, names: String): Boolean {
        val c = kotlinx.serialization.json.Json.parseToJsonElement(Compiler.compile(i)).jsonObject
        fun JsonObject.list(k: String) = this[k]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        fun JsonObject.refused() = this["domain_suffix"]?.jsonArray?.map { it.jsonPrimitive.content } == listOf(names) && this["action"]?.jsonPrimitive?.content == "reject"
        val servers = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject["server"]?.jsonPrimitive?.content }
        return c.list("dns").any { it.refused() } && c.list("route").any { it.refused() } && i.setup.prefs.dnsRules.single { it.names == names }.server !in servers
    }

    /**
     * A change that added a rule, changed one or made one unplaceable failed: the last good setup comes back, and the
     * names of each such rule are refused (never answered the old way, nor by the route's resolver), the rule that ran
     * unchanged keeps answering. Only the running input changes; the saved setup is what the user wrote.
     */
    @Test fun aFailedChangeRefusesTheNewRulesNames() {
        val home = DnsRule("home.arpa", "100.64.0.99", "ts")
        val saved = rules(lan, home)
        val r = FakePool.ruled(restore(input(3, s = rules(lan)), null, 3), saved)
        assertEquals(listOf("lan", "home.arpa"), r.setup.prefs.dnsRules.map { it.names })
        assertTrue(r.answers("lan"))
        assertFalse(refuses(r, "lan"))
        assertFalse(r.answers("home.arpa"))
        assertTrue(refuses(r, "home.arpa"))
        assertEquals(listOf(lan, home), saved.prefs.dnsRules)
        // A changed server, or a rule the saved setup can no longer place, is refused too.
        assertFalse(FakePool.ruled(input(3, s = rules(lan)), rules(lan.copy(server = "100.64.0.54"))).answers("lan"))
        val off = FakePool.ruled(input(3, s = rules(lan)), rules(lan, ts = false))
        assertFalse(off.answers("lan"))
        assertTrue(refuses(off, "lan"))
    }

    /**
     * The tailnet's rules after a failed change: the copy saved now applies only as it ran. A route the admin added
     * since has its names refused, the one that ran keeps running; with the switch turned on since, all are refused, and
     * a repeated recovery keeps the refusal.
     */
    @Test fun aFailedChangeRefusesTheTailnetsNewNames() {
        val corp = app.unbraid.data.TsDnsRoute("corp.example", listOf(app.unbraid.data.TsDnsServer("100.64.0.53", true, false)))
        val added = app.unbraid.data.TsDnsRoute("new.example", listOf(app.unbraid.data.TsDnsServer("100.64.0.54", true, false)))
        fun copy(vararg r: app.unbraid.data.TsDnsRoute, on: Boolean = true) = rules().let {
            it.copy(home = it.home.copy(tsDns = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "", "", r.toList())), prefs = it.prefs.copy(tailnetDns = on))
        }
        val last = input(3, s = copy(corp))
        assertSame(last, FakePool.ruled(last, copy(corp)))
        assertFalse(FakePool.unruled(last, copy(corp)))
        assertTrue(FakePool.unruled(last, copy(corp, added)))
        val r = FakePool.ruled(restore(last, null, 3), copy(corp, added))
        assertTrue(r.answers("corp.example"))
        assertFalse(refuses(r, "corp.example"))
        assertTrue(refuses(r, "new.example"))
        val on = FakePool.ruled(restore(input(3, s = copy(corp, on = false)), null, 3), copy(corp))
        assertTrue(refuses(on, "corp.example"))
        assertSame(on, FakePool.ruled(on, copy(corp)))
    }

    /** The same for NetBird's own rules: held as they ran, a new one and another sign-in's refused. */
    @Test fun aFailedChangeRefusesNetbirdsNewNames() {
        fun r(names: String, ip: String) = app.unbraid.data.TsDnsRoute(names, listOf(srv(ip, true)))
        fun copy(vararg dns: app.unbraid.data.TsDnsRoute, key: String = "k", on: Boolean = true) = rules().let {
            it.copy(home = it.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = key, nbDns = dns.toList()), prefs = it.prefs.copy(netbirdDns = on))
        }
        val corp = r("corp.example", "100.101.0.53")
        val last = input(3, s = copy(corp))
        assertSame(last, FakePool.ruled(last, copy(corp)))
        val held = FakePool.ruled(last, copy(corp, r("new.example", "100.101.0.54"))).setup
        assertFalse(held.prefs.netbirdDns)
        assertEquals(listOf(DnsRule("corp.example", "100.101.0.53", "nb"), DnsRule("new.example", "100.101.0.54", "")), held.prefs.dnsRules.filter { it.names.endsWith(".example") })
        assertEquals("", FakePool.ruled(last, copy(corp, key = "k2")).setup.prefs.dnsRules.single { it.names == "corp.example" }.via)
        assertTrue(FakePool.ruled(last, copy(corp, on = false)).setup.prefs.dnsRules.none { it.names == "corp.example" })
    }

    private fun tsCopy(base: Setup, vararg r: app.unbraid.data.TsDnsRoute) =
        base.copy(home = base.home.copy(tailscale = true, tsDns = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "", "", r.toList())))
    private fun srv(a: String, t: Boolean = false) = app.unbraid.data.TsDnsServer(a, t, false)

    /**
     * A copy whose sign-in is in doubt answers nothing, and no restore brings a confirmed copy's rules back: the engine
     * that ran had them applied, and answering them again would do it for a sign-in the tailnet may not have reported
     * them for. The names stay refused, through the restore and every recovery after it.
     */
    @Test fun aRestoreNeverRevivesTheRulesOfACopyWhoseSignInIsInDoubt() {
        val corp = app.unbraid.data.TsDnsRoute("corp.example", listOf(srv("100.64.0.53", true)))
        val ran = tsCopy(setup, corp)
        val doubt = ran.copy(home = ran.home.copy(tsDns = ran.home.tsDns!!.copy(confirmed = false)))
        assertEquals(listOf(DnsRule("corp.example", "100.64.0.53", "tailnet")), DnsRules.all(ran))
        assertEquals(listOf(DnsRule("corp.example", "", "")), DnsRules.all(doubt))
        val last = input(3, s = ran)
        assertTrue(FakePool.unruled(last, doubt))
        // Restored on a failed change: held as it is, its names refused, never asked through the tailnet again.
        val r = FakePool.ruled(restore(last, null, 3), doubt)
        assertFalse(r.setup.prefs.tailnetDns)
        assertEquals(listOf(DnsRule("corp.example", "", "")), r.setup.prefs.dnsRules)
        assertFalse(r.answers("corp.example"))
        assertTrue(refuses(r, "corp.example"))
        // Ruled once, nothing more to change, and a second recovery (a move too) keeps the refusal.
        assertFalse(FakePool.unruled(r, doubt))
        assertSame(r, FakePool.ruled(r, doubt))
        val moved = FakePool.ruled(restore(r, Compiler.nextBlock(3, false), 3, move = true), doubt)
        assertEquals(listOf(DnsRule("corp.example", "", "")), moved.setup.prefs.dnsRules)
        assertTrue(refuses(moved, "corp.example"))
    }

    /**
     * Recovery reads both lists with the routes the running config has no tunnel for (here the default, nl): a server the
     * admin removed since, which ran as the fallback, is refused, never kept. A copy that differs is held even when it
     * gives the same rules now.
     */
    @Test fun recoveryReadsTheRulesAsTheRunningConfigDoes() {
        val both = app.unbraid.data.TsDnsRoute("corp.example", listOf(srv("8.8.8.8"), srv("100.64.0.53", true)))
        val last = input(3, s = tsCopy(setup, both))
        val saved = tsCopy(setup, app.unbraid.data.TsDnsRoute("corp.example", listOf(srv("8.8.8.8"))))
        assertTrue(FakePool.unruled(last, saved))
        assertTrue(refuses(FakePool.ruled(last, saved), "corp.example"))
        // Another tailnet's copy with the same routes: held as it ran, the switch off.
        val other = saved.copy(home = saved.home.copy(tsDns = last.setup.home.tsDns!!.copy(tailnet = "other")))
        val held = FakePool.ruled(last, other)
        assertFalse(held === last)
        assertFalse(held.setup.prefs.tailnetDns)
        assertTrue(held.answers("corp.example"))
    }

    /** An outside server asked through the default route: the default changed since (its id, or what the same id is), it is refused. */
    @Test fun anExitRuleOnAChangedDefaultIsRefused() {
        val two = setup.copy(routes = setup.routes + Route("us", Location("nord", 228, "US", "United States")))
        val running = tsCopy(two, app.unbraid.data.TsDnsRoute("corp.example", listOf(srv("8.8.8.8"))))
        val last = Compiler.Input(running, emptyMap(), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "old.ts.net")
        assertSame(last, FakePool.ruled(last, running))
        for (saved in listOf(running.copy(defaultRoute = "us"), running.copy(routes = listOf(Route("nl", tsExit = "100.64.0.1")) + running.routes.drop(1)))) {
            assertTrue(FakePool.unruled(last, saved))
            assertEquals(listOf(DnsRule("corp.example", "8.8.8.8", "")), FakePool.ruled(last, saved).setup.prefs.dnsRules) // no tunnel: refused
        }
    }

    /** A held list through a second restore, after you added your own rule for the same names: yours, refused until it runs. */
    @Test fun aHeldListThenYourOwnRuleForTheSameNames() {
        val corp = app.unbraid.data.TsDnsRoute("corp.example", listOf(srv("100.64.0.53", true)))
        val first = FakePool.ruled(restore(input(3, s = tsCopy(rules(), corp)), null, 3), tsCopy(rules(), corp, app.unbraid.data.TsDnsRoute("new.example", listOf(srv("100.64.0.54", true)))))
        assertFalse(first.setup.prefs.tailnetDns)
        val mine = DnsRule("corp.example", "100.64.0.99", "ts")
        val second = FakePool.ruled(restore(first, null, 3), tsCopy(rules(mine), corp))
        assertEquals(listOf(mine.copy(via = "")), second.setup.prefs.dnsRules)
        assertTrue(refuses(second, "corp.example"))
    }

    /** A rule that ran exactly as saved keeps running: its own resolver, and its names resolved there and sent into its tunnel. */
    @Test fun aRuleThatRanKeepsRunning() {
        val last = input(3, s = rules(lan))
        assertSame(last, FakePool.ruled(last, rules(lan).copy(apps = mapOf("com.c" to BLOCK))))
        assertFalse(FakePool.unruled(last, rules(lan)))
        val c = kotlinx.serialization.json.Json.parseToJsonElement(Compiler.compile(FakePool.ruled(restore(last, null, 3), rules(lan)))).jsonObject
        assertTrue(c["dns"]!!.jsonObject["servers"]!!.jsonArray.any { it.jsonObject["tag"]?.jsonPrimitive?.content == "dns-rule-0" && it.jsonObject["server"]?.jsonPrimitive?.content == lan.server })
        val lan = { r: kotlinx.serialization.json.JsonObject -> r["domain_suffix"]?.jsonArray?.map { n -> n.jsonPrimitive.content } == listOf("lan") }
        val own = c["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }.filter { lan(it) || it["rules"]?.jsonArray?.first()?.jsonObject?.let(lan) == true }
        // Resolved there, into its tunnel for what that carries, the rest refused.
        assertEquals(listOf("dns-rule-0", Compiler.TS_TAG, "reject"), own.map { (it["server"] ?: it["outbound"] ?: it["action"])!!.jsonPrimitive.content })
    }

    /** A rule removed since a change that failed: recovery drops it from what runs, with the one restricted restart. */
    @Test fun aRemovedRuleIsDroppedByRecovery() {
        val last = input(3, s = rules(lan))
        assertTrue(FakePool.unruled(last, rules()))
        val r = FakePool.ruled(restore(last, null, 3), rules())
        assertTrue(r.setup.prefs.dnsRules.isEmpty())
        assertFalse(FakePool.unruled(r, rules()))
    }

    /** A rule is kept only through the very tunnel it ran on: a replaced home WireGuard peer that still covers its server refuses it. */
    @Test fun aReplacedTunnelRefusesTheRule() {
        val nas = DnsRule("lan", "192.168.1.1", "wg")
        fun key(c: Char) = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { c.code.toByte() })
        fun peer(key: String) = WgPeer("home", key('p'), listOf("10.6.0.2/32"), key, endpoint = "203.0.113.9:51820", allowedIps = listOf("192.168.0.0/16"))
        fun wg(key: String) = rules(nas, ts = false).let { it.copy(home = it.home.copy(wg = peer(key))) }
        assertTrue(input(3, s = wg(key('o'))).answers("lan"))
        assertFalse(FakePool.unruled(input(3, s = wg(key('o'))), wg(key('o'))))
        val r = FakePool.ruled(input(3, s = wg(key('o'))), wg(key('n')))
        assertFalse(r.answers("lan"))
        assertTrue(refuses(r, "lan"))
        // Tailscale on another control server is another tailnet.
        assertFalse(FakePool.ruled(input(3, s = rules(lan)), rules(lan).let { it.copy(home = it.home.copy(tsControlUrl = "https://hs.example")) }).answers("lan"))
    }

    /**
     * Turning the pause on, or naming other networks to trust, keeps a rule of the home tunnel running: the tunnel is
     * the peer, and the networks only say where it is paused.
     */
    @Test fun pauseKeepsTheRulesSameTunnel() {
        val nas = DnsRule("lan", "192.168.178.10", "wg")
        fun key(c: Char) = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { c.code.toByte() })
        fun peer() = WgPeer("home", key('p'), listOf("10.6.0.2/32"), key('q'), endpoint = "203.0.113.9:51820", allowedIps = listOf("192.168.0.0/16"))
        fun home(pause: Boolean, vararg names: String) = rules(nas, ts = false).let {
            it.copy(home = it.home.copy(wg = peer(), pauseOnWifi = pause, trustedWifi = names.toList()))
        }
        val last = input(3, s = home(true, "Home Wi-Fi"))
        assertTrue(last.answers("lan"))
        for (saved in listOf(home(true, "Home Wi-Fi", "Office"), home(false))) {
            assertSame(last, FakePool.ruled(last, saved))
            assertFalse(FakePool.unruled(last, saved))
        }
        // What runs is still the rule on its own server through the tunnel, with the twin the trusted Wi-Fi asks instead.
        val c = kotlinx.serialization.json.Json.parseToJsonElement(Compiler.compile(last)).jsonObject
        val tags = c["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject["tag"]?.jsonPrimitive?.content }
        assertTrue("$tags", "dns-rule-0" in tags && "dns-rule-0-lan" in tags)
    }

    /** The running engine misses a saved rule: one restart on the ruled input, and after it nothing more to do. */
    @Test fun recoveryForRulesHappensOnce() {
        val saved = rules(lan)
        val last = input(3, s = rules())
        assertTrue(FakePool.unruled(last, saved))
        val r = FakePool.ruled(restore(last, null, 3), saved)
        assertFalse(FakePool.unruled(r, saved))
        assertSame(r, FakePool.ruled(r, saved))
        val again = FakePool.ruled(restore(r, null, 3), saved) // a second failed change keeps the refusal
        assertFalse(again.answers("lan"))
        assertTrue(refuses(again, "lan"))
    }

    /** Moves restart what runs: a refused rule stays refused through each, and is never placed by a move. */
    @Test fun secondPoolMoveKeepsTheRefusal() {
        val saved = rules(lan)
        var r = FakePool.ruled(restore(input(3, s = rules()), null, 3), saved)
        for (block in listOf(4, 5)) {
            r = FakePool.ruled(restore(r, block, block - 1, move = true), saved)
            assertEquals(block, r.fakeBlock)
            assertFalse(r.answers("lan"))
            assertTrue(refuses(r, "lan"))
        }
    }

    /** Without rules, saved or running, every restore and move runs exactly what it did before. */
    @Test fun recoveryWithoutRulesIsUnchanged() {
        for (move in listOf(false, true)) {
            val restored = restore(input(3), 4, 3, move = move)
            assertSame(restored, FakePool.ruled(restored, setup))
            assertFalse(FakePool.unruled(restored, setup))
        }
    }

    @Test fun aFailedReloadKeepsOnlyTheSamePublishedBridge() {
        val first = Compiler.SocksBridge(10010, "first", "private")
        val second = Compiler.SocksBridge(10011, "second", "private")
        val last = input(3, bridges = mapOf("kept" to first, "changed" to second, "gone" to second, "mode" to second))
        val new = mapOf("kept" to first, "changed" to second.copy(password = "rotated"), "new" to second,
            "mode" to second.copy(allowUdp = true))
        assertEquals(mapOf("kept" to first), FakePool.retainedBridges(last.socksBridges, new))
        for (move in listOf(true, false)) {
            val restored = FakePool.restoreInput(last, 4, 3, 2 to "probe", null, null, true, false, move, socksBridges = new) { emptySet() }
            assertEquals(mapOf("kept" to first), restored.socksBridges)
            assertTrue(restored.lockdown)
        }
        val locked = FakePool.restoreInput(input(3, bridges = last.socksBridges, lockdown = true), 4, 3, 2 to "probe", null, null, false, false, true, socksBridges = new) { emptySet() }
        assertTrue(locked.lockdown)
    }

    /** A sign-in page closed since is no way around the exit after a restore; one still open stays. */
    @Test fun aRestoreForgetsAClosedSignInPage() {
        val open = input(3, s = setup.copy(home = setup.home.copy(nbSignInHost = "sso.example.com", nbSignInApp = "com.browser")))
        for ((now, kept) in listOf(open.setup.home.nbSignIn to open.setup.home.nbSignIn, (null to null) to (null to null), ("sso.example.com" to "com.other") to (null to null)))
            assertEquals(kept, FakePool.restoreInput(open, null, 3, 2 to "new", null, null, false, false, false, nbSignIn = now) { emptySet() }.setup.home.nbSignIn)
    }

    /** A restore or a move never brings back a NetBird account signed out of or replaced since: NetBird is left out, its routes wait. */
    @Test fun aRestoreNeverRunsANetbirdAccountGoneSince() {
        val nb = setup.copy(home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "old-key"),
            routes = setup.routes + Route("nbx", nbExit = "exit-home", nbName = "box"))
        val last = Compiler.Input(nb, mapOf("nbx" to app.unbraid.data.NbLink(app.unbraid.data.Server("box", "exit-home", "", "", 0))), "app.unbraid", false,
            "/tmp/ts", "/tmp/cache.db", "old.ts.net", 1 to "old", 3, setOf("nl"), nbNets = Compiler.NbNets("100.101.0.0/16"))
        for (move in listOf(false, true)) {
            val same = FakePool.restoreInput(last, null, 3, 2 to "new", null, null, false, false, move, nbAccount = nb.home.nbAccount) { emptySet() }
            assertTrue(same.setup.netbird); assertEquals(last.links, same.links); assertEquals(last.nbNets, same.nbNets)
            for (now in listOf(null, nb.home.copy(nbPrivateKey = "new-key").nbAccount)) {
                val r = FakePool.restoreInput(last, null, 3, 2 to "new", null, null, false, false, move, nbAccount = now) { emptySet() }
                assertFalse(r.setup.netbird); assertNull(r.setup.home.nbPrivateKey); assertNull(r.setup.home.nbAccount)
                assertTrue("nbx" in r.blocked); assertFalse("nbx" in r.links)
                assertEquals(Compiler.NbNets(), r.nbNets)
            }
        }
        // The networks the account reports now are what the restored engine routes; another account's never.
        val now = Compiler.NbNets("100.101.0.0/16", listOf("192.168.77.0/24"))
        FakePool.restoreInput(last, null, 3, 2 to "new", null, null, false, false, false, nbNets = now) { emptySet() }.let { assertEquals(now, it.nbNets) }
        assertEquals(Compiler.NbNets(), FakePool.restoreInput(last, null, 3, 2 to "new", null, null, false, false, false, nbAccount = null, nbNets = now) { emptySet() }.nbNets)
        // Left out, it keeps what ran.
        assertEquals(last.nbNets, FakePool.restoreInput(last, null, 3, 2 to "new", null, null, false, false, false) { emptySet() }.nbNets)
    }

    /**
     * A move (and its retry, on no named block) restarts what runs, changed only in its block and probe pair: a DNS
     * permission, tailnet suffix or Block setting the engine refused before the old one was given up stays refused.
     * Only what can only make it safer is read again: the sign-in way around the exit narrows, and a sibling of a
     * blocked app installed since is kept inside.
     */
    @Test fun aMoveKeepsWhatRunsChangedOnlyInItsBlock() {
        for (block in listOf(4, null)) {
            val r = restore(input(3), block, 4, lockdown = true, pending = false, move = true) { setOf("com.b", "com.b.sibling") }
            assertEquals("old.ts.net", r.setup.home.tsSuffixAllowed) // as running, not as saved
            assertEquals(setup, r.setup)
            assertEquals("old.ts.net", r.tsSuffix)
            assertFalse(r.lockdown)
            assertEquals(4, r.fakeBlock)
            assertEquals(2 to "new", r.probe)
            assertEquals(false, r.tsLoginPending)
            assertEquals(setOf("com.b", "com.b.sibling"), r.blockedKin)
            assertEquals(setOf("nl"), r.blocked)
        }
        val locked = input(3).let { Compiler.Input(it.setup, it.links, it.selfPackage, true, it.tsDir, it.cacheFile, it.tsSuffix, it.probe, 3, it.blocked, true, it.blockedKin) }
        assertTrue(restore(locked, 4, 4, lockdown = false, move = true).lockdown)
    }

    /**
     * A move, its retry and a failed change's fallback never lose a sibling of a blocked app: a lookup that fails or
     * finds fewer keeps the running set (a sibling left outside the VPN takes the blocked app's user id with it).
     */
    @Test fun aRestoreNeverLosesASiblingOfABlockedApp() {
        val last = input(3).let { Compiler.Input(it.setup, it.links, it.selfPackage, false, it.tsDir, it.cacheFile, it.tsSuffix, it.probe, 3, it.blocked, true, setOf("com.b", "com.b.sibling")) }
        for (move in listOf(true, false)) for (block in listOf(4, null)) {
            assertEquals(setOf("com.b", "com.b.sibling"), restore(last, block, 4, move = move) { emptySet() }.blockedKin)
            assertEquals(setOf("com.b", "com.b.sibling"), restore(last, block, 4, move = move) { error("package lookup failed") }.blockedKin)
            assertEquals(setOf("com.b", "com.b.sibling", "com.b.new"), restore(last, block, 4, move = move) { setOf("com.b", "com.b.new") }.blockedKin)
        }
        // Compiled: the sibling stays out of the apps Android lets bypass the VPN.
        val app = Setup(routes = setup.routes, defaultRoute = "nl", apps = mapOf("com.b" to BLOCK, "com.b.sibling" to app.unbraid.data.DIRECT), version = VERSION)
        val l = last.let { Compiler.Input(app, it.links, it.selfPackage, false, it.tsDir, it.cacheFile, it.tsSuffix, it.probe, 3, it.blocked, true, it.blockedKin) }
        assertFalse(Compiler.compile(restore(l, 4, 4, move = true) { emptySet() }).contains("\"com.b.sibling\""))
    }

    /**
     * A Headscale DNS permission refused before the old engine was given up stays refused in Android's tunnel too: the
     * search domain comes from the input being started, never from saved settings, and preparing a move reads no store.
     */
    @Test fun theTunnelSearchDomainIsTheStartingInputs() {
        val hs = Home(tailscale = true, tsControlUrl = "https://hs.example", tsSuffixAllowed = null)
        val running = Compiler.Input(setup.copy(home = hs), emptyMap(), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "corp.example", 1 to "old", 3, emptySet())
        val saved = hs.copy(tsSuffixAllowed = "corp.example") // the refused edit
        for (block in listOf(4, null)) {
            val r = FakePool.restoreInput(running, block, 4, 2 to "new", saved.tsSuffixAllowed, "corp.example", false, false, true) { emptySet() }
            assertEquals(null, Compiler.searchDomain(r))
        }
        assertEquals("corp.example", Compiler.searchDomain(FakePool.restoreInput(running, null, 4, 2 to "new", saved.tsSuffixAllowed, "corp.example", false, false, false) { emptySet() }))
        assertEquals(null, Compiler.searchDomain(Compiler.Input(setup.copy(home = saved.copy(tailscale = false)), emptyMap(), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "corp.example")))
        // NetBird's beside it, only while its home toggle is on.
        val nb = saved.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        fun both(h: Home) = Compiler.searchDomains(Compiler.Input(setup.copy(home = h), emptyMap(), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", "corp.example"))
        assertEquals(listOf("corp.example", "netbird.selfhosted"), both(nb))
        assertEquals(listOf("corp.example", "netbird.cloud"), both(nb.copy(nbManagementUrl = "https://api.netbird.io")))
        assertEquals(listOf("corp.example", "mesh.example"), both(nb.copy(nbSuffixAllowed = "mesh.example")))
        assertEquals(listOf("corp.example"), both(nb.copy(netbird = false)))
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        val tun = vpn.substringAfter("\n    override fun openTun(").substringBefore("override fun ")
        assertFalse("openTun reads saved settings", tun.contains("store."))
        assertTrue(tun.contains("Compiler.searchDomains(policy.input)"))
        assertEquals(3, Regex("""tunPolicy = TunPolicy\(input,""").findAll(vpn).count()) // both starts plus a signer change with identical engine JSON
        assertTrue(vpn.contains("if (move) null else store.setup.value.home.tsSuffixAllowed, if (move) null else store.tsSuffix"))
    }

    @Test fun recoveryStopsAtTheLastAcceptedRestore() {
        var current = true
        var recoveries = 0
        fun recover() = FakePool.Outcome.Ran.also { recoveries++ }
        assertEquals(FakePool.Outcome.Kept, FakePool.afterFailure(false, { current }, ::recover))
        assertEquals(FakePool.Outcome.Ran, FakePool.afterFailure(true, { current }, ::recover))
        assertEquals(FakePool.Outcome.Superseded, FakePool.afterFailure(true, { current }) {
            current = false
            recover()
        })
        assertEquals(FakePool.Outcome.Superseded, FakePool.afterFailure(false, { current }, ::recover))
        assertEquals(FakePool.Outcome.Superseded, FakePool.afterFailure(true, { current }, ::recover))
        assertEquals(2, recoveries)
    }

    /** A slow count (the engine's lock taken by a database write) is read before the clock: no second wait after the deadline. */
    @Test fun aSlowCountNeverAddsAWaitAfterTheDeadline() {
        var now = 590_000L
        val (step, next) = FakePool.poll({ now = 601_000L; 0 }) { now }
        assertEquals(FakePool.Step.Rotate, step)
        assertEquals(FakePool.EVERY, next)
        assertEquals(FakePool.Step.Wait to 10_000L, FakePool.poll({ 1 }) { 590_000L })
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        assertTrue(vpn.contains("FakePool.poll(Libbox::fakeIPRemaining) { blockSince?.let { SystemClock.elapsedRealtime() - it } }"))
    }

    /**
     * A restart saves a new block before anything is given up: a failed save keeps the running engine (the next check
     * tries again), and only then does the old engine go and the new one start.
     */
    private val log = mutableListOf<String>()
    private val dir = kotlin.io.path.createTempDirectory().toFile().apply { deleteOnExit() }
    private fun run(block: Int, spent: Int?, gone: Boolean = false, prepareFails: Boolean = false, saveFails: Boolean = false, startFails: Boolean = false) =
        FakePool.restart(gone, spent, dir, prepare = { log += "prepare"; if (prepareFails) error("no probe"); input(block) to "json" },
            note = { log += "save $it"; if (saveFails) error("disk full") }, commit = { log += "commit ${it.fakeBlock}" }) { _, j -> log += "start $j"; if (startFails) error("no") }

    @Test fun aRestartGivesNothingUpBeforeTheBlockIsSaved() {
        assertEquals(FakePool.Outcome.Kept, run(4, 3, prepareFails = true))
        assertEquals(listOf("prepare"), log)
        log.clear()
        assertEquals(FakePool.Outcome.Kept, run(4, 3, saveFails = true))
        assertEquals(listOf("prepare", "save 4"), log)
        log.clear()
        assertEquals(FakePool.Outcome.Failed, run(4, 3, startFails = true))
        assertEquals(listOf("prepare", "save 4", "commit 4", "start json"), log)
        log.clear()
        assertEquals(FakePool.Outcome.Ran, run(4, 3))
        assertEquals(listOf("prepare", "save 4", "commit 4", "start json"), log)
        log.clear()
        // The open table's own block was saved when it started: nothing to save, and a save failure can't stop it.
        assertEquals(FakePool.Outcome.Ran, run(4, 4, saveFails = true))
        assertEquals(listOf("prepare", "commit 4", "start json"), log)
    }

    @Test fun aCommitFailureAfterSpendingTheBlockNeverStartsTheHistoricalEngine() {
        val events = mutableListOf<String>()
        val outcome = FakePool.restart(false, 3, dir,
            prepare = { input(4) to "policy" }, note = { events += "spent" },
            commit = { error("could not open table") }) { _, _ -> events += "start" }
        assertEquals(listOf("spent"), events)
        assertEquals(FakePool.Outcome.Failed, outcome)
    }

    @Test fun poolRecoveryChecksTheRestoreBeforeEveryNativeStartAndRetry() {
        for (point in listOf("before", "prepare", "spend", "commit", "start", "retry", "same")) {
            var current = point != "before"
            val events = mutableListOf<String>()
            var attempts = 0
            fun event(s: String) { events += s; if (s == point) current = false }
            val outcome = FakePool.move { gone ->
                if (++attempts == 2 && point == "retry") current = false
                FakePool.restart(gone, 3, dir, prepare = { event("prepare"); input(4) to "policy" },
                    note = { event("spend") }, commit = { event("commit") }, current = { current }) { _, _ ->
                    event("start")
                    if (point == "retry") error("native startup failed")
                }
            }
            val all = listOf("prepare", "spend", "commit", "start")
            val expected = when (point) {
                "before" -> emptyList()
                "retry", "same" -> all
                else -> all.take(all.indexOf(point) + 1)
            }
            assertEquals(point, expected, events)
            assertEquals(point, when (point) {
                "before", "prepare" -> FakePool.Outcome.Kept
                "same" -> FakePool.Outcome.Ran
                else -> FakePool.Outcome.Superseded
            }, outcome)
        }
    }

    /** Once the old engine was given up before the call, nothing runs unless this start does: every failure is Failed. */
    @Test fun afterTheOldEngineIsGoneEveryFailureEndsTheConnection() {
        assertEquals(FakePool.Outcome.Failed, run(4, 4, gone = true, prepareFails = true))
        assertEquals(FakePool.Outcome.Failed, run(5, 4, gone = true, saveFails = true))
        assertEquals(FakePool.Outcome.Failed, run(4, 4, gone = true, startFails = true))
        assertEquals(FakePool.Outcome.Ran, run(4, 4, gone = true))
    }

    /**
     * A move: a first try that gave nothing up is the move's answer; one whose start failed is tried once more as gone,
     * and only that second answer counts.
     */
    @Test fun aMoveTriesOnceMoreOnlyAfterGivingTheOldEngineUp() {
        val Kept = FakePool.Outcome.Kept; val Failed = FakePool.Outcome.Failed; val Ran = FakePool.Outcome.Ran
        for (first in FakePool.Outcome.values()) for (second in FakePool.Outcome.values()) {
            val calls = mutableListOf<Boolean>()
            val r = FakePool.move { gone -> calls += gone; if (gone) second else first }
            if (first == Failed) { assertEquals(listOf(false, true), calls); assertEquals(second, r) }
            else { assertEquals(listOf(false), calls); assertEquals(first, r) }
        }
        // As the service runs it: the retry's preparation fails after the first start gave the old engine up.
        var n = 0
        assertEquals(Failed, FakePool.move { gone -> n++; run(4, 3, gone, prepareFails = gone, startFails = !gone) })
        assertEquals(2, n)
        assertEquals(Kept, FakePool.move { gone -> run(4, 3, gone, saveFails = true) })
        assertEquals(Ran, FakePool.move { gone -> run(4, if (gone) 4 else 3, gone, startFails = !gone) })
    }

    /**
     * Every start on a new block (a reload, a move, a restore after a failed one) notes it down and starts from no table
     * file; the block already open keeps its file. One that can't be deleted stops the move before anything is given up.
     */
    @Test fun aNewBlockStartsFromNoTableFile() {
        val dir = kotlin.io.path.createTempDirectory().toFile()
        val table = java.io.File(dir, "cache.db")
        val noted = mutableListOf<Int>()
        try {
            assertTrue(FakePool.spend(4, 3, dir) { noted += it }) // already gone is fine
            table.writeText("x")
            assertFalse(FakePool.spend(4, 4, dir) { noted += it })
            assertTrue(table.exists())
            assertTrue(FakePool.spend(5, 4, dir) { noted += it })
            assertFalse(table.exists())
            assertEquals(listOf(4, 5), noted)
            java.io.File(dir, "cache.db/inside").apply { parentFile!!.mkdirs(); writeText("x") } // a delete that fails
            assertEquals(FakePool.Outcome.Kept, FakePool.restart(false, 3, dir, prepare = { input(4) to "json" }, note = { noted += it },
                commit = { error("gave the old engine up") }) { _, _ -> error("started") })
            assertEquals("a block saved whose table wasn't deleted", listOf(4, 5), noted)
        } finally { dir.deleteRecursively() }
    }

    /** Every engine start clears what was checked through the old engine: a route that answered it proves nothing now. */
    @Test fun aRestartForgetsWhatTheOldEngineShowed() {
        val s = app.unbraid.vpn.VpnState(notAnswering = setOf("own"), passed = app.unbraid.vpn.Health.Passed(3, 1, emptyMap()), engine = 3,
            nb = app.unbraid.vpn.NbStatus("running"))
        assertEquals(app.unbraid.vpn.VpnState(engine = 4), s.restarted(4))
    }

    /**
     * The service can't run in a unit test, so this checks that it takes every restart through the pieces above: each
     * new block through [FakePool.spend] (no table deleted anywhere else), each restore on the block [FakePool.restart]
     * names as spent, and each engine start through [app.unbraid.vpn.VpnState.restarted].
     */
    @Test fun theServiceRestartsOnlyThroughThesePieces() {
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        assertFalse(vpn.contains("LookupTable.clear("))
        assertTrue(vpn.contains("FakePool.spend(input.fakeBlock, lastBlock, filesDir) { store.fakeBlock = it }"))
        assertTrue(vpn.contains("FakePool.restart(gone, lastBlock, filesDir, prepare = { spent ->"))
        assertTrue(vpn.contains("FakePool.restoreInput(lastInput ?: error(\"nothing ran\"), block, spent, "))
        assertTrue(vpn.contains("tsLoginPending, move, ::verifiedSetup, socksEndpoints(),\n                store.taildropSnapshot(), store.inboundSnapshot(), store.setup.value.home.nbAccount, nbMap(store.setup.value), if (move) null else store.setup.value.home.nbSuffixAllowed, store.setup.value.home.nbSignIn) { blockedKin(it) }"))
        // Nor does a refused edit keep NetBird networks reported since out of the engine that stays.
        assertTrue(vpn.contains("!== it } == true || staleNb() || movedNb() ||"))
        // A NetBird account gone since is applied at once, not once another route's provider answers.
        assertTrue(vpn.contains("val stopNow = staleNb() || nbChanged ||"))
        // So are the names NetBird answers, also while no network of it is known yet.
        assertTrue(vpn.contains("Compiler.nbDomains(it.setup.home) != Compiler.nbDomains(setup.home)"))
        // An app whose lookup fails stays inside, at a start and on a restore alike; it costs no other app its own.
        assertTrue(vpn.contains("catch (e: RuntimeException) { null }"))
        assertTrue(vpn.contains("restoreLastGood(srv, Compiler.nextBlock(last, false).takeIf { !gone }, gone, move = true)"))
        assertFalse(vpn.contains("\"cache.db\").length()"))
        assertEquals(2, Regex("""\.restarted\(starts\)""").findAll(vpn).count())
        assertFalse(Regex("""copy\(engine = starts|passed = it\.passed""").containsMatchIn(vpn))
    }

    /**
     * The service's pool watcher and failed-reload path over random events, run through [FakePool]'s own decisions with
     * an engine and a store that fail on demand, as the service does: a move whose start fails brings what ran back once,
     * and if that fails too the connection ends. After every event: an engine runs only on the newest spent block, saved
     * before it started; a table on a new block starts from a deleted file; no block comes back before seven others; a
     * move that never got past saving gave nothing up.
     */
    @Test fun thePoolRulesHoldOverRandomEvents() = repeat(300) { seed ->
        val rnd = java.util.Random(seed.toLong())
        var saved: Int? = 3 // store.fakeBlock
        var lastBlock: Int? = 3
        var lastInput = input(3)
        var ran: Int? = 3 // the block the engine runs, null when none does (the connection ended)
        var inUse: Int? = 3 // the block the last engine that started ran on: apps may hold its addresses
        val table = java.io.File(dir, "cache.db").apply { writeText("3") } // the table file, holding the block it was started on
        var probe = 1
        var live: Int? = 1 // the probe pair the app's own tests use
        var since = 0L
        var now = 0L
        val used = mutableListOf(3) // blocks in the order tables were opened on them
        fun restoreLastGood(block: Int?, gone: Boolean, prepareFails: Boolean, saveFails: Boolean, startFails: Boolean, move: Boolean): FakePool.Outcome =
            FakePool.restart(gone, lastBlock, dir, prepare = { spent ->
                if (prepareFails) error("no probe")
                FakePool.restoreInput(lastInput, block, spent, ++probe to "p$probe", null, null, false, false, move) { emptySet() } to "json"
            }, note = { if (saveFails) error("disk full"); saved = it }, commit = { input ->
                live = null
                if (input.fakeBlock != lastBlock) { since = now; used += input.fakeBlock; assertFalse("a new block's table not deleted", table.exists()) }
                lastBlock = input.fakeBlock; lastInput = input
            }) { input, _ ->
                // A block in use restarts only on its own file: an empty table would hand its addresses out again.
                if (input.fakeBlock == inUse) assertTrue("an empty table on the block in use", table.exists())
                ran = null // libbox stops the old engine first
                if (startFails) error("no start")
                assertEquals("started on a block not saved", saved, input.fakeBlock)
                // The engine opens the table, making it on its own block when there is none.
                assertEquals("a table opened on another block's file", "${input.fakeBlock}", if (table.exists()) table.readText() else "${input.fakeBlock}")
                table.writeText("${input.fakeBlock}")
                ran = input.fakeBlock; inUse = ran; live = input.probe!!.first
            }
        repeat(300) {
            if (ran == null) return@repeat // torn down: the user connects again, which starts a new run
            now += FakePool.EVERY
            val before = Triple(ran, live, since)
            when (rnd.nextInt(3)) {
                0, 1 -> { // a pool check, as watchPool
                    val remaining = listOf(0, 1, 4_095, FakePool.CAPACITY)[rnd.nextInt(4)]
                    if (FakePool.step(remaining, now - since) == Step.Rotate) {
                        val f = { rnd.nextInt(4) == 0 }
                        when (FakePool.move { gone -> restoreLastGood(Compiler.nextBlock(lastBlock!!, false).takeIf { !gone }, gone, f(), f(), f(), true) }) {
                            FakePool.Outcome.Superseded -> error("the setup was not replaced")
                            FakePool.Outcome.Kept -> assertEquals("a move that wasn't started gave something up", before, Triple(ran, live, since))
                            FakePool.Outcome.Failed -> assertEquals(null, ran)
                            FakePool.Outcome.Ran -> assertTrue(ran != before.first)
                        }
                    }
                }
                else -> { // a reload, as apply: a new block unless the open table's file is there; its start fails, and
                    // the last good config comes back on the newest block
                    val block = Compiler.nextBlock(lastBlock!!, FakePool.keeps(true, app.unbraid.vpn.LookupTable.bytes(dir)))
                    if (runCatching { FakePool.spend(block, lastBlock, dir) { if (rnd.nextInt(5) == 0) error("disk full"); saved = it } }.isSuccess) {
                        if (block != lastBlock) { since = now; used += block }
                        lastBlock = block
                        ran = null; live = null
                        val r = restoreLastGood(null, true, rnd.nextInt(5) == 0, false, rnd.nextInt(3) == 0, false)
                        assertEquals("an engine runs exactly when the restore ran", r == FakePool.Outcome.Ran, ran != null)
                    } else assertEquals("a reload that wasn't started gave something up", before, Triple(ran, live, since))
                }
            }
            ran?.let { assertEquals("runs a block that isn't the newest spent", lastBlock, it) }
            assertEquals("the block in use was never saved", lastBlock, saved)
            used.windowed(Compiler.FAKE_RANGES.size).forEach { assertEquals(it.toString(), Compiler.FAKE_RANGES.size, it.toSet().size) }
        }
    }

    /**
     * Moves failing at every step, a table file that can't be deleted, and the app dying at any point, then starting
     * again on the block after the saved one: a block is saved as spent only as a start on it is about to happen with
     * no table file, so a move that gave nothing up saved nothing, and no start skips a block that never ran (each
     * block's ring position is spent once: a block comes back only after seven others ran).
     */
    @Test fun aBlockIsSavedOnlyAsItsStartIsAboutToHappen() = repeat(300) { seed ->
        class Death : Error()
        val rnd = java.util.Random(seed.toLong())
        val dir = kotlin.io.path.createTempDirectory().toFile()
        val table = java.io.File(dir, "cache.db").apply { writeText("3") }
        var saved = 3
        var lastBlock = 3
        val runs = mutableListOf(3) // blocks started on, in order; a death once the block was saved counts as its start
        fun f() = rnd.nextInt(4) == 0
        try {
            repeat(200) {
                val die = rnd.nextInt(8) // the step the app dies at: 0 prepare, 1 before the save, 2 after it, 3 commit, 4 start
                if (f()) { table.delete(); java.io.File(table, "x").apply { parentFile!!.mkdirs(); writeText("x") } } // can't be deleted
                val before = saved
                val outcome = try {
                    FakePool.restart(false, lastBlock, dir, prepare = { if (die == 0) throw Death(); if (f()) error("no probe"); input(Compiler.nextBlock(it!!, false)) to "json" },
                        note = { if (die == 1) throw Death(); if (f()) error("disk full"); assertFalse("saved with a table file there", table.exists()); saved = it; if (die == 2) throw Death() },
                        commit = { if (die == 3) throw Death() }) { input, _ -> if (die == 4) throw Death(); runs += input.fakeBlock; lastBlock = input.fakeBlock; table.writeText("$lastBlock") }
                } catch (d: Death) {
                    if (saved != before) runs += saved // it died starting the saved block
                    // The next process: the table goes, and the block after the saved one starts.
                    table.deleteRecursively()
                    lastBlock = Compiler.nextBlock(saved, false)
                    saved = lastBlock
                    runs += lastBlock
                    table.writeText("$lastBlock")
                    null
                }
                if (outcome == FakePool.Outcome.Kept) assertEquals("a move that gave nothing up saved a block", before, saved)
                if (table.isDirectory) { table.deleteRecursively(); table.writeText("$lastBlock") } // the running engine's own
            }
            runs.zipWithNext().forEach { (a, b) -> assertTrue("$runs: $b after $a", b == a || b == Compiler.nextBlock(a, false)) }
        } finally { dir.deleteRecursively() }
    }

    @Test fun everyBlockRefusesTheOthersInTheBlockEverythingConfig() = Compiler.FAKE_RANGES.indices.forEach { b ->
        assertRefusesOtherBlocks(kotlinx.serialization.json.Json.parseToJsonElement(Compiler.blockAll("app.unbraid", "/tmp/cache.db", b)).jsonObject, b)
    }

    // With no engine left, apps wait offline: only those on Direct by choice stay out of the tunnel.
    private val lostPin = "aa".repeat(32)
    private val lostRoute = Route("r", tsExit = "100.64.0.1")
    private val lostSetup = Setup(routes = listOf(lostRoute), defaultRoute = DIRECT, apps = mapOf("d" to DIRECT, "v" to "r", "b" to BLOCK, "gone" to "x"),
        appSigners = mapOf("d" to lostPin, "v" to lostPin, "gone" to lostPin))
    private fun lostOut(s: Setup, lockdown: Boolean = false, kin: (String) -> Set<String>? = { setOf(it) }, identity: (String) -> AppIdentity? = { AppIdentity(lostPin, emptySet()) }) =
        Compiler.mayStayOut(s, lockdown, kin, identity)

    @Test fun onlyVerifiedDirectAppsStayOut() {
        assertEquals(setOf("d"), lostOut(lostSetup)) // not the app on a route, on Block, on a route that is gone, nor any that follows a Direct default
        assertTrue(lostOut(lostSetup, lockdown = true).isEmpty())
        assertTrue(lostOut(lostSetup, identity = { AppIdentity("bb".repeat(32), emptySet()) }).isEmpty())
        assertTrue(lostOut(lostSetup, identity = { null }).isEmpty())
        assertTrue(lostOut(lostSetup, kin = { null }).isEmpty())
        assertTrue(lostOut(lostSetup, kin = { setOf(it, "v") }).isEmpty()) // shares its user id with an app on a route
        assertTrue(lostOut(lostSetup.copy(prefs = lostSetup.prefs.copy(filter = Filter(id = "own", value = "9.9.9.9", directApps = true)))).isEmpty())
    }

    @Test fun anAppMovedOffDirectIsInsideAtOnce() {
        for (to in listOf("r", BLOCK)) assertTrue(lostOut(lostSetup.copy(apps = lostSetup.apps + ("d" to to))).isEmpty())
    }

    @Test fun aRestoreDuringAStartKeepsAppsWaiting() {
        assertTrue(FakePool.waits(lost = true, from = -1, restores = 0))
        assertTrue(FakePool.waits(lost = false, from = 3, restores = 4))
        for (from in listOf(-1L, 4L)) assertFalse(FakePool.waits(lost = false, from = from, restores = 4)) // not read yet, or none came
    }

    /** A start that takes up a setup restored meanwhile still counts the restore: if that start fails, apps wait offline. */
    @Test fun aStartThatTakesUpARestoreStillWaitsIfItFails() {
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        val connect = vpn.substringAfter("private fun connect(").substringBefore("\n    }\n")
        assertEquals(1, Regex("""(?<!var )\bfrom = """).findAll(connect).count())
        assertTrue(connect.contains("from = seen"))
        assertTrue(connect.contains("FakePool.waits(lost != null, from, store.restoreGeneration)"))
    }

    @Test fun triesSlowDownAndNeverStop() {
        val waits = (0..20).map(FakePool::lostWait)
        assertEquals(5_000L, waits.first())
        assertEquals(waits.sorted(), waits)
        assertEquals(600_000L, waits.last())
        assertEquals(600_000L, FakePool.lostWait(Int.MAX_VALUE))
    }
}
