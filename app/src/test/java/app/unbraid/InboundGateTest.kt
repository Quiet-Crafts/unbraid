package app.unbraid

import app.unbraid.data.*
import app.unbraid.vpn.*
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.KeyGenerator
import kotlin.concurrent.thread
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class InboundGateTest {
    @get:Rule val tmp = TemporaryFolder()

    /** The engine's switch: one counter for engines and openings; a close ends every number given out so far. */
    private class Engine {
        private val numbers = AtomicLong(); private val off = AtomicLong(); private val arm = AtomicReference(0L to null as Setup?)
        @Volatile var number = numbers.incrementAndGet(); @Volatile var calls = 0; @Volatile var opened = 0; @Volatile var accepts = true
        fun restart() { number = numbers.incrementAndGet() }
        fun shut() { calls++; off.accumulateAndGet(numbers.get(), ::maxOf) }
        fun next(): Long { calls++; return numbers.incrementAndGet() }
        fun open(arm: Long, engine: Long, with: Setup?): Boolean {
            if (engine != number || arm <= off.get()) return false
            opened++; if (!accepts) return false
            this.arm.set(arm to with); return arm > off.get()
        }
        /** The setup devices are let in with now; null while shut. */
        val lets get() = arm.get().takeIf { it.first > off.get() }?.second
    }

    private fun inbound(ip4: String) = Compiler.Inbound.of(ip4, "fd7a:115c:a1e0::5", "n1", 7, 3)!!
    private val to = inbound("100.64.0.5")
    private val node = InboundNode(4, 3, "n1", 7, "100.64.0.5", "fd7a:115c:a1e0::5")
    private val nl = Setup(routes = listOf(Route("nl", Location("nord", 1, "NL", "nl"))), defaultRoute = "nl")
    private fun input(s: Setup = nl, inbound: Compiler.Inbound? = to) = Compiler.Input(s, emptyMap(), "app.unbraid", false, "", "", inbound = inbound)
    private val engine = Engine()
    private val gate = InboundGate(engine::shut, engine::next)
    private fun open(may: () -> Compiler.Input? = { input() }) { var got: Compiler.Input? = null; gate.open({ engine.number }, { may().also { got = it } }) { a, e, _ -> engine.open(a, e, got?.setup) } }
    private fun woken() = gate.wakes.tryReceive().isSuccess

    @Test fun aCloseBeforeTheFirstOpeningOnlyWakes() {
        gate.close()
        assertEquals(0, engine.calls); assertTrue(woken()); assertFalse(woken())
        open(); assertNotNull(engine.lets)
    }

    @Test fun opensOncePerEngineAndClose() {
        open(); open(); open()
        assertEquals(1, engine.opened)
        gate.close(); assertNull(engine.lets); assertNull(gate.running); assertTrue(woken())
        open(); assertNotNull(engine.lets); assertEquals(nl, gate.running?.setup); assertEquals(2, engine.opened)
        engine.restart(); open(); assertEquals(3, engine.opened)
    }

    /** Each step of an opening, with a close right then: shut afterwards, and the next one opens. */
    @Test fun aCloseDuringAnOpeningWins() {
        for (step in listOf("number", "engine", "may", "open")) {
            val e = Engine(); lateinit var g: InboundGate
            var at: String? = null
            fun here(s: String) { if (at == s) { at = null; g.close() } }
            g = InboundGate(e::shut) { e.next().also { here("number") } }
            fun go() = g.open({ here("engine"); e.number }, { here("may"); input() }) { a, n, _ -> here("open"); e.open(a, n, nl) }
            at = step; go()
            assertNull(step, e.lets); assertTrue(step, g.wakes.tryReceive().isSuccess)
            go(); assertNotNull(step, e.lets); assertNotNull(step, g.running)
        }
    }

    /** The worker opens, and its status arrives, while a close is still on its way out: the last opening's status stands. */
    @Test fun aStatusDuringACloseIsReportedAgain() {
        val e = Engine(); lateinit var g: InboundGate; var during = false
        fun go() = g.open({ e.number }, { input() }) { a, n, _ -> if (e.open(a, n, nl)) g.address.value = "100.64.0.5" }
        g = InboundGate({ e.shut(); if (during) { during = false; go() } }, e::next)
        go(); assertEquals("100.64.0.5", g.address.value)
        e.restart(); val before = e.opened
        during = true; g.close(); assertEquals(before + 1, e.opened) // it did open during the close
        assertNull(g.address.value); assertTrue(g.wakes.tryReceive().isSuccess)
        go(); assertEquals("100.64.0.5", g.address.value); assertNotNull(e.lets)
    }

    /** An opening that fits between these two lines would lose its address for good; no test can stop there, so their order is read. */
    @Test fun aCloseClearsTheAddressBeforeItCounts() {
        val close = File("src/main/java/app/unbraid/vpn/InboundGate.kt").readText().substringAfter("fun close() {", "").substringBefore("\n    }\n")
        assertTrue(close.indexOf("address.value = null") in 0 until close.indexOf("closes.incrementAndGet()"))
    }

    /** The same with real threads: once the worker has followed every wake-up, open is never shown as waiting. */
    @Test fun racingClosesNeverHideAnOpening() {
        val e = Engine(); val g = InboundGate(e::shut, e::next)
        fun go() = g.open({ e.number }, { input() }) { a, n, _ -> if (e.open(a, n, nl)) g.address.value = "100.64.0.5" }
        repeat(3000) { n ->
            val done = CountDownLatch(1); val opening = CountDownLatch(1)
            val worker = thread(isDaemon = true) { while (done.count > 0) { opening.countDown(); go() } }
            assertTrue(opening.await(10, SECONDS)); g.close(); done.countDown(); worker.join()
            while (g.wakes.tryReceive().isSuccess) go()
            assertNotNull("$n", e.lets); assertEquals("$n", "100.64.0.5", g.address.value)
        }
    }

    /** Revoked, destroyed or stopped, with the teardown still to come: the reason is set, then it closes, at every step of an opening. */
    @Test fun aConnectionThatEndsIsNotOpenedAgain() {
        for (step in listOf("before", "number", "engine", "may", "open")) for (usedBefore in listOf(false, true)) {
            val e = Engine(); lateinit var g: InboundGate; var ending = false; var at: String? = null
            fun here(s: String) { if (at == s) { at = null; ending = true; g.close() } }
            g = InboundGate(e::shut) { e.next().also { here("number") } }
            fun go() = g.open({ here("engine"); e.number }, { val i = input().takeIf { !ending }; here("may"); i }) { a, n, _ -> here("open"); e.open(a, n, nl) }
            if (usedBefore) go()
            if (usedBefore) e.restart() // so that the next one isn't skipped as done
            at = step; here("before"); go()
            assertNull("$step $usedBefore", e.lets)
            assertTrue(g.wakes.tryReceive().isSuccess); go(); go()
            assertNull("$step $usedBefore, woken", e.lets)
        }
    }

    @Test fun askingClosesAlsoBeforeTheFirstOpening() { gate.ask(); assertEquals(1, engine.calls); assertTrue(woken()) }

    /** The node of the account before never speaks for a choice made during a sign-in. */
    @Test fun aNodeIsKeptOnlyAsLongAsItIsKnownToBeThisAccounts() {
        val next = node.copy(id = "n2")
        assertEquals(next, node.after("Running", next)); assertEquals(null, node.after("Running", null)); assertEquals(node, null.after("Running", node))
        assertEquals(node, node.after("Stopped", next)); assertEquals(node, node.after("Starting", node))
        assertEquals(null, node.after("Stopped", null)); assertEquals(null, node.after("NeedsLogin", node)); assertEquals(null, null.after("Starting", next))
    }

    @Test fun nothingOpensWithoutAReason() {
        open { null }; open { input(inbound = null) }
        engine.number = 0; open()
        assertEquals(0, engine.opened); assertNull(engine.lets)
    }

    /** What the engine shut or refused by itself is tried again on its next report that says so, and no try brings on the next. */
    @Test fun triesAgainOncePerReportThatSaysShut() {
        for (accepts in listOf(true, false)) {
            engine.restart(); engine.accepts = accepts; val before = engine.opened
            open(); assertEquals(before + 1, engine.opened)
            gate.reported(accepts); assertTrue(woken()); open(); open(); assertEquals("$accepts", before + 1, engine.opened) // its own report
            gate.reported(false); assertTrue(woken()); open(); open(); assertEquals("$accepts", before + 2, engine.opened)
            gate.reported(false); open(); assertEquals("$accepts", before + 2, engine.opened)
        }
    }

    /** The engine compares every address of the node, and the config has the IPv4 one only: for a changed IPv6 address the same engine is opened once more. */
    @Test fun anotherIpv6AddressIsAnotherTry() {
        fun self(ip6: String?) = input(inbound = Compiler.Inbound.of("100.64.0.5", ip6, "n1", 7, 3)!!)
        for ((before, now) in listOf("fd7a:115c:a1e0::5" to "fd7a:115c:a1e0::6", null to "fd7a:115c:a1e0::5", "fd7a:115c:a1e0::5" to null)) {
            engine.restart(); val opened = engine.opened; val what = "$before $now"
            open { self(before) }; gate.reported(false); open { self(before) }; assertEquals(what, opened + 1, engine.opened) // its own report, shut already
            open { self(now) }; assertEquals(what, opened + 2, engine.opened); assertEquals(now, gate.running?.inbound?.ip6)
            open { self(now) }; gate.reported(true); open { self(now) }; assertEquals(what, opened + 2, engine.opened)
        }
    }

    /** The opening's own report may come while the engine has no address of this phone: the next that says shut is tried again. */
    @Test fun aReportWithoutAnAddressCounts() {
        open(); gate.reported(null); assertTrue(woken()); open { null }; open(); assertEquals(1, engine.opened)
        gate.reported(false); open(); assertEquals(2, engine.opened)
        gate.reported(true); gate.reported(false); gate.reported(null); open(); assertEquals(3, engine.opened) // and takes nothing back
    }

    /**
     * A sign-in began and the engine refuses what is saved: each try brings the last good one back, with the flag off. Never
     * used, every report asks. Once used, the same refused sign-in isn't asked for twice; a later one is.
     */
    @Test fun aRefusedSignInIsNotAskedForTwiceOnceUsed() {
        val a = mapOf("nord" to "x"); var ran = false; var pending = false; var turns = 0; var refused: Refused? = null; var starts = 0
        fun report(wanted: Boolean = true, s: Setup = nl, accounts: Map<String, String> = a) {
            if (wanted != pending) { pending = wanted; turns++ }
            if (!gate.signInDue(ran, pending, turns, s, accounts, refused)) return
            starts++; refused = Refused(s, accounts, turns); ran = ran && pending
        }
        gate.close(); repeat(3) { report() }; assertEquals(3, starts)
        open(); repeat(3) { report() }; assertEquals(3, starts)
        gate.close(); report(); assertEquals(3, starts) // switched off again
        report(s = nl.copy(defaultRoute = DIRECT)); assertEquals(4, starts); report(accounts = emptyMap()); assertEquals(5, starts)
        report(); assertEquals(6, starts); report(wanted = false); assertEquals(6, starts) // signed in all the same: as it ran
        repeat(3) { report() }; assertEquals(7, starts) // a later sign-in, with everything else as it was refused: once
        refused = null; repeat(3) { report() }; assertEquals(8, starts) // a setup ran, or a stop
        assertFalse(gate.signInDue(null, true, turns, nl, a, null)); assertTrue(gate.signInDue(true, false, turns + 1, nl, a, refused)) // nothing ran; signed in
    }

    @Test fun aStopFromOutsideEndsOnlyWhatItWasSentFor() {
        val all = VpnState.Phase.entries; val stands = all - VpnState.Phase.Off; val none = emptyList<VpnState.Phase>(); val paused = listOf(VpnState.Phase.Paused)
        fun ended(same: Boolean, revoked: Boolean, blocking: Boolean, met: Boolean) = all.filter { stopEnds(it, same, revoked, blocking, met) }
        for (blocking in listOf(false, true)) for (met in listOf(false, true)) {
            for (revoked in listOf(false, true)) assertEquals(stands, ended(true, revoked, blocking, met))
            assertEquals(none, ended(false, false, blocking, met)) // the engine's own stop, for one that is over
            assertEquals(if (blocking) stands else if (met) paused else none, ended(false, true, blocking, met))
        }
    }

    /** A reload that ended for something newer: looked at again only if an address was asked for and nothing else will reload. */
    @Test fun aReloadThatGaveUpLooksAgainOnlyIfNothingElseWill() {
        val a = mapOf("nord" to "x"); val edited = nl.copy(defaultRoute = DIRECT)
        fun again(saved: Pair<Setup, Map<String, String>>, ran: Pair<Setup?, Map<String, String>>, wanted: Any? = to.key, restored: Boolean = false) =
            Asked().also { it.of(wanted) }.forget() && !inboundReloadDue(restored, saved, ran)
        assertTrue(again(nl to a, nl to a)) // the edit was undone
        assertFalse(again(edited to a, nl to a)); assertFalse(again(nl to mapOf("nord" to "y"), nl to a)) // another edit or a renewed account is saved, refused or not
        assertTrue(again(edited to a, edited to a)) // only another install came in between
        assertFalse(again(nl to a, null to emptyMap())) // stopped
        assertFalse(again(nl to a, nl to a, wanted = null)); assertFalse(again(nl to a, nl to a, restored = true)) // nothing forgotten; a restore reloads
        // Only where the newer state wins, not where the reload starts itself again.
        val end = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText().substringAfter("generation != ask.generation", "").substringBefore("noteRefusals(ask.setup")
        val line = "if (inboundAsked.forget() && !inboundReloadDue(ranRestores != store.restoreGeneration, store.setup.value to store.accounts.value, applied to appliedAccounts)) inboundGate.wake()\n                return\n"
        assertTrue(line in end.substringBefore("store.restoreGeneration != ask.seen")); assertFalse("inbound" in end.substringAfter("store.restoreGeneration != ask.seen", "inbound"))
    }

    /** What was refused is kept with the sign-in it had, and compared before it is cleared; a close that fails stops nothing else. */
    @Test fun theServiceKeepsAndReadsWhatWasRefused() {
        val vpn = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        fun part(from: String, to: String) = vpn.substringAfter(from, "").substringBefore(to)
        assertTrue("rejected = null" in part("val moved = rejected?.same(s, a) == false\n", "val due = "))
        assertTrue("rejected = Refused(setup, accounts, login)" in part("Log.e(TAG, \"reload: ", "val restarted = "))
        assertTrue("    } finally { inboundGate.wake() }\n" in part("rejected = Refused(setup, accounts, login)", "private var health: Job?")) // each failure is looked at once it is noted
        assertTrue("runCatching { closeInbound() }.onFailure" in part("private fun shutInbound()", "\n"))
        assertTrue("takeIf { !due && mayServe() }" in part("inboundGate.open(", "srv.openTailnetInbound("))
    }

    /** Signed out of a provider, or Proton's server list given up: closed as soon as the account says so, and not for a renewed one. */
    @Test fun aProviderSignOutClosesAtOnce() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey(); val store = Store(tmp.newFolder()) { key }
        val left = mutableListOf<Set<String>>(); store.onInboundFence = { left += store.accounts.value.keys }
        assertTrue(store.account("nord", "x")); assertTrue(store.replaceAccount("nord", "x", "y")); assertTrue(store.account("ivpn", "z"))
        assertEquals(emptyList<Set<String>>(), left)
        assertTrue(store.account("nord", null)); assertEquals(listOf(setOf("ivpn")), left)
        for (p in listOf(Proton, ProtonFree)) {
            val plain = p.withCatalogue("""{"privateKey":"test-wireguard","address":[],"dns":[],"port":51820,"mtu":1280}""", false)
            val listed = p.withCatalogue(plain, true); val direct = p.withDirect(plain, "a"); val both = p.withDirect(listed, "a")
            /** The account at each close while [from] is replaced by [to]. */
            fun closes(from: String, to: String): List<String?> {
                val seen = mutableListOf<String?>()
                assertTrue(store.account(p.id, from)); store.onInboundFence = { seen += store.accounts.value[p.id] }
                assertFalse(store.replaceAccount(p.id, "another", to)); assertTrue(store.replaceAccount(p.id, from, to))
                return seen
            }
            for ((from, to) in listOf(listed to plain, direct to plain, both to direct, both to listed)) assertEquals("$from $to", listOf<String?>(to), closes(from, to))
            for ((from, to) in listOf(plain to listed, plain to direct, listed to both, direct to p.withDirect(plain, "b"), both to p.withDirect(listed, "b")))
                assertEquals("$from $to", emptyList<String?>(), closes(from, to)) // each new list comes with another sign-in
        }
    }

    /** What was asked for stays asked, also when it was refused, until something else is wanted or it is forgotten. */
    @Test fun asksOnceForEachThingWantedUntilForgotten() {
        val asked = Asked(); val a = to.key; val b = inbound("100.64.0.6").key
        assertEquals(listOf(false, true, false, false, true, true, false, false, true), listOf(null, a, inbound("100.64.0.5").key, a, b, a, null, null, a).map(asked::of))
        assertTrue(asked.forget()); assertFalse(asked.forget()); assertTrue(asked.of(a)) // true once: only then is there something to look at again
    }

    /** A report from before the opening may arrive after it: what is open stays. */
    @Test fun anOlderReportNeverEndsWhatIsOpen() {
        open(); gate.reported(false); open(); gate.reported(true); open(); open()
        assertEquals(1, engine.opened); assertNotNull(engine.lets)
    }

    /** The engine keeps its connections over a pause of the tailnet, also when it names no node meanwhile. */
    @Test fun aPauseDoesNotOpenAgain() {
        open(); gate.reported(true); open { null }; open { null }; gate.reported(true); open()
        assertEquals(1, engine.opened); assertNotNull(engine.lets)
    }

    @Test fun aPauseClosesWhenItIsAskedFor() {
        var on = true; lateinit var ahead: PausesAhead
        ahead = PausesAhead({ assertFalse(ahead.none); gate.close() }, gate::wake) // counted before it closes
        fun work() = open { input().takeIf { on && ahead.none } }
        work(); assertNotNull(engine.lets)
        ahead.asked(); assertNull(engine.lets); assertTrue(woken())
        work(); assertNull(engine.lets)
        ahead.asked(); ahead.handled(); assertTrue(woken()); work(); assertNull(engine.lets) // another one is still to come
        on = false; ahead.handled(); assertTrue(woken()); work(); assertNull(engine.lets) // it came about
        assertEquals(1, engine.opened)
    }

    @Test fun aPauseThatDoesNotComeAboutOnlyWakes() {
        val ahead = PausesAhead(gate::close, gate::wake); var may = true
        fun work() = open { input().takeIf { may && ahead.none } }
        ahead.asked(); ahead.handled(); assertEquals(0, engine.calls) // never used: the engine isn't needed for it
        work(); ahead.asked(); assertTrue(woken()); work()
        val opened = engine.opened
        ahead.handled(); assertNull(engine.lets); assertEquals(opened, engine.opened) // by itself it opens nothing
        assertTrue(woken()); assertFalse(woken())
        may = false; work(); assertNull(engine.lets) // nor does the worker, if anything else is against it
        may = true; work(); assertNotNull(engine.lets); assertEquals(opened + 1, engine.opened)
    }

    /** Shut for a moment and open again before the worker looked: what is open stays. */
    @Test fun openAgainNeedsNoOtherTry() {
        open(); gate.reported(true); gate.reported(false); gate.reported(true); open()
        assertEquals(1, engine.opened)
        gate.reported(false); open(); assertEquals(2, engine.opened) // and a later shut still counts
    }

    /** A change that closed but isn't published yet is waited for; one after the number was taken ends the opening. */
    @Test fun anOpeningNeverUsesTheSetupBeforeAChange() {
        val dir = tmp.newFolder(); val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val store = Store(dir) { key }
        assertTrue(store.update { nl })
        open { input(store.settledSetup()) }
        val told = CountDownLatch(1); val go = CountDownLatch(1)
        store.onSetupAccepted = { _, _ -> gate.close(); told.countDown(); go.await(10, SECONDS) }
        val edit = thread(isDaemon = true) { store.update { it.copy(apps = mapOf("com.a" to BLOCK)) } }
        assertTrue(told.await(10, SECONDS))
        assertNull(engine.lets)
        val reading = CountDownLatch(1)
        val opener = thread(isDaemon = true) { open { reading.countDown(); input(store.settledSetup()) } }
        assertTrue(reading.await(10, SECONDS)); opener.join(300); assertTrue(opener.isAlive); assertNull(engine.lets)
        go.countDown(); edit.join(); opener.join()
        assertEquals(BLOCK, engine.lets?.apps?.get("com.a"))
        // The other way round: the number first, then the change.
        store.onSetupAccepted = { _, _ -> gate.close() }
        open { val s = store.settledSetup(); store.update { it.copy(apps = mapOf("com.b" to BLOCK)) }; input(s) }
        assertNull(engine.lets)
        open { input(store.settledSetup()) }; assertEquals(BLOCK, engine.lets?.apps?.get("com.b"))
    }

    @Test(timeout = 60_000) fun racingChangesNeverLeaveAnOldSetupOpen() {
        val changing = Any(); var saved = nl; val done = CountDownLatch(1)
        val opener = thread(isDaemon = true) { while (done.count > 0) open { input(synchronized(changing) { saved }) } }
        repeat(1000) { n ->
            synchronized(changing) {
                gate.close(); saved = nl.copy(apps = mapOf("com.a$n" to BLOCK))
                assertNull("$n", engine.lets)
            }
            repeat(3) { synchronized(changing) { engine.lets?.let { assertEquals("$n", saved, it) } } }
            while (engine.lets == null) Thread.yield() // each change meets an opener at work
        }
        done.countDown(); opener.join()
        open { input(saved) }; assertEquals(saved, engine.lets)
    }

    @Test fun mayOnlyWithTheChoiceAndNodeTheEngineStartedWith() {
        val on = TaildropPermission(true, 3); val i = input()
        assertSame(i, inboundMay(i, on, node, 4))
        assertNull(inboundMay(null, on, node, 4)); assertNull(inboundMay(input(inbound = null), on, node, 4))
        for (c in listOf(TaildropPermission(false, 3), TaildropPermission(true, 4))) assertNull("$c", inboundMay(i, c, node, 4))
        for (n in listOf(null, node.copy(engine = 3), node.copy(generation = 2), node.copy(id = "n2"), node.copy(user = 8), node.copy(ip4 = "100.64.0.6"), node.copy(ip6 = null), node.copy(ip6 = "fd7a:115c:a1e0::6")))
            assertNull("$n", inboundMay(i, on, n, 4))
    }

    /** A node with IPv4 and IPv6 is reached over IPv4; one with IPv6 only isn't, and the screen says so. */
    @Test fun aNodeIsReachedOverIpv4() {
        fun of(vararg ips: String) = reportedNode(4, 3, TsPeer("n1", "", "", "android", ips.toList(), true, false, false, false, 0), 7)
        for (ips in listOf(arrayOf("100.64.0.5", "fd7a:115c:a1e0::5"), arrayOf("fd7a:115c:a1e0::5", "100.64.0.5"))) assertEquals(node, of(*ips))
        assertEquals(node.copy(ip6 = null), of("100.64.0.5"))
        assertNull(of("fd7a:115c:a1e0::5")); assertNull(of()); assertNull(reportedNode(4, 3, null, 7))
        assertNull(inboundMay(input(), TaildropPermission(true, 3), of("fd7a:115c:a1e0::5"), 4))
    }

    @Test fun nothingOpensUntilTheEngineRunsWhatIsSaved() {
        val a = mapOf("nord" to "x"); val changed = nl.copy(defaultRoute = DIRECT)
        assertFalse(inboundReloadDue(false, nl to a, nl to a))
        assertTrue(inboundReloadDue(true, nl to a, nl to a))
        assertTrue(inboundReloadDue(false, changed to a, nl to a))
        assertTrue(inboundReloadDue(false, nl to emptyMap(), nl to a))
        assertTrue(inboundReloadDue(false, nl to a, null to emptyMap()))
        // A change the engine refused: shut however often it is looked at, without a wake-up of its own; undone, it opens.
        var saved = nl; fun go() = open { input().takeIf { !inboundReloadDue(false, saved to a, nl to a) } }
        go(); saved = changed; gate.close(); assertTrue(woken())
        repeat(3) { go(); assertFalse(woken()); gate.reported(false); assertTrue(woken()); assertFalse(woken()) }
        assertEquals(1, engine.opened); assertNull(engine.lets); assertNull(gate.running); assertNull(gate.address.value)
        saved = nl; gate.close(); go(); assertEquals(2, engine.opened); assertNotNull(engine.lets)
        // An account the engine refused, undone and saved again: no close comes with it, so looking ends what is open, once.
        val b = mapOf("nord" to "y"); var accounts = a
        fun look() { // as the service does it, which theServiceClosesFirstAndOpensInOnePlace reads
            if (gate.running != null && refusedShuts(Refused(nl, b, 0), nl to accounts, nl to a)) gate.close()
            else open { input().takeIf { !inboundReloadDue(false, nl to accounts, nl to a) } }
        }
        woken(); look(); assertNotNull(engine.lets); assertFalse(woken())
        accounts = b; look(); assertNull(engine.lets); assertNull(gate.running); assertTrue(woken())
        repeat(3) { look(); assertFalse(woken()) }; assertNull(engine.lets); assertEquals(2, engine.opened)
        accounts = a; look(); assertNotNull(engine.lets); assertEquals(3, engine.opened)
    }

    @Test fun onlyWhatWasRefusedAndIsSavedShutsWhatIsOpen() {
        val a = mapOf("nord" to "x"); val b = mapOf("nord" to "y"); val changed = nl.copy(defaultRoute = DIRECT); val ran = nl to a
        fun shuts(saved: Pair<Setup, Map<String, String>>, refused: Refused) = refusedShuts(refused, saved, ran)
        assertTrue(shuts(nl to b, Refused(nl, b, 1))); assertTrue(shuts(changed to a, Refused(changed, a, 1)))
        assertFalse(shuts(nl to a, Refused(nl, b, 1))) // undone
        assertFalse(shuts(nl to a, Refused(nl, a, 1))) // a retry of what runs that failed
        assertFalse(shuts(nl to mapOf("nord" to "z"), Refused(nl, b, 1))) // another account since: that reloads
    }

    /** Whatever the engine's own close does, the app counts it and looks again. */
    @Test fun aCloseThatFailsStillCounts() {
        var fails = false; val g = InboundGate({ engine.shut(); if (fails) error("engine") }, engine::next)
        fun go() = g.open({ engine.number }, { input() }) { a, n, _ -> engine.open(a, n, nl) }
        go(); g.address.value = "100.64.0.5"; fails = true
        assertThrows(IllegalStateException::class.java) { g.close() }
        assertNull(g.running); assertNull(g.address.value); assertTrue(g.wakes.tryReceive().isSuccess)
        go(); assertEquals(2, engine.opened); assertNotNull(engine.lets)
    }

    @Test fun theScreenSaysOpenOnlyWhenTheEngineDoes() {
        val phases = VpnState.Phase.entries
        for (p in phases) for (address in listOf(null, "100.64.0.5")) for (noIpv4 in listOf(false, true)) {
            assertEquals(InboundState.Off, inboundState(false, false, p, address, noIpv4)); assertEquals(InboundState.SaveFailed, inboundState(false, true, p, address, noIpv4))
            for (failed in listOf(false, true)) assertEquals("$p $address $noIpv4", when {
                p == VpnState.Phase.Off -> InboundState.UnbraidOff
                p == VpnState.Phase.Paused -> InboundState.Paused
                p == VpnState.Phase.On && address != null -> InboundState.Open
                p == VpnState.Phase.On && noIpv4 -> InboundState.NoIpv4
                else -> InboundState.Waiting
            }, inboundState(true, failed, p, address, noIpv4))
        }
    }

    @Test fun theTunnelsOwnAddressComesLast() {
        assertEquals(listOf(Compiler.TUN_ADDR), inet4Order(listOf(Compiler.TUN_ADDR)) { it })
        assertEquals(listOf("100.64.0.5", Compiler.TUN_ADDR), inet4Order(listOf(Compiler.TUN_ADDR, "100.64.0.5")) { it })
    }

    @Test fun aSingleAddressGoesToAndroidAsA31() {
        val own = Compiler.TUN_ADDR to Compiler.TUN_PREFIX
        assertEquals(listOf("100.64.0.5" to 31, own), tunAddresses(listOf(own, "100.64.0.5" to 32)))
        assertEquals(listOf(own), tunAddresses(listOf(own))) // without incoming connections nothing changes
    }

    /** The service's own part, which plain tests can't run: every way out closes, before what it must come before. */
    @Test fun theServiceClosesFirstAndOpensInOnePlace() {
        val dir = File("src/main/java/app/unbraid"); val vpn = File(dir, "vpn/UnbraidVpn.kt").readText(); val app = File(dir, "Unbraid.kt").readText()
        fun body(start: String) = vpn.substringAfter(start, "").substringBefore("\n    }\n").also { assertTrue(start, it.isNotEmpty()) }
        fun before(where: String, first: String, then: String) { val b = body(where); assertTrue("$where: $first", b.indexOf(first) in 0 until b.indexOf(then)) }
        for (hook in listOf("onInboundFence = { ", "onSetupAccepted = { _, _ -> ")) assertTrue(hook, "store.${hook}app.unbraid.vpn.UnbraidVpn.closeInbound() }" in app)
        before("private fun apply(", "shutInbound()", "Libbox.checkConfig")
        before("private fun lose(", "shutInbound()", "block()")
        before("private fun stopEngine(", "shutInbound()", "health?.cancel()")
        before("private fun closeTs(", "shutInbound()", "taildrop.retire()"); before("private fun closeTs(", "ts = null", "if (current === this) inboundGate.noIpv4.value = false")
        before("private fun withdrawTailscale(", "tsRouting = null", "closeTs()")
        before("override fun onStartCommand(", "stopDelivered = true; endPause() }", "shutInbound()"); before("override fun onStartCommand(", "shutInbound()", "val timedWhilePaused")
        // A Pause too, and nothing opens before it was handled, whatever came of it.
        before("override fun onStartCommand(", "if (intent?.action == ACTION_PAUSE && !locked) pausesAhead.asked()", "inbox.trySend(intent to locked)")
        before("private fun handle(", "else if (!locked) pause(intent.getIntExtra(EXTRA_MINUTES, 15))\n", "if (!locked) pausesAhead.handled()\n")
        assertTrue("tunAddresses(o.inet4Address.toList().map { it.address() to it.prefix() }).forEach { (address, prefix) -> b.addAddress(address, prefix) }" in vpn)
        assertTrue("PausesAhead(::shutInbound, inboundGate::wake)" in vpn); assertEquals(4, Regex("\\bpausesAhead\\b").findAll(vpn).count())
        assertTrue("if (stopEnds(phase, session == mine, revoked, lost != null && lostFrom == mine, revokedBySystem)) teardown(why)" in body("private fun stoppedOutside("))
        before("override fun onRevoke(", "revokedSession = mine", "shutInbound()")
        before("override fun onRevoke(", "shutInbound()", "synchronized(durable)")
        before("override fun onRevoke(", "synchronized(durable)", "stoppedOutside(")
        assertTrue("mine = mine" in body("override fun onRevoke("))
        // One that starts from off has its own number, taken before it can be seen as a connection.
        before("private fun connect(", "if (state.value.phase == VpnState.Phase.Off) session++", "VpnState(VpnState.Phase.Connecting)")
        assertTrue("inboundGate.reported(if (running && node != null) ep.inbound == INBOUND_OPEN else null)" in vpn)
        assertTrue("inboundGate.signInDue(lastInput?.tsLoginPending, tsLoginPending, tsLoginTurns, store.setup.value, store.accounts.value, rejected)" in vpn)
        assertFalse("rejected = null" in body("private fun restoreLastGood(")) // the last good engine back is no answer to what was refused
        // A late report of an engine that is gone writes nothing.
        assertTrue("val inboundCurrent = { !destroyed && current === this && currentEngine() }" in vpn)
        assertTrue("val currentEngine = { session == mine && state.value.engine == engine && state.value.tsRouting != null }\n" in vpn) // everything else as it was
        assertTrue("if (!inboundCurrent()) return\n                    inboundNode = " in vpn); assertTrue("if (inboundCurrent()) inboundGate.reported(" in vpn)
        assertTrue("if (inboundCurrent()) { inboundNode = null; inboundGate.address.value = null; inboundGate.noIpv4.value = false }" in vpn)
        for (where in listOf("private fun apply(", "private fun stopEngine(")) assertTrue(where, "rejected = null" in body(where)) // what was refused is judged afresh
        assertTrue("inboundAsked.of(null)" in body("private fun stopEngine("))
        before("private fun letIn(", "!mayServe()) return\n", "val refused = rejected\n"); before("private fun letIn(", "// wakes this again", "val choice = ")
        assertTrue("if (inboundGate.running != null && refused != null && refusedShuts(refused, store.settledSetup() to store.accounts.value, applied to appliedAccounts)) {\n" +
            "            shutInbound() // wakes this again, with nothing open\n            return\n        }\n" in body("private fun letIn("))
        before("private fun letIn(", "store.settledSetup() // a change closes", "inboundAsked.of(wanted")
        assertTrue("if (!due) { if (moved) inboundAsked.of(null); inboundGate.wake() }" in vpn); assertTrue("val moved = rejected?.same(s, a) == false\n" in vpn) // what was refused was put back
        assertTrue("if (pending != tsLoginPending) { tsLoginPending = pending; tsLoginTurns++ }" in vpn); assertTrue("login: Int = tsLoginTurns)" in vpn)
        before("override fun onDestroy(", "destroyed = true", "shutInbound()")
        before("override fun onDestroy(", "shutInbound()", "current = null")
        before("override fun openTun(", "check(listOf(o.inet6Address, o.inet6RouteAddress, o.inet6RouteExcludeAddress).none { it.hasNext() })", "Builder()")
        assertTrue("val node = reportedNode(engine, generation, self, ep.selfUserID)\n" in vpn); assertTrue("inboundGate.noIpv4.value = running && node == null && !self?.ips.isNullOrEmpty()\n" in vpn)
        assertTrue("to.user, Strings(listOfNotNull(to.ip4, to.ip6)))" in vpn); assertTrue("InboundOwner.of(proto, local, peer, inboundGate.running," in vpn)
        assertEquals(1, Regex("inboundGate\\.open\\(").findAll(vpn).count()); assertEquals(1, Regex("\\bletIn\\(\\)").findAll(vpn.replace("fun letIn()", "")).count())
        assertTrue("lock.withLock { letIn() }" in vpn)
        val letIn = body("private fun letIn("); val may = letIn.substringAfter("inboundGate.open(")
        assertTrue("store.settledSetup()" in may); assertTrue("mayServe()" in may); assertFalse("store.setup" in letIn); assertFalse("inboundSnapshot" in may)
        // A node reported before the choice was last taken back is asked for again, never saved.
        before("private fun letIn(", "node.generation != choice.generation", "inboundGate.ask()"); before("private fun letIn(", "inboundGate.ask()", "store.inboundSelf(")
        assertTrue("it.ip6, it.generation)" in letIn)
        before("override fun onStatusUpdate(u: TailscaleStatusUpdate)", "store.inboundChoice.value.generation", "u.endpoints()")
        val serves = vpn.substringAfter("private fun mayServe() = ").substringBefore("\n")
        for (need in listOf("current === this", "!destroyed", "!stopDelivered", "pausesAhead.none", "revokedSession != session", "!holding", "phase == VpnState.Phase.On")) assertTrue(need, need in serves)
        assertEquals(2, Regex("(?<!val wanted = )store\\.inboundSnapshot\\(\\)").findAll(vpn).count()) // a start and a restore
        val uses = dir.walk().filter { it.extension == "kt" && Regex("(close|open)TailnetInbound|nextTailnetInboundArm").containsMatchIn(it.readText()) }.map { it.name }.toList()
        assertEquals(listOf("UnbraidVpn.kt"), uses)
    }
}
