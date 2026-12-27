package app.unbraid

import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Store
import app.unbraid.data.TaildropSnapshot
import app.unbraid.vpn.SendFailure
import app.unbraid.vpn.SendProgress
import app.unbraid.vpn.SendRefusal
import app.unbraid.vpn.SendState
import app.unbraid.vpn.TaildropClient
import app.unbraid.vpn.TaildropEvents
import app.unbraid.vpn.TaildropNames
import app.unbraid.vpn.TaildropNotice
import app.unbraid.vpn.TaildropSource
import app.unbraid.vpn.TaildropWire
import app.unbraid.vpn.TaildropWireSession
import app.unbraid.vpn.TsDevice
import app.unbraid.vpn.TsDirectory
import app.unbraid.vpn.TsOwner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator

/** Sending files to a tailnet device: admission, streaming, who owns a send, and what is said about it. */
class TaildropSendTest {
    @get:Rule val tmp = TemporaryFolder()

    private class Session(val wire: Wire, val events: TaildropEvents, val files: List<Pair<String, Long>>) : TaildropWireSession {
        val log = CopyOnWriteArrayList<String>()
        @Volatile var closed = false
        private var done = 0
        override fun write(chunk: ByteArray) { wire.onWrite(chunk); if (closed) throw IOException("closed"); log += "w${chunk.size}" }
        override fun finishFile() {
            log += "f"; wire.onFinishFile()
            if (wire.auto) { events.fileCompleted(done, 0); if (++done == files.size) events.finish("") }
        }
        override fun close() { closed = true }
    }

    private class Wire : TaildropWire {
        val sessions = CopyOnWriteArrayList<Session>()
        val started = AtomicInteger()
        @Volatile var disconnected = false
        @Volatile var auto = true
        @Volatile var onStart: () -> Unit = {}
        @Volatile var onWrite: (ByteArray) -> Unit = {}
        @Volatile var onFinishFile: () -> Unit = {}
        override fun start(endpoint: String, peer: String, files: List<Pair<String, Long>>, events: TaildropEvents): TaildropWireSession {
            started.incrementAndGet(); onStart()
            return Session(this, events, files).also { sessions += it }
        }
        override fun disconnect() { disconnected = true }
    }

    private fun device(id: String, name: String = "pc", can: Boolean = true) = TsDevice(id, name, null, "100.64.0.2", null, true, false, 0, "linux", can)
    private val tailnet = TsDirectory(device("phone"), listOf(TsOwner("ana", listOf(device("d1", "Ana's phone"), device("d2", "nas", can = false)))), null)

    private class Rig(dir: TsDirectory?) {
        @Volatile var perm = TaildropSnapshot(true, 1)
        @Volatile var up = true
        @Volatile var directory: TsDirectory? = dir
        val wires = CopyOnWriteArrayList<Wire>()
        val client = TaildropClient({ Wire().also { wires += it } }, { perm }, { up }, { directory }, "ts", chunk = 4)
        fun wire() = wires.last()
    }
    private fun rig() = Rig(tailnet)

    private fun until(what: String = "condition", f: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!f()) { check(System.nanoTime() < end) { "timed out: $what" }; Thread.sleep(2) }
    }
    private fun state(r: Rig) = r.client.progress.value?.state
    private fun token(r: Rig) = r.client.progress.value!!.token

    private fun src(name: String, bytes: ByteArray, size: Long = bytes.size.toLong(), opened: AtomicInteger? = null) =
        TaildropSource(name, size) { opened?.incrementAndGet(); ByteArrayInputStream(bytes) }

    /** A source whose read blocks until it is closed, like a provider that is slow. */
    private class Blocked : InputStream() {
        val reading = CountDownLatch(1)
        val gate = CountDownLatch(1)
        @Volatile var closed = false
        override fun read(): Int = error("unused")
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            reading.countDown(); gate.await()
            if (closed) throw IOException("closed")
            return -1
        }
        override fun close() { closed = true; gate.countDown() }
    }

    @Test fun admissionRefusesOffVpnOffAndExitOnly() {
        val opened = AtomicInteger()
        val files = listOf(src("a.txt", "abc".toByteArray(), opened = opened))
        fun refused(r: Rig, peer: String = "d1", seen: Long = r.perm.generation, f: List<TaildropSource> = files): SendRefusal? = r.client.admit(peer, f, seen)
        fun noWork(r: Rig) { assertEquals(0, opened.get()); assertTrue(r.wires.all { it.started.get() == 0 }) }
        // Switch off, or Reach off (what an exit node alone leaves): the snapshot says not allowed.
        rig().apply { perm = TaildropSnapshot(false, 1); assertEquals(SendRefusal.Off, refused(this)); noWork(this) }
        // A picker's proof from before a revocation is never reused.
        rig().apply { perm = TaildropSnapshot(true, 2); assertEquals(SendRefusal.Stale, refused(this, seen = 1)); noWork(this) }
        rig().apply { up = false; assertEquals(SendRefusal.NotRunning, refused(this)); noWork(this) }
        rig().apply { directory = null; assertEquals(SendRefusal.NotRunning, refused(this)); noWork(this) }
        rig().apply { assertEquals(SendRefusal.NoTarget, refused(this, "d2")); assertEquals(SendRefusal.NoTarget, refused(this, "gone")); assertEquals(SendRefusal.NoTarget, refused(this, "")); noWork(this) }
        rig().apply { assertEquals(SendRefusal.BadFiles, refused(this, f = emptyList())); assertEquals(SendRefusal.BadFiles, refused(this, f = listOf(src("../x", ByteArray(1))))); noWork(this) }
        // The real switch: with Reach off and only a Tailscale exit, the switch's snapshot is not allowed, so a send is refused.
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val dir = tmp.newFolder(); java.io.File(dir, "tailscale").mkdirs(); java.io.File(dir, "tailscale/state.bin").writeText("x")
        val store = Store(dir) { key }
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = true), routes = listOf(Route("ts", Location("x", 1, "NL", "NL"), tsExit = "100.64.0.9"))) })
        assertTrue(store.setTaildrop(true))
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = false)) }) // Reach off, the exit stays
        val exitOnly = Rig(tailnet).also { it.perm = store.taildropSnapshot() }
        assertFalse(exitOnly.perm.allowed)
        assertEquals(SendRefusal.Off, refused(exitOnly)); noWork(exitOnly)
        // Positive: everything holds, so it starts and every byte arrives; refusing everything would fail here.
        val ok = rig()
        assertNull(ok.client.admit("d1", files, 1))
        until("done") { state(ok) == SendState.Done }
        assertEquals(listOf("w3", "f"), ok.wire().sessions.single().log)
        assertEquals(1, opened.get())
        // Another is refused while one runs.
        val busy = rig()
        val slow = Blocked()
        assertNull(busy.client.admit("d1", listOf(TaildropSource("s", -1) { slow }), 1))
        until { slow.reading.count == 0L }
        assertEquals(SendRefusal.Busy, busy.client.admit("d1", files, 1))
        busy.client.cancel(token(busy))
    }

    @Test fun aShareUsesTheSenderIdWhenItReturnsAfterReload() {
        val r = Rig(tailnet.copy(self = null))
        val opened = AtomicInteger()
        val files = List(2) { src("я".repeat(127), byteArrayOf(1), opened = opened) }
        assertEquals(SendRefusal.NotRunning, r.client.admit("d1", files, 1))
        assertEquals(0, opened.get())
        assertTrue(r.wires.isEmpty())
        r.directory = tailnet
        assertNull(r.client.admit("d1", files, 1))
        until("done") { state(r) == SendState.Done }
        assertEquals(listOf("я".repeat(120), "я".repeat(118) + " (2)"), r.wire().sessions.single().files.map { it.first })
        assertEquals(2, opened.get())
    }

    @Test fun unknownSizeStreamsThroughEachFileBoundary() {
        val r = rig()
        val files = listOf(
            src("unknown.bin", "0123456789".toByteArray(), size = -1),
            src("empty.txt", ByteArray(0), size = -1),
            src("exact.txt", "abc".toByteArray()),
        )
        assertNull(r.client.admit("d1", files, 1))
        until("done") { state(r) == SendState.Done }
        assertEquals(listOf("w4", "w4", "w2", "f", "f", "w3", "f"), r.wire().sessions.single().log)
        // A provider that reports more or fewer bytes than it declared fails the send, whatever it said.
        listOf("abcd" to 3L, "ab" to 3L).forEach { (data, declared) ->
            val m = rig()
            assertNull(m.client.admit("d1", listOf(src("m.txt", data.toByteArray(), size = declared)), 1))
            until("size") { state(m) is SendState.Failed }
            assertEquals(SendState.Failed(SendFailure.Size), state(m))
        }
        // Cancelling during a blocked read closes the source and the RPC, and nothing is written afterwards.
        val c = rig(); val slow = Blocked()
        assertNull(c.client.admit("d1", listOf(TaildropSource("slow", -1) { slow }), 1))
        until { slow.reading.count == 0L }
        c.client.cancel(token(c))
        until("cancelled") { state(c) == SendState.Cancelled }
        until("source closed") { slow.closed }
        until("rpc closed") { c.wire().sessions.single().closed }
        assertEquals(emptyList<String>(), c.wire().sessions.single().log)
    }

    @Test fun revocationWinsWhileTheRpcIsOpening() {
        val opening = CountDownLatch(1); val release = CountDownLatch(1); val opened = AtomicInteger()
        val r2 = Rig(tailnet) // a client whose first wire is the slow one
        val slowWire = Wire().apply { onStart = { opening.countDown(); release.await() } }
        val client = TaildropClient({ slowWire }, { r2.perm }, { r2.up }, { r2.directory }, "ts", chunk = 4)
        assertNull(client.admit("d1", listOf(src("a.txt", "abcdef".toByteArray(), opened = opened)), 1))
        opening.await()
        r2.perm = TaildropSnapshot(false, 2) // Off lands while the RPC is still opening
        client.recheck()
        until("cancelled") { client.progress.value?.state == SendState.Cancelled }
        release.countDown() // the session handle comes back late
        until("late session closed") { slowWire.sessions.singleOrNull()?.closed == true }
        assertEquals(0, opened.get()) // the source was never opened
        assertEquals(emptyList<String>(), slowWire.sessions.single().log)
        // A stale Cancel (an older job's action) leaves a newer job alone.
        val n = rig(); val slow = Blocked()
        assertNull(n.client.admit("d1", listOf(TaildropSource("a", -1) { slow }), 1))
        val first = token(n)
        n.client.cancel(first)
        until { state(n) == SendState.Cancelled }
        val slow2 = Blocked()
        assertNull(n.client.admit("d1", listOf(TaildropSource("b", -1) { slow2 }), 1))
        val second = token(n)
        assertTrue(second != first)
        n.client.cancel(first)
        Thread.sleep(50)
        assertTrue(state(n) is SendState.Sending || state(n) == null)
        assertTrue(n.client.busy)
        n.client.cancel(second)
        until { state(n) == SendState.Cancelled }
    }

    @Test fun retirementCancelsBeforeTheReplacementAcceptsBytes() {
        val r = rig()
        val writing = CountDownLatch(1); val gate = CountDownLatch(1)
        val old = Wire().apply { onWrite = { writing.countDown(); gate.await() } }
        val next = Wire()
        val made = java.util.ArrayDeque(listOf(old, next))
        val client = TaildropClient({ synchronized(made) { made.pop() } }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(client.admit("d1", listOf(src("a.txt", "abcdefgh".toByteArray())), 1))
        writing.await()
        client.retire() // the engine ends: withdrawTailscale, stopEngine, onDestroy
        assertEquals(SendState.MayHaveArrived, client.progress.value!!.state) // a write had begun
        until("old client let go") { old.disconnected }
        assertFalse(client.busy)
        // The replacement engine takes a new send on its own client; the old job's blocked write returns into a closed session.
        assertNull(client.admit("d1", listOf(src("b.txt", "zz".toByteArray())), 1))
        until("second done") { client.progress.value?.state == SendState.Done }
        gate.countDown()
        until("old closed") { old.sessions.single().closed }
        Thread.sleep(50)
        assertEquals(listOf("w2", "f"), next.sessions.single().log) // only the new job's bytes
        assertTrue(old.sessions.single().log.isEmpty()) // the old write never landed, nor did anything after it
        // A late callback from the old engine changes nothing.
        old.sessions.single().events.finish("")
        old.sessions.single().events.fileCompleted(0, 1)
        assertEquals(SendState.Done, client.progress.value!!.state)
    }

    @Test fun refusedReloadCannotReviveARevokedSend() {
        val r = rig()
        val slow = Blocked()
        assertNull(r.client.admit("d1", listOf(TaildropSource("a", -1) { slow }), 1))
        until { slow.reading.count == 0L }
        val t = token(r)
        // Off lands; then the reload is refused and the last good engine comes back with the old Running status.
        r.perm = TaildropSnapshot(false, 2); r.client.recheck()
        until { state(r) == SendState.Cancelled }
        r.perm = TaildropSnapshot(true, 3) // the user turns it on again
        r.client.retire() // withdrawTailscale before the refused replacement
        r.client.cancel(t)
        Thread.sleep(50)
        assertEquals(SendState.Cancelled, state(r)) // never revived, not by the recovered engine nor by the new permission
        assertFalse(r.client.busy)
        // A proof from before the revocation is not accepted by the recovered engine.
        assertEquals(SendRefusal.Stale, r.client.admit("d1", listOf(src("a", ByteArray(1))), 1))
        assertNull(r.client.admit("d1", listOf(src("a", ByteArray(1))), 3))
        until { state(r) == SendState.Done }
        // Refusal after the native replacement: the engine is gone and Running is lost again.
        val q = rig(); val slow2 = Blocked()
        assertNull(q.client.admit("d1", listOf(TaildropSource("a", -1) { slow2 }), 1))
        until { slow2.reading.count == 0L }
        q.up = false; q.client.recheck()
        until { state(q) == SendState.Cancelled }
    }

    @Test fun completionWaitsForThePeerAndIgnoresLateCallbacks() {
        val r = rig()
        val wire = Wire().apply { auto = false }
        val client = TaildropClient({ wire }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(client.admit("d1", listOf(src("a.txt", "abc".toByteArray())), 1))
        until("written") { wire.sessions.singleOrNull()?.log == listOf("w3", "f") }
        val events = wire.sessions.single().events
        events.progress(0, 3)
        assertTrue(client.progress.value!!.state is SendState.Sending)
        events.fileCompleted(0, 3)
        assertTrue(client.progress.value!!.state is SendState.Sending) // every byte sent is not a finished send
        events.finish("")
        until("done") { client.progress.value?.state == SendState.Done }
        events.progress(0, 99); events.fileCompleted(1, 9); events.finish("late failure")
        assertEquals(SendState.Done, client.progress.value!!.state)
        // The peer ends the RPC before the last file went (the second source is still blocked in its read): a failure.
        val w2 = Wire().apply { auto = false }
        val c2 = TaildropClient({ w2 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        val slow = Blocked()
        assertNull(c2.admit("d1", listOf(src("a", "abc".toByteArray()), TaildropSource("b", -1) { slow }), 1))
        until { w2.sessions.singleOrNull()?.log == listOf("w3", "f") && slow.reading.count == 0L }
        w2.sessions.single().events.finish("")
        until { c2.progress.value?.state == SendState.MayHaveArrived } // bytes had gone: never plain "refused"
        until("source closed") { slow.closed }
        // Every byte and file written but the peer never confirmed the files: not a success either.
        val w4 = Wire().apply { auto = false }
        val c4 = TaildropClient({ w4 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(c4.admit("d1", listOf(src("a", "abc".toByteArray())), 1))
        until { w4.sessions.singleOrNull()?.log == listOf("w3", "f") }
        w4.sessions.single().events.finish("")
        until { c4.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        // A finish after Cancel stays as it was: every byte had gone, so the stop says "may have arrived".
        val w3 = Wire().apply { auto = false }
        val c3 = TaildropClient({ w3 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(c3.admit("d1", listOf(src("a", "abc".toByteArray())), 1))
        until { w3.sessions.singleOrNull()?.log == listOf("w3", "f") }
        c3.cancel(c3.progress.value?.token ?: 1)
        until { c3.progress.value?.state == SendState.MayHaveArrived }
        w3.sessions.single().events.fileCompleted(0, 3); w3.sessions.single().events.finish("")
        Thread.sleep(50)
        assertEquals(SendState.MayHaveArrived, c3.progress.value!!.state)
    }

    @Test fun remoteErrorsNeverReachPublicStatus() {
        val secret = "peer responded 403 Forbidden: /home/ana/taxes-2026.pdf is not allowed for ana@example.com"
        val wire = Wire().apply { auto = false }
        val r = rig()
        val client = TaildropClient({ wire }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(client.admit("d1", listOf(src("taxes.pdf", "abc".toByteArray())), 1))
        until { wire.sessions.singleOrNull()?.log?.isNotEmpty() == true } // the first bytes went out
        wire.sessions.single().events.finish(secret)
        until { client.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        val p = client.progress.value!!
        assertEquals(SendState.MayHaveArrived, p.state) // the first bytes went out before the peer's error
        assertFalse(p.state.toString().contains("taxes-2026") || p.state.toString().contains("ana"))
        val (priv, pub) = TaildropNotice.render(p) { id, args -> "$id:${args.joinToString("|")}" }
        listOf(priv, pub).forEach { t -> assertFalse("${t.title} ${t.text}".let { it.contains("taxes-2026") || it.contains("403") || it.contains("example.com") }) }
    }

    @Test fun sendNamesStayInPrivateNotifications() {
        val file = "tax-2026.pdf"; val device = "Ana's iPhone"
        fun p(s: SendState, files: Int = 1) = SendProgress(7, s, file, device, files)
        val str = { id: Int, args: List<Any> -> "$id:${args.joinToString("|")}" }
        listOf(p(SendState.Sending(0, 1, 5, 10)), p(SendState.Sending(1, 3, 5, -1), 3), p(SendState.Done), p(SendState.Done, 2)).forEach { s ->
            val (priv, pub) = TaildropNotice.render(s, str)
            assertTrue("private names both: ${priv.title}", priv.title.contains(file) && priv.title.contains(device))
            assertFalse("public is generic: ${pub.title} ${pub.text}", "${pub.title} ${pub.text}".let { it.contains(file) || it.contains(device) })
        }
        listOf(p(SendState.Failed(SendFailure.Refused)), p(SendState.Cancelled)).forEach { s ->
            val (priv, pub) = TaildropNotice.render(s, str)
            listOf(priv, pub).forEach { assertFalse("${it.title} ${it.text}".let { t -> t.contains(file) || t.contains(device) }) }
        }
        // Progress: a bar for a known size, an indeterminate one for an unknown size.
        val known = TaildropNotice.render(p(SendState.Sending(0, 1, 5, 10)), str).first
        assertEquals(500, known.now); assertFalse(known.indeterminate)
        assertTrue(TaildropNotice.render(p(SendState.Sending(0, 1, 5, -1)), str).first.indeterminate)
        // Names the engine can't take are refused before anything is read.
        assertFalse(TaildropNames.ok("a/b")); assertFalse(TaildropNames.ok("..")); assertFalse(TaildropNames.ok("")); assertTrue(TaildropNames.ok("photo (1).jpg"))
        assertEquals("a_b.txt", TaildropNames.clean("a/b.txt")); assertNull(TaildropNames.clean("   "))
    }

    @Test fun aSendEndsWhenItsPermissionOrItsPeerChanges() {
        // Off then On again before anyone looked: the generation moved, so the old send ends.
        val r = rig(); val slow = Blocked()
        assertNull(r.client.admit("d1", listOf(TaildropSource("a", -1) { slow }), 1))
        until { slow.reading.count == 0L }
        r.perm = TaildropSnapshot(true, 3); r.client.recheck()
        until("ended by the new generation") { state(r) == SendState.Cancelled }
        // The peer drops out of the directory, or loses its eligibility, mid-send.
        listOf<(Rig) -> Unit>({ it.directory = null }, { it.directory = TsDirectory(null, listOf(TsOwner("ana", listOf(device("d1", can = false)))), null) }).forEach { change ->
            val q = rig(); val s2 = Blocked()
            assertNull(q.client.admit("d1", listOf(TaildropSource("a", -1) { s2 }), 1))
            until { s2.reading.count == 0L }
            change(q); q.client.recheck()
            until("peer gone") { state(q) == SendState.Cancelled }
            until { s2.closed }
        }
        // Revoked during an empty file: it is not finalized.
        val e = rig()
        val w = Wire(); val client = TaildropClient({ w }, { e.perm }, { e.up }, { e.directory }, "ts", chunk = 4)
        val gate = CountDownLatch(1); val reading = CountDownLatch(1)
        val emptyThenRevoke = TaildropSource("e.txt", 0) { object : InputStream() { override fun read(): Int = -1; override fun read(b: ByteArray, o: Int, l: Int): Int { reading.countDown(); gate.await(); return -1 } } }
        assertNull(client.admit("d1", listOf(emptyThenRevoke), 1))
        reading.await()
        e.perm = TaildropSnapshot(false, 2) // no recheck: only the gate before finishing can notice
        gate.countDown()
        until("not finalized") { client.progress.value?.state == SendState.Cancelled }
        assertFalse(w.sessions.single().log.contains("f"))
    }

    @Test fun aSendIsOnlyDoneOnceEveryFileIsConfirmedAndNeverLeavesTheSenderBusy() {
        val r = rig()
        val w = Wire().apply { auto = false }
        val c = TaildropClient({ w }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(c.admit("d1", listOf(src("a", "abc".toByteArray()), src("b", "def".toByteArray())), 1))
        until { w.sessions.singleOrNull()?.log?.size == 4 }
        val ev = w.sessions.single().events
        ev.fileCompleted(0, 3); ev.fileCompleted(0, 3) // the same file twice is one
        ev.finish("")
        until { c.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        // The peer never answers after the last byte: the send fails by itself and the sender is free again.
        val w2 = Wire().apply { auto = false }
        val slowClient = TaildropClient({ w2 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4, spawn = { f -> Thread(f).apply { isDaemon = true }.start() }, stallMs = 100)
        assertNull(slowClient.admit("d1", listOf(src("a", "abc".toByteArray())), 1))
        until("timeout") { slowClient.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        until("free") { !slowClient.busy }
        assertNull(slowClient.admit("d1", listOf(src("b", "x".toByteArray())), 1))
        // A finalization that never returns is freed by the same deadline, with the RPC closed under it.
        val stuck = CountDownLatch(1)
        val w3 = Wire().apply { auto = false; onFinishFile = { stuck.await() } }
        val c3 = TaildropClient({ w3 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4, stallMs = 100)
        assertNull(c3.admit("d1", listOf(src("a", "abc".toByteArray())), 1))
        until("stuck finalization freed") { c3.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        until { w3.sessions.single().closed }
        stuck.countDown()
    }

    @Test fun cancelWhileTheRpcOpensDropsTheCommandClientAndTokensDifferPerService() {
        val r = rig()
        val opening = CountDownLatch(1); val release = CountDownLatch(1)
        val first = Wire().apply { onStart = { opening.countDown(); release.await() } }
        val second = Wire()
        val made = java.util.ArrayDeque(listOf(first, second))
        val c = TaildropClient({ synchronized(made) { made.pop() } }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        assertNull(c.admit("d1", listOf(src("a", "abc".toByteArray())), 1))
        opening.await()
        c.cancel(c.progress.value!!.token) // the user's Cancel while the RPC is still opening
        until("client dropped") { first.disconnected }
        release.countDown()
        until("late session closed") { first.sessions.singleOrNull()?.closed == true }
        assertNull(c.admit("d1", listOf(src("b", "xy".toByteArray())), 1)) // a fresh client serves the next one
        until { c.progress.value?.state == SendState.Done }
        assertEquals(listOf("w2", "f"), second.sessions.single().log)
        assertTrue(rig().client.let { a -> a.admit("d1", listOf(src("a", ByteArray(1))), 1); a.progress.value!!.token } != rig().client.let { b -> b.admit("d1", listOf(src("a", ByteArray(1))), 1); b.progress.value!!.token })
    }

    @Test fun theEngineEndingAfterBytesWentOutSaysMayHaveArrivedNotRefused() {
        val r = rig(); val w = Wire().apply { auto = false }
        val c = TaildropClient({ w }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        w.onWrite = { w.sessions.last().events.finish("engine retired") }
        assertNull(c.admit("d1", listOf(src("a", ByteArray(8))), 1))
        until("ended") { c.progress.value?.state?.over == true }
        assertEquals(SendState.MayHaveArrived, c.progress.value!!.state)
        // Before any byte it is a plain refusal.
        val w2 = Wire().apply { auto = false }
        val c2 = TaildropClient({ w2 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        w2.onStart = { }
        assertNull(c2.admit("d1", listOf(src("a", ByteArray(8))), 1))
        until("session") { w2.sessions.isNotEmpty() }
        w2.sessions.last().events.finish("no")
        until("refused") { c2.progress.value?.state?.over == true }
        assertTrue(c2.progress.value!!.state.let { it is SendState.Failed || it == SendState.MayHaveArrived })
    }

    @Test fun aStopAfterTheFirstByteNeverSaysCancelled() {
        // Cancel after both chunks were handed over and before the file was finalized: the engine may still deliver it all.
        val r = rig()
        val w = Wire().apply { auto = false }
        val c = TaildropClient({ w }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4)
        w.onFinishFile = { c.cancel(c.progress.value!!.token) }
        assertNull(c.admit("d1", listOf(src("a", ByteArray(8))), 1))
        until("stopped") { c.progress.value?.state?.over == true }
        assertEquals(SendState.MayHaveArrived, c.progress.value!!.state)
        // A revoke between chunks is the same.
        val r2 = rig(); val w2 = Wire().apply { auto = false }
        val c2 = TaildropClient({ w2 }, { r2.perm }, { r2.up }, { r2.directory }, "ts", chunk = 4)
        w2.onWrite = { r2.perm = TaildropSnapshot(false, 1) }
        assertNull(c2.admit("d1", listOf(src("a", ByteArray(8))), 1))
        until("revoked") { c2.progress.value?.state?.over == true }
        assertEquals(SendState.MayHaveArrived, c2.progress.value!!.state)
        // Before the first write nothing went: plain Cancelled.
        val r3 = rig(); val w3 = Wire().apply { auto = false }
        val c3 = TaildropClient({ w3 }, { r3.perm }, { r3.up }, { r3.directory }, "ts", chunk = 4)
        w3.onStart = { r3.perm = TaildropSnapshot(false, 1) }
        assertNull(c3.admit("d1", listOf(src("a", ByteArray(8))), 1))
        until("early") { c3.progress.value?.state?.over == true }
        assertEquals(SendState.Cancelled, c3.progress.value!!.state)
        // The words differ, in both versions: never "cancelled" for a send that may have gone.
        val str = { id: Int, _: List<Any> -> "s$id" }
        val may = TaildropNotice.render(c.progress.value!!, str)
        val plain = TaildropNotice.render(c3.progress.value!!, str)
        assertTrue(may.first.title != plain.first.title && may.second.title != plain.second.title)
    }

    @Test fun everyJobOpensItsOwnCommandClient() {
        val r = rig()
        assertNull(r.client.admit("d1", listOf(src("a", ByteArray(3))), 1))
        until("first") { state(r) == SendState.Done }
        until("freed") { !r.client.busy }
        assertNull(r.client.admit("d1", listOf(src("b", ByteArray(3))), 1))
        until("second") { r.client.progress.value?.state == SendState.Done && r.client.progress.value?.fileLabel == "b" }
        assertEquals(2, r.wires.size)
        until("first client let go with its job") { r.wires[0].disconnected }
        // A send started right after a cancel is not on the cancelled one's client.
        val blocked = Blocked()
        val r2 = rig()
        assertNull(r2.client.admit("d1", listOf(TaildropSource("s", -1) { blocked }), 1))
        blocked.reading.await()
        r2.client.cancel(token(r2))
        assertNull(r2.client.admit("d1", listOf(src("n", ByteArray(3))), 1))
        until("next done") { r2.client.progress.value?.let { it.fileLabel == "n" && it.state == SendState.Done } == true }
        assertEquals(2, r2.wires.size)
        assertEquals(listOf("w3", "f"), r2.wires[1].sessions.single().log)
    }

    @Test fun oneWatchdogFailsAStallAndASlowButMovingSendIsNotCut() {
        // A write that never returns and reports nothing: failed, and the sender is free.
        val r = rig(); val w = Wire().apply { auto = false }; val hang = CountDownLatch(1)
        w.onWrite = { hang.await() }
        val c = TaildropClient({ w }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4, stallMs = 200)
        assertNull(c.admit("d1", listOf(src("a", ByteArray(8))), 1))
        until("stall") { c.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        until("free") { !c.busy }
        hang.countDown()
        // The engine keeps reporting progress for three times the limit after the last byte, then confirms: not cut.
        val w2 = Wire().apply { auto = false }
        val c2 = TaildropClient({ w2 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4, stallMs = 200)
        w2.onFinishFile = {
            val ev = w2.sessions.single().events
            Thread {
                repeat(12) { Thread.sleep(50); ev.progress(0, 3) }
                ev.fileCompleted(0, 3); ev.finish("")
            }.start()
        }
        assertNull(c2.admit("d1", listOf(src("a", ByteArray(3))), 1))
        until("done") { c2.progress.value?.state == SendState.Done }
        // A provider open that never returns: failed too, and its cancellation hook runs.
        val w3 = Wire(); val hooked = CountDownLatch(1); val block = CountDownLatch(1)
        val c3 = TaildropClient({ w3 }, { r.perm }, { r.up }, { r.directory }, "ts", chunk = 4, stallMs = 200)
        assertNull(c3.admit("d1", listOf(TaildropSource("a", 3) { t -> t.onCancel { hooked.countDown() }; block.await(); ByteArrayInputStream(ByteArray(3)) }), 1))
        until("open stall") { c3.progress.value?.state.let { it is SendState.Failed || it == SendState.MayHaveArrived } }
        assertTrue(hooked.await(2, TimeUnit.SECONDS))
        until("open freed") { !c3.busy }
        block.countDown()
    }

    @Test fun aNoticeNeverOutlivesItsService() {
        val events = CopyOnWriteArrayList<String>()
        val inShow = CountDownLatch(1); val release = CountDownLatch(1)
        val gate = TaildropNotice.Gate({ inShow.countDown(); release.await(); events += "show" }, { events += "hide" })
        val p = SendProgress(1, SendState.Sending(0, 1, 0, 1), "f", "d", 1)
        val poster = Thread { gate.post(p) }.apply { start() }
        inShow.await()
        val closer = Thread { gate.close() }.apply { start() }
        Thread.sleep(50)
        release.countDown(); poster.join(); closer.join()
        assertEquals(listOf("show", "hide"), events) // the clear came last, however the two raced
        gate.post(p)
        assertEquals(listOf("show", "hide"), events) // nothing is shown once closed
    }

    @Test fun namesThatDisguiseThemselvesOrTheEngineWouldRefuseAreNotSent() {
        assertFalse(TaildropNames.ok("invoice\u202Efdp.exe")) // right-to-left override
        assertFalse(TaildropNames.ok("a\u200Bb")) // zero width space
        assertFalse(TaildropNames.ok("a\uD800b")) // a lone surrogate
        assertFalse(TaildropNames.ok("é".repeat(200))) // 400 bytes
        assertTrue(TaildropNames.ok("é".repeat(120))) // 240 bytes: fine
        assertFalse(TaildropNames.ok("x.partial")); assertFalse(TaildropNames.ok("x.DELETED"))
        assertTrue(TaildropNames.ok("report (2).pdf")); assertTrue(TaildropNames.ok("日本語.txt"))
        assertEquals("a_b", TaildropNames.clean("a\u200Bb"))
        assertEquals("invoice_fdp.exe", TaildropNames.clean("invoice\u202Efdp.exe"))
        assertEquals("x.partial_", TaildropNames.clean("x.partial"))
        assertTrue(TaildropNames.clean("é".repeat(200))!!.toByteArray().size <= 255)
        assertEquals("a_b", TaildropNames.clean("a/b"))
        assertNull(TaildropNames.clean("   "))
    }
}
