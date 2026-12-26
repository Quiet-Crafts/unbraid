package app.unbraid

import app.unbraid.data.Store
import app.unbraid.data.TaildropSnapshot
import app.unbraid.vpn.ExportSink
import app.unbraid.vpn.InboxFile
import app.unbraid.vpn.InboxState
import app.unbraid.vpn.InboxWire
import app.unbraid.vpn.ReceiveEvent
import app.unbraid.vpn.ReceiveNotice
import app.unbraid.vpn.Receiving
import app.unbraid.vpn.TaildropClient
import app.unbraid.vpn.TaildropMover
import app.unbraid.vpn.TaildropReceive
import app.unbraid.vpn.TaildropReceiver
import app.unbraid.vpn.TsDevices
import app.unbraid.ui.taildropRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.nio.file.Files
import javax.crypto.KeyGenerator

/** Receiving: what is moved, when it is refused, what a revocation takes, and what is said about it. */
class TaildropInboxTest {
    @get:Rule val tmp = TemporaryFolder()

    private class Sink : ExportSink {
        val published: MutableList<Pair<String, ByteArray>> = java.util.Collections.synchronizedList(ArrayList())
        val aborted: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())
        var whileWriting: () -> Unit = {}
        var gone = false
        var afterPublish: () -> Unit = {}
        /** The system made it visible but said otherwise (fix 5). */
        var saysNotPublished = false
        override fun begin(displayName: String, size: Long) = object : ExportSink.Pending {
            val buf = ByteArrayOutputStream()
            override val shownName: String get() = displayName
            override val out: OutputStream = object : OutputStream() { override fun write(b: Int) { whileWriting(); buf.write(b) }; override fun write(b: ByteArray, o: Int, l: Int) { whileWriting(); buf.write(b, o, l) } }
            var out_ = false
            override fun publish(): Boolean { if (gone) return false; published += displayName to buf.toByteArray(); out_ = true; afterPublish(); return !saysNotPublished }
            override fun shows() = out_
            override fun abort() { aborted += displayName }
        }
    }

    private class Rig(val files: File) {
        val dir = TaildropReceive.inboxDir(files).apply { mkdirs() }
        val sink = Sink()
        @Volatile var perm = TaildropSnapshot(true, 1)
        @Volatile var up = true
        @Volatile var free = Long.MAX_VALUE
        @Volatile var clock = 1_000L
        val events: MutableList<ReceiveEvent> = java.util.Collections.synchronizedList(ArrayList())
        val deleted: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())
        fun mover() = TaildropMover(dir, sink, { perm }, { up }, { free }, { deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(files)), { events += it }, { clock }, { _, _ -> }, { it() })
        fun put(name: String, text: String = "hello") = File(dir, name).also { it.writeText(text) }
    }
    private fun rig() = Rig(tmp.newFolder())

    /** BUG 3 probe: a burst arriving while live updates and scans both offer, on the mover's real thread: one copy each. */
    @Test fun aBurstWhileUpdatesAndScansOfferIsCopiedOnceEach() {
        val r = rig()
        val m = TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, _ -> })
        val going = java.util.concurrent.atomic.AtomicBoolean(true)
        val listing = { (r.dir.list() ?: emptyArray()).filter { !it.endsWith(".partial") }.map { InboxFile(it, "") } }
        val updates = Thread { while (going.get()) { m.offer(1, listing()); Thread.sleep(1) } }
        val scans = Thread { while (going.get()) { m.scan(); Thread.sleep(3) } }
        updates.start(); scans.start()
        for (name in listOf("m1", "m2", "m3")) {
            val part = File(r.dir, "$name.id.partial"); part.writeText(name.repeat(200_000)); Thread.sleep(30)
            assertTrue(part.renameTo(File(r.dir, name))); Thread.sleep(60)
        }
        Thread.sleep(300); going.set(false); updates.join(); scans.join(); Thread.sleep(300); m.close()
        assertEquals(listOf("m1", "m2", "m3"), r.sink.published.map { it.first }.sorted())
    }

    @Test fun completedFilesMoveOnceAndOnlyWhenReceiving() {
        val r = rig(); val m = r.mover()
        r.put("a.txt")
        m.offer(1, listOf(InboxFile("a.txt", "Ana"), InboxFile("a.txt", "Ana")))
        assertEquals(1, r.sink.published.size); assertEquals("hello", String(r.sink.published[0].second))
        assertFalse(File(r.dir, "a.txt").exists()); assertEquals(listOf("a.txt"), r.deleted) // the staged copy goes, the engine is told
        assertTrue(r.events.single() is ReceiveEvent.Arrived)
        // Not allowed (off, Reach off, another generation, no engine): nothing is read.
        for (bad in listOf<Rig.() -> Unit>({ perm = TaildropSnapshot(false, 1) }, { perm = TaildropSnapshot(true, 2) }, { up = false })) {
            val x = rig(); x.bad(); x.put("b.txt"); x.mover().offer(1, listOf(InboxFile("b.txt", "Ana")))
            assertTrue(x.sink.published.isEmpty() && x.sink.aborted.isEmpty()); assertTrue(File(x.dir, "b.txt").exists())
        }
    }

    @Test fun anInboxNameIsSanitizedForMediaStore() {
        val r = rig()
        r.put("ok.txt"); r.put("x.partial"); r.put(".hidden")
        assertNotNull(TaildropReceive.openable(r.dir, "ok.txt"))
        for (bad in listOf("../ok.txt", "a/../ok.txt", "x.partial", "x.deleted", "", "nope.txt")) assertNull(bad, TaildropReceive.openable(r.dir, bad))
        val link = File(r.dir, "link.txt"); Files.createSymbolicLink(link.toPath(), File(r.files, "outside").apply { writeText("secret") }.toPath())
        assertNull(TaildropReceive.openable(r.dir, "link.txt")) // a link never leaves the folder
        File(r.dir, "sub").mkdir(); assertNull(TaildropReceive.openable(r.dir, "sub"))
        assertEquals("hidden", TaildropReceive.displayName(".hidden"))
        assertEquals("file", TaildropReceive.displayName("..")); assertEquals("file", TaildropReceive.displayName("   "))
        assertEquals("ab", TaildropReceive.displayName("a\u202Eb")); assertEquals("a_b", TaildropReceive.displayName("a/b")); assertEquals("a_b", TaildropReceive.displayName("a\\b"))
        assertEquals("می\u200Cخواهم.pdf", TaildropReceive.displayName("می\u200Cخواهم.pdf")); assertEquals("x\u200D1", TaildropReceive.displayName(" x\u200D1 ")) // joiners stay
        assertTrue(TaildropReceive.displayName("é".repeat(300)).toByteArray().size <= 255)
        // A hostile inbox name never reaches the sink.
        r.put("x.partial"); r.mover().offer(1, listOf(InboxFile("x.partial", "x"), InboxFile("../outside", "x")))
        assertTrue(r.sink.published.isEmpty())
    }

    @Test fun aMoveIsRefusedWhenTheFloorWouldBeCrossed() {
        val r = rig(); r.put("big.bin", "12345")
        r.free = TaildropReceive.FLOOR + 5 - 1
        var m = r.mover(); m.offer(1, listOf(InboxFile("big.bin", "Ana"))); m.offer(1, listOf(InboxFile("big.bin", "Ana")))
        assertTrue(r.sink.published.isEmpty()); assertEquals(1, r.events.count { it === ReceiveEvent.NoSpace }) // one notice, however often it is retried
        assertTrue(File(r.dir, "big.bin").exists())
        // A restart does not give it a new day.
        r.clock += TaildropReceive.HOLD_MS - 1
        m = r.mover(); m.offer(1, listOf(InboxFile("big.bin", "Ana"))); assertTrue(File(r.dir, "big.bin").exists())
        r.clock += 2
        m = r.mover(); m.offer(1, listOf(InboxFile("big.bin", "Ana")))
        assertFalse(File(r.dir, "big.bin").exists()); assertEquals(listOf("big.bin"), r.deleted)
        // Exactly enough space moves it.
        val ok = rig(); ok.put("f", "12345"); ok.free = TaildropReceive.FLOOR + 5
        ok.mover().offer(1, listOf(InboxFile("f", "Ana"))); assertEquals(1, ok.sink.published.size)
    }

    @Test fun switchOffDuringMoveDeletesThePendingEntry() {
        val r = rig(); r.put("f", "x".repeat(200_000))
        r.sink.whileWriting = { r.perm = TaildropSnapshot(false, 2) } // revoked while streaming
        r.mover().offer(1, listOf(InboxFile("f", "Ana")))
        assertTrue(r.sink.published.isEmpty()); assertEquals(1, r.sink.aborted.size); assertTrue(File(r.dir, "f").exists())
        // Off and on again before it was whole: another generation, so still nothing is published.
        val q = rig(); q.put("g", "x".repeat(200_000)); var n = 0
        q.sink.whileWriting = { if (++n == 2) q.perm = TaildropSnapshot(true, 3) }
        q.mover().offer(1, listOf(InboxFile("g", "Ana")))
        assertTrue(q.sink.published.isEmpty()); assertEquals(1, q.sink.aborted.size)
        // Revoked in the last moment, after the last byte and before it shows.
        val z = rig(); z.put("h", "tiny")
        z.sink.whileWriting = { }
        val last = object : ExportSink { override fun begin(displayName: String, size: Long) = z.sink.begin(displayName, size).let { p -> object : ExportSink.Pending { override val out = p.out; override val shownName = p.shownName; override fun publish() = p.publish(); override fun abort() = p.abort() } } }
        z.perm = TaildropSnapshot(true, 1)
        val mv = TaildropMover(z.dir, object : ExportSink { override fun begin(displayName: String, size: Long) = z.sink.begin(displayName, size).also { z.perm = TaildropSnapshot(false, 2) } }, { z.perm }, { true }, { Long.MAX_VALUE }, { }, TaildropReceive.Held(File(z.files, "held")), { }, { 0 }, { _, _ -> }, { it() })
        mv.offer(1, listOf(InboxFile("h", "Ana")))
        assertTrue(z.sink.published.isEmpty()); assertTrue(last != null)
        // Revoked in the very instant it was shown: the entry is deleted again.
        val y = rig(); y.put("i", "tiny"); y.sink.afterPublish = { y.perm = TaildropSnapshot(false, 2) }
        y.mover().offer(1, listOf(InboxFile("i", "Ana")))
        assertEquals(1, y.sink.aborted.size); assertTrue(File(y.dir, "i").exists()); assertTrue(y.events.none { it is ReceiveEvent.Arrived })
        // A cleanup deleted the pending entry meanwhile: nothing is called saved and the staged file stays for the next try.
        val x = rig(); x.put("j", "tiny"); x.sink.gone = true
        x.mover().offer(1, listOf(InboxFile("j", "Ana")))
        assertTrue(File(x.dir, "j").exists()); assertTrue(x.events.none { it is ReceiveEvent.Arrived }); assertTrue(x.deleted.isEmpty())
    }

    /** BUG 3 (fix 5): once an entry shows, the staged file is never exported again, whatever fails after that. */
    @Test fun aFileThatShowedIsNeverExportedAgain() {
        // Published, but the system answered "not published".
        val a = rig(); a.put("a", "tiny"); a.sink.saysNotPublished = true
        val ma = a.mover(); repeat(3) { ma.offer(1, listOf(InboxFile("a", ""))) }
        assertEquals(1, a.sink.published.size)
        // Something failed right after it showed.
        val b = rig(); b.put("b", "tiny"); var boom = true; b.sink.afterPublish = { if (boom) { boom = false; throw java.io.IOException("after") } }
        val mb = b.mover(); repeat(3) { mb.offer(1, listOf(InboxFile("b", ""))) }
        assertEquals(1, b.sink.published.size)
        // Revoked the instant it showed, then on again: an entry the system kept is not followed by another copy.
        val c = rig(); c.put("c", "tiny"); c.sink.afterPublish = { c.perm = TaildropSnapshot(false, 2) }
        val mc = c.mover(); mc.offer(1, listOf(InboxFile("c", "")))
        c.sink.afterPublish = {}; c.perm = TaildropSnapshot(true, 3)
        mc.offer(3, listOf(InboxFile("c", "")))
        assertEquals(1, c.sink.published.size)
    }

    @Test fun aReloadsNewReceiverDoesNotCopyWhatTheOldOneIsStillFinishing() {
        val r = rig(); r.put("f", "tiny")
        assertTrue(TaildropReceive.claim(r.dir, "f")) // the old receiver's mover is still on it
        r.mover().offer(1, listOf(InboxFile("f", "Ana")))
        assertTrue(r.sink.published.isEmpty()); TaildropReceive.release(r.dir, "f")
        r.mover().offer(1, listOf(InboxFile("f", "Ana"))); assertEquals(1, r.sink.published.size)
    }

    @Test fun spaceIsLookedAtBeforeTheDayEnds() {
        val r = rig(); r.put("big.bin", "12345"); r.free = 0
        r.mover().offer(1, listOf(InboxFile("big.bin", "Ana")))
        r.free = Long.MAX_VALUE; r.clock += TaildropReceive.HOLD_MS + 1 // the day is over but the room is there: it moves, it is not deleted
        r.mover().offer(1, listOf(InboxFile("big.bin", "Ana")))
        assertEquals(1, r.sink.published.size)
    }

    @Test fun twoRechecksAtOnceOpenOneInboxAndAnOffDuringTheOpenClosesIt() {
        var perm = TaildropSnapshot(true, 1); val made = ArrayList<Long>(); val closed = ArrayList<Long>()
        lateinit var c: TaildropClient
        val gate = java.util.concurrent.CountDownLatch(1); val inOpen = java.util.concurrent.CountDownLatch(1)
        c = TaildropClient({ error("x") }, { perm }, { true }, { null }, inboxFactory = { g -> made += g; inOpen.countDown(); gate.await(); AutoCloseable { closed += g } })
        val t = Thread { c.recheck() }; t.start(); inOpen.await()
        c.recheck() // arrives while the first is still opening: no second inbox
        perm = TaildropSnapshot(false, 2); gate.countDown(); t.join()
        assertEquals(listOf(1L), made); assertEquals(listOf(1L), closed) // off during the open: the one that finished is closed at once
    }

    @Test fun receiveNamesStayInPrivateNotifications() {
        val str = { id: Int, args: List<Any> -> "$id:" + args.joinToString("|") }
        listOf(ReceiveEvent.Progress("secret.pdf", "Ana's phone", 5, 10), ReceiveEvent.Arrived("secret.pdf", "Ana's phone")).forEach { e ->
            val (priv, pub) = ReceiveNotice.render(e, str)
            assertTrue(priv.title.contains("secret.pdf") && priv.title.contains("Ana's phone"))
            assertFalse(pub.title.contains("secret") || pub.title.contains("Ana") || pub.text.contains("secret"))
        }
        assertEquals(500, ReceiveNotice.render(ReceiveEvent.Progress("f", "d", 5, 10), str).first.now)
        val (p, q) = ReceiveNotice.render(ReceiveEvent.NoSpace, str); assertTrue(p.title.isNotBlank() && q.title == p.title)
    }

    private class FakeWire : InboxWire {
        var onState: (InboxState) -> Unit = {}
        val cancelled = ArrayList<Pair<String, String>>()
        var closed = false; var disconnected = false
        override fun subscribe(endpoint: String, onState: (InboxState) -> Unit): AutoCloseable { this.onState = onState; return AutoCloseable { closed = true } }
        override fun cancel(endpoint: String, senderId: String, name: String) { cancelled += senderId to name }
        override fun delete(endpoint: String, name: String) = Unit
        override fun disconnect() { disconnected = true }
    }

    @Test fun receiveProgressCanBeCancelled() {
        val r = rig(); val w = FakeWire(); val ev = ArrayList<ReceiveEvent>()
        val rc = TaildropReceiver(w, "ts", 1, r.mover(), { ev += it })
        rc.cancel("n123", "f.bin", 1); assertTrue(w.cancelled.isEmpty()) // nothing is arriving
        w.onState(InboxState(emptyList(), listOf(Receiving("f.bin", 100, 40, "n123", "Ana"))))
        assertEquals(40L, (ev.last() as ReceiveEvent.Progress).received)
        rc.cancel("n123", "f.bin", 1); assertEquals(listOf("n123" to "f.bin"), w.cancelled)
        w.onState(InboxState(emptyList(), emptyList())); assertTrue(ev.last() === ReceiveEvent.Idle)
        rc.cancel("n123", "f.bin", 1); assertEquals(1, w.cancelled.size) // it ended: a later Cancel is nothing
        rc.close(); assertTrue(w.closed && w.disconnected)
        w.onState(InboxState(listOf(InboxFile("late", "x")), emptyList())) // a callback after close moves nothing
        assertTrue(r.sink.published.isEmpty())
    }

    @Test fun adminStatusFollowsCanShareFiles() {
        assertTrue(taildropRow(true, false, true, true, false, shareOff = true)!!.sub.contains("admin console"))
        assertFalse(taildropRow(true, false, true, true, false, shareOff = false)!!.sub.contains("admin console"))
        assertFalse(taildropRow(true, false, true, false, false, shareOff = true)!!.sub.contains("admin console")) // switch off: nothing to warn about
        assertFalse(TsDevices.directory("Running", null, emptyList(), null, canShareFiles = false)!!.canShareFiles)
        assertTrue(TsDevices.directory("Running", null, emptyList(), null)!!.canShareFiles) // no word from the node: no message
        // A receiver-side space message exists only for a move refused for space: nothing else produces it.
        assertTrue(rig().also { it.put("f"); it.mover().offer(1, listOf(InboxFile("f", "x"))) }.events.none { it === ReceiveEvent.NoSpace })
    }

    @Test fun receivingNeedsReachYourTailnetAndTheSwitch() {
        var perm = TaildropSnapshot(true, 1); var up = true
        val made = ArrayList<Long>(); val closed = ArrayList<Long>()
        val c = TaildropClient({ error("no send") }, { perm }, { up }, { null }, inboxFactory = { g -> made += g; AutoCloseable { closed += g } })
        c.recheck(); c.recheck(); assertEquals(listOf(1L), made) // once
        perm = TaildropSnapshot(false, 2); c.recheck(); assertEquals(listOf(1L), closed) // Off (also Reach off, an exit alone): closed at once
        perm = TaildropSnapshot(true, 3); c.recheck(); assertEquals(listOf(1L, 3L), made) // on again: a new one for the new generation
        up = false; c.recheck(); assertEquals(listOf(1L, 3L), closed) // no running engine
        up = true; perm = TaildropSnapshot(false, 3); c.recheck(); c.retire()
        val exit = ArrayList<Long>()
        TaildropClient({ error("no send") }, { TaildropSnapshot(false, 1) }, { true }, { null }, inboxFactory = { g -> exit += g; null }).recheck()
        assertTrue(exit.isEmpty()) // an exit-only node never listens
        // The retirement path closes a live inbox.
        perm = TaildropSnapshot(true, 4); val c2 = TaildropClient({ error("x") }, { perm }, { true }, { null }, inboxFactory = { g -> AutoCloseable { closed += 100 + g } })
        c2.recheck(); c2.retire(); assertTrue(closed.contains(104L))
    }

    @Test fun purgeGoesWithEveryIdentityChange() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        fun filled(dir: File) { TaildropReceive.inboxDir(dir).apply { mkdirs() }.let { File(it, "a.txt").writeText("x"); File(it, "b.partial").writeText("y") }; File(dir, "box").mkdirs(); TaildropReceive.heldFile(dir).writeText("1\ta.txt") }
        fun gone(dir: File) = TaildropReceive.inboxDir(dir).list().isNullOrEmpty() && !TaildropReceive.heldFile(dir).exists()
        for (act in listOf<(Store) -> Unit>({ it.fenceTaildrop() }, { it.revokeTaildrop() }, { it.beginIdentityChange(); it.endIdentityChange() }, { it.setTaildrop(false) })) {
            val dir = tmp.newFolder(); filled(dir); val s = Store(dir) { key }
            act(s); assertTrue(gone(dir)); assertTrue(TaildropReceive.inboxDir(dir).isDirectory) // the engine's folder stays (Off then On needs it); purged here when nothing orders it otherwise
            // With the app's hook set, it is the hook that purges (after the gate is down), and it is called.
            var calls = 0; filled(dir); s.onTaildropFence = { purge -> calls++; purge() }; act(s); assertTrue(calls >= 1)
            // A write that was blocked and lands after the sweep is taken by the second sweep.
            File(TaildropReceive.inboxDir(dir).apply { mkdirs() }, "late.partial").writeText("z"); assertTrue(TaildropReceive.purgeFiles(dir)); assertTrue(gone(dir))
        }
        assertTrue(TaildropReceive.purgeFiles(tmp.newFolder())) // nothing there is fine
    }

    @Test fun purgeAtStartKeepsReceivedFilesWhileReceiving() {
        assertTrue(TaildropReceive.keepAtStart(unreadable = false, allowed = true, nodeHere = true))
        assertFalse(TaildropReceive.keepAtStart(false, allowed = false, nodeHere = true)) // switch off
        assertFalse(TaildropReceive.keepAtStart(false, true, nodeHere = false)) // the node is gone
        assertTrue(TaildropReceive.keepAtStart(unreadable = true, allowed = false, nodeHere = false)) // settings that won't open decide nothing
    }

    @Test fun aNameTheEngineAcceptsIsNeverStuck() {
        val r = rig()
        val names = listOf("می\u200Cخواهم.pdf", "a\u202Etxt.exe", "trail.txt ", "back\\slash.txt", "a\nb", "x\uD83E\uDEE9.heic")
        names.forEach { r.put(it) }
        r.mover().offer(1, names.map { InboxFile(it, "Ana") })
        names.forEach { assertFalse(it, File(r.dir, it).exists()) } // none stays in private storage
        assertEquals(names.size, r.sink.published.size)
        r.sink.published.forEach { (shown, _) -> assertTrue(shown.none { Character.getType(it) == Character.CONTROL.toInt() || it in '\u202A'..'\u202E' }) }
        // A name that can never be opened is removed, the engine told, the person told generically.
        val q = rig(); q.put("x.partial", "z"); Files.createSymbolicLink(File(q.dir, "l.txt").toPath(), File(q.files, "o").apply { writeText("s") }.toPath())
        q.mover().offer(1, listOf(InboxFile("l.txt", "Ana")))
        assertFalse(Files.exists(File(q.dir, "l.txt").toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS)); assertTrue(File(q.files, "o").exists())
        assertTrue(q.events.any { it === ReceiveEvent.Unsaved }); assertEquals(listOf("l.txt"), q.deleted)
    }

    @Test fun aHeldFileMovesWhenSpaceComesBackWithoutAnotherUpdate() {
        val r = rig(); r.put("big", "12345"); r.free = 0
        val tasks = ArrayList<() -> Unit>()
        val m = TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, job -> tasks += job }, { it() })
        m.offer(1, listOf(InboxFile("big", "Ana")))
        assertTrue(r.sink.published.isEmpty()); assertEquals(1, tasks.size)
        r.free = Long.MAX_VALUE; r.clock += TaildropReceive.SCAN_MS
        m.scan()
        assertTrue(r.sink.published.isEmpty())
        r.clock += TaildropReceive.RETRY_MS - TaildropReceive.SCAN_MS; tasks.removeAt(0)()
        assertEquals(1, r.sink.published.size)
    }

    @Test fun aHeldFileGoesAtTheEndOfTheDayWithNoUpdate() {
        val r = rig(); r.put("big", "12345"); r.free = 0
        val tasks = ArrayList<() -> Unit>()
        val m = TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, job -> tasks += job }, { it() })
        m.offer(1, listOf(InboxFile("big", "Ana")))
        r.clock += TaildropReceive.HOLD_MS + 1; tasks.removeAt(0)()
        assertFalse(File(r.dir, "big").exists()); assertEquals(listOf("big"), r.deleted)
        // With no engine at all (app start), an old held record deletes its file too.
        val q = rig(); q.put("old"); File(q.files, "box").mkdirs(); TaildropReceive.heldFile(q.files).writeText("1000\told")
        TaildropReceive.expireHeld(q.files, 1000 + TaildropReceive.HOLD_MS + 1); assertFalse(File(q.dir, "old").exists())
    }

    @Test fun aCancelForAnEndedTransferStopsNothingElse() {
        val r = rig(); val w = FakeWire(); val rc = TaildropReceiver(w, "ts", 5, r.mover(), { })
        w.onState(InboxState(emptyList(), listOf(Receiving("a", 10, 1, "s1", "Ana"))))
        w.onState(InboxState(emptyList(), listOf(Receiving("b", 10, 1, "s2", "Bo"))))
        rc.cancel("s1", "a", 5); assertTrue(w.cancelled.isEmpty()) // A is over: B is not touched
        rc.cancel("s2", "b", 4); assertTrue(w.cancelled.isEmpty()) // another generation
        rc.cancel("s2", "b", 5); assertEquals(listOf("s2" to "b"), w.cancelled)
    }

    @Test fun progressNoticesAreCleanedThrottledAndEndWithTheReceiver() {
        val r = rig(); val w = FakeWire(); val ev = ArrayList<ReceiveEvent>(); var t = 0L
        val rc = TaildropReceiver(w, "ts", 1, r.mover(), { ev += it }, { t })
        fun at(ms: Long, got: Long) { t = ms; w.onState(InboxState(emptyList(), listOf(Receiving("a\u202Eb.txt", 1000, got, "s", "An\u200Ba")))) }
        at(5_000, 1); at(5_100, 1); at(5_200, 5); at(6_100, 6)
        assertEquals(2, ev.size) // the same second, even with a new byte count, is one post
        assertEquals("ab.txt", (ev[0] as ReceiveEvent.Progress).name); assertEquals("Ana", (ev[0] as ReceiveEvent.Progress).device)
        rc.close(); assertTrue(ev.last() === ReceiveEvent.Idle) // a reload or switch-off leaves no "Receiving" behind
    }

    @Test fun theSavedChoiceIsGoneBeforeTheFilesArePurged() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val dir = tmp.newFolder(); File(dir, "tailscale").mkdirs(); File(dir, "tailscale/state.bin").writeText("x")
        val s = Store(dir) { key }; assertTrue(s.update { it.copy(home = it.home.copy(tailscale = true)) }); assertTrue(s.setTaildrop(true))
        var offWhenPurging: Boolean? = null
        s.onTaildropFence = { purge -> offWhenPurging = !Store(dir) { key }.taildropSnapshot().allowed; purge() }
        s.beginIdentityChange()
        assertEquals(true, offWhenPurging)
    }

    @Test fun namesTheEngineAcceptsAreStructurallyFine() {
        assertTrue(TaildropReceive.structural("backup.PARTIAL")); assertTrue(TaildropReceive.structural("   ")); assertFalse(TaildropReceive.structural("a.partial"))
        assertEquals("file", TaildropReceive.displayName("   "))
        val f = File(tmp.newFolder(), "h"); val h = TaildropReceive.Held(f); h.since("a\nb\tc", 5); assertTrue(TaildropReceive.Held(f).known("a\nb\tc"))
    }

    @Test fun filesOfAnotherNodeAreNeverKept() {
        val d = tmp.newFolder(); TaildropReceive.inboxDir(d).apply { mkdirs() }.let { File(it, "a").writeText("x") }
        assertTrue(TaildropReceive.sameNode(d, "n1")); assertTrue(File(TaildropReceive.inboxDir(d), "a").exists())
        assertTrue(TaildropReceive.sameNode(d, "n1"))
        assertFalse(TaildropReceive.sameNode(d, "n2")); assertFalse(File(TaildropReceive.inboxDir(d), "a").exists())
    }

    @Test fun anInterruptedIdentityChangeStillPurgesAtStart() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val dir = tmp.newFolder(); File(dir, "tailscale").mkdirs()
        val s = Store(dir) { key }
        s.beginIdentityChange() // the process dies before endIdentityChange
        File(TaildropReceive.inboxDir(dir).apply { mkdirs() }, "late").writeText("x")
        val s2 = Store(dir) { key }
        assertFalse(TaildropReceive.keepAtStart(s2.unreadable.value, s2.taildropSnapshot().allowed, s2.tsStored))
    }

    @Test fun thePurgeNeedsNoEngineAndRunsAfterTheGateIsDown() {
        val order = ArrayList<String>()
        var liveNow = TaildropSnapshot(true, 1)
        val latch = app.unbraid.vpn.TaildropLatch({ liveNow }, { false }, { order += "set$it" }, { it.run() })
        latch.revoked { order += "purge" } // never armed in this process (no engine ever ran): the purge still runs, and no native call is made
        assertEquals(listOf("purge"), order)
        latch.running(TaildropSnapshot(true, 1)); order.clear()
        liveNow = TaildropSnapshot(false, 2)
        latch.revoked { order += "purge" }; assertEquals(listOf("setfalse", "purge"), order) // a fence on an armed gate: down first, then the purge
        liveNow = TaildropSnapshot(true, 3); latch.running(TaildropSnapshot(true, 3)); order.clear()
        latch.off { order += "purge" }.get()
        assertEquals(listOf("setfalse", "purge"), order) // gate down first, then the purge
        val d = tmp.newFolder(); TaildropReceive.inboxDir(d).apply { mkdirs() }.let { File(it, "a").writeText("x") }
        assertTrue(TaildropReceive.purgeFiles(d)); assertTrue(TaildropReceive.inboxDir(d).isDirectory)
    }

    @Test fun aLiveUpdateAfterSubscribeOffersTheNewFile() {
        val r = rig(); val w = FakeWire()
        TaildropReceiver(w, "ts", 1, r.mover(), { })
        w.onState(InboxState(emptyList(), emptyList())) // the first listing: nothing yet
        r.put("late.bin"); w.onState(InboxState(listOf(InboxFile("late.bin", "Ana")), emptyList()))
        r.put("later.bin"); w.onState(InboxState(listOf(InboxFile("later.bin", "Ana")), emptyList()))
        assertEquals(listOf("late.bin", "later.bin"), r.sink.published.map { it.first })
    }

    @Test fun aSubscriptionThatGoesQuietNeverStrandsAFile() {
        val r = rig(); val w = FakeWire(); val tasks = ArrayList<() -> Unit>()
        val m = TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, job -> tasks += job }, { it() })
        TaildropReceiver(w, "ts", 1, m, { })
        r.put("quiet.bin"); r.put("half.bin.partial") // no update ever names them
        assertEquals(1, tasks.size); tasks.removeAt(0)() // the next look at the folder
        assertEquals(listOf("quiet.bin"), r.sink.published.map { it.first }) // the engine's own partial is left alone
        assertEquals(1, tasks.size) // and it keeps looking
    }

    @Test fun aFileMarkedForDeletionIsNeverScannedIn() {
        val r = rig(); val tasks = ArrayList<() -> Unit>()
        val m = TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, job -> tasks += job }, { it() })
        TaildropReceiver(FakeWire(), "ts", 1, m, { })
        r.put("report.pdf"); r.put("report.pdf.deleted"); r.put("ok.bin")
        tasks.removeAt(0)()
        assertEquals(listOf("ok.bin"), r.sink.published.map { it.first })
    }

    @Test fun aFailedSubscriptionStillWatchesTheFolder() {
        val r = rig(); val tasks = ArrayList<() -> Unit>()
        val m = TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, job -> tasks += job }, { it() })
        val broken = object : InboxWire { override fun subscribe(endpoint: String, onState: (InboxState) -> Unit): AutoCloseable = throw java.io.IOException("no engine yet")
            override fun cancel(endpoint: String, senderId: String, name: String) {}; override fun delete(endpoint: String, name: String) {}; override fun disconnect() {} }
        TaildropReceiver(broken, "ts", 1, m, { })
        r.put("x.bin"); tasks.removeAt(0)()
        assertEquals(listOf("x.bin"), r.sink.published.map { it.first })
    }

    private fun timed(r: Rig, tasks: MutableList<() -> Unit>, sink: ExportSink = r.sink) =
        TaildropMover(r.dir, sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, job -> tasks += job }, { it() })

    @Test fun scansAndUpdatesWaitForEachHeldFileButNewFilesMoveAtOnce() {
        val r = rig(); val tasks = ArrayList<() -> Unit>()
        var attempts = 0
        val m = timed(r, tasks, object : ExportSink {
            override fun begin(displayName: String, size: Long): ExportSink.Pending {
                if (displayName == "old" && ++attempts < 3) throw java.io.IOException("no")
                return r.sink.begin(displayName, size)
            }
        })
        r.put("old")
        val old = listOf(InboxFile("old", ""))
        m.offer(1, old)
        repeat(2) { i ->
            r.clock += TaildropReceive.SCAN_MS
            m.scan()
            m.offer(1, old)
            assertEquals(i + 1, attempts)
            if (i == 0) {
                r.put("new")
                m.offer(1, listOf(InboxFile("new", "")))
                assertEquals(listOf("new"), r.sink.published.map { it.first })
            }
            r.clock += TaildropReceive.RETRY_MS - TaildropReceive.SCAN_MS
            tasks.removeAt(0)()
            assertEquals(i + 2, attempts)
        }
        assertEquals(listOf("new", "old"), r.sink.published.map { it.first })
    }

    @Test fun aHeldFileIsNotKeptLongerWhenTheClockGoesBack() {
        val r = rig(); val m = timed(r, ArrayList()); r.clock += TaildropReceive.HOLD_MS
        r.free = 0; r.put("big")
        m.offer(1, listOf(InboxFile("big", "")))
        r.free = Long.MAX_VALUE; r.clock -= 3_600_000
        m.scan()
        assertEquals(listOf("big"), r.sink.published.map { it.first })
    }

    @Test fun aFileAndroidRefusesIsTriedAgainAndGoesAfterADay() {
        val r = rig(); val tasks = ArrayList<() -> Unit>(); var refuse = true
        val sink = object : ExportSink { override fun begin(displayName: String, size: Long): ExportSink.Pending { if (refuse) throw java.io.IOException("no"); return r.sink.begin(displayName, size) } }
        val m = timed(r, tasks, sink); r.put("a.bin")
        m.offer(1, listOf(InboxFile("a.bin", "")))
        assertTrue(File(r.dir, "a.bin").exists()); assertEquals(1, tasks.size) // a timer is set
        refuse = false; r.clock += TaildropReceive.RETRY_MS; tasks.removeAt(0)() // the retry works once Android allows it
        assertEquals(listOf("a.bin"), r.sink.published.map { it.first })
        // Never allowed: after a day it goes (and the engine is told).
        val r2 = rig(); val t2 = ArrayList<() -> Unit>(); val m2 = timed(r2, t2, object : ExportSink { override fun begin(displayName: String, size: Long): ExportSink.Pending = throw java.io.IOException("no") })
        r2.put("b.bin"); m2.offer(1, listOf(InboxFile("b.bin", ""))); r2.clock += TaildropReceive.HOLD_MS + 1000
        t2.removeAt(0)()
        assertFalse(File(r2.dir, "b.bin").exists()); assertEquals(listOf("b.bin"), r2.deleted)
    }

    @Test fun aFileSkippedDuringAReloadIsOfferedAgain() {
        val r = rig(); val tasks = ArrayList<() -> Unit>(); val m = timed(r, tasks); r.put("c.bin"); r.up = false
        m.offer(1, listOf(InboxFile("c.bin", "")))
        assertTrue(r.sink.published.isEmpty()); assertEquals(1, tasks.size)
        r.up = true; tasks.removeAt(0)()
        assertEquals(listOf("c.bin"), r.sink.published.map { it.first })
    }

    @Test fun aPurgeSurvivesAHookThatThrows() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val dir = tmp.newFolder(); File(dir, "tailscale").mkdirs(); File(dir, "tailscale/state.bin").writeText("x")
        val s = Store(dir) { key }; assertTrue(s.update { it.copy(home = it.home.copy(tailscale = true)) }); assertTrue(s.setTaildrop(true))
        File(TaildropReceive.inboxDir(dir).apply { mkdirs() }, "f").writeText("x")
        s.onTaildropFence = { throw IllegalStateException("hook") }
        s.fenceTaildrop()
        assertTrue(TaildropReceive.inboxDir(dir).list().isNullOrEmpty())
    }

    @Test fun theArrivedNoticeNamesTheSenderFromTheTransferOrNone() {
        val r = rig(); val w = FakeWire(); val ev = ArrayList<ReceiveEvent>()
        TaildropReceiver(w, "ts", 1, r.mover(), { ev += it })
        w.onState(InboxState(emptyList(), listOf(Receiving("who.bin", 10, 5, "n1", "td-b"))))
        r.put("who.bin"); w.onState(InboxState(listOf(InboxFile("who.bin", "file")), emptyList())) // the listing's own sender word is never used
        r.put("other.bin"); w.onState(InboxState(listOf(InboxFile("other.bin", "file")), emptyList()))
        val a = r.events.filterIsInstance<ReceiveEvent.Arrived>()
        assertEquals(listOf("td-b", ""), a.map { it.device })
    }

    @Test fun theSameFileOfferedFromManyPathsAtOnceLandsOnce() {
        repeat(20) {
            val r = rig(); r.sink.whileWriting = { Thread.sleep(0, 200_000) }
            val movers = List(4) { TaildropMover(r.dir, r.sink, { r.perm }, { r.up }, { r.free }, { r.deleted += it }, TaildropReceive.Held(TaildropReceive.heldFile(r.files)), { r.events += it }, { r.clock }, { _, _ -> }) }
            val names = listOf("m1.bin", "m2.bin", "m3.bin"); names.forEach { r.put(it, "x".repeat(4000)) }
            val list = names.map { InboxFile(it, "") }
            val ts = movers.flatMap { m -> List(2) { Thread { repeat(3) { m.offer(1, list); Thread.sleep(1) } } } }
            ts.forEach { it.start() }; ts.forEach { it.join() }
            val end = System.currentTimeMillis() + 5000; while (r.sink.published.size < 3 && System.currentTimeMillis() < end) Thread.sleep(5)
            Thread.sleep(50)
            assertEquals(names.sorted(), r.sink.published.map { it.first }.sorted())
            assertTrue(r.sink.aborted.isEmpty()); movers.forEach { m -> m.close() }
        }
    }

    @Test fun theSameStagedFileSeenAgainIsNeverExportedTwice() {
        val r = rig(); val m = r.mover()
        val f = r.put("again.bin", "same"); f.setLastModified(5_000_000L)
        m.offer(1, listOf(InboxFile("again.bin", "")))
        r.put("again.bin", "same").setLastModified(5_000_000L) // it shows up again, identical (a late listing, a retry)
        m.offer(1, listOf(InboxFile("again.bin", "")))
        assertEquals(1, r.sink.published.size); assertFalse(File(r.dir, "again.bin").exists())
        r.put("again.bin", "other"); m.offer(1, listOf(InboxFile("again.bin", ""))) // a different file of that name is a new one
        assertEquals(2, r.sink.published.size)
    }
}
