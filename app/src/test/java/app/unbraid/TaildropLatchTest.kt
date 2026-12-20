package app.unbraid

import app.unbraid.data.TaildropPermission
import app.unbraid.data.TaildropSnapshot
import app.unbraid.vpn.TaildropLatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TaildropLatchTest {
    private var live = TaildropSnapshot(true, 1)
    private var failed = false
    private var gate = false
    private val calls = mutableListOf<Boolean>()
    private val latch = TaildropLatch({ live }, { failed }, { gate = it; calls += it }, { it.run() })

    /** The service's own order: what a start, reload or restore compiled, then whether it ran. */
    private fun start(compiled: TaildropSnapshot, ok: Boolean = true) { latch.installing(compiled); if (ok) latch.running(compiled) }

    @Test fun refusedReloadKeepsTheLiveReceivePermission() {
        val on = live
        start(on)
        assertTrue(gate)
        // An enabled reload never pre-clears the gate, also when it is refused and the last good one is restored.
        calls.clear()
        start(on, ok = false)
        start(on)
        assertTrue(gate)
        assertFalse(false in calls)
        // Switched off mid-upload: down at once.
        live = TaildropSnapshot(false, 2)
        latch.follow(TaildropPermission(false, 2))
        assertFalse(gate)
        // A refused reload before the replacement leaves it down; the restore reads the switch now (off) and stays down.
        start(TaildropSnapshot(false, 2), ok = false)
        start(TaildropSnapshot(false, 2))
        assertFalse(gate)
        // Even an engine whose last good config received never brings it back.
        start(on)
        assertFalse(gate)
    }

    @Test fun onlyTheGenerationItWasCompiledWithArms() {
        latch.follow(TaildropPermission(true, 1))
        start(TaildropSnapshot(true, 1))
        assertTrue(gate)
        // Off then On again before the service saw the Off: the revocation still takes it down.
        live = TaildropSnapshot(true, 3)
        assertTrue(latch.follow(TaildropPermission(true, 3)))
        assertFalse(gate)
        // The running engine was compiled before it: only a reload compiled with generation 3 arms again.
        latch.running(TaildropSnapshot(true, 1))
        assertFalse(gate)
        start(TaildropSnapshot(true, 3))
        assertTrue(gate)
        // Stopped: down, and the first switch read on the next start is no revocation.
        latch.off()
        assertFalse(gate)
        calls.clear()
        latch.follow(TaildropPermission(true, 3))
        assertEquals(emptyList<Boolean>(), calls)
    }

    /** Off then On, and a reload with the new switch applied before the service saw the Off: uploads of the old one still stop. */
    @Test fun aNewGenerationClosesTheGateBeforeItOpensAgain() {
        start(live)
        live = TaildropSnapshot(true, 2)
        calls.clear()
        start(live) // the same engine bytes: nothing restarted
        assertEquals(listOf(false, true), calls)
        latch.follow(TaildropPermission(true, 2))
        assertEquals(listOf(false, true), calls)
        assertTrue(gate)
    }

    /** A reload compiled just before Off: the gate armed on that generation closes at the start, not when the watcher runs. */
    @Test fun aStaleCompileClosesTheGateAtTheStart() {
        start(live)
        assertTrue(gate)
        live = TaildropSnapshot(false, 2) // switched off; the watcher has not run yet
        start(TaildropSnapshot(true, 1))
        assertFalse(gate)
    }

    /** The purge waits for the gate: what follows off() runs only once the engine refuses files. */
    @Test fun whatFollowsOffRunsOnlyOnceTheGateIsDown() {
        val queued = mutableListOf<Runnable>()
        val held = TaildropLatch({ live }, { failed }, { gate = it }, { queued += it })
        held.running(live); queued.removeAt(0).run()
        assertTrue(gate)
        var purged = false
        held.off().thenRun { assertFalse(gate); purged = true }
        assertFalse(purged) // not before the gate change has run
        queued.removeAt(0).run()
        assertTrue(purged)
    }

    /** a Store fence takes the gate down by itself, first start, a dying service or a dead follower alike. */
    @Test fun aFenceTakesTheGateDownWithNoServiceWatching() {
        val dir = java.nio.file.Files.createTempDirectory("fence").toFile()
        try {
            java.io.File(dir, "tailscale").mkdirs(); java.io.File(dir, "tailscale/state.bin").writeText("x")
            val key = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val store = app.unbraid.data.Store(dir) { key }
            assertTrue(store.update { it.copy(home = it.home.copy(tailscale = true)) })
            assertTrue(store.setTaildrop(true))
            val sets = mutableListOf<Boolean>()
            val wired = TaildropLatch({ store.taildropSnapshot() }, { store.taildropSaveFailed.value }, { sets += it }, { it.run() })
            store.onTaildropFence = { wired.revoked() }
            wired.running(store.taildropSnapshot())
            assertEquals(listOf(true), sets)
            store.fenceTaildrop() // no follower collecting
            assertEquals(false, sets.last())
        } finally { dir.deleteRecursively() }
    }

    /** what follows off() (the purge) runs on the latch thread, after the gate went down. */
    @Test fun offTurnsTheLatchOffBeforeThePurge() {
        val order = mutableListOf<String>()
        val queued = mutableListOf<Runnable>()
        val held = TaildropLatch({ live }, { failed }, { order += "set($it)" }, { queued += it })
        held.off { order += "purge" }
        assertEquals(emptyList<String>(), order)
        queued.removeAt(0).run()
        assertEquals(listOf("set(false)", "purge"), order)
    }

    /** a fence that reaches the gate after a newer On opened it leaves it open. */
    @Test fun aLateFenceNeverClosesANewerOn() {
        start(live)
        live = TaildropSnapshot(true, 2) // Off then On again; the On's reload already armed generation 2
        start(live)
        var after = false
        latch.revoked { after = true } // the first fence's hook, late
        assertTrue(gate)
    }

    /** the late fence's purge does not run under the newer On (it would delete what that On receives). */
    @Test fun aLateFenceNeverPurgesUnderANewerOn() {
        start(live)
        live = TaildropSnapshot(true, 2)
        start(live)
        var purged = false
        latch.revoked { purged = true }
        assertTrue(gate)
        assertFalse(purged)
        // With the gate down (a real revocation), the purge runs.
        live = TaildropSnapshot(false, 3)
        latch.revoked { purged = true }
        assertFalse(gate)
        assertTrue(purged)
    }

    /** an arm of an older generation is purged between its drop and the new arm. */
    @Test fun aStaleArmIsPurgedBeforeTheNewOneArms() {
        val order = mutableListOf<String>()
        val l = TaildropLatch({ live }, { failed }, { order += "set($it)" }, { it.run() }, stale = { order += "purge" })
        l.running(live)
        live = TaildropSnapshot(true, 2)
        l.running(live)
        assertEquals(listOf("set(true)", "set(false)", "purge", "set(true)"), order)
        order.clear()
        l.running(live) // same generation again: nothing dropped, nothing purged
        assertFalse("purge" in order)
    }

    /** Off then a quick On; the follower drops the old arm and its files go, though the late fence won't purge. */
    @Test fun theFollowerPurgesAnOldArmUnderANewerOn() {
        var purges = 0
        val l = TaildropLatch({ live }, { failed }, { gate = it }, { it.run() }, stale = { purges++ })
        l.running(live)
        live = TaildropSnapshot(true, 2)
        l.follow(TaildropPermission(true, 2))
        assertFalse(gate); assertEquals(1, purges)
        l.running(live); assertTrue(gate)
        live = TaildropSnapshot(false, 3) // a plain revocation: its fence purges, after the saved choice is cleared
        l.follow(TaildropPermission(false, 3))
        assertFalse(gate); assertEquals(1, purges)
    }

    @Test fun aChoiceThatCouldNotBeSavedNeverArms() {
        failed = true
        start(live)
        assertFalse(gate)
        failed = false
        start(TaildropSnapshot(false, 1))
        assertFalse(gate)
    }

    /** One background path for every gate change in the service; never from the notification callback (it may block). */
    @Test fun theServiceSetsTheGateOnlyThroughTheLatch() {
        val dir = File("src/main/java/app/unbraid")
        val uses = dir.walk().filter { it.isFile && it.extension == "kt" && "setTaildropReceiveAllowed" in it.readText() }.map { it.name }.toList()
        assertEquals(listOf("UnbraidVpn.kt"), uses)
        val vpn = File(dir, "vpn/UnbraidVpn.kt").readText()
        assertEquals(1, Regex("setTaildropReceiveAllowed").findAll(vpn).count())
        assertTrue("TaildropLatch(" in vpn)
        // One gate per process, as libbox's: declared once, in the companion; a service Android kills closes it too.
        assertTrue("private val receiveGate = TaildropLatch(" in vpn.substringAfter("companion object {").substringBefore("\n    }\n"))
        val destroy = vpn.substringAfter("override fun onDestroy()").substringBefore("\n    override fun ")
        // First thing: before the send client's retirement or the cleanup, which may wait.
        assertTrue(destroy.indexOf("receiveGate.off()") in 0 until destroy.indexOf("taildrop.retire()"))
        // And again inside the cleanup's lock: a reload running when onDestroy closed it may have reopened it.
        assertTrue(destroy.indexOf("receiveGate.off()", destroy.indexOf("lock.withLock")) > 0)
        val notify = vpn.substringAfter("override fun sendNotification(").substringBefore("\n    override fun ")
        assertFalse("receiveGate" in notify || "TaildropLatch" in notify)
    }
}
