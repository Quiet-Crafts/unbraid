package app.unbraid.data

import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.TRUNCATE_EXISTING
import java.nio.file.StandardOpenOption.WRITE
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * One choice of this phone alone, kept in [file] beside the Tailscale node so every reset of the node forgets it too; never
 * in a setup, backup or profile. Fails closed: only the exact text "1" reads as on. Missing, empty, cut short or
 * unreadable all read off, and a revocation tries three ways to take the marker down (delete, empty it in place, write "0")
 * before giving up. [stored]: a node is kept here. [allowed]: it may be turned on now. [about]: a file that goes with it.
 */
internal class DeviceChoice(private val file: File, save: (String) -> Boolean, private val stored: () -> Boolean, private val allowed: () -> Boolean, private val about: File? = null) {
    private val asReleased = about == null // Taildrop, which has no such file, keeps every step as it was in 3.7.4
    private val lock = Any() // memory only: no disk and no VPN call inside
    private val disk = Any() // one disk step at a time
    private var holds = 0 // identity changes in progress (under lock): no enable while one runs
    /** The saved choice and the revocation count. */
    val now = MutableStateFlow(TaildropPermission(runCatching { file.readText() == "1" }.getOrDefault(false) && stored(), 0))
    /** A revocation whose disk step hasn't succeeded yet. */
    @Volatile var unsettled = false
        private set
    /** True while the choice couldn't be saved or taken back on disk (this process still treats it as off when revoked). */
    val saveFailed = MutableStateFlow(false)
    // Disk steps, replaceable so a test can make one fail or wait.
    var write = save
    var truncate: () -> Boolean = { FileChannel.open(file.toPath(), WRITE, TRUNCATE_EXISTING).use { it.force(true) }; true } // never makes a file
    var delete: () -> Boolean = { file.delete() }

    /** For checking a clear: a file that exists but can't be read is not known to be off. */
    private fun stillOn() = file.exists() && runCatching { file.readText() == "1" }.getOrDefault(true)
    private inline fun safely(f: () -> Boolean) = runCatching(f).getOrDefault(false)

    /** Takes the permission away in memory at once and counts it; [hold]: and accepts no enable until [release]. Disk follows with [settle]. */
    fun fence(hold: Boolean = false) = synchronized(lock) {
        if (hold) holds++
        unsettled = true
        now.value = TaildropPermission(false, now.value.generation + 1)
    }

    /** The identity change that held it finished (or failed): the old consent is gone from disk, or this process still reads off and retries. */
    fun release() { settle(); synchronized(lock) { if (holds > 0) holds-- } }

    /** Files kept here without a node are cleared when the store opens; nothing is written otherwise. */
    fun clearLeftover() { if (!stored() && (file.exists() || about?.exists() == true)) { fence(); settle() } }

    /** The marker goes, but only while an identity change still holds enables off (after it, a new On's marker may be there). */
    fun settleHeld() { synchronized(disk) { if (synchronized(lock) { holds > 0 }) settle() } }

    /** Takes the marker down after a [fence]; a retry of one that failed. True when it no longer reads on, or a newer On owns it. */
    fun settle(): Boolean = synchronized(disk) {
        if (!asReleased && !unsettled) return true
        val seen = now.value.generation
        val ok = cleared()
        if (ok) about?.delete() // after the marker: while that still reads on, what it was made for stays known
        synchronized(lock) { if (ok && now.value.generation == seen) unsettled = false }
        saveFailed.value = !ok
        ok
    }

    private fun cleared(): Boolean {
        if (!file.exists()) return true
        if (!asReleased) safely { truncate() } // first, and synced
        if (safely { delete() } && !file.exists() || !stillOn()) return true
        if (asReleased) { safely { truncate() }; if (!stillOn()) return true }
        safely { write("0") }
        return !stillOn()
    }

    /**
     * Needs [allowed], a node kept here and no revocation still unsettled, and is published only once the file is on disk and
     * nothing was revoked since [asked], the count when On was asked for; false otherwise, still off. [fresh] runs first unless
     * it is on already.
     */
    fun turnOn(asked: Long = now.value.generation, fresh: () -> Unit = {}): Boolean {
        if (unsettled && !settle()) return false
        val gen = synchronized(lock) { now.value.generation.also { if (!allowed() || holds > 0 || !asReleased && it != asked) return false } }
        if (!now.value.choice) fresh()
        // The node's folder must already exist: a marker never makes a folder that would look like a sign-in.
        // An older [about] goes first, unless another enable was faster: then it is that one's.
        val wrote = synchronized(disk) { now.value.generation == gen && stored() && file.parentFile!!.isDirectory &&
            (now.value.choice || about == null || !about.exists() || about.delete()) && safely { write("1") } }
        val published = synchronized(lock) { (wrote && now.value.generation == gen).also { if (it) {
            saveFailed.value = false // an earlier failed try is over before anyone sees On
            now.value = TaildropPermission(true, gen)
        } } }
        // Revoked between the write and here: the revocation's own disk step runs after ours, but make sure.
        // (Not when a newer enable has since published: the marker on disk is then that one's.)
        if (wrote && !published && !now.value.choice) settle()
        else if (!wrote && stored()) synchronized(lock) { if (now.value.generation == gen && (asReleased || !now.value.choice)) saveFailed.value = true } // not when a faster On was saved
        return published
    }

    /** Runs [step], which writes [about], only while the choice is on as it was at [generation]: a revocation takes the file with it. */
    fun note(generation: Long, step: () -> Boolean): Boolean = synchronized(disk) {
        now.value == TaildropPermission(true, generation) && safely(step).also { saveFailed.value = !it }
    }
}
