package app.unbraid.vpn

import app.unbraid.data.TaildropPermission
import app.unbraid.data.TaildropSnapshot
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors

/**
 * The engine's process-wide receive gate (libbox SetTaildropReceiveAllowed, off in every new
 * process), set in order on one background thread: taking it down may wait for a file being published, so never on the
 * main thread or in a notification callback. On is only for an engine compiled to receive ([running]) while the switch
 * still reads as it was compiled and nothing failed to save; every revocation takes it down, however fast an On follows.
 */
class TaildropLatch(
    private val live: () -> TaildropSnapshot,
    private val saveFailed: () -> Boolean,
    private val set: (Boolean) -> Unit,
    private val run: (Runnable) -> Unit = Executors.newSingleThreadExecutor { Thread(it, "taildrop-latch").apply { isDaemon = true } }::execute,
    /** The purge of received files, for what an arm of an older generation let in ([running]). */
    private val stale: () -> Unit = {},
) {
    /** The generation the gate was last set on with; null while it is down. Touched only by tasks of [run]. */
    private var armed: Long? = null

    /** An engine compiled with [compiled] is about to start: one that won't receive takes the gate down first, one that will never does. */
    fun installing(compiled: TaildropSnapshot) { if (!compiled.allowed) off() }

    /**
     * That engine now runs (a start, reload or restore succeeded). Rechecked when it is applied, after any revocation queued
     * before; a gate open on an older generation closes first, so uploads it let in stop even when nothing restarted.
     */
    fun running(compiled: TaildropSnapshot) = run.invoke {
        // What an older arm let in after its revocation's purge goes before the new arm opens.
        if (armed?.let { it != compiled.generation || live() != TaildropSnapshot(true, it) } == true) dropStale()
        if (compiled.allowed && !saveFailed() && live() == compiled) { set(true); armed = compiled.generation }
    }

    /**
     * The switch as saved changed ([app.unbraid.data.Store.taildropChoice]): the gate goes down unless the switch still reads
     * on with the generation it was set with, so a revocation counts even when an On followed before this ran. True: it reads On.
     */
    fun follow(now: TaildropPermission): Boolean {
        run.invoke { armed?.let { if (live() != TaildropSnapshot(true, it)) dropStale() } }
        return now.choice
    }

    /**
     * A Store fence happened ([app.unbraid.data.Store.onTaildropFence]): the same check as [follow], so a fence that
     * reaches here late never closes a gate a newer On opened. [then] (the purge) runs right after it on the latch thread,
     * only when the gate is down: under a newer On it would delete what that On receives.
     */
    fun revoked(then: () -> Unit = {}) = run.invoke { armed?.let { if (live() != TaildropSnapshot(true, it)) drop() }; if (armed == null) then() }

    /**
     * Switch-off, Reach off, identity change, VPN stop. Completes once the gate is down (after every change queued
     * before it): a purge of received files chains on it, so no upload can finish into what it deletes.
     * Fails if the gate could not be closed: nothing may be purged then. [then] (the purge) runs on the latch thread
     * right after the drop, so no gate change can come between them; it does not run when the drop failed.
     */
    fun off(then: () -> Unit = {}): CompletableFuture<Unit> = CompletableFuture<Unit>().also { done ->
        run.invoke { runCatching { drop(); then() }.fold({ done.complete(Unit) }, { done.completeExceptionally(it) }) }
    }

    private fun drop() { set(false); armed = null }

    /**
     * Drops an arm the switch no longer matches. While a newer On reads allowed, what the old arm let in after that On's own
     * purge goes now ([stale]); a plain revocation leaves it to its fence's purge, queued after the saved choice is cleared.
     */
    private fun dropStale() { drop(); if (live().allowed) runCatching(stale) }
}
