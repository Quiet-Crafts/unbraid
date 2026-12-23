package app.unbraid.vpn

import app.unbraid.data.DnsRules

/** Whether a tunnel is ever kept. Off, every engine start gets a new one. */
internal const val KEEP_TUNNEL = true

/** Everything Android's tunnel is built from: its Builder is told nothing else that can change, so equal ones make the same tunnel. */
internal data class TunSpec(
    val mtu: Int,
    val addresses: List<Pair<String, Int>>,
    val dns: List<String>,
    val search: String?,
    val routes: List<Pair<String, Int>>,
    val excluded: List<Pair<String, Int>>,
    val only: List<String>,
    /** In the order Android gets them, which it compares too. */
    val leftOut: List<String>,
)

/**
 * What a tunnel was built for. Android knows the apps it leaves out by user id ([ids], as they were then), and the
 * installs [counted] since may have changed those. [names]: see [rememberedNames].
 */
internal data class TunState(val spec: TunSpec, val ids: Map<String, Int>, val counted: Long, val lockdown: Boolean, val names: List<Any?>) {
    constructor(spec: TunSpec, ids: Map<String, Int>, counted: Long, input: Compiler.Input) : this(spec, ids, counted, input.lockdown, input.rememberedNames())
}

/** What decides the answers apps may remember, the block of stand-in addresses too: a change of it gets a new tunnel. */
internal fun Compiler.Input.rememberedNames(): List<Any?> = listOf(tsSuffix, DnsRules.all(setup, tsSuffix, blocked), setup.prefs.lan, setup.prefs.blockLan, socksCompanions, fakeBlock)

/**
 * The note on the tunnel an engine runs on, so that the next engine may go on with it instead of a new one. Any doubt means
 * a new one: every start takes the note out first ([starting]), only a tunnel opened to the end writes one ([opened]), and a
 * start that fails, before that or after it, leaves none ([start]). It names its tunnel, and is worthless once another is in
 * place.
 */
internal class KeptTunnel<T : Any>(private val on: Boolean = KEEP_TUNNEL) {
    private class Note<T>(val tunnel: T, val state: TunState)
    private var note: Note<T>? = null
    private var offered: Note<T>? = null
    private var since = 0L

    /** Starts an [engine], at [now]. */
    fun <R> start(now: Long, engine: () -> R): R {
        starting(now)
        try { return engine() } catch (e: Throwable) { forget(); throw e }
    }

    /** Right before an engine is started, at [now]. */
    @Synchronized fun starting(now: Long) { offered = note; note = null; since = now }

    /** How long, at [now], the start under way has taken. */
    @Synchronized fun waited(now: Long) = now - since

    @Synchronized fun opened(tunnel: T, state: TunState) { note = Note(tunnel, state) }

    /** An engine was closed with no start following it: whether it still reads isn't known to the next one. */
    @Synchronized fun forget() { note = null; offered = null }

    /**
     * Whether the engine being started goes on with [tunnel], the one in place. Not from [LIMIT] on: the engine closes the
     * one before it within its own limit, or later in the background. Nor with a list of the only apps inside, which no
     * config has: their user ids aren't compared. [ours]: Android says whether it still has it as ours.
     */
    @Synchronized fun take(tunnel: T?, state: TunState?, now: Long, ours: () -> Boolean): Boolean {
        val was = offered ?: return false
        offered = null
        return on && was.tunnel === tunnel && was.state == state && was.state.spec.only.isEmpty() && waited(now) < LIMIT && runCatching(ours).getOrDefault(false)
    }

    companion object {
        /** In ms, below the engine's own instanceUseLimit of 2 s (daemon/started_service.go), which starts later. */
        const val LIMIT = 1_900L
    }
}
