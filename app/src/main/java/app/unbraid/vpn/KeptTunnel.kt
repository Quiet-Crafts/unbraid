package app.unbraid.vpn

/** Whether a tunnel is ever kept. Off, every engine start gets a new one. */
internal const val KEEP_TUNNEL = true

/** Everything Android's tunnel is built from: its Builder is told nothing else that can change, so equal ones make the same tunnel. */
internal data class TunSpec(
    val mtu: Int,
    val addresses: List<Pair<String, Int>>,
    val dns: List<String>,
    val search: List<String>,
    val routes: List<Pair<String, Int>>,
    val excluded: List<Pair<String, Int>>,
    val only: List<String>,
    /** In the order Android gets them, which it compares too. */
    val leftOut: List<String>,
)

/**
 * What a tunnel was built for. Android knows the apps it leaves out by user id ([ids], as they were then), and the
 * installs [counted] since may have changed those. [block]: the stand-in addresses names are answered with ([Compiler.Input.fakeBlock]).
 */
internal data class TunState(val spec: TunSpec, val ids: Map<String, Int>, val counted: Long, val lockdown: Boolean, val block: Int) {
    constructor(spec: TunSpec, ids: Map<String, Int>, counted: Long, input: Compiler.Input) : this(spec, ids, counted, input.lockdown, input.fakeBlock)
}

/**
 * The note on the tunnel an engine runs on, so that the next engine may go on with it instead of a new one. Any doubt means
 * a new one: every start takes the note out first ([starting]), only a tunnel opened to the end writes one ([opened]), and a
 * start that fails, or that something else ended ([forget]), leaves none, before that or after it. It names its tunnel, and is
 * worthless once another is in place.
 */
internal class KeptTunnel<T : Any>(private val on: Boolean = KEEP_TUNNEL) {
    private class Note<T>(val tunnel: T, val state: TunState)
    private var note: Note<T>? = null
    private var offered: Note<T>? = null
    private var since = 0L
    /** Forgotten since the last start began. */
    private var over = false

    /** Starts an [engine], at [now]. */
    fun <R> start(now: Long, engine: () -> R): R {
        starting(now)
        try { return engine() } catch (e: Throwable) { forget(); throw e }
    }

    /** Right before an engine is started, at [now]. */
    @Synchronized fun starting(now: Long) { offered = note; note = null; since = now; over = false }

    /** How long, at [now], the start under way has taken. */
    @Synchronized fun waited(now: Long) = now - since

    /**
     * The start under way opened [tunnel] to the end. No note of one that Android may know otherwise than [state] says: its
     * Builder [refused] an app, an app left out has no user id, or the only apps inside are listed (no config does that, and
     * their user ids aren't compared). Nor when the start was forgotten meanwhile.
     */
    @Synchronized fun opened(tunnel: T, state: TunState, refused: Set<String>) {
        val sure = refused.isEmpty() && state.spec.only.isEmpty() && state.ids.keys.containsAll(state.spec.leftOut)
        note = if (sure && !over) Note(tunnel, state) else null
    }

    /** Only a completed build can confirm that Android left [uid] outside this tunnel. */
    @Synchronized fun excludes(tunnel: T?, uid: Int) = note?.takeIf { it.tunnel === tunnel }?.state?.ids?.containsValue(uid)

    /** An engine was closed or ended with no start following it, or Android took the tunnel away: also in the middle of a start. */
    @Synchronized fun forget() { note = null; offered = null; over = true }

    /**
     * Whether the engine being started goes on with [tunnel], the one in place. Not from [LIMIT] on: the engine closes the
     * one before it within its own limit, or later in the background. The [questions] are asked in their order, up to the
     * first no or a [forget]; whoever is asked last may rely on its yes. Asked outside the lock, as they may take a while and
     * [forget] is called on the main thread too.
     */
    fun take(tunnel: T?, state: TunState?, now: Long, vararg questions: () -> Boolean): Boolean {
        val was = synchronized(this) { offered.also { offered = null } } ?: return false
        return on && was.tunnel === tunnel && was.state == state && waited(now) < LIMIT &&
            questions.all { !synchronized(this) { over } && runCatching(it).getOrDefault(false) }
    }

    companion object {
        /** In ms, below the engine's own instanceUseLimit of 2 s (daemon/started_service.go), which starts later. */
        const val LIMIT = 1_900L

        /** As many packets as Android's tunnel holds. It gives out the oldest first, so what is left after them came in meanwhile. */
        const val HOLDS = 500
    }
}

/**
 * A kept tunnel starts empty, as a new one does. [take]s one packet after the other out of it, [KeptTunnel.HOLDS] at most, and
 * returns how many. It never has to wait for one: asked each time first whether there is [more]. Whatever fails is thrown.
 */
internal fun emptyTunnel(more: () -> Boolean, take: () -> Int): Int {
    repeat(KeptTunnel.HOLDS) { n ->
        if (!more()) return n
        check(take() > 0) { "nothing came out" }
    }
    return KeptTunnel.HOLDS
}
