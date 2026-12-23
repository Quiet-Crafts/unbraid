package app.unbraid.vpn

import app.unbraid.data.Setup
import app.unbraid.data.TaildropPermission
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow

/** What the engine's status says of it; 0 is an engine started without. */
internal const val INBOUND_SHUT = 1
internal const val INBOUND_OPEN = 2

/** [NoIpv4]: this phone has no IPv4 address in the tailnet, which incoming connections use. */
enum class InboundState { Off, SaveFailed, Open, Waiting, NoIpv4, Paused, UnbraidOff }

/** What the screen says of incoming connections; [address] is [UnbraidVpn.inboundOpen], [noIpv4] is [UnbraidVpn.inboundNoIpv4]. */
fun inboundState(choice: Boolean, saveFailed: Boolean, phase: VpnState.Phase, address: String?, noIpv4: Boolean) = when {
    !choice -> if (saveFailed) InboundState.SaveFailed else InboundState.Off
    phase == VpnState.Phase.Off -> InboundState.UnbraidOff
    phase == VpnState.Phase.Paused -> InboundState.Paused
    phase == VpnState.Phase.On && address != null -> InboundState.Open
    phase == VpnState.Phase.On && noIpv4 -> InboundState.NoIpv4
    else -> InboundState.Waiting
}

/**
 * Lets the tailnet's devices in to this phone's apps, one per process as the engine's own switch is. Everything may close
 * it, from any thread; one worker opens it, after every close and every other [wake], once it has looked at everything again.
 * [shut] and [nextArm] are the engine's: closing makes every number given out so far worthless.
 */
internal class InboundGate(private val shut: () -> Unit, private val nextArm: () -> Long) {
    /** Up before the first number is taken and never down: until then a close has nothing to shut, and must not load the engine. */
    @Volatile private var used = false
    private val closes = AtomicLong()

    /**
     * [to]: the [key] it was for. The config doesn't hold all of that, so another IPv6 address alone starts no engine.
     * [reported]: the engine has said something since, which may still be from before it. [lapsed]: and then that it is shut.
     */
    private class Try(val engine: Long, val closes: Long, val to: List<Any?>) { @Volatile var reported = false; @Volatile var lapsed = false }
    /** Changed only by [open], and kept while nothing may be let in: what the engine opened outlasts a pause of the tailnet. */
    @Volatile private var tried: Try? = null

    /** What the engine that lets devices in was started with: whose app it is, is judged by it. */
    @Volatile var running: Compiler.Input? = null
        private set
    /** This phone's tailnet IPv4 while the engine's status says it is open. */
    val address = MutableStateFlow<String?>(null)
    /** The last report: this phone is in the tailnet without an IPv4 address. Whatever the choice is. */
    val noIpv4 = MutableStateFlow(false)
    val wakes = Channel<Unit>(Channel.CONFLATED)
    fun wake() { wakes.trySend(Unit) }

    /** Never waits. Whoever closes for a reason [open] must see sets that reason first. */
    fun close() {
        try { if (used) shut() } finally {
            running = null
            address.value = null // before the count: only an opening after it is final, and its status comes later still
            closes.incrementAndGet() // after the shut: an opening in between counts as an older one, and is done again
            wake()
        }
    }

    /** Makes the engine report its node again, as it does after every close, also while nothing is open. Only while it runs. */
    fun ask() { used = true; close() }

    /**
     * The engine says whether it is [open]; null while it has no address of this phone, as in a pause of the tailnet: that
     * only counts as a report. Shut is worth another try, but not as the first report after one: that may be older. Open
     * again, as after such a pause, needs none. An opening makes the engine report once, so tries never feed each other.
     */
    fun reported(open: Boolean?) {
        tried?.let { if (open != null) it.lapsed = it.reported && !open; it.reported = true }
        wake()
    }

    /**
     * Whether a report asks for a reload because a sign-in began or ended: the engine [ran] with another flag than [wanted].
     * Once used, not for what the engine [refused] with the same sign-in ([login]).
     */
    fun signInDue(ran: Boolean?, wanted: Boolean, login: Int, setup: Setup, accounts: Map<String, String>, refused: Refused?) =
        ran != null && ran != wanted && !(used && refused != null && refused.login == login && refused.same(setup, accounts))

    /**
     * Opens if [may] gives what the engine was started with, once per engine, close and [key]: a second time would end
     * the connections there are. The number comes first, so that a close while the rest is read is never missed. One at a time.
     */
    fun open(engine: () -> Long, may: () -> Compiler.Input?, open: (arm: Long, engine: Long, to: Compiler.Inbound) -> Unit) {
        used = true
        val seen = closes.get()
        val arm = nextArm()
        val number = engine()
        val input = if (number == 0L) null else may()
        val to = input?.inbound ?: return
        if (tried?.let { it.engine == number && it.closes == seen && it.to == to.key && !it.lapsed } == true) return
        tried = Try(number, seen, to.key) // before it opens: the report of it counts
        running = input
        open(arm, number, to)
    }
}

/**
 * Pauses asked for and not handled yet: each closes at once, as a Stop does, and nothing opens until the last was handled.
 * Handling one only wakes the worker, which looks at everything afresh, whether the pause came about or not.
 */
internal class PausesAhead(private val close: () -> Unit, private val wake: () -> Unit) {
    private val count = AtomicInteger()
    val none get() = count.get() == 0
    fun asked() { count.incrementAndGet(); close() } // counted first: an opening under way sees it, or is closed
    fun handled() { count.decrementAndGet(); wake() }
}

/**
 * This phone's node as the engine started as number [engine] last reported it, while the choice's count was [generation]:
 * once that was taken back since, the node may be another account's, and is asked for again.
 */
internal data class InboundNode(val engine: Int, val generation: Long, val id: String, val user: Long, val ip4: String, val ip6: String?) {
    fun matches(to: Compiler.Inbound) = Compiler.Inbound.of(ip4, ip6, id, user, generation)?.key == to.key
}

/** What a status says of [self], signed in as [user]: null without an IPv4 address, which incoming connections use. */
internal fun reportedNode(engine: Int, generation: Long, self: TsPeer?, user: Long): InboundNode? {
    val (v6, v4) = self?.ips.orEmpty().partition { ':' in it }
    return if (self == null || v4.isEmpty()) null else InboundNode(engine, generation, self.id, user, v4[0], v6.firstOrNull())
}

/** The node to go by after a status says [reported]: kept over a pause of the tailnet, but not when a sign-in is wanted or there is none. */
internal fun InboundNode?.after(state: String, reported: InboundNode?) = when {
    state == "Running" -> reported
    state == "NeedsLogin" || reported == null -> null
    else -> this
}

/** What the engine refused last. [login]: how often a sign-in had begun or ended by then, so a later one is never the same. */
internal data class Refused(val setup: Setup, val accounts: Map<String, String>, val login: Int) {
    fun same(s: Setup, a: Map<String, String>) = setup == s && accounts == a
}

/** Says once for each thing [wanted] that it is due: again only after something else, or null. */
internal class Asked {
    private var last: Any? = null
    fun of(wanted: Any?) = (wanted != null && wanted != last).also { last = wanted }
    /** Whether there was something to forget. */
    fun forget() = (last != null).also { last = null }
}

/**
 * Whether a stop from outside ends what there is in [phase]: the connection it was sent for ([same]), or, if Android
 * [revoked] it, what came of that one: the tunnel that blocks since ([blocking]), or a pause it met while being set up ([met]).
 */
internal fun stopEnds(phase: VpnState.Phase, same: Boolean, revoked: Boolean, blocking: Boolean, met: Boolean) =
    phase != VpnState.Phase.Off && (same || revoked && (blocking || met && phase == VpnState.Phase.Paused))

/** Everything that makes two of them the same. */
internal val Compiler.Inbound.key: List<Any?> get() = listOf(node, user, ip4, ip6, generation)

/** Whether the engine runs something else than what is [saved], also because it refused that: until it is mended or undone. */
internal fun inboundReloadDue(restored: Boolean, saved: Pair<Setup, Map<String, String>>, applied: Pair<Setup?, Map<String, String>>) =
    restored || saved != applied

/**
 * Whether what is open must end because what is [saved] is what the engine [refused]: saved again after it was undone, or
 * refused before anything was closed. Nothing reloads for it, so nothing else would end it.
 */
internal fun refusedShuts(refused: Refused, saved: Pair<Setup, Map<String, String>>, applied: Pair<Setup?, Map<String, String>>) =
    refused.same(saved.first, saved.second) && saved != applied

/** [input] if the engine numbered [engine], started with it, may let devices in now. */
internal fun inboundMay(input: Compiler.Input?, choice: TaildropPermission, node: InboundNode?, engine: Int): Compiler.Input? = input?.takeIf {
    val to = it.inbound
    to != null && choice == TaildropPermission(true, to.generation) && node?.engine == engine && node.matches(to)
}

/** The tunnel's own address last: an app that listens on every address answers from the first, which must be the tailnet's. */
internal fun <T> inet4Order(addresses: List<T>, text: (T) -> String) = addresses.sortedBy { text(it) == Compiler.TUN_ADDR }

/** What Android gets as the tunnel's IPv4 addresses, each with its prefix. A single one goes as /31: Android then treats it like the tunnel's own when the tunnel is replaced. */
internal fun tunAddresses(addresses: List<Pair<String, Int>>) = inet4Order(addresses) { it.first }.map { (address, prefix) -> address to if (prefix == 32) 31 else prefix }
