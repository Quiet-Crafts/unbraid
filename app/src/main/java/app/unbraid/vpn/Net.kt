package app.unbraid.vpn

import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.system.ErrnoException
import app.unbraid.data.MOBILE
import app.unbraid.data.WIFI
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.NetworkInterface
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

/** One Android callback-confirmed interface, also used to answer the engine's inventory refresh. */
internal data class FollowedInterface(
    val network: Network,
    val device: NetworkInterface,
    val capabilities: NetworkCapabilities,
)

private fun interfaceNamed(name: String?): NetworkInterface? =
    name?.let { runCatching { NetworkInterface.getByName(it) }.getOrNull() }?.takeIf { it.index > 0 }

internal fun AtomicReference<InterfaceUpdateListener?>.detach(
    closing: InterfaceUpdateListener, same: (InterfaceUpdateListener, InterfaceUpdateListener) -> Boolean,
) {
    val current = get() ?: return
    if (current === closing || same(current, closing)) compareAndSet(current, null)
}

/** Tracks the underlying (non-VPN) default network and tells sing-box which interface to bind to. */
class NetMonitor(private val cm: ConnectivityManager) : ConnectivityManager.NetworkCallback() {
    companion object {
        /** The followed network if Android asks for a Wi-Fi sign-in there. */
        internal val wifiSignInOn = MutableStateFlow<Long?>(null)
    }

    @Volatile var network: Network? = null
        private set
    private val listener = AtomicReference<InterfaceUpdateListener?>()
    /** Retry blocked routes on a network move or when the current network gains validation. */
    @Volatile var onChange: (() -> Unit)? = null
    /** Called whenever the followed network handle changes (including same-interface hops and loss). */
    @Volatile var onNetworkMoved: (() -> Unit)? = null
    private val thread = HandlerThread("net").apply { start() }
    private val handler = Handler(thread.looper)

    fun start() {
        handler.removeCallbacks(lose)
        lost = null
        pendingCapabilities = null
        pendingLink = null
        confirmedInterface = null
        network = null
        // Bootstrap an engine that attaches before the callbacks arrive. Only the callback path
        // selects an interface after registration.
        val active = cm.activeNetwork
        val caps = active?.let(cm::getNetworkCapabilities)
        if (active != null && caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        ) {
            network = active
            confirmedInterface = interfaceNamed(cm.getLinkProperties(active)?.interfaceName)
                ?.let { FollowedInterface(active, it, caps) }
        }
        cm.registerBestMatchingNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            this, handler,
        )
    }

    fun stop() { handler.removeCallbacks(lose); runCatching { cm.unregisterNetworkCallback(this) }; AutoSwitch.unwatched(); wifiSignInOn.value = null }

    fun quit() { stop(); thread.quitSafely() }

    fun detach(l: InterfaceUpdateListener) = listener.detach(l, Libbox::sameInterfaceUpdateListener)

    fun listen(l: InterfaceUpdateListener) {
        listener.set(l)
        push(force = true) // a new engine has no interface yet
        // The engine's thread runs this while network callbacks push on the net thread: one of them may have delivered a
        // newer network before this delivery, and noted it as sent. Sent again on the net thread, after any such
        // callback and whatever was noted, so the engine ends on the current network (it ignores a repeat of the one it
        // has). Nothing is held across the engine call, so the two threads can't wait on each other.
        handler.post { push(force = true) }
    }

    // Network callbacks and the loss timer run on the net thread. The engine can read the
    // confirmed interface from its own thread, including during listener attachment.
    @Volatile private var lost: Network? = null
    private var pendingCapabilities: NetworkCapabilities? = null
    private var pendingLink: LinkProperties? = null
    @Volatile private var confirmedInterface: FollowedInterface? = null

    internal val defaultInterface: FollowedInterface?
        get() = confirmedInterface?.takeIf { it.network == network && it.network != lost }

    private val lose = Runnable {
        val was = network
        if (was != null && was == lost) {
            network = null
            confirmedInterface = null
            pendingCapabilities = null
            pendingLink = null
            AutoSwitch.seen(null)
            onNetworkMoved?.invoke()
            push()
        }
    }
    private val pusher = InterfacePush {
        defaultInterface?.device?.let { it.name to it.index } ?: ("" to -1)
    }

    override fun onAvailable(n: Network) {
        handler.removeCallbacks(lose)
        val was = network
        if (n == lost && confirmedInterface?.network == n) confirmedInterface = null
        lost = null
        pendingCapabilities = null
        pendingLink = null
        network = n
        wifiSignInOn.value = null
        // Profiles and trusted Wi-Fi must stop using the previous handle immediately.
        AutoSwitch.seen(profileNet(n.networkHandle))
        if (networkMoved(was?.networkHandle, n.networkHandle)) onNetworkMoved?.invoke()
    }

    override fun onLinkPropertiesChanged(n: Network, lp: LinkProperties) {
        if (n != network || n == lost) return
        pendingLink = lp
        confirmInterface(n)
    }

    // Only the engine waits for a lost network to come back; for the switch by network the phone has left it.
    override fun onLost(n: Network) {
        if (n != network || n == lost) return
        lost = n
        wifiSignInOn.value = null
        AutoSwitch.lost(n.networkHandle)
        handler.postDelayed(lose, 3_000)
    }

    // The VPN itself is never metered (Android would warn about every app); a combined speed test asks first on a metered one.
    override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {
        if (n != network || n == lost) return
        wifiSignInOn.value = wifiSignInNetwork(n.networkHandle, caps::hasTransport, caps::hasCapability)
        UnbraidVpn.metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        if (UnbraidVpn.metered) app.unbraid.stats.SpeedTest.onMetered()
        AutoSwitch.seen(link(n, caps).net)
        pendingCapabilities = caps
        confirmInterface(n)
    }

    private fun confirmInterface(n: Network) {
        val caps = pendingCapabilities ?: return
        val link = pendingLink ?: return
        val device = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) interfaceNamed(link.interfaceName) else null
        if (device == null) {
            // A new handle may still be taking shape. A confirmed interface on this handle
            // has actually gone away if its link callback no longer identifies a usable one.
            if (confirmedInterface?.network == n) {
                confirmedInterface = null
                push()
            }
            return
        }
        val previous = confirmedInterface
        val was = previous?.network?.networkHandle
        val flag = NetworkCapabilities.NET_CAPABILITY_VALIDATED
        val gained = gainedValidation(was, n.networkHandle, previous?.capabilities?.hasCapability(flag), caps.hasCapability(flag))
        // Native delivery can immediately call getInterfaces(), so publish the same row first.
        confirmedInterface = FollowedInterface(n, device, caps)
        push(was = was, now = n.networkHandle, validated = gained)
    }

    /** A portal sign-in can unblock a route without changing the engine's interface. */
    private fun push(force: Boolean = false, was: Long? = null, now: Long? = null, validated: Boolean = false) {
        val l = listener.get() ?: return
        val sent = pusher.push(force) { l.updateDefaultInterface(it.first, it.second, false, false) }
        if (!force && (validated || netMoved(sent, was, now))) onChange?.invoke()
        // Another Wi-Fi on the same interface: look up names again and wake NetBird without resetting connections.
        if (sent == null && netMoved(null, was, now)) runCatching { Libbox.networkChanged(l) }
    }
}

/** Include the confirmed default even if a synchronous Android inventory has not caught up yet. */
internal fun physicalInterfaces(cm: ConnectivityManager, selected: FollowedInterface?): List<Pair<NetworkInterface, NetworkCapabilities>> {
    val devices = NetworkInterface.getNetworkInterfaces().toList().associateBy { it.name }
    val others = cm.allNetworks.mapNotNull { n ->
        if (n == selected?.network) return@mapNotNull null
        val lp = cm.getLinkProperties(n) ?: return@mapNotNull null
        val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return@mapNotNull null
        val device = devices[lp.interfaceName] ?: return@mapNotNull null
        if (device.index == selected?.device?.index) return@mapNotNull null
        device to caps
    }
    return listOfNotNull(selected?.let { it.device to it.capabilities }) + others
}

/** A connection stays identifiable until it is lost, including while it has no matching profile rule. */
internal fun profileNet(handle: Long, kind: String? = null) = handle.takeIf { it != 0L }?.let { AutoSwitch.Net(kind, it) }

internal data class Link(val handle: Long, val vpn: Boolean, val internet: Boolean, val unrestricted: Boolean,
                         val mobile: Boolean, val wifiOrEthernet: Boolean = false) {
    val net get() = profileNet(handle, when { mobile -> MOBILE; wifiOrEthernet -> WIFI; else -> null })
}

/** Both the live callback and the synchronous snapshot read these same Android transport flags. */
internal fun profileLink(handle: Long, internet: Boolean, unrestricted: Boolean, hasTransport: (Int) -> Boolean) =
    Link(handle, hasTransport(NetworkCapabilities.TRANSPORT_VPN), internet, unrestricted,
        hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
        hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))

private fun link(n: Network, c: NetworkCapabilities) = profileLink(n.networkHandle,
    c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET), c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED), c::hasTransport)

/**
 * The network under the phone's default one, never a VPN: the default itself unless it is a VPN (another one, with unbraid
 * off), then the one of the [all] networks the monitor would follow (internet, unrestricted, not a VPN). Null with no
 * default, when none qualifies, or when more than one does: Android may be using any of them under that VPN.
 */
internal fun choose(default: Link?, all: List<Link>): Link? =
    if (default == null || !default.vpn) default
    else all.filter { !it.vpn && it.internet && it.unrestricted }.singleOrNull()

/** The phone's own network now ([net], never a VPN; null with none), and [unknown]: a default network is there but the one under it can't be told. */
data class Own(val net: AutoSwitch.Net?, val unknown: Boolean)

private fun link(cm: ConnectivityManager, n: Network) = cm.getNetworkCapabilities(n)?.let { link(n, it) }

/** The phone's own network now. unbraid itself is left outside its VPN, so this holds while connected too. */
@Suppress("DEPRECATION")
fun underlying(cm: ConnectivityManager): Own = runCatching {
    val active = cm.activeNetwork
    val default = active?.let { link(cm, it) }
    own(active != null, default, if (default?.vpn == true) cm.allNetworks.mapNotNull { link(cm, it) } else emptyList())
}.getOrDefault(Own(null, false))

/** [Own] from [choose]: unknown when a default network is there ([active], even one whose capabilities can't be read) but none is chosen. */
internal fun own(active: Boolean, default: Link?, all: List<Link>) = choose(default, all).let { o ->
    Own(o?.net, active && o == null)
}

/** Whether the followed network handle changed ([was] → [now]); false when equal, including both null. */
internal fun networkMoved(was: Long?, now: Long?): Boolean = was != now

/** An unvalidated connection alone says nothing about a sign-in. */
internal fun wifiSignInNetwork(handle: Long, hasTransport: (Int) -> Boolean, hasCapability: (Int) -> Boolean) =
    handle.takeIf {
        hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) &&
            !hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) && !hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }

/** Only a transition on an already confirmed network. A handoff has its own retry. */
internal fun gainedValidation(was: Long?, now: Long, before: Boolean?, after: Boolean) =
    was == now && before == false && after

/**
 * Whether a push is a move that may fix blocked routes ([NetMonitor.onChange]): another interface the engine was handed
 * ([sent], never none), or another network straight after one on the same interface ([was] → [now], Android's handles),
 * such as another Wi-Fi on wlan0. A network after none gets its interface handed over.
 */
internal fun netMoved(sent: Pair<String, Int>?, was: Long?, now: Long?) = if (sent != null) sent.second >= 0 else was != null && now != null && now != was

/**
 * Hands the engine the current default interface ([current]: name and index, "" and -1 for none): only a change, unless
 * [push] is forced. Nothing is held across the delivery, so it never waits on the engine.
 */
internal class InterfacePush(private val current: () -> Pair<String, Int>) {
    @Volatile private var pushed: Pair<String, Int>? = null

    /** What it delivered, or null when it was what was sent last. */
    fun push(force: Boolean, deliver: (Pair<String, Int>) -> Unit): Pair<String, Int>? {
        val now = current()
        if (!force && now == pushed) return null
        pushed = now
        deliver(now)
        return now
    }
}

/** One pool for every [LocalDns] (the engine asks for a transport again per resolver): daemon threads, shared process-wide. */
private val dnsPool = Executors.newCachedThreadPool { Thread(it, "local-dns").apply { isDaemon = true } }

/** sing-box "local" DNS: the system resolver, pinned to the underlying network so it never loops into the VPN. */
class LocalDns(private val network: () -> Network?) : LocalDNSTransport {

    override fun raw() = true

    override fun exchange(ctx: ExchangeContext, message: ByteArray) {
        val n = network() ?: error("no network")
        val done = CountDownLatch(1)
        val signal = CancellationSignal()
        ctx.onCancel { signal.cancel(); done.countDown() }
        DnsResolver.getInstance().rawQuery(n, message, DnsResolver.FLAG_NO_RETRY, dnsPool, signal, object : DnsResolver.Callback<ByteArray> {
            override fun onAnswer(answer: ByteArray, rcode: Int) {
                // "No such name" (3) is passed on whole too: it says how long that holds.
                if (rcode == 0 || rcode == 3) ctx.rawSuccess(answer) else ctx.errorCode(rcode)
                done.countDown()
            }
            override fun onError(e: DnsResolver.DnsException) {
                (e.cause as? ErrnoException)?.let { ctx.errnoCode(it.errno) } ?: ctx.errorCode(2)
                done.countDown()
            }
        })
        done.await()
    }

    override fun lookup(ctx: ExchangeContext, network: String, domain: String) = error("raw only")
}
