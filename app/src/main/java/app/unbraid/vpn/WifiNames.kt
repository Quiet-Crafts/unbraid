package app.unbraid.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import app.unbraid.data.Setup
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch

/**
 * Reads the name of the Wi-Fi the phone is on for profiles by Wi-Fi name ([Setup.perWifi], [Setup.onWifi]), kept entirely
 * apart from the trusted Wi-Fi reader of "Pause on trusted Wi-Fi": its own lock, its own Wi-Fi callback, its own
 * location-mode receiver and its own cache, so nothing here can change a pause.
 *
 * It observes only while [namesNeeded] holds and the name can be read ([canRead]: fine and background location, system
 * location on). Android 17's local-network permission is not needed: the Wi-Fi callback asks for no local network.
 * A Wi-Fi name is never logged, never put in a notification and never reaches the engine config.
 */
class WifiNames(
    private val ctx: Context,
    private val cm: ConnectivityManager,
    private val scope: CoroutineScope,
) {
    companion object {
        /**
         * Which reader last wrote [UnbraidVpn.wifiNow]: a reader that stops clears the name only when it is still the
         * one that published it, so an old service stopping can't blank a newer one's.
         */
        private var publisher: Any? = null

        /** Guards [publisher] together with the write of [UnbraidVpn.wifiNow], so the two are one step. */
        private val publishing = Any()

        /** Whether profiles need Wi-Fi names at all: the switch is on and at least one Wi-Fi name has a profile. */
        fun namesNeeded(perWifi: Boolean, rules: Map<String, String>): Boolean = perWifi && rules.isNotEmpty()

        /** Whether Android hands the Wi-Fi name over: both location permissions and system location on. */
        fun canRead(fine: Boolean, background: Boolean, locationOn: Boolean): Boolean =
            fine && background && locationOn

        /**
         * Whether the location-mode receiver stays: while the reader watches and names are needed, whatever Android
         * says about location now, so turning location back on is heard.
         */
        fun receiverNeeded(watching: Boolean, needed: Boolean): Boolean = watching && needed

        /** Whether the Wi-Fi callback stays: only while the receiver does and Android actually hands the name over. */
        fun callbackNeeded(watching: Boolean, needed: Boolean, canRead: Boolean): Boolean =
            receiverNeeded(watching, needed) && canRead

        /**
         * The name to show for the network in use: only from a registered reader that may read, only for [current], and
         * only when its cached entry holds a name. A null name is never shown as one.
         */
        fun named(
            cache: Map<Long, WifiTrust.Seen>,
            current: Long?,
            registered: Boolean,
            canRead: Boolean,
        ): WifiTrust.Seen? =
            if (!registered || !canRead) null else WifiTrust.seenFor(cache, current)?.takeIf { it.name != null }

        /** After a location-mode change nothing read before it can be trusted: the cache is dropped, so it is read afresh. */
        fun forgotten(): Map<Long, WifiTrust.Seen> = emptyMap()

        /**
         * What a location-mode change does at once, before anything is queued: the detached callback [old], if any, is
         * unregistered on the spot (a cancelled scope then leaks nothing), and only the fresh registration is left for
         * later, when access allows it.
         */
        fun locationChange(old: Any?, canRead: Boolean): LocationChange =
            LocationChange(unregisterNow = old != null, registerLater = canRead)

        /**
         * Whether work started in [session] still belongs to the reader now at [current]: a watcher from an earlier
         * start, or one that has stopped, changes nothing even when it runs late.
         */
        fun stillCurrent(session: Int, current: Int): Boolean = session == current

        /** A routine refresh (permissions re-checked on resume) reads again only when no readable name is held. */
        fun rereads(held: WifiTrust.Seen?, canRead: Boolean): Boolean = canRead && held?.name == null

        /**
         * The shared name after [mine] writes [seen]: a name is published and takes ownership; stopping (a null [seen])
         * clears it only when [mine] published it; null when nothing changes (another reader's name stays).
         */
        fun write(slot: Any?, mine: Any, seen: WifiTrust.Seen?): Write? = when {
            seen != null -> Write(seen, mine)
            slot === mine -> Write(null, null)
            else -> null
        }
    }

    /** A write of the shared name: [name] (null = clear) and which reader owns it afterwards. */
    data class Write(val name: WifiTrust.Seen?, val owner: Any?)

    /** What a location-mode change does at once ([unregisterNow]) and what it leaves for later ([registerLater]). */
    data class LocationChange(val unregisterNow: Boolean, val registerLater: Boolean)

    /** Guards this reader's registration, cache and identity checks, apart from the trusted Wi-Fi reader's lock. */
    private val lock = Any()
    /** Identifies this reader as a possible publisher of [UnbraidVpn.wifiNow]. */
    private val token = Any()
    private var watching = false
    private var needed = false
    /** Bumped by [start] and [stop]: work started in an old session never registers on behalf of a new one. */
    private var session = 0
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var locationRegistered = false
    /** Wi-Fi name and security last seen per Android network handle; empty whenever not registered or access is gone. */
    private var cache: Map<Long, WifiTrust.Seen> = emptyMap()
    private var watch: Job? = null

    /**
     * Watches system location being switched on/off while the reader is active. Permission revocation kills the app
     * process on Android, and grants come from the app's own screen (which sends a flags refresh, [refresh]).
     */
    private val locationReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            val (change, session) = synchronized(lock) {
                if (!watching) return
                // Detached at once, so callbacks already queued for it are ignored, and nothing read before the change
                // is kept: the next reading must be fresh.
                val old = callback
                val change = WifiNames.locationChange(old, WifiNames.callbackNeeded(watching, needed, canRead()))
                if (old != null) {
                    callback = null
                    cache = WifiNames.forgotten()
                    publish(null)
                }
                // Unregistered here, not in the queued work: a cancelled scope must leak nothing.
                if (change.unregisterNow && old != null) runCatching { cm.unregisterNetworkCallback(old) }
                change to this@WifiNames.session
            }
            // Registering again can wait: with no callback active this registers a fresh one when access now allows,
            // so turning location back on in the background reads again.
            if (change.registerLater) scope.launch { afterLocationChange(session) }
        }
    }

    /**
     * Follows [setupFlow]: reacts only to [namesNeeded] (the switch and whether any Wi-Fi name has a profile) and to the
     * network in use ([AutoSwitch.net]). Turning on registers afresh, so the first reading is fresh; turning off
     * unregisters, empties the cache and publishes null.
     */
    fun start(setupFlow: Flow<Setup>) {
        stop()
        val session = synchronized(lock) {
            watching = true
            ++this.session
        }
        watch = combine(
            setupFlow.map { WifiNames.namesNeeded(it.perWifi, it.onWifi) }.distinctUntilChanged(),
            AutoSwitch.net,
        ) { needed, _ -> needed }.onEach { sync(it, session) }.launchIn(scope)
    }

    /** Stops observing and clears the shared name, if this reader published it. */
    fun stop() {
        watch?.cancel()
        watch = null
        synchronized(lock) {
            watching = false
            needed = false
            session++
            unregister()
            publish(null)
        }
    }

    /**
     * Re-checks permissions and location, as the app's screen asks on resume. A held readable name is kept as it is (a
     * routine refresh must not drop a good name); otherwise it reads again from a fresh registration.
     */
    fun refresh() {
        synchronized(lock) {
            if (!watching || !needed) return
            keep()
            if (!canRead()) {
                unregisterCallback()
                publish(null)
                return
            }
            val held = WifiNames.named(cache, currentWifi(), callback != null, true)
            if (!WifiNames.rereads(held, true)) {
                publish(held)
                return
            }
            unregisterCallback()
            publish(null)
            registerCallback()
        }
    }

    /**
     * Keeps registration and the shared name in step with whether names are needed and can be read now. [session] is
     * the watcher that emitted: one from an earlier start or a stopped reader changes nothing.
     */
    private fun sync(needed: Boolean, session: Int) {
        synchronized(lock) {
            if (!watching || !WifiNames.stillCurrent(session, this.session)) return
            this.needed = needed
            keep()
            if (!WifiNames.callbackNeeded(watching, needed, canRead())) {
                unregisterCallback()
                publish(null)
                return
            }
            if (callback == null) registerCallback()
            publish(WifiNames.named(cache, currentWifi(), true, true))
        }
    }

    /**
     * Caller holds [lock]. Keeps the location-mode receiver exactly while names are needed, whatever [canRead] says:
     * turning location back on is then still heard, even with the app in the background.
     */
    private fun keep() {
        if (WifiNames.receiverNeeded(watching, needed) == locationRegistered) return
        if (locationRegistered) {
            locationRegistered = false
            runCatching { ctx.unregisterReceiver(locationReceiver) }
            return
        }
        locationRegistered = runCatching {
            ctx.registerReceiver(
                locationReceiver,
                IntentFilter(LocationManager.MODE_CHANGED_ACTION),
                Context.RECEIVER_NOT_EXPORTED,
            )
        }.isSuccess
    }

    /** Caller holds [lock]. Registers only while the location receiver is: without it a location change couldn't be heard. */
    private fun registerCallback() {
        // The receiver goes first: a registration made without it couldn't be withdrawn when location is turned off.
        if (!locationRegistered) return
        val cb = object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                synchronized(lock) {
                    // Still the active registration: a detached one never writes.
                    if (callback !== this) return
                    // Access may be gone since it was registered: nothing read then is kept or shown.
                    if (!canRead()) {
                        unregisterCallback()
                        publish(null)
                        return
                    }
                    val info = caps.transportInfo as? WifiInfo
                    val handle = network.networkHandle
                    val seen = WifiTrust.Seen(
                        handle,
                        WifiTrust.name(info?.ssid),
                        WifiTrust.secured(info?.currentSecurityType ?: WifiInfo.SECURITY_TYPE_UNKNOWN),
                    )
                    cache = cache + (handle to seen)
                    publish(WifiNames.named(cache, currentWifi(), true, true))
                }
            }

            override fun onLost(network: Network) {
                synchronized(lock) {
                    if (callback !== this) return
                    if (!canRead()) {
                        unregisterCallback()
                        publish(null)
                        return
                    }
                    cache = cache - network.networkHandle
                    publish(WifiNames.named(cache, currentWifi(), true, true))
                }
            }
        }
        callback = cb
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        if (runCatching { cm.registerNetworkCallback(req, cb) }.isFailure) callback = null
    }

    /** Caller holds [lock]. */
    private fun unregisterCallback() {
        val cb = callback
        callback = null
        cache = WifiNames.forgotten()
        if (cb != null) runCatching { cm.unregisterNetworkCallback(cb) }
    }

    /** Caller holds [lock]. */
    private fun unregister() {
        unregisterCallback()
        if (locationRegistered) {
            locationRegistered = false
            runCatching { ctx.unregisterReceiver(locationReceiver) }
        }
    }

    /**
     * After a location-mode change: a fresh callback is registered when access allows, but only on behalf of the
     * session that saw the change ([session]): a watcher restarted meanwhile must not be turned back on by it.
     */
    private fun afterLocationChange(session: Int) {
        synchronized(lock) {
            if (!watching || !WifiNames.stillCurrent(session, this.session)) return
            keep()
            if (!WifiNames.callbackNeeded(watching, needed, canRead())) {
                unregisterCallback()
                publish(null)
                return
            }
            if (callback == null) registerCallback()
        }
    }

    /** The network handle the phone is on, when it is Wi-Fi ([AutoSwitch.net]). */
    private fun currentWifi() = AutoSwitch.net.value?.let { WifiTrust.currentWifi(it.kind, it.id) }

    private fun canRead() = WifiNames.canRead(
        ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED,
        ctx.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED,
        runCatching { ctx.getSystemService(LocationManager::class.java)?.isLocationEnabled == true }.getOrDefault(false),
    )

    /**
     * Writes the shared name: a name takes it, a stop gives it up only if this reader published it. The ownership
     * check and the write happen together under [publishing], so no other reader can slip in between.
     */
    private fun publish(seen: WifiTrust.Seen?) {
        synchronized(publishing) {
            val w = WifiNames.write(publisher, token, seen) ?: return
            publisher = w.owner
            UnbraidVpn.wifiNow.value = w.name
        }
    }
}
