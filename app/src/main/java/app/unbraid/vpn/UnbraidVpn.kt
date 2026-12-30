package app.unbraid.vpn

import app.unbraid.APP
import android.Manifest
import android.app.AlarmManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.os.Process
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import androidx.core.content.ContextCompat
import app.unbraid.MainActivity
import app.unbraid.R
import app.unbraid.Unbraid
import app.unbraid.data.Socks5Profile
import app.unbraid.data.AppIdentity
import app.unbraid.data.BLOCK
import app.unbraid.data.permitsApp
import app.unbraid.data.InstallState
import app.unbraid.data.deadline
import app.unbraid.data.waitAdmits
import app.unbraid.data.resolveWaiting
import app.unbraid.data.checkedApps
import app.unbraid.data.AuthException
import app.unbraid.data.Link
import app.unbraid.data.Manual
import app.unbraid.data.Mullvad
import app.unbraid.data.Subscriptions
import app.unbraid.data.OwnServer
import app.unbraid.data.Providers
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.Route
import app.unbraid.data.WgLink
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.disguise
import app.unbraid.stats.SpeedTest
import app.unbraid.ui.privateDnsHost
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TailnetInboundOwner
import io.nekohasekai.libbox.TailscalePingHandler
import io.nekohasekai.libbox.TailscalePingResult
import io.nekohasekai.libbox.TailscaleStatusHandler
import io.nekohasekai.libbox.TailscaleStatusSubscription
import io.nekohasekai.libbox.TailscaleStatusUpdate
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress

/** Only a successful null result means Android has granted VPN access. */
internal fun Context.vpnReady(blocked: () -> Unit = {}, ask: (Intent) -> Unit = {}): Boolean {
    val question = try { VpnService.prepare(this) } catch (_: IllegalStateException) {
        blocked()
        return false
    }
    if (question == null) return true
    ask(question)
    return false
}

/**
 * A Tailscale exit node; [inUse]: Tailscale reports it as the exit it sends through now; [dns]: its MagicDNS name
 * without the trailing dot, which a route may name it by ("nas.one.example"), "" when Tailscale doesn't report one.
 */
data class TsNode(val name: String, val ip: String, val online: Boolean, val id: String = "", val inUse: Boolean = false, val dns: String = "", val ip6: String = "")

/** What the UI shows. Lives in-process; the service is the only writer. */
data class VpnState(
    val phase: Phase = Phase.Off,
    val since: Long = 0,
    val servers: Map<String, Server> = emptyMap(),
    val error: String? = null,
    val tsLoginUrl: String? = null,
    val tsState: String? = null,
    /** The tailnet's DNS suffix the running config was compiled with: what the lists and widgets judge websites by. */
    val tsSuffix: String? = null,
    /** The DNS suffix the tailnet reports now (usable form); whether apps may use it is [app.unbraid.data.Home.tsSuffixAllowed]. */
    val tsAnnounced: String? = null,
    /** Tailnet peers that offer themselves as exit nodes. */
    val tsExitNodes: List<TsNode> = emptyList(),
    /** The endpoint and routes in the config that actually started. */
    val tsRouting: Compiler.TailscaleRouting? = null,
    /** The built-in NetBird client, while it runs. */
    val nb: NbStatus? = null,
    /** While paused: when the connection comes back (epoch ms), 0 = only when resumed by hand. */
    val pausedUntil: Long = 0,
    /** While paused: when the pause began (epoch ms), for the countdown ring. */
    val pausedAt: Long = 0,
    /** While paused: Android may resume it somewhat after [pausedUntil] (no exact alarms). */
    val pausedAbout: Boolean = false,
    /** Android's "Block connections without VPN": apps are offline while paused. */
    val lockdown: Boolean = false,
    /** Android's "Always-on VPN" for this app; both are only known while the service runs. */
    val alwaysOn: Boolean = false,
    /** Providers whose routes have no tunnel right now: provider id → whether it refused the account (the user must sign in again). */
    val stuck: Map<String, Boolean> = emptyMap(),
    /** The routes [error] calls blocked, in its order ([app.unbraid.ui.homeError]). */
    val blocked: List<String> = emptyList(),
    /** Routes whose tunnel keeps dropping ([app.unbraid.vpn.Health.dropping]). */
    val dropping: Set<String> = emptySet(),
    /** Provider routes moved to other servers again and again that still don't work: not moved again on this network ([Health.doesntWork]). */
    val stalled: Set<String> = emptySet(),
    /** Own-server routes whose internet check failed. */
    val notAnswering: Set<String> = emptySet(),
    /** Routes whose latest check answered; they count as working only on the engine and network named ([Health.Passed]). */
    val passed: Health.Passed? = null,
    /** Counts engine starts, each of which restarts every tunnel: what was observed of an earlier one no longer holds. */
    val engine: Int = 0,
    /** [Setup.hashCode] of the setup the engine runs in full (no route still waiting for a server): a profile switch is done. */
    val applied: Int = 0,
    /** [Setup.hashCode] of the last setup the engine refused (the one before it still runs): a profile switch is undone. */
    val refused: Int = 0,
) {
    enum class Phase { Off, Connecting, On, Paused }

    /** On resume Android won't report these again until the tunnel opens. */
    internal fun connecting() = VpnState(Phase.Connecting, alwaysOn = alwaysOn, lockdown = lockdown)

    /** Once paused there is no interface for Android to report either setting on. */
    internal fun flags(alwaysOn: Boolean, lockdown: Boolean) = if (phase == Phase.Paused) this else copy(alwaysOn = alwaysOn, lockdown = lockdown)

    /** Always-on as last known while no tunnel is up for Android to report it on, else null: ask Android. */
    internal fun heldAlwaysOn() = alwaysOn.takeIf { phase == Phase.Paused || (it && phase != Phase.On) }

    /** After every engine start, numbered [engine]: nothing checked through the old engine holds for this one. */
    fun restarted(engine: Int) = copy(engine = engine, passed = null, notAnswering = emptySet(), nb = null)

    /** Before the checks start over: with the [sameTunnels] on the same network the last results stand until then (a sleep). */
    fun rechecked(sameTunnels: Boolean, keepDropping: Boolean = false) = if (sameTunnels) this
        else copy(passed = null, notAnswering = emptySet(), dropping = if (keepDropping) dropping else emptySet())
}

/** Live Wi-Fi trust state for Settings only: [name] is never logged and never put in notifications. */
data class WifiStatus(val paused: Boolean = false, val wifi: Boolean = false, val name: String? = null, val secure: Boolean = false)

internal sealed interface AppExplanation {
    class Ready(val path: RestoreTraffic.AppPath, val held: Boolean) : AppExplanation
    data object Tailscale : AppExplanation
    data object Changed : AppExplanation
    data object Partial : AppExplanation
    data object Pending : AppExplanation
    data object Unknown : AppExplanation
}

internal fun VpnState.unconfirmedRules(saved: Setup, hash: Int, installed: Setup?, rejected: Setup?): AppExplanation? = when {
    installed != saved -> AppExplanation.Pending
    applied != hash || rejected == saved -> AppExplanation.Partial // A retry can be refused while the saved setup still runs.
    else -> null
}

/** Whether the connection the Apps sheet asked about is still the one in use. */
internal fun VpnState.sameConnection(engine: Int, network: Long?, now: Long?, installedLockdown: Boolean?) =
    phase == VpnState.Phase.On && this.engine == engine && network == now && lockdown == installedLockdown

/** A test can move the exit without changing the engine or its compiled tunnel tag. */
internal fun VpnState.confirmedExit(id: String, exit: String, testing: Boolean, recovering: Boolean, before: Long, now: Long) =
    tsRouting != null && tsRouting.exit == exit && id in tsRouting.routes && !testing && !recovering && before == now

/** A Tailscale sign-out stops the VPN while Tailscale is in use, or the engine running now still holds it. */
internal fun signOutStopsVpn(inUse: Boolean, engine: Compiler.TailscaleRouting?) = inUse || engine != null

/** Whether a connected VPN can go on without Tailscale: [rest], the setup after the sign-out, still protects or blocks something. */
internal fun signOutKeepsVpn(phase: VpnState.Phase, rest: Setup) = phase == VpnState.Phase.On && !rest.directOnly

internal fun noticeRoute(setup: Setup, saved: Route, live: Map<String, Server>, uses: Int): String {
    val r = setup.runningRoute(saved, live)
    val name = saved.providerName ?: r.code
    val label = if (saved.id == setup.defaultRoute) "$name default" else "$name $uses"
    if (r === saved) return label
    val position = if (saved.moreSpares.isEmpty()) "" else " ${saved.spares.indexOf(r.own.orEmpty()) + 1} of ${saved.spares.size}"
    return "$label, on spare server$position (${r.source})"
}

/**
 * The running notice's text: the profile in use, its routes by code ([routes]), and the paused Home tunnel. A Wi-Fi name
 * never goes in it: the notice shows on the lock screen.
 */
internal fun runningNoticeText(setup: Setup, routes: List<String>, homePaused: Boolean): String {
    val shown = routes.ifEmpty { listOfNotNull("Direct default", "Tailscale".takeIf { setup.tailscale }, "NetBird".takeIf { setup.netbird }) }
    return setup.profile?.let { "$it  ·  " }.orEmpty() + shown.joinToString("  ·  ") +
        if (homePaused) "  ·  Home tunnel paused" else ""
}

/** An app gets its own DNS allocation budget only when its OS owner is unambiguous. */
internal fun individualDnsOwner(isApp: Boolean, uid: Int, serviceUid: Int, names: List<String>, routingNames: List<String>): Boolean =
    isApp && uid != serviceUid && names.size == 1 && names[0].isNotEmpty() && routingNames == names

/** Block grants nothing to a signer, and the engine looks up the package on each connection. */
internal fun unchangedBlockUpdate(pkg: String, uid: Int, replaced: Int?, owners: Array<out String>?, saved: Setup, tunnel: Setup?, excluded: Map<String, Int>) =
    uid >= 0 && uid == replaced && owners?.singleOrNull() == pkg && pkg !in saved.waiting &&
        saved.apps[pkg] == BLOCK && tunnel?.apps?.get(pkg) == BLOCK && pkg !in excluded.keys && uid !in excluded.values

class UnbraidVpn : VpnService(), PlatformInterface, CommandServerHandler {
    companion object {
        val state = MutableStateFlow(VpnState())
        /** A Store fence: closes the gate unless a newer On holds it; [then] (a purge) runs right after, on the gate's thread, only when it is down. */
        fun taildropFenced(then: () -> Unit = {}) = receiveGate.revoked(then)
        /** The purge for what an older arm let in, run by the gate between dropping it and the next arm (set by the app). */
        @Volatile var taildropStalePurge: () -> Unit = {}
        /** The engine's receive gate, process-wide like libbox's own: every change goes through it, in order, off the main thread. */
        private val receiveGate = TaildropLatch(
            { Unbraid.store.taildropSnapshot() }, { Unbraid.store.taildropSaveFailed.value }, Libbox::setTaildropReceiveAllowed,
            stale = { taildropStalePurge() },
        )
        /** Whether the tailnet's devices are let in to this phone's apps, process-wide like the engine's own switch. */
        private val inboundGate = InboundGate(Libbox::closeTailnetInbound, Libbox::nextTailnetInboundArm)
        /** This phone's tailnet IPv4 while the engine says devices are let in, else null; apart from [state] as [tsDevices] is. */
        val inboundOpen: StateFlow<String?> = inboundGate.address
        /** This phone is in the tailnet without an IPv4 address: nothing can be let in. */
        val inboundNoIpv4: StateFlow<Boolean> = inboundGate.noIpv4
        /** Ends incoming connections at once, from any thread; they come back by themselves if they still may. */
        fun closeInbound() = inboundGate.close()
        /** Debug builds: the step ("check" or "start") at which the engine is handed a broken config once, as if it refused a change. */
        @Volatile internal var refuseNext: String? = null
        private fun handed(step: String, json: String) =
            if (app.unbraid.BuildConfig.DEBUG && refuseNext == step) "{".also { refuseNext = null } else json
        /** A browser sign-in the user just chose, kept until the node runs. */
        val tsTry = MutableStateFlow<String?>(null)
        internal class TsKeyAttempt {
            @Volatile var saved = false
        }
        internal val tsKeyTry = MutableStateFlow<TsKeyAttempt?>(null)
        /** The tailnet's devices, kept apart from [state] on purpose: device names and addresses never reach reports or anything else built from it. */
        val tsDevices = TsDeviceSlot()
        /** Live Wi-Fi trust state for the Trusted Wi-Fi page; kept apart from [state] so Wi-Fi names never reach reports. */
        val wifiStatus = MutableStateFlow(WifiStatus())
        /**
         * The Wi-Fi name the phone is on, for profiles by Wi-Fi name ([WifiNames]): a Wi-Fi name, so never logged, never
         * in a notification and never in the engine config. Null unless that reader is registered, may read, and has the
         * name of exactly the network in use.
         */
        val wifiNow = MutableStateFlow<WifiTrust.Seen?>(null)
        /** The running service's file-sending owner, for the share screen; null when no service runs. */
        val taildrop: TaildropClient? get() = current?.takeIf { !it.destroyed }?.taildrop
        /** The Cancel action of a "Receiving" notice: off the main thread, nothing unless that transfer still runs. */
        fun taildropReceiveCancel(senderId: String, name: String, gen: Long) { Thread({ taildrop?.cancelReceiving(senderId, name, gen) }, "taildrop-receive-cancel").apply { isDaemon = true }.start() }
        /** The Cancel action of a send's notification: nothing unless that job is the running one, and never starts the VPN. */
        fun taildropCancel(token: Long) { taildrop?.cancel(token) }
        /** Runs [block] under the running service's lifecycle lock, so no engine starts meanwhile; null when none runs. Blocks: never on the main thread nor under that lock. */
        fun <T> underLock(block: () -> T): T? = kotlinx.coroutines.runBlocking { lock.withLock { current?.takeIf { !it.destroyed }?.let { block() } } }

        /** Leaving the picker cancels the checks. Hold the lifecycle lock only to see which servers are in use. */
        internal fun checkServers(saved: Setup, engine: Int, network: Long) = channelFlow<Pair<String, Probe.ServerCheck>> {
            val service = current ?: return@channelFlow
            withTimeoutOrNull(45_000) {
                val input = lock.withLock {
                    val installed = service.lastInput ?: return@withTimeoutOrNull
                    if (!service.mayServe() || service.applied != saved || service.store.setup.value != saved ||
                        !state.value.sameConnection(engine, network, AutoSwitch.net.value?.id, installed.lockdown)) return@withTimeoutOrNull
                    service.checks?.cancelAndJoin()
                    service.checks = coroutineContext[Job]
                    installed
                }
                try {
                    Probe.checkServers(saved.servers, input, { service.checkServer(it, input, network) }) { id, result -> send(id to result) }
                } finally { service.checks = null }
            }
        }.flowOn(Dispatchers.IO)

        /** Package manager, disk and rule walk stay outside the lock that starts and stops the VPN. */
        internal suspend fun explainApp(pkg: String, uid: Int, saved: Setup, engine: Int, network: Long?, revision: Long): AppExplanation =
            withContext(Dispatchers.IO) {
                val service = current ?: return@withContext AppExplanation.Changed
                fun owners() = runCatching {
                    if (service.uidOf(pkg) == uid) service.packageManager.getPackagesForUid(uid)?.toSet()?.takeIf { pkg in it } else null
                }.getOrNull()
                val pkgs = owners() ?: return@withContext AppExplanation.Unknown
                val hash = saved.hashCode()
                fun currentConnection() = service.mayServe() && state.value.sameConnection(engine, network, AutoSwitch.net.value?.id, service.lastInput?.lockdown) &&
                    service.trusted == null && service.store.setup.value == saved && service.ranRestores == service.store.restoreGeneration &&
                    service.installs.get() == service.builtInstalls
                val (read, valid) = lock.withLock {
                    if (!currentConnection()) return@withContext AppExplanation.Changed
                    state.value.unconfirmedRules(saved, hash, service.applied, service.rejected?.setup)?.let { return@withContext it }
                    val input = service.lastInput ?: return@withContext AppExplanation.Unknown
                    val text = service.lastGood ?: return@withContext AppExplanation.Unknown
                    val gen = service.generation
                    val tun = service.tun ?: return@withContext AppExplanation.Unknown
                    val excluded = service.kept.excludes(tun, uid)
                    val tunnels = tags
                    val held = input.setup.apps[pkg] == BLOCK && saved.apps[pkg] != BLOCK
                    val evaluate = { RestoreTraffic.preview(text, input, tunnels, pkgs, excluded)?.let { AppExplanation.Ready(it, held) } }
                    evaluate to { currentConnection() && service.generation == gen && service.lastInput === input && service.tun === tun }
                }
                val result = runCatching { read() }.getOrNull() ?: return@withContext AppExplanation.Unknown
                if (owners() != pkgs) return@withContext AppExplanation.Changed
                val id = result.path.route
                val exit = saved.route(id)?.tsExit?.takeUnless { result.path.blocked }
                val recovering = exit != null && service.store.tsTestFrom != null
                lock.withLock {
                    if (!valid()) AppExplanation.Changed
                    else if (exit != null && !state.value.confirmedExit(id, exit, SpeedTest.testing, recovering, revision, SpeedTest.tsSwitchRevision))
                        AppExplanation.Tailscale
                    else result
                }
            }

        /** A test may have switched the exit even if its RPC failed. Give up that engine if it can't be cleared. */
        internal fun recoverTailscaleAfterTest(engine: Int, revision: Long, restart: Boolean) {
            val service = current ?: return
            service.scope.launch {
                lock.withLock {
                    val installed = state.value
                    if (current !== service || service.destroyed || installed.engine != engine || installed.tsRouting == null ||
                        SpeedTest.tsSwitchRevision != revision || service.store.tsTestFrom == null) return@withLock
                    val srv = service.server ?: return@withLock
                    if (!restart || service.restoreLastGood(srv, gone = false) != FakePool.Outcome.Ran)
                        service.lose("Tailscale couldn't go back to its exit node.")
                }
            }
        }

        const val RESTORE_REFUSED = "The restored setup couldn't start. Check your routes."
        /** Route id → engine tunnel tag of the running setup (speed tests dial through it). */
        @Volatile var tags: Map<String, String> = emptyMap()
        /** Tunnel tag → the DNS server that tunnel's own lookups use (health checks look their servers up there). */
        @Volatile var tunnelDns: Map<String, String> = emptyMap()
        /** Tunnel tags that carry TCP only ([Compiler.tcpOnly]): health checks send no UDP through them. */
        @Volatile var tcpOnly: Set<String> = emptySet()
        /** The saved choices on the running engine. Stats follow the server each route actually uses. */
        @Volatile var running: Setup? = null
        internal val runningForStats get() = running?.onSpares(state.value.servers)
        /** Verified app choices and Direct rules omitted for shared Android user IDs. */
        internal val runningApps get() = current?.lastInput?.let { it.setup.apps to it.blockedKin }
        /** Loopback port and password of the app's own way into each exit ([Compiler.PROBE]); see [Probe]. */
        @Volatile var probe: Pair<Int, String>? = null
        /** The phone's own network (under the VPN) is metered: mobile data, or Wi-Fi marked so. */
        @Volatile var metered = false
        /** Servers ("provider|ip") that failed the last health check: the next connect, even a manual one, avoids them. */
        @Volatile var failing: Set<String> = emptySet()
        /**
         * The engine's cache: fake IP → domain, kept so connections survive a reload. It names every site the phone
         * looked up, so it never outlives a connection: deleted on disconnect, pause, connect and app start (for a killed
         * run). Each new table hands out fake IPs afresh, from the next block of the pool ([Compiler.FAKE_RANGES]).
         * Never deleted under a running engine: its next reload would start an empty table in the same block.
         */
        fun forgetLookups(ctx: Context) = LookupTable.forget(ctx.filesDir)
        /** The fake-IP block of the open or last table; the store only carries it across process restarts. */
        private var lastBlock: Int? = null
        /** When [lastBlock] last changed ([SystemClock.elapsedRealtime]): a start or a move ([FakePool]). */
        private var blockSince: Long? = null
        private fun openTable(open: Boolean) = LookupTable.open(open)
        private const val ACTION_STOP = "app.unbraid.STOP"
        private const val EXTRA_REQUIRED = "required"
        private const val ACTION_PAUSE = "app.unbraid.PAUSE"
        private const val ACTION_RESUME = "app.unbraid.RESUME"
        private const val ACTION_FLAGS = "app.unbraid.FLAGS"
        private const val EXTRA_MINUTES = "minutes"
        /** On the timed resume: which pause it ends ([pauses]). */
        private const val EXTRA_PAUSE = "pause"
        /**
         * On the timed resume: the end ([PauseNote]) it was set for, on the elapsed clock. The alarm carries it back, so
         * a start with no pause of its own to end ([onDestroy]) still proves it is that pause's end that came.
         */
        private const val EXTRA_WAKE = "wake"
        /**
         * Pauses numbered in this process; a timed resume for an older one, or after a disconnect, does nothing. The
         * numbering is never reset, not even by [onDestroy]: a pause that outlives its service keeps it, so the resume
         * its alarm brings is not taken for a stale one.
         */
        @Volatile private var pauses = 0
        /**
         * Guards the durable pause — its note, its alarm and the notice a pause that outlived its service leaves — apart
         * from [lock]: a Stop invalidates them on the main thread, which never takes that.
         */
        private val durable = Any()
        private const val CHANNEL = "vpn"
        /**
         * The paused notice a service that Android ended under a timed pause leaves behind ([onDestroy]): not the
         * foreground id, which goes with the service, so the user still sees the pause and can still disconnect.
         */
        private const val PAUSED_ID = 6
        private const val NB_EXPIRY_ID = 10
        /** The foreground notice while [hold] keeps apps offline. */
        private const val UNREADABLE = "$APP can't open your settings, so apps are offline. Open $APP."
        private const val TAKEN = "Android turned off $APP's VPN: another VPN app took over, or it was disconnected in Android's settings."
        private const val TAG = "Unbraid"

        /** The control that the user tapped asks for consent. A restart uses the existing grant. */
        fun start(ctx: Context) = ask(true) { ctx.startForegroundService(Intent(ctx, UnbraidVpn::class.java).putExtra(EXTRA_ASK, it)) }

        /** A notice on the Problems channel: [text] under [title]; a tap opens the app. */
        fun problem(ctx: Context, text: String, title: String = "Profile not switched", id: Int = 3) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel("alerts", "Problems", NotificationManager.IMPORTANCE_DEFAULT))
            val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            nm.notify(id, Notification.Builder(ctx, "alerts").setSmallIcon(R.drawable.ic_tile).setContentTitle(title)
                .setContentText(text).setStyle(Notification.BigTextStyle().bigText(text)).setContentIntent(open).setAutoCancel(true).build())
        }
        /**
         * Checks for a new release (at most once a day, only with checks on) and shows a notification for one not
         * announced yet; a tap opens the download page. Runs while connected, so a new version is seen also when the app
         * isn't opened.
         */
        suspend fun announceUpdate(ctx: Context, store: app.unbraid.data.Store) {
            if (!app.unbraid.BuildConfig.UPDATE_CHECK) return
            // Nothing is asked before the terms are accepted, as in the app.
            app.unbraid.ui.Onboarding.init(ctx)
            if (!app.unbraid.ui.Onboarding.termsOk) return
            val code = app.unbraid.BuildConfig.VERSION_CODE
            val r = app.unbraid.data.Updates.toAnnounce(app.unbraid.data.Updates.check(store, code), code) ?: return
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel("updates", "Updates", NotificationManager.IMPORTANCE_DEFAULT))
            // Not marked as told while notifications or this channel are off: a later round tries again.
            if (!nm.areNotificationsEnabled() || nm.getNotificationChannel("updates")?.importance == NotificationManager.IMPORTANCE_NONE) return
            val open = PendingIntent.getActivity(ctx, 0, Intent(Intent.ACTION_VIEW, android.net.Uri.parse(app.unbraid.data.Updates.DOWNLOAD)), PendingIntent.FLAG_IMMUTABLE)
            nm.notify(5, Notification.Builder(ctx, "updates").setSmallIcon(R.drawable.ic_tile).setContentTitle("$APP ${r.versionName} is out")
                .setContentText("Tap to download it.").setContentIntent(open).setAutoCancel(true).build())
            synchronized(store) { store.updates = app.unbraid.data.Updates.notified(store.updates, r) }
        }
        /** The start after the app was replaced ([AfterUpdate]): if it fails, the notice says so and offers a reconnect. */
        fun startAfterUpdate(ctx: Context) = ask(true) { ctx.startForegroundService(Intent(ctx, UnbraidVpn::class.java).putExtra(EXTRA_ASK, it).putExtra(EXTRA_UPDATED, true)) }
        /** The start after the app's process died ([Comeback]). If it fails, also later, the notice offers a reconnect. */
        fun startAfterDeath(ctx: Context) = ask(true) {
            checkNotNull(ctx.startForegroundService(Intent(ctx, UnbraidVpn::class.java).putExtra(EXTRA_ASK, it).putExtra(EXTRA_COMEBACK, true)))
        }
        private const val EXTRA_UPDATED = "updated"
        private const val EXTRA_COMEBACK = "comeback"
        fun stop(ctx: Context, required: Boolean = false) = ask(false) {
            ctx.startService(Intent(ctx, UnbraidVpn::class.java).setAction(ACTION_STOP).putExtra(EXTRA_ASK, it).putExtra(EXTRA_REQUIRED, required))
        }
        /** Android's Always-on as it is now; [VpnState.alwaysOn] is only as fresh as the last time the app was opened. */
        fun alwaysOnNow() = state.value.heldAlwaysOn()
            ?: current?.let { runCatching { it.isAlwaysOn }.getOrNull() } ?: state.value.alwaysOn
        /** Reads Android's Always-on and Block-connections settings again (they can change while connected). Only while running. */
        fun refreshFlags(ctx: Context) { if (state.value.phase == VpnState.Phase.On || state.value.phase == VpnState.Phase.Paused) runCatching { ctx.startService(Intent(ctx, UnbraidVpn::class.java).setAction(ACTION_FLAGS)) } }

        /** Drops the tunnel for [minutes] (0 = until resumed); a start while paused resumes. */
        fun pause(ctx: Context, minutes: Int) = ask(false) { ctx.startService(Intent(ctx, UnbraidVpn::class.java).setAction(ACTION_PAUSE).putExtra(EXTRA_MINUTES, minutes).putExtra(EXTRA_ASK, it)) }

        /** The newest start, stop or pause the service hasn't handled yet; see [vpnOn]. */
        val asked = MutableStateFlow<Ask?>(null)
        private val asks = java.util.concurrent.atomic.AtomicInteger()
        private const val EXTRA_ASK = "ask"
        private fun ask(on: Boolean, send: (Int) -> Unit) {
            val a = Ask(asks.incrementAndGet(), on)
            asked.value = a
            try { send(a.n) } catch (e: RuntimeException) { asked.compareAndSet(a, null); throw e }
        }
        /** The service handled request [n] (or turned it away), and with it every earlier one. */
        private fun handled(intent: Intent?) = intent?.getIntExtra(EXTRA_ASK, 0)?.takeIf { it != 0 }?.let { n -> asked.update { a -> a?.takeIf { it.n > n } } }

        private val bg = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        private var engineReady = false

        /**
         * Counts engine starts in this process, across service instances: each restarts every tunnel, so health checks
         * and exit checks about an earlier one no longer hold ([VpnState.engine]).
         */
        @Volatile private var starts = 0

        /** Serializes connect, reload, pause and teardown, across service instances too (an old one may still be stopping). */
        private val lock = Mutex()
        /** The live service instance, whose waiting commands a reset must not run ahead of. */
        @Volatile private var current: UnbraidVpn? = null
        /** The last destroyed instance's cleanup: a new instance handles nothing before it is done. */
        @Volatile private var cleanup: Job? = null

        /** Runs [f] only while the VPN is off with no command waiting, holding the lifecycle lock so none can start meanwhile. */
        suspend fun <T> whileStopped(f: () -> T): T? = lock.withLock {
            if (state.value.phase == VpnState.Phase.Off && (current?.waiting?.get() ?: 0) == 0) f() else null
        }

        /** The browser that connects directly until Tailscale is signed in, by the user's own yes; never saved. */
        val tsLoginApp = MutableStateFlow<String?>(null)
        internal const val LET_OUT_MS = 10 * 60_000L

        /**
         * Lets browser [app] out for a Tailscale sign-in, for ten minutes at most, and gives the link to open there: the engine
         * restarts with it, and Tailscale then has a new link. Null, and nobody let out, when that didn't come.
         */
        suspend fun letOut(app: String): String? {
            val vpn = current ?: return null
            val link = kotlinx.coroutines.CompletableDeferred<String?>()
            vpn.letOut?.cancel()
            val from = state.value.engine
            vpn.letOutUntil = SystemClock.elapsedRealtime() + LET_OUT_MS // from the yes, however long the link takes
            tsLoginApp.value = app
            // On the service, not the screen that asked: whatever happens to that one, this always ends.
            vpn.letOut = vpn.scope.launch {
                runLetOut(vpn.letOutUntil, SystemClock::elapsedRealtime, { kotlinx.coroutines.delay(it) }, { vpn.reload() },
                    { state.value.takeIf { it.engine != from && vpn.lastInput?.tsLoginApp == app }?.tsLoginUrl },
                    wanted = { tsLoginApp.value == app }, applied = { tsLoginApp.value == null && vpn.lastInput?.tsLoginApp != null },
                    onLink = { link.complete(it) }, end = { tsLoginApp.compareAndSet(app, null) })
            }.also { it.invokeOnCompletion { link.complete(null) } } // the service ended meanwhile: no link comes
            return try { link.await() } catch (e: kotlinx.coroutines.CancellationException) { tsLoginApp.compareAndSet(app, null); throw e }
        }

        /** Runs [f] with the VPN left as it is, where the running engine has no Tailscale; null, nothing run, where it has to stop. */
        suspend fun <T> unlessTailscaleRuns(inUse: Boolean, f: () -> T): T? = lock.withLock {
            if (signOutStopsVpn(inUse, state.value.tsRouting)) null else f()
        }

        /**
         * Loads the engine (a 60 MB native library and the Go runtime) once, here rather than at app start: the UI,
         * the widget and the tile never need it, only a running tunnel does.
         */
        @Synchronized
        private fun engineSetup(ctx: Context) {
            if (engineReady) return
            Libbox.setup(io.nekohasekai.libbox.SetupOptions().apply {
                basePath = ctx.filesDir.path
                workingPath = File(ctx.filesDir, "box").apply { mkdirs() }.path
                tempPath = ctx.cacheDir.path
                // The engine keeps its last log lines in memory before any redaction. The app never
                // reads them, so release builds keep none; debug builds keep 500 for diagnosis.
                logMaxLines = if (app.unbraid.BuildConfig.DEBUG) 500 else 0
                debug = app.unbraid.BuildConfig.DEBUG
                appVersion = app.unbraid.BuildConfig.VERSION_CODE.toString()
                appMarketingVersion = app.unbraid.BuildConfig.VERSION_NAME
            })
            val app = ctx.applicationContext
            val cm = app.getSystemService(ConnectivityManager::class.java)
            Libbox.setTailnetInboundOwner(TailnetInboundOwner { proto, local, port, peer, peerPort ->
                InboundOwner.of(proto, local, peer, inboundGate.running, { Unbraid.store.run { setup.value.takeUnless { unreadable.value } } }, Process.myUid(),
                    { cm.getConnectionOwnerUid(proto, InetSocketAddress(local, port), InetSocketAddress(peer, peerPort)) },
                    { app.packageManager.getPackagesForUid(it).orEmpty().toList() },
                ) { setup, pkg -> (current ?: error("no service")).verifiedIdentity(setup, pkg) }
            })
            engineReady = true
        }

        /** Logs this device out of its tailnet, which needs the engine running. False if it isn't, or the control server didn't confirm. */
        suspend fun tailscaleLogout(): Boolean {
            if (state.value.phase != VpnState.Phase.On) return false
            val call = bg.async {
                val client = Libbox.newStandaloneCommandClient()
                try { runCatching { client.tailscaleLogout(Compiler.TS_TAG) }.isSuccess }
                // A standalone client holds a Go context until Disconnect: one call, then it goes.
                finally { runCatching { client.disconnect() } }
            }
            return withTimeoutOrNull(8_000) { call.await() } == true
        }

        /** The ping attempt the Devices sheet shows; kept apart from [state], which it changes every second. */
        val pinger = Pinger()
        /** The engine's pings, one session at a time: [PingRunner] does every open and close on its own thread. */
        private val pingRunner by lazy {
            PingRunner(pinger, PingOpener { ip, onReply, onEnd ->
                val client = Libbox.newStandaloneCommandClient()
                val session = runCatching {
                    client.startTailscalePing(Compiler.TS_TAG, ip, object : TailscalePingHandler {
                        override fun onPingResult(r: TailscalePingResult) {
                            val path = pingPath(r.isDirect, r.peerRelay.orEmpty(), r.derpRegionCode.orEmpty())
                            onReply(PingReply(r.latencyMs, path, r.error?.ifEmpty { null }))
                        }
                        // The engine's own failure ends the attempt: its receive loop returns after this.
                        override fun onError(message: String?) = onEnd(message?.ifEmpty { null } ?: "the ping stopped")
                    })
                }.onFailure { Log.w(TAG, "ping: ${logLine(it)}"); runCatching { client.disconnect() } }.getOrThrow()
                // The standalone client holds a Go context until Disconnect: it goes with the session.
                PingSession { try { session.close() } finally { runCatching { client.disconnect() } } }
            }, PingThread())
        }

        /** Pings [ip], the address of [peerId], through Tailscale: five replies or ten seconds, one attempt at a time. */
        fun ping(peerId: String, ip: String) = pingRunner.ping(peerId, ip)

        /** The same through NetBird, whose engine answers one echo at a time. */
        private val nbPingRunner by lazy {
            PingRunner(pinger, PingOpener { ip, onReply, onEnd ->
                val echo = bg.launch {
                    while (isActive) {
                        val r = runCatching { Libbox.netbirdPing(ip, 2_000) }
                        // No echo in time is no answer yet: the attempt's own deadline says so.
                        val error = r.exceptionOrNull()?.message?.takeUnless { "timeout" in it || "deadline" in it }
                        if (!isActive) return@launch
                        if (error != null) { onEnd(error); return@launch }
                        r.getOrNull()?.let { ms -> onReply(PingReply(ms, state.value.nb?.peers?.firstOrNull { it.ip == ip && it.connected }?.let { if (it.relayed) "relay" else "direct" }, null)) }
                        delay(1_000)
                    }
                }
                PingSession { echo.cancel() }
            }, PingThread())
        }

        /** [ping] through NetBird. */
        fun pingNetbird(peerId: String, ip: String) = nbPingRunner.ping(peerId, ip)

        /** Ends the running attempt: its replies stop with it and its session closes on the ping's own thread. */
        fun stopPing() { pingRunner.stop(); nbPingRunner.stop() }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    /** Sends files to other devices of the tailnet: one owner for this service, retired with every engine ([closeTs]). */
    private val notice = TaildropNotice.Gate({ TaildropNotice.post(this, it) }, { TaildropNotice.clear(this) })
    private fun engineUp() = !destroyed && state.value.phase == VpnState.Phase.On && state.value.tsRouting != null && state.value.tsState == "Running" && !store.unreadable.value
    val taildrop = TaildropClient(
        { LibboxTaildropWire() }, { store.taildropSnapshot() }, ::engineUp, { tsDevices.flow.value },
        inboxFactory = ::receiver,
    )

    /** Receiving for one engine and permission generation: its own command client, moves into Downloads, notices. */
    private fun receiver(gen: Long): AutoCloseable? {
        // Files that belong to another identity (a different account signed in inside the engine) never reach this one.
        if (!TaildropReceive.sameNode(filesDir, tsDevices.flow.value?.self?.id)) return null
        val sink = MediaSink(this)
        sink.cleanStale() // before anything of this receiver exists: it can never delete this receiver's own pending entry
        val wire = LibboxInboxWire()
        val emit = { e: ReceiveEvent -> if (!destroyed) runCatching { ReceiveNotice.post(this, e, gen) } ; Unit }
        val mover = TaildropMover(
            TaildropReceive.inboxDir(filesDir), sink, { store.taildropSnapshot() }, ::engineUp, { MediaSink.free(this) },
            { name -> wire.delete(Compiler.TS_TAG, name) }, TaildropReceive.Held(TaildropReceive.heldFile(filesDir)), emit,
        )
        return try { TaildropReceiver(wire, Compiler.TS_TAG, gen, mover, emit) } catch (e: Exception) { runCatching { wire.disconnect() }; null }
    }
    /** Start commands in arrival order, each with whether the phone was locked when it came. */
    private val inbox = kotlinx.coroutines.channels.Channel<Pair<Intent?, Boolean>>(kotlinx.coroutines.channels.Channel.UNLIMITED)
    /** Commands not yet handled; main thread only. The service stops only when none is left ([stopIfIdle]). */
    private var pending = 0
    /** Commands not yet started (they wait for [lock]); see [whileStopped]. */
    private val waiting = java.util.concurrent.atomic.AtomicInteger()
    /** The newest start command: stopping with it never stops a service Android has already handed a later one. */
    private var lastStartId = 0
    /** The last thing handled ended the connection: the service may go once no command is pending. */
    @Volatile private var stopWanted = false
    @Volatile private var destroyed = false
    /**
     * An unlocked Stop was handed to this instance: its pause ends even if [onDestroy]'s cleanup is all that is left to
     * act on it. Revoke marks the same ([revokedBySystem]).
     */
    @Volatile private var stopDelivered = false
    /** Android took the VPN away ([onRevoke]): a pause ends with the service then, as it does with the user's Stop. */
    @Volatile private var revokedBySystem = false
    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    private val store get() = Unbraid.store
    private lateinit var cm: ConnectivityManager
    private lateinit var net: NetMonitor
    @Volatile private var server: CommandServer? = null
    private var tun: ParcelFileDescriptor? = null
    private var watch: Job? = null
    /** Follows this phone's Taildrop switch while the VPN runs ([TaildropLatch.follow]). */
    private var taildropWatch: Job? = null
    private var ts: TailscaleStatusSubscription? = null
    /** The standalone client [ts] was opened on: it holds a Go context until Disconnect, so it goes with the subscription. */
    private var tsClient: CommandClient? = null
    /** The Mullvad list hook this instance set; [clearMullvadHook] drops it only where it still is the process-wide one. */
    private var mullvadHook: (() -> Unit)? = null
    private var nbWatch: Job? = null
    private val nbExpiry = NbExpiry { deadline ->
        val nm = getSystemService(NotificationManager::class.java)
        if (deadline == null) nm.cancel(NB_EXPIRY_ID) else {
            val at = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(deadline * 1000))
            val open = Intent(this, MainActivity::class.java).setAction(app.unbraid.NETBIRD_SETTINGS)
            nm.notify(NB_EXPIRY_ID, Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_tile)
                .setContentTitle("NetBird sign-in expires at $at").setContentText("Sign in again after it expires. Tap for NetBird settings.")
                .setContentIntent(PendingIntent.getActivity(this, NB_EXPIRY_ID, open, PendingIntent.FLAG_IMMUTABLE)).setAutoCancel(true).build())
        }
    }
    /** NetBird's networks and peer names as last reported while running: kept through its restart on each reload. */
    @Volatile private var nbNets = Compiler.NbNets()
    private var resume: Job? = null

    /** The marker handed to the engine while on a trusted Wi-Fi ([Compiler.TRUSTED_WIFI]), or null. Read on the engine's thread. */
    @Volatile private var trusted: String? = null
    /** Whether the running engine received a non-null [trusted] marker from [readWIFIState]. Guarded by [wifiLock]. */
    private var markerServed = false
    /** One reset owed by this engine, kept until paid. Guarded by [wifiLock]. */
    private var resetDue = false
    /** The network handle the decision behind [trusted] was made on, so a move to another trusted one is a leave. Caller holds [wifiLock]. */
    private var trustedNet: Long? = null
    /** Guards the Wi-Fi reader's callback/receiver registration, session number, and seen names across threads. */
    private val wifiLock = Any()
    private var wifiWatching = false
    private var wifiSession = 0
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private var wifiLocationRegistered = false
    /** Wi-Fi name and security last seen per Android network handle; cleared per handle on onLost and in full on unregister or lost location access. */
    private var wifiSeen: Map<Long, WifiTrust.Seen> = emptyMap()
    private var wifiWatch: Job? = null
    /** Reads the Wi-Fi name for profiles by Wi-Fi name, apart from the trusted Wi-Fi reader above ([WifiNames]). */
    private val wifiNames by lazy { WifiNames(this, cm, scope) }

    override fun onCreate() {
        super.onCreate()
        cm = getSystemService(ConnectivityManager::class.java)
        net = NetMonitor(cm)
        // Any move to another network, even on the same interface, makes the engine ask again for the trusted-Wi-Fi marker,
        // which [readWIFIState] serves only for the network it was decided on. No engine yet: nothing to ask.
        net.onNetworkMoved = { runCatching { server?.updateWIFIState() } }
        current = this
        TaildropNotice.clear(this) // an ongoing send notice a killed process left behind
        ReceiveNotice.clear(this)
        // A revoked permission (switch off, Reach off, identity change) ends a send even while one of its writes is blocked.
        scope.launch { store.taildropChoice.collect { taildrop.recheck() } }
        scope.launch { store.inboundChoice.collect { inboundGate.wake() } }
        scope.launch { refreshDaily() }
        scope.launch {
            for (w in inboundGate.wakes) try { lock.withLock { letIn() } }
            catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { Log.e(TAG, "incoming: ${logLine(e)}") }
        }
        scope.launch { taildrop.progress.collect { p -> if (p != null && !destroyed) notice.post(p) } }
        registerReceiver(installed, android.content.IntentFilter().apply { addAction(Intent.ACTION_PACKAGE_ADDED); addAction(Intent.ACTION_PACKAGE_REMOVED); addDataScheme("package") }, RECEIVER_NOT_EXPORTED)
        scope.launch {
            // Off the main thread: loading the engine takes long enough to freeze the connect animation. Every command
            // that needs it runs below, after it.
            engineSetup(this@UnbraidVpn)
            cleanup?.join()
            for ((intent, locked) in inbox) {
                lock.withLock { waiting.decrementAndGet(); handle(intent, locked) }
                handled(intent)
                kotlinx.coroutines.withContext(Dispatchers.Main) { pending--; stopIfIdle() }
            }
        }
    }

    /**
     * An app installed can change what Android leaves out of the VPN, which Android decides by user id when the tunnel is
     * built: one with a choice of its own saved (a Direct one installed again, maybe with a new user id; an app a restore
     * waits for), or one in a user id with other apps (it goes as the user id is left out or not). Each such install is
     * counted ([installs]); a tunnel built before the latest count ([builtInstalls]) is built again, at once, also when the
     * install came while connecting. Counted, not flagged, so no install is ever lost to another.
     */
    private val installed = object : android.content.BroadcastReceiver() {
        private val replacing = HashMap<String, Int>() // both halves of an update, on the main thread

        override fun onReceive(c: Context, intent: Intent) {
            if (destroyed) return
            val pkg = intent.data?.schemeSpecificPart ?: return
            val uid = intent.getIntExtra(Intent.EXTRA_UID, -1)
            val added = intent.action == Intent.ACTION_PACKAGE_ADDED
            val update = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            if (!added && update) { replacing[pkg] = uid; return }
            val replaced = replacing.remove(pkg)?.takeIf { added && update }
            scope.launch {
                // Removed: the apps left in its user id may now go otherwise (a Direct one no longer kept inside by it).
                val owners = runCatching { packageManager.getPackagesForUid(uid) }
                val others = owners.map { it?.size ?: 0 }.getOrDefault(-1)
                val shared = uid < 0 || others < 0 || if (added) others > 1 else others > 0
                val setup = store.setup.value
                if (pkg in setup.waiting) store.refreshWaiting(System.currentTimeMillis(), ::installation)
                if (added && (pkg in setup.appSigners || setup.profiles.any { pkg in it.appSigners })) store.refreshAppSigners(::identity)
                if (!shared && pkg !in setup.apps && pkg !in tunInput?.setup?.apps.orEmpty() && pkg !in knownIds.keys) return@launch
                if (setup === store.setup.value && unchangedBlockUpdate(pkg, uid, replaced, owners.getOrNull(), setup, tunInput?.setup, knownIds)) return@launch
                installs.incrementAndGet()
                if (state.value.phase == VpnState.Phase.On) reload()
            }
        }
    }
    private val installs = java.util.concurrent.atomic.AtomicLong()
    @Volatile private var retriedInstalls = -1L
    private var installRetry: Job? = null
    /** [installs] as counted when the running tunnel's setup was read; -1 when none runs. */
    @Volatile private var builtInstalls = -1L

    private fun stopIfIdle() {
        if (pending > 0 || !stopWanted || destroyed) return
        if (stopSelfResult(lastStartId)) { stopWanted = false; stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    /** The newest request ([Ask.n]) Android handed this instance. */
    private var delivered = 0

    /** A pause's timed resume, or the start after the process died. */
    private fun unasked(intent: Intent?) = intent != null && (intent.getIntExtra(EXTRA_PAUSE, 0) != 0 || intent.getBooleanExtra(EXTRA_COMEBACK, false))

    private fun mayStop(intent: Intent) = acceptsStop(intent.getBooleanExtra(EXTRA_REQUIRED, false)) { alwaysOnNow() }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        delivered = maxOf(delivered, intent?.getIntExtra(EXTRA_ASK, 0) ?: 0)
        // Disconnecting and pausing drop protection: never from a locked phone, whoever holds the PendingIntent
        // (a notification listener, the widget host). The in-app controls are only reachable unlocked anyway.
        lastStartId = startId
        val locked = getSystemService(KeyguardManager::class.java).isDeviceLocked
        synchronized(durable) { state.update { PauseNote.begin(this, it) } } // before anything here asks for them or ends the pause
        // A Disconnect posted before Always-on was turned on only refreshes the notice.
        if (intent?.action == ACTION_STOP && !mayStop(intent)) intent.setAction(ACTION_FLAGS)
        // An unlocked Stop ends the pause now, even if the process dies before [handle] runs: its note, its alarm and the
        // notice a pause that outlived its service left are invalidated here, under [durable].
        if (intent?.action == ACTION_STOP && !locked) {
            synchronized(durable) { stopDelivered = true; endPause() }
            AfterUpdate.off(this) // nor does [Comeback] or an update turn it on again
            shutInbound() // now too: [handle] may wait for a reload
        }
        if (intent?.action == ACTION_PAUSE && !locked) pausesAhead.asked() // the same for an unlocked Pause
        // A timed resume reaching a pause this instance is running keeps the paused notice, timed or until resumed by
        // hand: the pause may be a newer one it doesn't end. A new instance promotes itself to the foreground even so
        // ([pausedLive]: only a pause it holds).
        val timedWhilePaused = (intent?.getIntExtra(EXTRA_PAUSE, 0) ?: 0) != 0 && pausedLive(state.value)
        // Only a tap on the notification's Resume or Android's Always-on start asks to prepare here.
        // On automatic restarts and alarms, establish checks whether the VPN is still ours: preparing would take it back
        // from another VPN app the user turned to meanwhile.
        val requested = intent?.action == ACTION_RESUME || intent?.action == VpnService.SERVICE_INTERFACE
        if ((intent?.action == null || requested) && !timedWhilePaused) {
            val consent = !requested || vpnReady()
            // Even a refused start must try to go foreground before the service stops.
            val allowed = runCatching {
                // The systemExempted type exists from Android 14; on 13 a foreground service needs no type.
                // Reaching a pause keeps the paused notice, whether the pause is this instance's or a kept one ([handle]).
                val first = if (state.value.phase == VpnState.Phase.Paused) pausedNotice(state.value) else notification("Connecting…")
                if (android.os.Build.VERSION.SDK_INT >= 34) startForeground(1, first, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
                else startForeground(1, first)
            }.isSuccess && consent
            // Refused while off or paused, so no engine runs: the service goes, once no earlier command is still waiting.
            if (!allowed && (state.value.phase == VpnState.Phase.Off || state.value.phase == VpnState.Phase.Paused)) {
                cancelResume()
                state.value = VpnState(error = "Open $APP to allow it as your VPN")
                AfterUpdate.off(this)
                AfterUpdate.refused(intent?.getBooleanExtra(EXTRA_UPDATED, false) == true, unasked(intent))?.let { AfterUpdate.tell(this, it) }
                handled(intent)
                stopWanted = true
                stopIfIdle()
                return START_NOT_STICKY
            }
        }
        pending++
        waiting.incrementAndGet()
        inbox.trySend(intent to locked)
        return if (intent?.action == ACTION_STOP && !locked) START_NOT_STICKY else START_STICKY
    }

    /** Notes the Block setting for the next start ([blockSetting]): only while a tunnel of ours is up does Android say it. */
    private fun noteBlock() {
        val on = isLockdownEnabled
        if (tun != null && !taken && store.blockOn != on) runCatching { store.blockOn = on }.onFailure { Log.w(TAG, "block setting not noted: ${logLine(it)}") }
    }

    /** Android's Always-on, Block connections, and location/permission state, which can change while connected. Caller holds [lock]. */
    private fun readFlags() {
        val had = state.value.alwaysOn
        state.update { it.flags(isAlwaysOn, isLockdownEnabled) }
        noteBlock()
        // The notification offers Disconnect only without Always-on: shown again when that changed. A held block keeps its own words.
        if (state.value.alwaysOn != had && state.value.phase == VpnState.Phase.On && !holding) notify(lastInput?.setup ?: store.setup.value, keepAlert = true)
        // Lockdown decides which apps and networks the interface excludes, and the name is what the tailnet sees: both
        // need a rebuilt engine, so either change reloads once.
        if (state.value.phase == VpnState.Phase.On) {
            refreshWifiTrust(reregisterIfUnknown = true)
            wifiNames.refresh()
            if (lastInput?.lockdown != isLockdownEnabled || lastInput?.tsName != store.tsName) scope.launch { reload() }
        }
    }

    /** One start command, in arrival order; caller holds [lock]. */
    private fun handle(intent: Intent?, locked: Boolean) {
        when (intent?.action) {
            ACTION_FLAGS -> {
                // Raced a disconnect: don't leave an idle sticky service that a restart would turn into a connect.
                if (state.value.phase == VpnState.Phase.Off) { stopWanted = true; return }
                readFlags()
            }
            // Refused while locked: the tunnel keeps running and keeps its restart policy. Handled here and no longer
            // waiting: the cleanup that may follow no longer reads it as a Stop still to come.
            ACTION_STOP -> if (!locked) {
                stopDelivered = false
                // A connect ahead of this command may only now have learned of Always-on. Reading the flags by a new
                // start gives the service its restart policy back, which this command had ended.
                if (mayStop(intent)) teardown(null) else {
                    if (state.value.phase == VpnState.Phase.On) AfterUpdate.on(this)
                    runCatching { startService(Intent(this, UnbraidVpn::class.java).setAction(ACTION_FLAGS)) }
                    inboundGate.wake()
                }
            }
            // Nothing to pause (stale widget or sheet): don't leave an idle sticky service that a restart would turn into a connect.
            ACTION_PAUSE -> {
                if (state.value.phase == VpnState.Phase.Off) stopWanted = true else if (!locked) pause(intent.getIntExtra(EXTRA_MINUTES, 15))
                if (!locked) pausesAhead.handled()
            }
            else -> {
                // A timed resume ends only its own pause, and only once its end has come. A pause that outlived its
                // service leaves its note ([onDestroy]), so the note [PauseNote.due] holds is what proves the alarm is
                // that pause's: a stale one (a Stop or a manual start cleared it), an early one, or one for a pause
                // since replaced does nothing. Nothing reconnects but in Off or Paused.
                val p = intent?.getIntExtra(EXTRA_PAUSE, 0) ?: 0
                if (p != 0) {
                    val wake = intent?.getLongExtra(EXTRA_WAKE, 0L) ?: 0L
                    val phase = state.value.phase
                    // The note and the flags that end a pause are read as one, under [durable]: an unlocked Stop or a
                    // revoke handed here either ended this pause before the read or is not yet acted on, so an alarm
                    // never resumes a pause they ended, nor one whose service is already gone. Only the connect is
                    // left outside this: it must not run under the lock.
                    val due = synchronized(durable) {
                        !destroyed && !stopDelivered && !revokedBySystem &&
                            (phase == VpnState.Phase.Off || phase == VpnState.Phase.Paused) && when {
                                // The note must be the very end this alarm was set for, and reached.
                                wake > 0 -> PauseNote.due(this, wake)
                                // An alarm from before the note carried its end: this pause must still be the one it
                                // ends, and its note must have reached its own end too.
                                pauses != 0 -> phase == VpnState.Phase.Paused && p == pauses && PauseNote.due(this)
                                // Nor this process ever paused: the note is the only account of which pause it ends.
                                else -> PauseNote.due(this)
                            }
                    }
                    if (!due) {
                        // Its start put up "Connecting…" over the running notice: put that back. A tunnel that runs is
                        // not a stale alarm's to end.
                        if (phase == VpnState.Phase.On) { if (holding) notice(heldNotice) else notify(store.setup.value); return }
                        // A pause this instance still runs keeps it, its timer or its own wait to be resumed by hand:
                        // this alarm is not its end.
                        if (pausedLive(state.value)) return
                        if (phase != VpnState.Phase.Off && phase != VpnState.Phase.Paused) return
                        // A pause detached from its timer, whose end is still ahead (one that outlived its service):
                        // taken up again for that same end, so this start neither reconnects early nor loses it by
                        // stopping. Its note stands.
                        PauseNote.pending(this)?.let { pause(0, again = true, wakeAt = it); return }
                        // What is left is a note whose own end has come, or no note at all, and this alarm's identity
                        // proves nothing of either. The noted end of this boot is what says whether a pause is still to
                        // end: read under [durable] with the flags that end one, so a Stop handed here either ended the
                        // pause before this read or is not yet acted on.
                        val held = synchronized(durable) {
                            val end = PauseNote.wake(this) ?: 0L
                            if (end > 0 && end <= SystemClock.elapsedRealtime() && !destroyed && !stopDelivered && !revokedBySystem) end else 0L
                        }
                        // Noted and due under no Stop and no revoke: that pause's end has come, whatever pause the alarm
                        // named and whether or not this process ever numbered one, so it connects here, in this
                        // serialized command. Arming that same end again and stopping instead would cancel the wake it
                        // arms as the service goes ([onDestroy]), leaving the pause with nothing to end it.
                        if (held > 0) { resumeTimed { connect(AfterUpdate.RESUME) }; return }
                        // No note to end: a stale alarm, of a pause since stopped, resumed by hand or replaced. Nothing
                        // reconnects on it, and the service goes.
                        stopWanted = true
                        return
                    }
                    resumeTimed { connect(AfterUpdate.RESUME) }
                    return
                }
                // Android's own start (after it killed the app, or Always-on): the VPN interface, or nothing named at
                // all. Never a start the app made, which carries a request number ([ask]), nor one a notification's
                // Resume makes ([ACTION_RESUME]). A pause it finds is kept, not ended by a
                // reconnect the user never asked for.
                if (p == 0 && (intent == null || intent.action == VpnService.SERVICE_INTERFACE)) {
                    val paused = state.value
                    // A pause this instance is running (its own timer, or one to resume by hand): only its flags and
                    // its notice again, as Android's start may have changed them.
                    if (pausedLive(paused)) {
                        readFlags()
                        getSystemService(NotificationManager::class.java).notify(1, pausedNotice(state.value))
                        return
                    }
                    // A pause that outlived its service (Off after a kill, or Paused with no timer of this instance's)
                    // still has its end noted: taken up again for that same end ([pause]), so this start neither
                    // reconnects early nor ends it by stopping.
                    if (paused.phase == VpnState.Phase.Off || paused.phase == VpnState.Phase.Paused) PauseNote.pending(this)?.let { pause(0, again = true, wakeAt = it); return }
                    // One whose end has come, with VPN access gone to another app since: it stays paused ([resumeTimed]).
                    if ((paused.phase == VpnState.Phase.Off || paused.phase == VpnState.Phase.Paused) && PauseNote.due(this) && !vpnReady()) { resumeTimed {}; return }
                    // No note, or one whose end has come: the start goes as any other.
                }
                connect(AfterUpdate.refused(intent?.getBooleanExtra(EXTRA_UPDATED, false) == true, unasked(intent)))
            }
        }
    }

    /** Counts installs and stops: a reload's provider answers apply only if none happened since it asked ([reload]). */
    private var generation = 0

    /** Setup and config the engine is running right now. */
    private var applied: Setup? = null
    private var appliedAccounts: Map<String, String> = emptyMap()
    /** A setup + accounts pair the engine refused: not retried until either changes, so a sign-out is never skipped. */
    @Volatile private var rejected: Refused? = null
    /** A restore kept the running engine but blocked plain routes the saved setup now needs disguised: reload once it may run them again. */
    private val policyRecovery = EnginePolicyRecovery()
    /** True between stopping the old engine and the new one running: only then is there something to restore. */
    private var restarting = false
    private var lastGood: String? = null
    /** What [lastGood] was compiled from, so a failed reload can bring exactly that back with a new probe pair. */
    @Volatile private var lastInput: Compiler.Input? = null
    /** The input the engine is being started with, which [openTun] builds Android's tunnel for; none while on hold. */
    private class TunPolicy(val input: Compiler.Input?, val restore: Long?)
    @Volatile private var tunPolicy: TunPolicy? = null
    private val tunInput get() = tunPolicy?.input

    @OptIn(FlowPreview::class)
    private fun connect(failureNotice: String? = null) {
        val startList = app.unbraid.data.Mullvad.listVersion // before any server is picked
        if (state.value.phase == VpnState.Phase.On) { // a repeated start (Always-on, tile)
            readFlags()
            if (state.value.phase == VpnState.Phase.On) { // a failed reload may have ended it
                if (holding) notice(heldNotice) else notify(store.setup.value)
                AfterUpdate.on(this) // still on: a start after an update may have cleared the note meanwhile
            }
            return
        }
        val resuming = state.value.phase == VpnState.Phase.Paused
        cancelResume()
        if (state.value.phase == VpnState.Phase.Off) session++ // what was said of the connection before isn't about this one
        // Automatic routes start on WireGuard again with every connection.
        app.unbraid.data.AutoProtocol.reset()
        state.value = state.value.connecting()
        var from = -1L // the restores the setup being started was read after
        try {
            if (resuming) notice("Connecting…", keepAlert = true)
            net.start()
            // Saved settings that won't open would start on defaults, another routing policy: the app offers to recover
            // them. Meanwhile no app goes online at all, rather than on the normal connection.
            if (store.unreadable.value && !store.reopen()) { hold(); return }
            store.refreshWaiting(System.currentTimeMillis(), ::installation)
            store.refreshAppSigners(::identity)
            var (setup, seen) = store.policySnapshot()
            from = seen
            // Refused before any provider is asked for a server: the engine would refuse it anyway.
            if (setup.defaultMissing) throw Compiler.MissingDefault()
            // A saved Tailscale node that won't open fails here with its own message, not as an engine error.
            if (setup.tailscale && store.tsStored) store.tsState
            // Due keys are replaced before any tunnel is built with them.
            // Not after a lost engine: no provider is asked then, so an edit, Pause or Disconnect never waits for one; [reload] asks right after.
            var again = lost != null
            if (!again) Rotation.run(setup, { store.accounts.value }, store::replaceAccount)
            var accounts = store.accounts.value
            // The app's own tests get a fresh way in with each engine start (see apply); none until it runs.
            probe = null
            var picked = prepareSocks(setup, pickLinks(setup, emptyMap(), accounts, offline = again))
            // Edited or switched while providers were asked: started as it is now, what is missing asked for right after.
            while (!destroyed && (store.setup.value != setup || store.accounts.value != accounts)) {
                val (now, restores) = store.policySnapshot()
                if (now.defaultMissing) throw Compiler.MissingDefault()
                // [from] stays the first read: a restore that came during this start still keeps apps waiting if it fails.
                setup = now; seen = restores; accounts = store.accounts.value; again = true
                picked = prepareSocks(setup, pickLinks(setup, picked.links, accounts, offline = true))
            }
            if (destroyed) return // the service went away during the provider calls: start no engine for it
            forgetLookups(this)
            val srv = commandServer()
            apply(srv, setup, picked, accounts, seen)
            retryBlocked(picked.blocked)
            requireCurrent(seen)
            ranRestores = seen
            lost = null; losses = 0
            // With the tailnet domain the engine was just compiled with: a reload that changes nothing never sets it again.
            val installed = state.value
            state.value = VpnState(VpnState.Phase.On, System.currentTimeMillis(), installed.servers, blockedText(setup, picked.blocked), tsSuffix = lastInput?.tsSuffix,
                lockdown = isLockdownEnabled, alwaysOn = isAlwaysOn, stuck = stuck(setup, picked.blocked), blocked = picked.blocked.keys.toList(), engine = starts,
                applied = if (picked.blocked.values.none { it is LinkPicker.Waiting }) setup.hashCode() else 0, tsRouting = installed.tsRouting)
            noteBlock()
            stopWanted = false
            AfterUpdate.on(this)
            notify(setup)
            if (state.value.tsRouting != null) watchTailscale()
            if (setup.netbird && nbWatch == null) watchNetbird()
            // Anything edited while connecting is picked up here: only the applied setup is skipped.
            // Setup edits and sign-ins/outs both change what the engine must run.
            // From the Block setting the tunnel was built with, not Android's now: one turned on or off during the start
            // is a change the watcher still has to apply.
            val built = startingLockdown(lastInput, isLockdownEnabled)
            health = scope.launch { watchHealth(built) }
            pool = scope.launch { watchPool() }
            startWifiTrust()
            wifiNames.start(store.setup)
            var saved = setup
            watch = combine(store.setup, store.accounts, store.restores, app.unbraid.data.ProtonDirectory.revocations) { s, a, _, _ -> s to a }.debounce { (s, _) ->
                // Edits in a row are taken together, but one that moves apps off Direct, turns Disguise on or takes a running spare server away doesn't wait.
                // Against what was saved just before too: a Block taken back and set again while its removal is still being
                // installed is new only there.
                val before = saved.also { saved = s }
                val routes = s.activeRoutes.mapTo(HashSet()) { it.id }
                if (listOf(applied, before).any { LinkPicker.leavesDirect(it, s, routes, lastInput?.tsSuffix, store.tsSuffix) } || LinkPicker.tightensDisguise(applied, s) ||
                    LinkPicker.withdrawnSpares(s, lastInput?.links.orEmpty()).isNotEmpty()) 0L else 400L
            }.onEach { (s, a) ->
                if (!s.tailscale) tsLoginApp.value = null // signed out or turned off: the yes for that sign-in goes with it
                val allowed = s.activeRoutes.filter { it.imported && Health.eligible(it) }.map { it.id }.toSet()
                state.update { it.copy(notAnswering = it.notAnswering intersect allowed) }
                // Not awaited: a slow provider must never hold up the next edit (which may have to block an app at once).
                if (lock.withLock {
                    val moved = rejected?.same(s, a) == false
                    // Moved on from a refused setup (a switch put back): trying that one again later is a fresh attempt.
                    if (rejected != null && rejected?.setup != s) { rejected = null; state.update { it.copy(refused = 0) } }
                    // A restore that had to block plain routes is retried once it may run them again; rejected still guards repeat failures.
                    val revoked = lastInput?.let { input ->
                        FakePool.revokedProtonRoutes(input.setup, links, appliedAccounts, a).any { it in links }
                    } == true
                    // Only what a route is called changed: the engine runs this setup already, and keeps its connections.
                    applied?.takeIf { it != s && it.sameRouting(s) && rejected == null && store.setup.value == s }?.let { was ->
                        applied = s
                        running = running?.let { r -> s.takeIf { r == was } ?: r }
                        state.update { if (it.applied == was.hashCode()) it.copy(applied = s.hashCode()) else it }
                        notify(s, keepAlert = true)
                    }
                    val due = revoked || policyRecovery.reloadNeeded(ranRestores != store.restoreGeneration, s != applied || a != appliedAccounts, rejected?.same(s, a) == true)
                    // What was refused may be put back, an account too: nothing reloads then, so incoming connections are looked
                    // at again here, and a new address that was refused along with it may be asked for again.
                    if (!due) { if (moved) inboundAsked.of(null); inboundGate.wake() }
                    due
                }) scope.launch { reload() }
            }.launchIn(scope)
            // Off (Reach off, an identity change) takes the gate down at once; On needs an engine compiled to receive.
            taildropWatch = store.taildropChoice.onEach { p ->
                // Guarded: the Store's fence hook takes the gate down anyway; this half asks for the reload On needs.
                runCatching { if (receiveGate.follow(p) && lastInput?.taildrop != store.taildropSnapshot()) scope.launch { reload() } }
                    .onFailure { Log.e(TAG, "taildrop watch: ${logLine(it)}") }
            }.launchIn(scope)
            // A Mullvad list read anywhere (a server picker too) that changes which relays it owns: routes checked again.
            mullvadHook = { if (!destroyed) scope.launch { reload() } }
            app.unbraid.data.Mullvad.listChanged = mullvadHook
            // One that came while this was starting (before the hook was set) is checked now.
            if (app.unbraid.data.Mullvad.listVersion != startList) scope.launch { reload() }
            // An app installed while this was starting, or the Tailscale name: judged now, with the VPN on.
            if (installs.get() != builtInstalls || again || store.setup.value != setup || store.restoreGeneration != seen || lastInput?.tsName != store.tsName) scope.launch { reload() } // changed meanwhile: at once
        } catch (e: Exception) {
            Log.e(TAG, "connect: ${logLine(e)}")
            // A setup restored meanwhile refused this one: Android may have the VPN up already, so apps wait for the restored one.
            // So they do without a list a rule goes by, as for settings that won't open: online, they'd go where the rule doesn't let them.
            if (e is Compiler.MissingList || FakePool.waits(lost != null, from, store.restoreGeneration)) lose(Redact.message(e, "Could not connect"))
            else if (failureNotice != null) { teardown(null, reconnect = failureNotice); AfterUpdate.tell(this, failureNotice) }
            else teardown(Redact.message(e, "Could not connect"))
        }
    }

    /** The engine runs [Compiler.blockAll] because the saved settings won't open ([hold]); nothing else is applied then. */
    private var holding = false

    /**
     * Why no engine runs although the VPN was on ([lose]), until one runs again or the user stops it; with [losses], how
     * many tries failed. [holding] too while waiting for the next try.
     */
    private var lost: String? = null
    private var losses = 0
    /** The [session] the blocking tunnel took over from. */
    private var lostFrom = -1
    // Android kept the old tunnel and let no other be built: apps it leaves out may be online, and it is tried again soon.
    private val heldNotice get() = lost?.let { if (blocks) "Apps are offline: $it" else "Some apps may be online: $it" } ?: UNREADABLE

    /**
     * The apps the tunnel in place leaves out, in the order Android got them. Android swaps two tunnels without a gap only
     * when this list is the same; else it ends one before the next starts, and apps are outside for an instant.
     */
    @Volatile private var leftOut: List<String> = emptyList()
    /** Whether the tunnel in place is the blocking one, not one an engine was given. */
    @Volatile private var blocks = false

    /** Whether the tunnel in place may stay for the next engine. */
    private val kept = KeptTunnel<android.os.ParcelFileDescriptor>()

    /** Stop before a new route can take a WireGuard key being tried in the picker. */
    @Volatile private var checks: Job? = null
    private fun stopChecks() { checks?.let { kotlinx.coroutines.runBlocking { it.cancelAndJoin() } } }

    /** Every engine that takes the phone's traffic is started here. */
    private fun startEngine(srv: CommandServer, json: String) {
        stopChecks()
        kept.start(SystemClock.elapsedRealtime()) { srv.startOrReloadService(json, OverrideOptions()) }
    }

    /** Closes the engine with none taking over; the next one gets a new tunnel. */
    private fun closeEngine() {
        stopChecks()
        kept.forget()
        runCatching { server?.closeService() }
    }

    /** Android's tunnel with no engine behind it: every app inside is offline, only [out] stays out. */
    private fun blockingTun(out: List<String>) = Builder().setSession("$APP").setMetered(false).addAddress(Compiler.TUN_ADDR, Compiler.TUN_PREFIX).addAddress("fdfe:dcba:9876::1", 126)
        .addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer(Compiler.TUN_DNS)
        .also { b -> out.forEach { runCatching { b.addDisallowedApplication(it) } } }.establish()

    /** Puts the blocking tunnel in place, leaving out those left out before that still may be. False: Android lets no tunnel block any more. */
    private fun block(): Boolean {
        kept.forget()
        if (taken) return false
        fun may(): List<String> = store.setup.value.let { s ->
            val direct = Compiler.mayStayOut(verifiedSetup(s), isLockdownEnabled, ::packagesSharing) { verifiedIdentity(s, it) }
            leftOut.filter { it == packageName || it in direct && it !in unsure && knownIds[it] == uidOf(it) }.ifEmpty { listOf(packageName) }
        }
        fun put(out: List<String>): Boolean {
            if (taken) return false
            val b = blockingTun(out) ?: return false
            if (taken) { b.close(); return false }
            runCatching { tun?.close() }; tun = b; leftOut = out; blocks = true
            return true
        }
        return runCatching {
            if (blocks && tun != null && may() == leftOut) true // the one there already does
            // Checked again with it up: an app changed meanwhile comes inside.
            else put(may()) && (may() == leftOut || put(may()))
        }.onFailure { Log.e(TAG, "block: ${logLine(it)}") }.getOrDefault(false)
            // A tunnel Android refuses says so with a null, not an error: the next way is tried after either.
            || runCatching { put(listOf(packageName)) }.getOrDefault(false)
            // The one there stays, with nothing behind it, if Android still has it up as ours (asked as in [openTun]).
            || (tun != null && !taken && runCatching { setUnderlyingNetworks(null) }.getOrDefault(false))
    }

    /**
     * The engine is gone and what ran before didn't come back: apps stay offline behind a tunnel of its own, never on
     * the normal connection, while connecting is tried again: after a while, or at once when something is changed.
     * Disconnect and Pause work as always. Caller holds [lock].
     */
    private fun lose(why: String) {
        shutInbound()
        // Taken before the tunnel is built: what changes from here on starts the next try.
        fun now() = listOf(store.setup.value, store.accounts.value, store.restoreGeneration, installs.get(), runCatching { cm.activeNetwork }.getOrNull())
        val seen = now()
        if (destroyed || !block()) { teardown(why); return }
        val tries = losses
        lostFrom = session
        stopEngine(keepTun = true)
        lost = why; losses = tries + 1; holding = true
        state.value = VpnState(VpnState.Phase.On, System.currentTimeMillis(), error = heldNotice, lockdown = isLockdownEnabled, alwaysOn = isAlwaysOn, engine = starts)
        stopWanted = false
        notice(heldNotice)
        if (tries == 0) problem(this, heldNotice, APP, 2) // not "is off": it is on, and keeps apps offline
        val mine = session
        watch = scope.launch {
            kotlinx.coroutines.withTimeoutOrNull(if (blocks) FakePool.lostWait(tries) else 2_000L) {
                while (now() == seen) kotlinx.coroutines.delay(1_000)
            }
            lock.withLock {
                if (session != mine || lost == null || destroyed) return@withLock
                // First the apps that may stay out, as saved now: an app just moved off Direct doesn't wait for the engine.
                if (!block()) { teardown(lost); return@withLock }
                holding = false
                watch = null
                state.value = state.value.connecting()
                connect()
            }
        }
    }

    /** Accepted restore generation of the last successful install. */
    private var ranRestores = 0L

    private fun requireCurrent(seen: Long) {
        if (destroyed) error("VPN service is stopping")
        if (store.restoreGeneration != seen) throw Fail(RESTORE_REFUSED)
    }

    /** Whether [lastBlock] was noted down as spent; a hold on a block that wasn't answers no lookup ([hold]). */
    private var lastNoted = true

    /**
     * Runs the engine with every app's connections refused, until the saved settings open (the app's Try again) or the
     * user starts fresh; then connects with them. Disconnect and Pause work as always. Caller holds [lock].
     */
    private fun hold() {
        retireSocksExcept(emptySet())
        forgetLookups(this)
        val srv = commandServer()
        generation++
        val block = fakeBlock()
        // A block that couldn't be noted down is no reason to leave apps out: the hold still starts, offline, but answers no
        // lookup at all, as a stand-in address from that block could be handed out again by the next process.
        val noted = block == lastBlock && lastNoted || runCatching { store.fakeBlock = block }.onFailure { Log.e(TAG, "hold: ${logLine(it)}") }.isSuccess
        lastNoted = noted
        val json = Compiler.blockAll(packageName, File(filesDir, "cache.db").path, block, lookups = noted)
        engine("The connection engine rejected this setup.") { Libbox.checkConfig(json) }
        if (block != lastBlock) blockSince = SystemClock.elapsedRealtime()
        lastBlock = block
        openTable(true)
        tunPolicy = TunPolicy(null, null) // the unreadable-store hold only refuses traffic
        withdrawTailscale()
        tsDevices.forget() // a new engine: what the last one reported is gone until it says otherwise
        synchronized(wifiLock) { markerServed = false; resetDue = false }
        engine("The connection engine couldn't start.") { startEngine(srv, json) }
        starts++
        releaseRetiredSocks()
        holding = true
        lost = null; losses = 0
        state.value = VpnState(VpnState.Phase.On, System.currentTimeMillis(), lockdown = isLockdownEnabled, alwaysOn = isAlwaysOn, engine = starts)
        stopWanted = false
        AfterUpdate.on(this)
        notice(UNREADABLE)
        val mine = session
        watch = scope.launch {
            store.unreadable.first { !it }
            lock.withLock {
                if (session != mine || !holding || destroyed) return@withLock
                // The refusing engine stops first and its table goes, so the real setup starts a new one in the next block:
                // an address an app kept from the hold never names another site. Its tunnel stays open meanwhile (the
                // engine had its own copy), so apps stay offline until the new engine replaces it.
                holding = false
                watch = null
                closeEngine()
                openTable(false)
                forgetLookups(this@UnbraidVpn)
                net.stop()
                state.value = state.value.connecting()
                lost = "Could not connect" // offline until now: a start that fails leaves apps so
                connect()
            }
        }
    }

    /** Validates first, so a bad config never replaces a working engine. */
    /** [accounts] is the snapshot [links] were picked with: a sign-out after it differs, so the watcher reloads again. */
    private fun apply(srv: CommandServer, setup: Setup, picked: LinkPicker.Result, accounts: Map<String, String>, seen: Long, pinRetry: PinRetry? = null, forTestStart: Int? = null) {
        requireCurrent(seen)
        generation++
        val counted = installs.get() // before the user ids are read for the setup: one installed after is counted after
        val links = picked.links
        val blocked = picked.blocked.keys
        store.lists.missing(setup)?.let { throw Compiler.MissingList(it) }
        var input = input(setup, links, blocked)
        var json = Compiler.compile(input)
        var newBlock = false
        // A favourite, a rename or a second sign-in changes the setup but not what the engine runs: keep every tunnel up.
        // Block turned on is a change also when the config stays the same: Android put a new network in place of ours by
        // itself, and only a tunnel built after that gives every app its permission to receive again (see [openTun]).
        // So is signing in to NetBird again: its client gave up on the old sign-in, and only a start tries the new one.
        val fresh = json != lastGood || counted != builtInstalls || input.lockdown != lastInput?.lockdown ||
            setup.netbird && setup.home.nbBrowserSignIn != lastInput?.setup?.home?.nbBrowserSignIn
        if (fresh) {
            shutInbound()
            // Every engine start gets a new loopback port and password: while an old engine lets go of its port, a local
            // app could take it over and see that engine's password, which no later engine accepts. The app's own tests
            // get the new pair only once the new engine runs.
            val next = newProbe()
            input = input(setup, links, blocked, next)
            json = Compiler.compile(input)
            engine("The connection engine rejected this setup.") { Libbox.checkConfig(handed("check", json)) }
            // The block is spent before the engine can hand out any of it, also if the start fails or the app dies now:
            // a new table that couldn't be noted down doesn't start, or the next process would hand it out again.
            // A new block starts from a deleted table: never an old file, which a missing or bad one would follow into it.
            requireCurrent(seen)
            if (pinRetry?.let { !it.isCurrent() } == true) throw StalePinRetry()
            if (forTestStart?.let(SpeedTest::healthCurrent) == false) throw StalePinRetry()
            if (engine("$APP couldn't save its state. Try again.") { FakePool.spend(input.fakeBlock, lastBlock, filesDir) { store.fakeBlock = it } }) {
                blockSince = SystemClock.elapsedRealtime(); newBlock = true
            }
            lastBlock = input.fakeBlock; lastNoted = true
            // The point of no return: the old engine's way in goes now, as it may be closed by the time the start fails.
            probe = null
            withdrawTailscale()
            lastGood = null
            restarting = true
            openTable(true)
            // Before the start too, with the running engine's: a check under way during it sends UDP through neither, and
            // one already open through a tunnel that turns TCP-only is closed first.
            val udpless = Compiler.tcpOnly(json)
            Health.stun.udpless(udpless) { tcpOnly = tcpOnly + udpless }
            tunPolicy = TunPolicy(input, seen)
            requireCurrent(seen)
            tsDevices.forget() // a new engine: what the last one reported is gone until it says otherwise
            synchronized(wifiLock) { markerServed = false; resetDue = false }
            receiveGate.installing(input.taildrop)
            engine("The connection engine couldn't start.") { startEngine(srv, handed("start", json)) }
            requireCurrent(seen)
            tcpOnly = udpless
            restarting = false
            starts++
            probe = next
            phoneDnsStarted(input, newBlock)
            state.update { it.copy(tsSuffix = input.tsSuffix) }
        }
        requireCurrent(seen)
        if (!fresh) {
            if (pinRetry?.let { !it.isCurrent() } == true) throw StalePinRetry()
            if (forTestStart?.let(SpeedTest::healthCurrent) == false) throw StalePinRetry()
            tunPolicy = TunPolicy(input, seen)
        }
        lastGood = json
        releaseRetiredSocks()
        builtInstalls = counted
        lastInput = input // also when nothing restarted: a move restarts what is applied now
        receiveGate.running(input.taildrop)
        tunnelDns = runCatching { Compiler.probeDns(json) }.getOrDefault(emptyMap())
        syncWifiTrustLocked()
        val tsRouting = Compiler.tailscaleRouting(input)
        val nbRoutes = Compiler.netbirdRoutes(input)
        tags = Compiler.shared(setup, LinkPicker.ported(setup, links, portStep), blocked) +
            tsRouting?.routes.orEmpty().associateWith { Compiler.TS_TAG } + nbRoutes.associateWith { Compiler.NB_TAG }
        val was = running
        running = setup
        val eligibleImports = setup.activeRoutes.filter { it.imported && Health.eligible(it) && it.id in links }.map { it.id }.toSet()
        // Published after tags and running: whoever sees this engine number also sees the tunnels it runs. The new
        // engine numbers its connections afresh; stats read the new servers when they first see them.
        state.update { old ->
            val next = if (fresh) old.restarted(starts) else old.copy(notAnswering = old.notAnswering intersect eligibleImports)
            next.copy(servers = links.filter { (id, link) -> (link !is app.unbraid.data.TsLink || id in tsRouting?.routes.orEmpty()) && (link !is app.unbraid.data.NbLink || id in nbRoutes) }
                .mapValues { it.value.server }, tsRouting = next.tsRouting?.takeIf { it == tsRouting } ?: tsRouting)
        }
        // After tags and running, which stats label new connections by; also when only the setup changed (a city that
        // resolves to the same server is still another place in the history).
        if (fresh || was != setup) app.unbraid.stats.Stats.post { app.unbraid.stats.Collector.retimeNow() }
        applied = setup
        appliedAccounts = accounts
        // A refusal is over once a setup runs again: a retry of the same one is judged afresh.
        state.update { it.copy(applied = if (picked.blocked.values.none { it is LinkPicker.Waiting }) setup.hashCode() else it.applied, refused = 0) }
        rejected = null
        policyRecovery.applied()
        this.links = links
        store.tidyLists(input.setup)
    }

    private var retry: Job? = null
    private var retries = 0
    /** The running setup's blocked routes, which [retry] tries again. */
    private var retrying: Map<String, Exception> = emptyMap()

    private val netKicks = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)
    /** The connection ([session]) a network change asked a try for; -1 when none waits. */
    private val netWanted = java.util.concurrent.atomic.AtomicLong(-1)
    /** The backoff timer set last; only its firing tries ([reload] checks under [lock]). Changed under [lock]. */
    @Volatile private var retryTicket = 0L
    /** The newest timer that fired and wasn't tried yet. */
    private val fired = java.util.concurrent.atomic.AtomicLong()
    private var netWorker: Job? = null

    /**
     * Routes blocked for a passing reason (no network, provider unreachable) try again after 5 s, 15 s, 30 s, 1 min,
     * then every 5 min. Refused accounts and removed pins wait for a change that reloads by itself.
     */
    private fun retryBlocked(blocked: Map<String, Exception>) {
        retry?.cancel(); retry = null
        retrying = blocked
        if (!retryNeeded(applied, blocked) { goneKey(it, appliedAccounts)?.let(gone::containsKey) == true }) {
            retries = 0; net.onChange = null; retryTicket++; return
        }
        val wait = listOf(5, 15, 30, 60, 300)[minOf(retries++, 4)] * 1000L
        // Every try, timed or for a new network, runs on one worker, one at a time with the newest asked for last: an older
        // try that fails after a newer one worked can't put its blocked result over it. The timer only asks.
        if (netWorker == null) netWorker = scope.launch {
            // A new network always tries; a timer only if it is still the one set ([retryTicket]): an older one's kick that
            // waited in the channel would otherwise try early and move the backoff on.
            // Each wake looks at both: a stale network change must not swallow a timer that fired with it.
            for (k in netKicks) try {
                netWanted.getAndSet(-1).let { s -> if (s >= 0) reload(forSession = s.toInt()) }
                fired.getAndSet(0).takeIf { it != 0L }?.let { reload(timer = it) }
            }
            catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { Log.e(TAG, "retry: ${logLine(e)}") } // one failed try never ends the worker
        }
        val ticket = ++retryTicket
        retry = scope.launch {
            kotlinx.coroutines.delay(wait)
            fired.accumulateAndGet(ticket, ::maxOf) // the newest timer's, whatever order a cancelled older one gets here in
            netKicks.trySend(Unit)
        }
        // A new network is the likeliest fix: try at once, with the backoff kept for what follows.
        val mine = session
        net.onChange = { netWanted.set(mine.toLong()); netKicks.trySend(Unit) }
    }

    /** Providers of [blocked] routes, and whether one refused its account. */
    private fun stuck(setup: Setup, blocked: Map<String, Exception>) = blocked.entries.mapNotNull { (id, e) -> setup.route(id)?.takeIf { !it.imported }?.let { it.loc.provider to (e is AuthException) } }
        .groupBy({ it.first }, { it.second }).mapValues { (_, v) -> v.any { it } }

    /**
     * What ran before, back on the engine as it was compiled ([FakePool.restoreInput]: a new probe pair, and what may
     * have changed since read again), on [block] (a move to the next fake-IP block) or else the newest block spent. Until
     * it runs the app's own tests have no way in. [gone]: the old engine was already given up ([FakePool.restart]).
     */
    private fun restoreLastGood(srv: CommandServer, block: Int? = null, gone: Boolean = true, move: Boolean = false): FakePool.Outcome = FakePool.restart(gone, lastBlock, filesDir, prepare = { spent ->
        runCatching {
            // A move keeps the routes that ran. An observed restored app may have settled while this engine was active.
            store.refreshWaiting(System.currentTimeMillis(), ::installation)
            val restored = FakePool.restoreInput(lastInput ?: error("nothing ran"), block, spent, newProbe(),
                if (move) null else store.setup.value.home.tsSuffixAllowed, if (move) null else store.tsSuffix, isLockdownEnabled, tsLoginPending, move, ::verifiedSetup, socksEndpoints(),
                store.taildropSnapshot(), store.inboundSnapshot(), store.setup.value.home.nbAccount, nbMap(store.setup.value), if (move) null else store.setup.value.home.nbSuffixAllowed, store.setup.value.home.nbSignIn) { blockedKin(it) }
            // Local-name rules as saved now: one new or changed since never answers the old way, its names are refused.
            val disguised = FakePool.blockedPlain(restored, store.setup.value)
            val consent = FakePool.blockedProton(disguised, links, appliedAccounts, store.accounts.value)
            val input = FakePool.ruled(FakePool.blockRoutes(consent, withdrawnNbExits(consent)), store.setup.value)
            // [applied] stays the setup it was: the watcher reloads once the disguise that blocked these routes is off,
            // or the rule edit is undone.
            if (input.links.size != restored.links.size) policyRecovery.reduced()
            if (input.setup.prefs.dnsRules != restored.setup.prefs.dnsRules) policyRecovery.reduced()
            input to Compiler.compile(input).also(Libbox::checkConfig)
        }.onFailure { Log.e(TAG, "restore: ${logLine(it)}") }.getOrThrow()
    }, note = { blockSpent ->
        store.fakeBlock = blockSpent
        lastBlock = blockSpent
        blockSince = SystemClock.elapsedRealtime()
        lastNoted = true
    }, commit = { input ->
        probe = null // the old engine's way in goes with it
        withdrawTailscale()
        lastGood = null
        lastBlock = input.fakeBlock; lastNoted = true
        lastInput = input
        // A route left out (a NetBird account gone since) shows as without a tunnel, not as running its old one.
        state.update { it.copy(tsSuffix = input.tsSuffix, servers = it.servers.filterKeys { k -> k in input.links }) }
        openTable(true)
    }, current = { store.restoreGeneration == ranRestores }) { input, json ->
        Compiler.tcpOnly(json).let { u -> Health.stun.udpless(u) { tcpOnly = tcpOnly + u } }
        tunPolicy = TunPolicy(input, ranRestores)
        requireCurrent(ranRestores)
        tsDevices.forget() // a new engine: what the last one reported is gone until it says otherwise
        synchronized(wifiLock) { markerServed = false; resetDue = false }
        receiveGate.installing(input.taildrop)
        startEngine(srv, json)
        requireCurrent(ranRestores)
        phoneDnsStarted(input, new = true)
        tcpOnly = Compiler.tcpOnly(json)
        // As a start publishes it: the DNS server each tunnel is checked with is the restored config's own, never the one
        // the failed candidate named, and it is there before the new engine number announces the restart.
        tunnelDns = runCatching { Compiler.probeDns(json) }.getOrDefault(emptyMap())
        syncWifiTrustLocked()
        starts++
        // The restored engine has now released the failed candidate. Its revoked ports can be freed.
        retireSocksExcept(input.socksBridges.keys - input.unavailableSocks)
        releaseRetiredSocks()
        val revokedProton = FakePool.revokedProtonRoutes(input.setup, links, appliedAccounts, store.accounts.value)
        val offline = input.unavailableSocks + (input.blocked intersect revokedProton)
        links = links - offline
        val tsRouting = Compiler.tailscaleRouting(input)
        val tsIds = input.setup.routes.filter { it.tsExit != null }.map { it.id }.toSet()
        val nbRoutes = Compiler.netbirdRoutes(input)
        val nbIds = input.setup.routes.filter { it.nbExit != null }.map { it.id }.toSet()
        tags = tags.filterValues { it != Compiler.TS_TAG && it != Compiler.NB_TAG } - offline +
            tsRouting?.routes.orEmpty().associateWith { Compiler.TS_TAG } + nbRoutes.associateWith { Compiler.NB_TAG }
        val meshServers = input.links.filterKeys { it in tsRouting?.routes.orEmpty() || it in nbRoutes }.mapValues { it.value.server }
        probe = input.probe
        state.update { it.restarted(starts).copy(servers = it.servers - offline - tsIds - nbIds + meshServers, tsRouting = tsRouting) }
        lastGood = json
        receiveGate.running(input.taildrop)
        if (tsRouting != null) watchTailscale()
    }

    /** The engine runs a NetBird account signed out of or replaced since ([FakePool.restoreInput] leaves it out). Caller holds [lock]. */
    private fun staleNb() = lastInput?.setup?.let { it.netbird && it.home.nbAccount != store.setup.value.home.nbAccount } == true

    /** The running rules use other NetBird networks than its account reports now. Caller holds [lock]. */
    private fun movedNb() = lastInput?.let { i ->
        Compiler.nbHome(i.setup, nbMap(store.setup.value)) != Compiler.nbHome(i.setup, i.nbNets)
    } == true

    /** A route blocked for its exit node, which NetBird offers again. Caller holds [lock]. */
    private fun returnedNbExit() = lastInput?.let { i -> applied?.takeIf { it.netbird }?.activeRoutes?.any { r -> r.nbExit != null && r.id !in i.links && nbExits?.contains(r.nbExit) == true } } == true

    /** Running routes whose NetBird exit node isn't offered any more. Caller holds [lock]. */
    private fun withdrawnNbExits(i: Compiler.Input): Set<String> {
        val offered = nbOffered(i.setup) ?: return emptySet()
        return i.links.keys.filterTo(HashSet()) { id -> i.setup.route(id)?.nbExit?.let { it !in offered } == true }
    }

    private var pool: Job? = null
    /** Said once per block: lookups of new names fail until the next move. */
    private var exhaustedSaid = false

    /**
     * Moves the engine to the next block of fake IPs when its own runs low ([FakePool]): what runs restarts there on a
     * new table while the tunnel stays open; open connections close, and apps holding the old block's addresses are
     * refused ([Compiler.compile]) and look their names up again. A move that fails before the old engine is given up
     * changes nothing and is tried at the next check; one whose start fails is a failed reload: what ran comes back, on
     * the new block, or the connection ends.
     */
    private suspend fun watchPool() {
        var wait = FakePool.EVERY
        while (true) {
            kotlinx.coroutines.delay(wait)
            wait = FakePool.EVERY
            lock.withLock {
                if (destroyed || state.value.phase != VpnState.Phase.On || holding) return@withLock
                val srv = server ?: return@withLock
                val last = lastBlock ?: return@withLock
                val (step, next) = FakePool.poll(Libbox::fakeIPRemaining) { blockSince?.let { SystemClock.elapsedRealtime() - it } }
                wait = next
                when (step) {
                    FakePool.Step.Nothing, FakePool.Step.Wait -> {}
                    FakePool.Step.Exhausted -> if (!exhaustedSaid) { exhaustedSaid = true; Log.w(TAG, "fake IPs: block used up before the next move is due, new lookups fail until then") }
                    FakePool.Step.Rotate -> when (FakePool.move { gone -> restoreLastGood(srv, Compiler.nextBlock(last, false).takeIf { !gone }, gone, move = true) }) {
                        FakePool.Outcome.Ran -> if (ranRestores != store.restoreGeneration) lose(RESTORE_REFUSED) else {
                            exhaustedSaid = false; Log.i(TAG, "fake IPs: moved to the next block"); retime()
                        }
                        // Kept as it runs, unless that is a NetBird account signed out of or replaced since: as in [install].
                        FakePool.Outcome.Kept -> if (staleNb()) lose("Connection lost") else Log.w(TAG, "fake IPs: move not started, tried again at the next check")
                        FakePool.Outcome.Failed -> lose("Connection lost")
                        FakePool.Outcome.Superseded -> lose(RESTORE_REFUSED)
                    }
                }
            }
        }
    }

    /** A new engine numbers its connections afresh. */
    private fun retime() = app.unbraid.stats.Stats.post { app.unbraid.stats.Collector.retimeNow() }

    /** Engine errors can quote the config, keys included: log them cleaned, show a fixed text, and drop the cause. */
    private inline fun <T> engine(failure: String, f: () -> T): T =
        try { f() } catch (e: Exception) {
            Log.e(TAG, "engine: ${logLine(e)}")
            throw Fail(failure)
        }

    /**
     * Whether route [id]'s running tunnel lacks the disguise its provider page now asks for: its link has another or none,
     * or the engine runs a setup without it (the link is the same, the disguise is added when it is installed).
     */
    private fun plain(setup: Setup, id: String) = setup.route(id)?.takeIf { !it.imported }?.let { r ->
        val p = r.loc.provider
        val mode = setup.disguise(p)
        mode != null && (links[id] as? app.unbraid.data.WgLink)?.let { !it.offers(mode) || applied?.disguise(p) != mode } == true
    } == true

    /**
     * Applies the newest setup without dropping the tunnel; routes whose location is unchanged keep their server. Takes
     * [lock] itself and lets go of it while providers are asked for servers, so a newer change (one that must block an
     * app at once) never waits for them; what they answer is applied only if nothing changed meanwhile.
     */
    private suspend fun reload(move: Move? = null, keep: Map<String, Link>? = move?.keep, keepFrom: Int = move?.generation ?: generation, forInstall: Boolean = false, timer: Long = 0, forSession: Int = -1, forTestStart: Int? = move?.testStart) {
        val pinRetry = move?.pinRetry
        val avoid = move?.avoid.orEmpty()
        fun retryCurrent() = pinRetry?.isCurrent() != false && forTestStart?.let(SpeedTest::healthCurrent) != false
        class Ask(val srv: CommandServer, val setup: Setup, val accounts: Map<String, String>, val ready: LinkPicker.Result, val applied: Setup?,
                  val appliedAccounts: Map<String, String>, val refused: Map<String, Exception>, val last: Map<String, Link>,
                  val generation: Int, val seen: Long, val protonVersion: Long, val refresh: Set<String>, val pinsOnly: Boolean,
                  val offeredNetbirdExits: Set<String>?)
        val ask = lock.withLock {
            // While the settings won't open, what the store holds are defaults, not the user's setup: nothing to apply.
            // A destroyed instance's phase is the next instance's: never act on that connection.
            if (destroyed || state.value.phase != VpnState.Phase.On || holding) return
            // A timer that is no longer the one set (a newer one replaced it, or the retries stopped) tries nothing.
            if (timer != 0L && timer != retryTicket) return
            // Nor does a network change seen on a connection that has since ended (a pause and resume between).
            if (forSession >= 0 && forSession != session) return
            if (!retryCurrent()) return
            if (pinRetry != null && (keepFrom != generation || !retryCurrent())) return
            // An install retry that another reload caught up with, or that the VPN stopping cancelled, does nothing.
            if (forInstall && (installs.get() == builtInstalls || !kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]!!.isActive)) return
            val srv = server ?: return
            store.refreshWaiting(System.currentTimeMillis(), ::installation)
            val (setup, seen) = store.policySnapshot()
            val accounts = store.accounts.value
            // [keep] was taken without the lock: only valid if nothing was installed since ([keepFrom]).
            val ready = pickLinks(setup, keep?.takeIf { keepFrom == generation } ?: links, accounts, avoid, offline = true)
            // Leave a pinned tunnel and its Via in place until the public list answers.
            val refresh = if (move != null && keepFrom == generation && setup == applied && accounts == appliedAccounts)
                move.nordPins.intersect(ready.links.keys) else emptySet()
            // Without a default route the install is refused at once (the running engine stays and the error says why),
            // before any provider is asked.
            if (setup.defaultMissing || refresh.isEmpty() && ready.blocked.values.none { it is LinkPicker.Waiting }) {
                if (!retryCurrent()) return
                install(srv, setup, ready, accounts, seen, pinRetry, forTestStart = forTestStart)
                return
            }
            // While a provider is asked for a server, apps moving off Direct already leave through their new route, or
            // wait blocked if that is the one still waiting: never on their real address for the time it takes. A tunnel
            // whose account was signed out or refused, or that a provider setting now rules out, stops now too, not once the others are found.
            // So does a running tunnel that now has to go through another route (Via): never straight while the entry is fetched.
            // And an app or the default moved onto a Via route still waiting: blocked meanwhile, not left on its old route.
            // And an app or the default moved onto a route still waiting that needs a disguise: blocked meanwhile too.
            // And a running tunnel without the disguise its provider now asks for: never plain while a disguised one is fetched.
            val socksChanged = setup.activeRoutes.any { r -> r.socks5 != null && r != applied?.route(r.id) } ||
                localExits.keys.any { it !in ready.links }
            // And a browser let out for a sign-in that is over: back on its route now, whatever another route waits for.
            // And Tailscale, turned off or signed out of: its node is let go at once.
            // And a NetBird account signed out of or replaced: its engine never serves the home network meanwhile.
            // And its networks, new or gone, also with Reach turned on or off.
            // And a route on a spare server that was taken away from it: back on its main at once.
            val nbChanged = lastInput?.let {
                Compiler.nbHome(it.setup, it.nbNets) != Compiler.nbHome(setup, nbMap(setup)) || Compiler.nbDomains(it.setup.home) != Compiler.nbDomains(setup.home)
            } == true
            val stopNow = staleNb() || nbChanged || socksChanged || lastInput?.tsLoginApp != letOutNow() || lastInput?.setup?.tailscale == true && !setup.tailscale || ready.blocked.any { (id, e) -> (e is AuthException || e is LinkPicker.Unsuited) && id in links } ||
                ready.blocked.any { (id, e) -> e is LinkPicker.NetbirdExitGone && id in links } ||
                ready.blocked.keys.any { id -> setup.route(id)?.via != null && (id in links || applied?.let { LinkPicker.movedOnto(it, setup, id) } == true) } ||
                ready.blocked.keys.any { id -> applied?.let { LinkPicker.movedOntoDisguised(it, setup, id) } == true } ||
                links.keys.any { id -> setup.route(id)?.via != applied?.route(id)?.via || plain(setup, id) } ||
                LinkPicker.withdrawnSpares(setup, lastInput?.links.orEmpty()).isNotEmpty() ||
                !LinkPicker.stillSuits(setup, links, Providers::get) || // also a running tunnel left out of [keep] by a health move
                lastInput?.let { FakePool.blockedProton(it, links, appliedAccounts, accounts) !== it } == true
            // So does an app installed into what Android may leave out: applied now, not once the provider answers.
            if (stopNow || installs.get() != builtInstalls || LinkPicker.leavesDirect(applied, setup, setup.activeRoutes.mapTo(HashSet()) { it.id }, lastInput?.tsSuffix, store.tsSuffix)) {
                if (!retryCurrent()) return
                if (!install(srv, setup, ready, accounts, seen, pinRetry, forTestStart = forTestStart)) return
            }
            // A pin check alone must not retry other blocked routes, including Dedicated IP with its token.
            val pinsOnly = refresh.isNotEmpty() && move?.anyMovable == false && ready.links.keys == links.keys
            val refused = refusedFor(setup, accounts)
            Ask(srv, setup, accounts, ready, applied, appliedAccounts, if (pinsOnly) retrying + refused else refused, store.lastLinks(accounts), generation, seen,
                app.unbraid.data.ProtonDirectory.revocations.value, refresh, pinsOnly, nbOffered(setup))
        }
        // A route without a tunnel (signed out, refused, unreachable) is blocked; the others keep running. Tunnels come
        // from the offline pass, which already dropped any a changed location or account can't keep.
        val timeMullvad = app.unbraid.BuildConfig.DEBUG && ask.setup.activeRoutes.any { r ->
            !r.imported && r.loc.provider == Mullvad.id && ask.ready.blocked[r.id] is LinkPicker.Waiting &&
                ask.applied?.route(r.id)?.loc != r.loc
        }
        val pickAt = if (timeMullvad) SystemClock.elapsedRealtime() else 0L
        val online = if (ask.refresh.isEmpty()) ask.ready.links else ask.ready.links - ask.refresh
        val picked = LinkPicker.pick(ask.setup, online, ask.applied, ask.appliedAccounts, ask.accounts, ask.last, avoid + failing, ask.refused, ask.offeredNetbirdExits, false, portStep, Providers::get)
        val pickedAt = if (timeMullvad) SystemClock.elapsedRealtime() else 0L
        if (timeMullvad) Log.d(TAG, "Mullvad location selection: ${pickedAt - pickAt} ms")
        lock.withLock {
            // Stopped, reloaded or edited during the provider calls: the newer state wins (the watcher reloads an edit).
            val connected = !destroyed && state.value.phase == VpnState.Phase.On
            val superseded = generation != ask.generation
            if (!connected || superseded || store.setup.value != ask.setup || store.accounts.value != ask.accounts || !retryCurrent()) {
                // A pin refresh can leave the fired ticket current. Stopping or setting a new timer changes it.
                if (connected && superseded && timer != 0L && timer == retryTicket &&
                    store.setup.value == applied && store.accounts.value == appliedAccounts) retryBlocked(retrying)
                // A rename reloads nothing by itself, so what this was for is asked again.
                if (connected && !superseded && store.setup.value != ask.setup && store.setup.value.sameRouting(ask.setup)) scope.launch { reload(move, keep, keepFrom, forInstall, forTestStart = forTestStart) }
                // A new address may be asked for again. Looked at again here only if what runs is what is saved; otherwise
                // whoever changed it reloads.
                if (inboundAsked.forget() && !inboundReloadDue(ranRestores != store.restoreGeneration, store.setup.value to store.accounts.value, applied to appliedAccounts)) inboundGate.wake()
                return
            }
            // A provider list read meanwhile may rule out a server picked from an older one (Mullvad-owned only): picked again.
            if (store.restoreGeneration != ask.seen || app.unbraid.data.ProtonDirectory.revocations.value != ask.protonVersion ||
                ask.offeredNetbirdExits != nbOffered(ask.setup) || !LinkPicker.stillSuits(ask.setup, picked.links, Providers::get)) { scope.launch { reload() }; return }
            // An unchanged peer (even at a new load) leaves the engine and other routes' retry timers alone.
            if (ask.pinsOnly && ask.refresh.all { (picked.links[it] as? WgLink)?.peer == (links[it] as? WgLink)?.peer }) return
            noteRefusals(ask.setup, ask.accounts, picked)
            runCatching { store.rememberLinks(picked.remember, ask.accounts) }.onFailure { Log.w(TAG, "last servers not saved") }
            val applied = install(ask.srv, ask.setup, picked, ask.accounts, ask.seen, pinRetry, pinsOnly = ask.pinsOnly, forTestStart = forTestStart)
            if (timeMullvad) Log.d(TAG, "Mullvad location apply: ${SystemClock.elapsedRealtime() - pickedAt} ms, applied=$applied")
        }
    }

    /**
     * Runs [picked] on the engine and shows it; on failure brings back what ran. False if it didn't apply. Caller holds [lock]. [login] is
     * read now, for [rejected]: a sign-in that begins or ends meanwhile isn't what was refused.
     */
    private fun install(srv: CommandServer, setup: Setup, selection: LinkPicker.Result, accounts: Map<String, String>, seen: Long, pinRetry: PinRetry? = null,
                        login: Int = tsLoginTurns, pinsOnly: Boolean = false, started: Int = starts, forTestStart: Int? = null): Boolean = try {
        val previousLinks = links
        val previousStart = starts
        val picked = prepareSocks(setup, selection)
        apply(srv, setup, picked, accounts, seen, pinRetry, forTestStart)
        if (renewBlockedRetry(pinsOnly, retrying, picked.blocked)) retryBlocked(picked.blocked)
        requireCurrent(seen)
        ranRestores = seen
        state.update { it.copy(error = blockedText(setup, picked.blocked), stuck = stuck(setup, picked.blocked), blocked = picked.blocked.keys.toList()) }
        notify(setup)
        if (state.value.tsRouting != null && ts == null) watchTailscale()
        if (pinRetry != null && store.restoreGeneration == seen) {
            if (!pinRetry.isCurrent()) {
                // A change during native start or publish wins. Keep the neighbors and restore just the stale trial.
                val appliedGeneration = generation
                val keep = pinRetry.keepBefore(previousLinks, picked.links)
                scope.launch { reload(keep = keep, keepFrom = appliedGeneration) }
            } else if (starts != previousStart) {
                pinRetry.record(previousLinks, picked.links, picked.blocked.keys)
            }
        }
        if (setup.netbird && nbWatch == null) watchNetbird()
        true
    } catch (_: StalePinRetry) {
        retireSocksExcept(FakePool.retainedBridges(lastInput?.socksBridges.orEmpty(), socksEndpoints()).keys)
        false
    } catch (e: Exception) {
        Log.e(TAG, "reload: ${logLine(e)}")
        // A spare the engine couldn't start with. [links] are still those of before.
        if (starts == started && !destroyed && store.restoreGeneration == seen && pinRetry?.isCurrent() == true)
            pinRetry.failed(links, selection.links, selection.blocked.keys)
        rejected = Refused(setup, accounts, login) // don't retry the same broken pair in a loop; [applied] stays what runs
        // libbox stops the old engine before starting the new one: only then bring the last good config back. It comes
        // back with a new probe pair too: the old password may have been seen while the old engine's port was free.
        val restarted = restarting
        // A failed candidate can already own live listeners. Revoke those that never belonged to the last good input.
        retireSocksExcept(FakePool.retainedBridges(lastInput?.socksBridges.orEmpty(), socksEndpoints()).keys)
        // A change that failed before restart keeps the running engine: never keep it running plain once the saved setup
        // requires a disguise. Recover with the offending routes blocked, exactly as after a failed restart.
        // Likewise a running engine that would answer a saved rule's names the old way: recovered with them refused, once.
        // And one still running a NetBird account signed out of or replaced since: it comes back without that account
        // ([FakePool.restoreInput]), else the VPN stops. And one whose NetBird networks changed meanwhile gets them now: the
        // refused edit would keep them out until it is undone.
        val outcome = FakePool.afterFailure(restarted || LinkPicker.plainRoutes(store.setup.value, lastInput?.setup, lastInput?.links.orEmpty()).isNotEmpty() ||
            LinkPicker.withdrawnSpares(store.setup.value, lastInput?.links.orEmpty()).isNotEmpty() ||
            lastInput?.tsLoginApp.let { it != null && it != letOutNow() } || // a browser let out for a sign-in that is over
            lastInput?.let { withdrawnNbExits(it).isNotEmpty() || FakePool.unruled(it, store.setup.value) || FakePool.blockedProton(it, links, appliedAccounts, store.accounts.value) !== it } == true || staleNb() || movedNb() ||
            // Nor one that still lets apps out to a sign-in page, or a browser, of a sign-in that ended or changed since.
            lastInput?.setup?.home?.let { it.nbSignInHost != null && it.nbSignIn != store.setup.value.home.nbSignIn } == true,
            { ranRestores == store.restoreGeneration }) { restoreLastGood(srv) }
        restarting = false
        if (outcome == FakePool.Outcome.Superseded || ranRestores != store.restoreGeneration) lose(RESTORE_REFUSED)
        else if (outcome == FakePool.Outcome.Failed) lose(Redact.message(e, "Connection lost"))
        else {
            // A retry of the running setup that failed before any engine restart is tried again later; one that restarted
            // every tunnel isn't, so a failing server never takes all apps offline every few minutes (a network change
            // still tries again). A refused edit is never retried this way: it waits for the next edit.
            if (restarted) { retry?.cancel(); retry = null; retryTicket++ }
            else if (setup == applied && accounts == appliedAccounts) retryBlocked(retrying)
            // An install that may change what Android leaves out ([installs]) is not left to the next edit: tried once more.
            val pending = installs.get()
            if (pending != builtInstalls && pending != retriedInstalls) { retriedInstalls = pending; installRetry?.cancel(); installRetry = scope.launch { kotlinx.coroutines.delay(30_000); reload(forInstall = true) } }
            retime()
            state.update { it.copy(error = Redact.message(e, "Change not applied"), refused = setup.hashCode()) }
        }
        false
    } finally { inboundGate.wake() }

    private var health: Job? = null

    /** Subscriptions and lists, once a day while a route runs. A failed attempt at a subscription consumes its day too. Keep this phone's clock separate from the last successful refresh. */
    private suspend fun refreshDaily() {
        val attempts = getSharedPreferences("subscription-attempts", Context.MODE_PRIVATE)
        state.map { if (it.phase == VpnState.Phase.On) it.engine else null }.distinctUntilChanged().collectLatest { engine ->
            if (engine == null) return@collectLatest
            while (true) {
                for (sub in store.setup.value.subscriptions) {
                    val via = sub.via ?: continue
                    val now = System.currentTimeMillis()
                    if (!Subscriptions.due(sub, now, attempts.getLong(sub.id, 0)) || ListFetch.resolver(via) == null) continue
                    val before = store.setup.value
                    if (sub !in before.subscriptions) continue
                    var asked = false
                    try {
                        val address = sub.url?.let(Manual::subscription) ?: continue
                        attempts.edit().putLong(sub.id, now).apply()
                        val list = Manual.fetchSubscription(address, emptyList(), via = via)
                        val plan = Subscriptions.plan(before, sub, list)
                        if (state.value.engine == engine && ListFetch.resolver(via) != null) { store.update { Subscriptions.apply(it, plan) }; asked = true }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // Leave the last working servers in place. A restart of the engine that cut this off is known, and ends the wait, a moment later.
                        delay(10_000)
                        asked = true
                    } finally {
                        // Cut off by a restart, not refused: the next engine asks again.
                        if (!asked) attempts.edit().remove(sub.id).apply()
                    }
                }
                ListUpdate.daily(store)
                delay(60_000)
            }
        }
    }

    /**
     * Checks each eligible tunnel ([Health]) about once a minute. One that fails is checked twice more, each time
     * after 10 s. On a validated network that can be enough to try a spare. Otherwise it gets one more check a
     * minute after its first failure: WireGuard and OpenVPN usually come back within that minute. A round where every tunnel
     * fails while the phone's own network does too is most likely that network: no server is blamed, and checks slow
     * down (up to every ~8 min) until one works again. Nothing is judged for a while after a new network, an engine
     * start or a sleep.
     */
    private suspend fun watchHealth(built: Boolean) {
        val streaks = HashMap<String, Health.Streak>() // tag → its failed checks; tags that answered have none
        val history = HashMap<String, List<Boolean>>() // tag → its latest regular checks, for routes that keep dropping
        val holds = HashMap<String, Long>() // tag → when a dead tunnel there may be handled again; survives engine restarts
        val choices = HashMap<String, Pair<String, String?>>() // tag → saved provider and protocol for its moves and hold
        var dnsMoves: Health.Moves? = null // those of Android's own resolver ([dnsRoute])
        val moves = HashMap<String, Health.Moves>() // tag → its dead tunnels handled in a row on this network
        val shadowsocks = Health.ShadowsocksAttempts()
        val trials = Health.OwnTrials()
        var rankingPending = true
        var moved = -1 // the engine start the last move made: its restart keeps the history the move was judged on
        var slow = 1
        var grace = SystemClock.elapsedRealtime() + Health.GRACE // no check before this
        var round = SystemClock.elapsedRealtime() + jitter() // the next regular round
        var basis: Pair<Int, android.net.Network?>? = null // the engine start and network the streaks are about
        var last = 0L // when the results on screen were last renewed
        var lockdown = built // Android's Block setting as last seen here: at first, the one the tunnel was built with
        fun restart(now: Long, keep: Boolean = false, slept: Boolean = false) {
            streaks.clear(); if (!keep) history.clear(); failing = emptySet(); state.update { it.rechecked(slept && basis == (starts to net.network) && now - last < Health.KEPT, keep) }; grace = now + Health.GRACE; round = grace
        }
        while (true) {
            // Count the initial ranking only once it has had a usable network and engine throughout.
            if (rankingPending) {
                val rankingTestStart = SpeedTest.testStarts
                val initial = lock.withLock {
                    if (!SpeedTest.healthCurrent(rankingTestStart)) return@withLock null
                    val s = running ?: return@withLock null
                    if (s.routes.none { it.fastestFirst }) { rankingPending = false; return@withLock null }
                    if (!mayServe() || lastInput?.probe == null || applied != s || store.setup.value != s) return@withLock null
                    val network = net.defaultInterface?.network ?: return@withLock null
                    val own = links.filterKeys { s.route(it)?.fastestFirst == true }
                    if (own.isEmpty()) { rankingPending = false; return@withLock null }
                    trials.round(s, network.networkHandle, links, portStep)
                    val retry = PinRetry(network, s, store.accounts.value[Mullvad.id], shadowsocks, emptyMap(), trials, own)
                    Move(links, emptySet(), generation, emptySet(), true, retry, emptySet(), rankingTestStart)
                }
                if (initial != null) {
                    val picked = initial.fastest(start = true)
                    val retry = checkNotNull(initial.pinRetry)
                    rankingPending = lock.withLock {
                        initial.generation != generation || !retry.isCurrent() || net.defaultInterface?.network != retry.network ||
                            !SpeedTest.healthCurrent(rankingTestStart)
                    }
                    if (!rankingPending && picked.keep != initial.keep) {
                        reload(picked)
                        // A test started meanwhile turned that move away: ranked again once it is over.
                        rankingPending = lock.withLock { initial.generation == generation && !SpeedTest.healthCurrent(rankingTestStart) }
                    }
                }
            }
            // Block turned on or off in Android's settings while connected: excluded apps and networks change at once
            // (Android sends no event for it), not only when the app is opened next. Once per change.
            // Before the wait: a tunnel built for an old note of it ([blockSetting]) is put right as soon as it is up.
            if (lockdown != isLockdownEnabled) { lockdown = isLockdownEnabled; lock.withLock { if (!destroyed && state.value.phase == VpnState.Phase.On) readFlags() } }
            val wake = maxOf(grace, streaks.entries.mapNotNull { (t, s) -> Health.due(s, holds[t] ?: 0) }.fold(round, ::minOf))
            val slept = asleep()
            // At least 5 s, then in slices: waits don't count deep sleep, and a sleep, an engine start or a new network
            // ends one early.
            kotlinx.coroutines.delay(5_000)
            while (!rankingPending && SystemClock.elapsedRealtime() < wake && asleep() - slept < Health.SLEPT && basis == (starts to net.network) && lockdown == isLockdownEnabled)
                kotlinx.coroutines.delay((wake - SystemClock.elapsedRealtime()).coerceIn(1, 15_000))
            if (lockdown != isLockdownEnabled) continue
            var now = SystemClock.elapsedRealtime()
            holds.values.removeIf { it <= now }
            // A sleep in between (Doze, screen off) says nothing about the servers.
            if (asleep() - slept >= Health.SLEPT) { restart(now, slept = true); continue }
            if (basis != null && basis?.second != net.network) state.update { it.copy(notAnswering = emptySet()) }
            val testStart = SpeedTest.testStarts
            if (state.value.phase != VpnState.Phase.On || net.network == null || !SpeedTest.healthCurrent(testStart)) { if (now >= round) round = now + jitter(); continue }
            val network = net.network ?: continue
            // What Automatic learned on another network doesn't hold here: back to WireGuard, on each provider's first port.
            if (network != portNet) { portNet = network; if (app.unbraid.data.AutoProtocol.reset() || portStep.isNotEmpty()) { portStep = emptyMap(); reload(); continue } }
            var servers = emptyMap<String?, List<String>>() // tag → its servers as checked, before a reload can swap them
            var engine = 0
            var checkedGeneration = 0
            var ran: app.unbraid.data.Setup? = null // the setup the engine ran when the round started: what was checked
            var mullvadTags = emptySet<String>()
            var mullvadWitnessTags = emptySet<String>()
            val byTag = lock.withLock {
                engine = starts
                checkedGeneration = generation
                val s = (running ?: return@withLock emptyMap()).also { ran = it }
                shadowsocks.round(network.networkHandle, links.values)
                trials.round(s, network.networkHandle, links, portStep)
                // Pinned routes still keep their relay; Mullvad Shadowsocks can change the hop on that relay.
                links.keys.filter { id -> s.route(id)?.let(Health::eligible) == true }
                    .groupBy { tags[it] }.filterKeys { it != null && it != Compiler.TS_TAG }
                    .also { groups ->
                        servers = groups.mapValues { (_, ids) -> ids.mapNotNull { id -> s.route(id)?.takeIf { !it.imported }?.let { r -> links[id]?.let { LinkPicker.serverKey(r, it) } } } }
                        streaks.keys.removeAll { it !in groups } // no longer checked: an old failure says nothing about it now
                        val changed = Health.changedProviderOrProtocol(s, groups, choices)
                        if (changed.isNotEmpty()) {
                            moves.keys.removeAll(changed); holds.keys.removeAll(changed)
                            val replaced = groups.filterKeys { it in changed }.values.flatten().toSet()
                            state.update { it.copy(stalled = it.stalled - replaced) }
                        }
                        mullvadWitnessTags = Health.mullvadWitnessTags(s, groups, links)
                        mullvadTags = Health.mullvadPinnedTags(s, groups, links)
                    }
            }
            // Restarted tunnels or another network: earlier checks don't carry over, and the new ones get time to settle.
            if (basis != (engine to network)) {
                val first = basis == null
                val newNetwork = !first && basis?.second != network
                basis = engine to network
                // What didn't work on the last network may work on this one.
                if (newNetwork) { moves.clear(); holds.clear(); dnsMoves = null; if (state.value.stalled.isNotEmpty()) state.update { it.copy(stalled = emptySet()) } }
                // A move's own restart keeps the history: otherwise a route that never works would never be shown failing.
                if (!first) { slow = 1; restart(now, keep = !newNetwork && engine == moved); continue }
            }
            if (now < grace) continue
            val regular = now >= round
            // A new key whose reply got lost may already be the only one IVPN takes: finish it as soon as it can be.
            if (regular) Rotation.run(store.setup.value, { store.accounts.value }, store::replaceAccount, finishOnly = true)
            if (regular) {
                // An unreadable signing identity can recover without a package broadcast.
                store.refreshWaiting(System.currentTimeMillis(), ::installation)
                val saved = store.setup.value
                val held = lastInput?.setup?.apps.orEmpty()
                if (saved == applied && saved.appSigners.any { (pkg, pin) -> held[pkg] == app.unbraid.data.BLOCK && saved.deadline(saved.live, pkg) == null && identity(pkg)?.accepts(pin) == true }) {
                    store.refreshAppSigners(::identity)
                    reload()
                }
            }
            if (regular) scope.launch { runCatching { announceUpdate(this@UnbraidVpn, store) } }
            // A provider whose new key is still reaching its servers isn't judged yet.
            val settingUp = Providers.settingUp()
            val eligible = byTag.filter { (_, ids) -> ids.none { running?.route(it)?.let { r -> !r.imported && r.loc.provider in settingUp } == true } }.keys.filterNotNull()
            // A regular round checks every tunnel, a quick one only those due again.
            val attempted = if (regular) eligible.toSet() else eligible.filterTo(HashSet()) { t -> streaks[t]?.let { Health.due(it, holds[t] ?: 0) }?.let { it <= now } == true }
            if (attempted.isEmpty()) { if (regular) round = now + jitter() * slow; continue }
            val gate = Semaphore(4)
            val answered = coroutineScope { attempted.map { t -> async { gate.withPermit { t to Health.reachable(t) } } }.awaitAll() }.toMap()
            val failed = attempted.filterTo(HashSet()) { answered[it] != true }
            val (checked, judged) = Health.blameWithProvider(failed, attempted, mullvadWitnessTags,
                direct = { Health.direct(network) }, provider = {
                    if (net.network != network || generation != checkedGeneration) false
                    else withContext(Dispatchers.IO) { Mullvad.bootstrapReachable(network.socketFactory) }
                })
            val down = judged ?: state.value.passed?.takeIf {
                !regular && it.engine == engine && it.net == network.networkHandle && net.network == network && generation == checkedGeneration
            }?.let { Health.blameWithWitness(checked, eligible, byTag, it, store.setup.value) { tag -> Health.reachable(tag) } }
            now = SystemClock.elapsedRealtime()
            if (asleep() - slept >= Health.SLEPT) { restart(now, slept = true); continue }
            var dnsMoved = false
            val ordered = lock.withLock {
                // Stopped, restarted or moved to another network meanwhile: this round says nothing (the next starts afresh).
                if (state.value.phase != VpnState.Phase.On || starts != engine || generation != checkedGeneration || net.network != network || !SpeedTest.healthCurrent(testStart)) return@withLock null
                // What the widgets count as working, for every round: one blamed on the phone's network included.
                last = now
                state.update { it.copy(passed = Health.round(it.passed, engine, network.networkHandle, byTag.filterKeys { t -> t in attempted }.mapKeys { (t, _) -> t.orEmpty() }, failed) { id -> ran?.route(id) }) }
                if (down == null) {
                    // Most likely the phone's own network: no server is blamed for these checks.
                    if (regular) { streaks.clear(); slow = minOf(slow * 2, 8) } else checked.forEach { streaks.remove(it) }
                    failing = streaks.keys.flatMap { servers[it].orEmpty() }.toSet()
                    return@withLock null
                }
                val current = running ?: return@withLock null
                val pending = store.setup.value
                val allowed = pending.activeRoutes.map { it.id }.toSet()
                val imports = byTag.values.flatten().filter { id -> id in allowed && current.route(id)?.let { it.imported && Health.eligible(it) } == true && pending.route(id)?.let { it.imported && Health.eligible(it) } == true }.toSet()
                val passed = byTag.filterKeys { it in checked && it !in down }.values.flatten().toSet()
                if (pending == current && appliedAccounts[Mullvad.id] == store.accounts.value[Mullvad.id]) rememberAnsweredShadowsocks(current, passed)
                val validated = net.defaultInterface?.capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                if (regular) slow = 1
                checked.forEach { t ->
                    val s = Health.next(streaks[t] ?: Health.Streak(), t !in down, now, validated)
                    if (s.fails == 0) streaks.remove(t) else { streaks[t] = s; Log.i(TAG, "health: $t failed ${s.fails}x, ${(now - s.since) / 1000} s") }
                    // Quick re-checks don't count here: one outage would look like a tunnel that keeps dropping.
                    if (regular) history[t] = Health.record(history[t].orEmpty(), t !in down).also { h ->
                        byTag[t].orEmpty().forEach { trials.checked(it, t !in down) }
                        if (Health.ends(moves[t], h)) {
                            moves.remove(t); holds.remove(t)
                            byTag[t].orEmpty().mapNotNull { links[it] as? WgLink }.forEach(shadowsocks::settled)
                        }
                    }
                }
                val confirmed = checked.filterTo(HashSet()) { t -> streaks[t]?.let { Health.dead(it, now, holds[t] ?: 0) } == true }
                val (early, ownMoves) = if (pending == current) trials.moves(current, byTag, links, streaks, holds, confirmed, now, tags)
                    else emptySet<String>() to emptyMap()
                val deadTags = confirmed + early
                val failedRoutes = byTag.filterKeys { it in deadTags }.values.flatten().toSet()
                state.update { it.copy(notAnswering = Health.answering(it.notAnswering, imports, passed, failedRoutes)) }
                // The next connect, even a manual one, avoids them.
                failing = streaks.keys.flatMap { servers[it].orEmpty() }.toSet()
                val dropping = byTag.filterKeys { it != null && Health.dropping(history[it].orEmpty()) }.values.flatten().filter { current.route(it)?.imported == false }.toSet()
                if (dropping != state.value.dropping) state.update { it.copy(dropping = dropping) }
                val mullvadAccount = store.accounts.value[Mullvad.id]
                // Record the result for the currently installed hop before a replacement is chosen.
                if (pending == current && mullvadAccount != null && appliedAccounts[Mullvad.id] == mullvadAccount &&
                    Mullvad.pinNetwork() == network.networkHandle) {
                    val deadPins = deadTags.filter { it in mullvadTags }.flatMap { byTag[it].orEmpty() }
                    (passed + deadPins).forEach { id ->
                        val route = current.route(id) ?: return@forEach
                        val link = links[id] as? WgLink ?: return@forEach
                        if (!route.imported && route.loc.provider == Mullvad.id && route.loc.pinned != null && route.via == null)
                            Mullvad.notePinnedHop(network.networkHandle, mullvadAccount, link, failed = id !in passed)
                    }
                }
                val retryGroups = deadTags.filter { it in mullvadTags }.associateWith { tag ->
                    val ids = byTag[tag].orEmpty()
                    val first = ids.firstOrNull()?.let(links::get) as? WgLink
                    if (first == null) emptyMap() else LinkPicker.retryPinnedMullvad(current, pending, links, ids,
                        shadowsocks.tried(first), appliedAccounts[Mullvad.id], mullvadAccount)
                }.filterValues { it.isNotEmpty() }
                // A dead tunnel on Automatic also tries its provider's next port: a failed check can't tell a blocked port from a dead server.
                fun steps(id: String) = current.route(id)?.takeIf { !it.imported }?.loc?.provider?.takeIf { p -> (links[id] as? app.unbraid.data.WgLink)?.ports.orEmpty().size > 1 && current.opt(p, app.unbraid.data.PORT_OPT) == app.unbraid.data.AUTO && current.disguise(p) == null && (links[id] as? app.unbraid.data.WgLink)?.hopEntry == null }
                // Only what a move restarts every tunnel for spends the move budget; imported routes keep their warning.
                deadTags.forEach { t ->
                    val acts = t !in retryGroups && byTag[t].orEmpty().any { id -> current.route(id)?.let(Health::movable) == true || steps(id) != null }
                    Health.handle(moves[t], now, acts).let { (m, hold) -> if (m != null) moves[t] = m; holds[t] = hold }
                }
                val given = moves.filterValues(Health::doesntWork).keys
                val marked = state.value.stalled
                val stalled = byTag.filter { (t, ids) ->
                    t != null && t in given && Health.stalled(ids.any { it in marked }, t in deadTags, history[t].orEmpty())
                }.values.flatten().filter { current.route(it)?.imported == false }.toSet()
                if (stalled != state.value.stalled) state.update { it.copy(stalled = stalled) }
                // With a Private DNS server set in Android, its resolver asks for every app over one route: with that one dead no
                // app has names, also those on a route that works.
                if (privateDnsHost() != null) lastInput?.let { last ->
                    val on = Compiler.phoneDns(last)
                    val tag = tags[on]
                    if (Health.ends(dnsMoves, history[tag].orEmpty())) dnsMoves = null
                    // Another server for that route, too, starts on new addresses.
                    if (tags[Compiler.phoneDnsRoute(last)]?.let { it in deadTags } == true) dnsLeft = lastBlock
                    val answers = state.value.passed
                    Health.dnsMove(Compiler.phoneDnsRoutes(last), on, streaks[tag]?.let { Health.dead(it, now) } == true,
                        byTag.values.flatten().filterTo(HashSet()) { id -> current.route(id)?.let { r -> answers != null && Health.answered(answers, r) } == true }, dnsMoves, now)
                }?.let { (to, m) ->
                    // Only checks after this move can end its run ([Health.ends]).
                    history.remove(tags[to])
                    dnsRoute = to; dnsLeft = lastBlock; dnsMoves = m; dnsMoved = true; Log.w(TAG, "health: Android's Private DNS moves to another route") }
                if (deadTags.isEmpty()) return@withLock null
                val dead = failedRoutes.filter { current.route(it)?.imported == false }
                if (dead.isEmpty() && ownMoves.isEmpty()) return@withLock null
                val s = running ?: return@withLock null
                // Given up on: still checked for a removed device (each time its hold ends while dead), but neither moved nor
                // port-stepped (each restarts every tunnel).
                val retryLinks = retryGroups.filterKeys { it !in given }.values.flatMap { it.entries }.associate { it.toPair() }
                val pinRetry = if (retryLinks.isEmpty() && ownMoves.isEmpty()) null else
                    PinRetry(network, pending, mullvadAccount, shadowsocks, retryLinks, trials, ownMoves)
                val moving = byTag.filterKeys { it in deadTags && it !in given }.values.flatten().filter { it in dead && it !in retryLinks }
                // An Automatic route whose WireGuard failed on every port on this network goes over OpenVPN TCP instead;
                // not one going Via another route, which works over WireGuard only.
                val toTcp = moving.filter { id ->
                    val r = s.route(id)?.takeIf { it.via == null } ?: return@filter false
                    val l = links[id] as? app.unbraid.data.WgLink ?: return@filter false
                    r.loc.protocol == app.unbraid.data.AUTO_PROTOCOL && (steps(id)?.let { LinkPicker.stepOf(portStep, r, l, LinkPicker.alone(s, links, id)) + 1 >= l.ports.size } ?: true) && app.unbraid.data.AutoProtocol.toTcp(id)
                }.toSet()
                // Per tunnel: one dead server never moves the provider's healthy ones to a port this network may block.
                val steppedIds = moving.filter { it !in toTcp && steps(it) != null }
                val stepped = steppedIds.mapNotNull { id -> s.route(id)?.let { r -> links[id]?.let { r to it } } }
                val movable = moving.filter { id -> id in toTcp || s.route(id)?.let(Health::movable) == true }
                // A route that also moves to another server takes its step along: a new server at the first port again
                // would fail the same way on a network that blocks that port.
                // The server moves on from its own step (a route that brought more never pushes the others on it further);
                // the route moves on from the step it used.
                portStep = portStep + stepped.associate { (r, l) -> LinkPicker.serverKey(r, l).let { k -> k to (portStep[k] ?: 0) + 1 } } +
                    stepped.filter { (r, _) -> r.id in movable }.associate { (r, l) -> LinkPicker.routeStepKey(r) to LinkPicker.stepOf(portStep, r, l, LinkPicker.alone(s, links, r.id)) + 1 }
                Log.w(TAG, "health: ${dead.size + ownMoves.size} route(s) stopped answering, ${movable.size + ownMoves.size} to move to another server")
                Move((links - movable.toSet()) + retryLinks + ownMoves, movable.mapNotNull { id -> s.route(id)?.let { r -> links[id]?.let { LinkPicker.serverKey(r, it) } } }.toSet(), generation,
                    dead.mapNotNull { id -> s.route(id)?.loc?.provider }.toSet(), movable.isNotEmpty() || steppedIds.isNotEmpty() || pinRetry != null, pinRetry,
                    LinkPicker.nordPinsToRefresh(s, links, dead), testStart)
            }
            if (regular) round = now + jitter() * slow
            if (!SpeedTest.healthCurrent(testStart)) continue
            val move = ordered?.fastest()
            if (move == null) { if (dnsMoved) { reload(forTestStart = testStart); moved = starts }; continue }
            // A dead tunnel can mean the provider dropped this phone (its device removed on the website): then its routes
            // wait blocked for a new sign-in instead of trying server after server.
            val accounts = store.accounts.value
            val dropped = move.providers.filter { p -> accounts[p]?.let { Providers.get(p)?.revoked(it) } == true }
            val revoked = if (dropped.isEmpty()) false else lock.withLock {
                val currentAccounts = store.accounts.value
                val currentDrops = dropped.filter { currentAccounts[it] == accounts[it] }
                currentDrops.forEach { p -> refusals = refusals + (p to (accounts[p] to AuthException("${Providers.get(p)?.name ?: p} no longer has this phone (it was removed from your account). Sign in again"))) }
                currentDrops.isNotEmpty()
            }
            // Revocation must take effect even if the transport retry was superseded while checking it.
            if (revoked && move.pinRetry != null) { reload(forTestStart = testStart); moved = starts }
            else if (move.anyMovable || revoked || move.nordPins.isNotEmpty() && !dnsMoved) { reload(move); moved = starts }
            else if (dnsMoved) { reload(forTestStart = testStart); moved = starts } // before a pin's new address, which waits for its next turn: that one may change nothing
        }
    }

    /** Only a successful tunnel check promotes a tentative hop into the saved-link cache. Caller holds the lock. */
    private fun rememberAnsweredShadowsocks(setup: Setup, passed: Set<String>) {
        if (setup.disguise(Mullvad.id) != "shadowsocks") return
        val confirmed = passed.mapNotNull { id ->
            (links[id] as? WgLink)?.takeIf { it.ssRetryPending }?.copy(ssRetryPending = false)?.let { id to it }
        }.toMap()
        if (confirmed.isEmpty()) return
        val saved = confirmed.mapNotNull { (id, link) -> setup.route(id)?.let { LinkPicker.cacheKey(it) to link } }.toMap()
        runCatching { store.rememberLinks(saved, appliedAccounts) }.onSuccess { links = links + confirmed }
            .onFailure { Log.w(TAG, "last servers not saved") }
    }

    /** A regular round's wait: about a minute, spread so tunnels of many phones don't line up. */
    private fun jitter() = 48_000L + kotlin.random.Random.nextLong(24_000)

    /** How long the phone has slept since boot: it grows only while it sleeps. */
    private fun asleep() = SystemClock.elapsedRealtime() - SystemClock.uptimeMillis()

    private class StalePinRetry : Exception()

    private inner class PinRetry(
        val network: android.net.Network, val setup: Setup, private val account: String?,
        private val attempts: Health.ShadowsocksAttempts, private val links: Map<String, WgLink>,
        val trials: Health.OwnTrials, var own: Map<String, Link>,
    ) {
        fun isCurrent() = net.network == network && store.setup.value == setup && store.accounts.value[Mullvad.id] == account

        fun keepBefore(before: Map<String, Link>, current: Map<String, Link>): Map<String, Link> = current.mapValues { (id, link) ->
            if (link == links[id] || link == own[id]) before[id] ?: link else link
        }

        private fun ownTried(before: Map<String, Link>, picked: Map<String, Link>, blocked: Set<String>) =
            own.filter { (id, next) -> before[id] != next && picked[id] == next && id !in blocked }

        fun failed(before: Map<String, Link>, picked: Map<String, Link>, blocked: Set<String>) {
            trials.failed(setup, ownTried(before, picked, blocked), before)
        }

        // Record only the replacement a pair installed and still current consumes: a blocked route's hop is not spent.
        fun record(before: Map<String, Link>, picked: Map<String, Link>, blocked: Set<String>) {
            for ((id, next) in ownTried(before, picked, blocked))
                setup.route(id)?.let { trials.installed(it, next, SystemClock.elapsedRealtime(), picked, before[id]?.server?.spare) }
            for ((id, next) in links) {
                val old = before[id] as? WgLink ?: continue
                val hop = next.ss ?: continue
                if (id !in blocked && picked[id] == next) attempts.attempt(old, hop)
            }
        }
    }

    private data class Move(val keep: Map<String, Link>, val avoid: Set<String>, val generation: Int, val providers: Set<String>,
                       val anyMovable: Boolean, val pinRetry: PinRetry?, val nordPins: Set<String>, val testStart: Int)

    /** A separate check needs a running VPN. Start in order, then choose once here and only after failures. */
    private suspend fun Move.fastest(start: Boolean = false): Move = coroutineScope {
        val retry = pinRetry ?: return@coroutineScope this@fastest
        val setup = retry.setup
        val routes = retry.own.keys.mapNotNull(setup::route).filter { it.fastestFirst && it.checksInternet }
        if (routes.isEmpty()) return@coroutineScope this@fastest
        var selected = emptyMap<String, Link>()
        val job = lock.withLock {
            val input = lastInput ?: return@coroutineScope this@fastest
            if (this@fastest.generation != this@UnbraidVpn.generation || !mayServe() || !retry.isCurrent() || setup != applied)
                return@coroutineScope this@fastest
            val live = links
            val step = portStep
            val runningTags = tags
            checks?.cancelAndJoin()
            launch {
                val choices = routes.associate { r ->
                    val failed = if (start) null else (input.links[r.id]?.server?.spare ?: r.own)
                    val candidates = LinkPicker.ownCandidates(setup, r, failed, retry.trials.skipped(r.id), live, step)
                    r.id to candidates.associateBy { it.server.spare ?: r.own!! }
                }.filterValues { it.isNotEmpty() }
                selected = Probe.fastest(input, choices) measure@{ server, running ->
                    if (running == null) checkServer(server, input, retry.network.networkHandle)
                    else Probe.responseMs(runningTags[running] ?: return@measure null, input.probe ?: return@measure null)
                }
            }.also { checks = it }
        }
        job.join()
        if (job.isCancelled || selected.isEmpty()) return@coroutineScope this@fastest
        retry.own = retry.own + selected
        copy(keep = keep + selected)
    }

    /** Tunnels the engine runs now, per route id. */
    private var links: Map<String, Link> = emptyMap()

    /** Caller holds [lock]. */
    private fun pickLinks(setup: Setup, keep: Map<String, Link>, accounts: Map<String, String>, avoid: Set<String> = emptySet(), offline: Boolean = false): LinkPicker.Result {
        val r = LinkPicker.pick(setup, keep, applied, appliedAccounts, accounts, store.lastLinks(accounts), avoid + failing, refusedFor(setup, accounts), nbOffered(setup), offline, portStep, Providers::get)
        noteRefusals(setup, accounts, r)
        // Only a fallback cache: failing to write it never stops a connection.
        if (!offline) runCatching { store.rememberLinks(r.remember, accounts) }.onFailure { Log.w(TAG, "last servers not saved") }
        return r
    }

    /**
     * Routes whose provider refused the account it still has, or whose pinned server it no longer offers. A refusal
     * holds until that account changes (a sign-out or a new sign-in), a server's removal while connected: a later
     * request that fails never brings the saved server back.
     */
    private fun refusedFor(setup: Setup, accounts: Map<String, String>): Map<String, Exception> {
        refusals = refusals.filter { (p, v) -> v.first == accounts[p] }
        // The entry of a one-tunnel multi-hop too: it isn't an active route, but its server is used.
        val routes = setup.activeRoutes.let { a -> (a + a.filter { it.viaNative }.mapNotNull { setup.route(it.via) }).distinct() }
        return routes.filter { !it.imported }.mapNotNull { r ->
            (refusals[r.loc.provider]?.second ?: goneKey(r.loc, accounts)?.let { gone[it] })?.let { r.id to it }
        }.toMap()
    }

    private fun noteRefusals(setup: Setup, accounts: Map<String, String>, r: LinkPicker.Result) = r.blocked.forEach { (id, e) ->
        setup.route(id)?.takeIf { !it.imported }?.let {
            if (e is AuthException) refusals = refusals + (it.loc.provider to (accounts[it.loc.provider] to e))
            if (e is app.unbraid.data.NoLongerOffered) goneKey(it.loc, accounts)?.let { k -> gone = gone + (k to e) }
            if (e is LinkPicker.EntryGone) setup.route(it.via)?.loc?.let { l -> goneKey(l, accounts) }?.let { k -> gone = gone + (k to e.gone) }
        }
    }

    /** Pinned servers ([goneKey]) their provider's list no longer has, while connected. */
    private var gone: Map<Pair<String, String?>, Exception> = emptyMap()

    /** [LinkPicker.goneKey]; on Proton's own list with the account, which changes with that list: it leaves out a server that is down, until it is back. */
    private fun goneKey(l: app.unbraid.data.Location, accounts: Map<String, String>) =
        LinkPicker.goneKey(l)?.let { it to accounts[l.provider].takeIf { l.isProton && l.group == app.unbraid.data.PROTON_DIRECT } }

    /** Tailscale gave a sign-in link and waits for the user ([Compiler.Input.tsLoginPending]). */
    @Volatile private var tsLoginPending = false
    /** Ends the browser's way out for a sign-in ([Companion.letOut]). */
    private var letOut: Job? = null
    @Volatile private var letOutUntil = 0L
    private fun letOutNow() = tsLoginApp.value?.takeIf { SystemClock.elapsedRealtime() < letOutUntil && runCatching { packageManager.getPackagesForUid(packageManager.getPackageUid(it, 0))?.size == 1 }.getOrDefault(false) }
    /** How often a status changed [tsLoginPending]; raised after it, so an install never takes the new count with the old flag. */
    @Volatile private var tsLoginTurns = 0

    /** Providers that refused an account, with that account and why: their routes stay blocked until it changes. */
    private var refusals: Map<String, Pair<String?, Exception>> = emptyMap()

    /** Server ([LinkPicker.serverKey]) → how many of its ports Automatic has moved past on this network ([LinkPicker.ported]). */
    @Volatile private var portStep: Map<String, Int> = emptyMap()
    /** Where Android's own resolver moved when its route stopped answering ([Health.dnsMove]); until the VPN stops. */
    @Volatile private var dnsRoute: String? = null
    /** The newest block that resolver had no way out on ([FakePool.renewed]). */
    @Volatile private var dnsLeft: Int? = null
    /** The network [portStep] was learned on. */
    private var portNet: android.net.Network? = null

    /** The NetBird account [nbNets] belong to: another one starts from what it reported itself, or from nothing. */
    private var nbAccount: String? = "none yet"
    private var nbExits: Set<String>? = null

    private fun nbOffered(setup: Setup): Set<String>? {
        nbMap(setup)
        return nbExits
    }

    /** The networks [setup]'s NetBird account reported last. Caller holds [lock]. */
    private fun nbMap(setup: Setup): Compiler.NbNets {
        val account = setup.home.nbAccount
        if (account != nbAccount) {
            nbAccount = account
            // What this account last reported, so its networks are routed from the first packet; another's never.
            val saved = NbStatus.parse(store.nbMap(account))
            nbNets = saved.networks
            nbExits = saved.takeIf { it.running }?.exitNodes?.mapTo(HashSet()) { it.id }
        }
        return nbNets
    }

    private fun input(setup: Setup, links: Map<String, Link>, blocked: Set<String>, p: Pair<Int, String>? = probe): Compiler.Input {
        nbMap(setup)
        return verifiedSetup(setup).let { checked ->
            fun on(block: Int) = Compiler.Input(checked, LinkPicker.ported(checked, links, portStep), packageName, blockSetting(isLockdownEnabled, tun != null, checked.usesProxy) { store.blockOn }, File(filesDir, "tailscale").path, File(filesDir, "cache.db").path, store.tsSuffix, p, block, blocked, tsLoginPending, blockedKin(checked), socksBridges = socksEndpoints(), tsName = store.tsName, taildrop = store.taildropSnapshot(), inbound = store.inboundSnapshot(),
                // Alone with its Android user id, looked at again each time: another app installed with it would go out too.
                tsLoginApp = letOutNow(), nbNets = nbNets, dnsRoute = dnsRoute, listDir = store.lists.path)
            on(fakeBlock()).let { i -> FakePool.renewed(i.fakeBlock, dnsLeft, Compiler.phoneDnsBarred(i)).let { if (it == i.fakeBlock) i else on(it) } }
        }
    }

    // Access to the registry is serialized with engine installs. Verification runs on the bridge's
    // I/O threads and reads the live policy and package identity afresh on the connected socket.
    private class LocalExit(val profile: Socks5Profile, val uid: Int, val restore: Long, val bridge: Socks5Bridge)
    private val localExits = mutableMapOf<String, LocalExit>()
    private val retiredExits = mutableListOf<Socks5Bridge>()

    private fun retireSocksExcept(keep: Set<String>) {
        val accepted = lastInput
        for (id in localExits.keys - keep) {
            val exit = localExits.remove(id)!!
            val bridge = exit.bridge
            bridge.revoke()
            val endpoint = accepted?.socksBridges?.get(id)
            val retired = Compiler.SocksBridge(bridge.port, bridge.username, bridge.password, exit.profile.allowUdp)
            val active = accepted?.usesSocksBridge(id, retired) == true
            val published = policyRecovery.reserveRetiredBridge(active,
                endpoint?.port == bridge.port || tunInput?.socksBridges?.get(id)?.port == bridge.port)
            if (published) retiredExits += bridge else bridge.close()
        }
    }

    private fun releaseRetiredSocks() {
        retiredExits.forEach { it.close() }
        retiredExits.clear()
    }

    private fun closeSocks() {
        retireSocksExcept(emptySet())
        releaseRetiredSocks()
        policyRecovery.applied()
    }

    private fun socksEndpoints() = localExits.mapValues { (_, exit) ->
        Compiler.SocksBridge(exit.bridge.port, exit.bridge.username, exit.bridge.password, exit.profile.allowUdp)
    }

    private fun companionUid(profile: Socks5Profile): Int? = runCatching {
        val uid = packageManager.getPackageUid(profile.packageName, 0)
        uid.takeIf { soleOwner(profile, identity(profile.packageName), uid) }
    }.getOrNull()

    /** Whether the proxy app, still with its signer, is the only one with [uid]: looked up now, for each check. */
    private fun soleOwner(profile: Socks5Profile, signer: AppIdentity?, uid: Int) = signer?.accepts(profile.identity) == true &&
        runCatching { packageManager.getPackagesForUid(uid)?.toSet() == setOf(profile.packageName) }.getOrDefault(false)

    /** Look up the peer's socket, with that socket's endpoint first. UDP ownership is only a snapshot. */
    private fun socksOwner(protocol: Int, peer: InetSocketAddress, local: InetSocketAddress, uid: Int): Boolean =
        runCatching { cm.getConnectionOwnerUid(protocol, peer, local) == uid }.getOrDefault(false)

    private fun prepareSocks(setup: Setup, picked: LinkPicker.Result): LinkPicker.Result {
        val routes = setup.activeRoutes.filter { it.socks5 != null && it.id in picked.links }
        if (routes.isEmpty() && localExits.isEmpty()) return picked
        val blocked = picked.blocked.toMutableMap()
        val restore = store.restoreGeneration
        val checked = verifiedSetup(setup)
        val kin = blockedKin(checked)
        val keep = mutableSetOf<String>()
        for (route in routes) {
            val profile = route.socks5!!
            val uid = companionUid(profile)
            val reason = Compiler.socksPolicyProblem(checked, route, packageName, isLockdownEnabled, kin, store.tsSuffix, Compiler.nbHome(checked, nbMap(checked)))
                ?: if (uid == null) "The proxy app could not be verified on this phone" else null
            if (reason != null || uid == null) {
                blocked[route.id] = Fail(reason ?: "Proxy app unavailable")
                continue
            }
            val current = localExits[route.id]
            if (current == null || !profile.sameConnection(current.profile) || current.uid != uid || current.restore != restore) {
                retireSocksExcept(localExits.keys - route.id)
                fun companionStillAllowed(): Boolean {
                    val saved = store.setup.value
                    val pkg = profile.packageName
                    if (destroyed || store.restoreGeneration != restore || isLockdownEnabled || !saved.outside(pkg) ||
                        saved.route(route.id)?.let { profile.sameConnection(it.socks5) && !it.keyless } != true) return false
                    val signer = verifiedIdentity(saved, pkg)
                    return saved.permitsApp(pkg) { signer } && soleOwner(profile, signer, uid) // the only app with that id, so no second lookup of its id
                }
                val bridge = runCatching {
                    Socks5Bridge.start(profile.host, profile.port, profile.username, profile.password, socksPorts(setup),
                        udpEnabled = profile.allowUdp,
                        udpRelayOwnerVerified = { local, remote ->
                            companionStillAllowed() && socksOwner(android.system.OsConstants.IPPROTO_UDP, remote, local, uid)
                        },
                    ) { socket ->
                        companionStillAllowed() && socksOwner(android.system.OsConstants.IPPROTO_TCP,
                            socket.remoteSocketAddress as InetSocketAddress, socket.localSocketAddress as InetSocketAddress, uid)
                    }
                }.getOrNull()
                if (bridge == null || bridge.port == profile.port) {
                    bridge?.close()
                    blocked[route.id] = Fail("Could not open the local proxy connection")
                    continue
                }
                localExits[route.id] = LocalExit(profile, uid, restore, bridge)
            }
            keep += route.id
        }
        retireSocksExcept(keep)
        return LinkPicker.Result(picked.links - blocked.keys, picked.remember, blocked)
    }

    private fun identity(pkg: String) = AppIdentity.read(packageManager, pkg)

    /** An earlier running profile also respects a newer signer observed for one of its grants. */
    private fun verifiedIdentity(setup: Setup, pkg: String, observed: InstallState? = null): AppIdentity? {
        val saved = store.setup.value
        val previous = if (saved.profile == setup.profile) null else saved.profiles.firstOrNull { it.name == setup.profile }
        val pin = if (saved.profile == setup.profile) saved.appSigners[pkg] else previous?.appSigners?.get(pkg)
        val installed = if (pkg in saved.waiting || pkg in setup.waiting) {
            val p = if (setup.profile == saved.profile) saved.live else previous
            val state = observed ?: installation(pkg)
            val now = System.currentTimeMillis()
            if (p != null && !saved.waitAdmits(p, pkg, now, state) || !setup.waitAdmits(setup.live, pkg, now, state)) return null
            (state as? InstallState.Present)?.identity
        } else if (observed != null) (observed as? InstallState.Present)?.identity else identity(pkg)
        return installed?.takeIf { pin == null || it.accepts(pin) }
    }

    private fun installation(pkg: String) = InstallState.read(packageManager, pkg, includeArchived = true)

    private fun verifiedSetup(setup: Setup): Setup {
        val observed = HashMap<String, InstallState>()
        val resolved = setup.resolveWaiting(System.currentTimeMillis(), { pkg -> installation(pkg).also { observed[pkg] = it } }, effective = true)
        return resolved.checkedApps { pkg -> verifiedIdentity(setup, pkg, observed[pkg]) }
    }

    private fun packagesSharing(pkg: String): Set<String>? =
        runCatching { packageManager.getPackagesForUid(packageManager.getPackageUid(pkg, 0))?.toSet() }.getOrNull()

    /**
     * The apps on Direct that another app of their Android user id keeps inside ([Compiler.Input.blockedKin]). An app that
     * isn't installed shares none; any other failed lookup keeps the app inside instead of reading as "none" and leaving
     * it out with a blocked or routed app of its user id. A restore keeps the set that ran ([FakePool.restoreInput]).
     * Asked whenever a setup is applied, but the tunnel is rebuilt only for a new config: an app installed or removed while
     * connected counts once the user reconnects (shortcut: no package watch; upgrade with a reload on install and removal,
     * judged against what runs, not what is saved, that rebuilds the tunnel when the user ids it leaves out change).
     */
    private fun blockedKin(setup: Setup): Set<String> = Compiler.keptIn(setup) { pkg ->
        try { packageManager.getPackagesForUid(packageManager.getPackageUid(pkg, 0))?.toSet() }
        catch (e: android.content.pm.PackageManager.NameNotFoundException) { emptySet() }
        catch (e: RuntimeException) { null }
    }

    /** The open table's fake-IP block for a reload, while its file is there ([FakePool.keeps]); else the next one, refusing the rest. */
    private fun fakeBlock() = Compiler.nextBlock(lastBlock ?: store.fakeBlock, FakePool.keeps(LookupTable.isOpen(), LookupTable.bytes(filesDir)))

    /** After each engine start with [input], on a [new] block or the one before: caller holds [lock]. */
    private fun phoneDnsStarted(input: Compiler.Input, new: Boolean) {
        dnsLeft = input.fakeBlock.takeIf { Compiler.phoneDnsBarred(input) && privateDnsHost() != null }
        if (new) recheck()
    }

    /**
     * Has Android check this VPN again now. On a new block its Private DNS server has another address, which Android looks up
     * only when it checks. A report counts when it differs from what Android thinks, so one of the two does.
     */
    private fun recheck() = runCatching {
        if (privateDnsHost() == null) return@runCatching
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        cm.allNetworks.filter { cm.getNetworkCapabilities(it)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true }
            .forEach { cm.reportNetworkConnectivity(it, false); cm.reportNetworkConnectivity(it, true) }
    }.onFailure { Log.w(TAG, "recheck: ${logLine(it)}") }


    /** The setup's own SOCKS5 ports, which a bridge or a probe port must not take. */
    private fun socksPorts(setup: Setup): Set<Int> =
        (setup.servers.mapNotNull { it.socks5?.port } + setup.routes.mapNotNull { it.socks5?.port }).toSet()

    /** The app's own way into each exit ([Compiler.PROBE]): a free loopback port and a 24-byte random password. */
    private fun newProbe(): Pair<Int, String> {
        val excluded = socksPorts(store.setup.value)
        repeat(16) {
            val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
            if (port !in excluded) return port to java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ByteArray(24).also { java.security.SecureRandom().nextBytes(it) })
        }
        throw Fail("Could not allocate a local check port")
    }

    /** A separate engine with no command socket, phone tunnel or subscription to the VPN's network updates. */
    private suspend fun checkServer(s: OwnServer, input: Compiler.Input, network: Long): Long? {
        fun checkedInterface() = net.defaultInterface?.takeIf { it.network.networkHandle == network }
        val device = checkNotNull(checkedInterface()?.device)
        val platform = object : PlatformInterface by this@UnbraidVpn {
            override fun openTun(o: TunOptions): Int = error("No tunnel for a server check")
            override fun readWIFIState(): WIFIState? = null
            override fun startDefaultInterfaceMonitor(l: InterfaceUpdateListener) = l.updateDefaultInterface(device.name, device.index, false, false)
            override fun closeDefaultInterfaceMonitor(l: InterfaceUpdateListener) {}
            override fun autoDetectInterfaceControl(fd: Int) {
                check(mayServe() && checkedInterface() != null && protect(fd))
            }
            override fun localDNSTransport() = LocalDns { if (mayServe()) checkedInterface()?.network else null }
        }
        val credentials = newProbe()
        val cache = File.createTempFile("check", ".db", cacheDir)
        try {
            val config = Compiler.serverCheck(s, input.setup.prefs.filter, credentials, cache.path)
            // start() would replace the running engine's command socket. Only the private proxy listens here.
            kotlinx.coroutines.currentCoroutineContext().ensureActive()
            val test = CommandServer(this, platform)
            try {
                test.startOrReloadService(config, OverrideOptions())
                return Probe.responseMs(Compiler.CHECK, credentials, s.ovpn != null)
            } finally {
                runCatching { test.closeService() }
                runCatching { test.close() }
            }
        } finally { cache.delete() }
    }

    /** A libbox peer as plain [TsPeer] values: the status converts each one once, so nothing holds a libbox object. */
    private fun peer(p: io.nekohasekai.libbox.TailscalePeer) = TsPeer(
        p.stableID, p.hostName, p.dnsName, p.os, buildList { val ips = p.tailscaleIPs(); while (ips.hasNext()) add(ips.next()) },
        p.online, p.exitNode, p.exitNodeOption, p.shareeNode, p.lastSeen, p.canReceiveFiles, expired = p.expired,
    )

    /** The command server, started and kept where none runs yet; a start that fails releases the new one, as the teardown would, before it propagates. */
    private fun commandServer() = server ?: CommandServer(this, this).also {
        try { it.start(); server = it } catch (e: Exception) { runCatching { it.closeService() }; runCatching { it.close() }; throw e }
    }

    /** Closes the Tailscale status subscription and the standalone client it came from ([tsClient]). */
    private fun closeTs() {
        shutInbound()
        taildrop.retire() // first: no send or inbox outlives the engine it was admitted on, and none reaches the next one
        runCatching { ts?.close() }; ts = null
        runCatching { tsClient?.disconnect() }; tsClient = null
        if (current === this) inboundGate.noIpv4.value = false // the next engine says it afresh; a late cleanup changes nothing of a newer one's
    }

    /** Drops this instance's Mullvad list hook where [app.unbraid.data.Mullvad.listChanged] still is it; a newer instance's stays. */
    private fun clearMullvadHook() {
        app.unbraid.data.Mullvad.clearListChanged(mullvadHook)
        mullvadHook = null
    }

    /** Stop exposing the retiring endpoint before native replacement starts. */
    private fun withdrawTailscale() {
        state.update { it.copy(tsRouting = null, tsExitNodes = emptyList(), tsLoginUrl = null, tsState = null, tsAnnounced = null) }
        closeTs()
    }

    /** Ends incoming connections, unless this instance is no longer the live one: its late cleanup shuts nothing of a newer one's. */
    private fun shutInbound() { if (current === this) runCatching { closeInbound() }.onFailure { Log.e(TAG, "incoming connections: ${logLine(it)}") } }

    /** The pauses handed to this instance that [handle] hasn't come to yet. */
    private val pausesAhead = PausesAhead(::shutInbound, inboundGate::wake)

    /** This phone's own node, kept while its engine runs: switching on forgets the saved addresses, and no new report need follow. */
    @Volatile private var inboundNode: InboundNode? = null
    /** The saved addresses a reload was last asked for: once each, also when the engine refuses it. Changed under [lock]. */
    private val inboundAsked = Asked()
    /** The choice's count for which the engine was last asked to report its node again: once each. Changed under [lock]. */
    private var inboundAskedAt = -1L
    /** The connection ([session]) Android took away: nothing is let in on it, though its engine may run on for a moment. */
    @Volatile private var revokedSession = -1
    /** Android took this connection's VPN away: nothing sets it up again, only a new connection does. */
    private val taken get() = revokedSession == session

    /**
     * Decides afresh whether the tailnet's devices are let in: the only place that opens. A choice or an address the
     * engine wasn't started with is a reload first. Caller holds [lock].
     */
    private fun letIn() {
        val input = lastInput
        if (input == null || !mayServe()) return
        // Only while something is open and after a refusal: reading the setup waits for a change under way.
        val refused = rejected
        if (inboundGate.running != null && refused != null && refusedShuts(refused, store.settledSetup() to store.accounts.value, applied to appliedAccounts)) {
            shutInbound() // wakes this again, with nothing open
            return
        }
        val choice = store.inboundChoice.value
        val node = inboundNode?.takeIf { choice.choice && it.engine == starts }
        if (node != null && node.generation != choice.generation) {
            if (inboundAskedAt != choice.generation) { inboundAskedAt = choice.generation; inboundGate.ask() } // its report wakes this again
            return
        }
        node?.let { store.inboundSelf(it.id, it.user, it.ip4, it.ip6, it.generation) }
        val wanted = store.inboundSnapshot()?.key
        if (wanted != input.inbound?.key) {
            store.settledSetup() // a change closes and wakes before it is published: the reload must read it, or end after it
            if (inboundAsked.of(wanted ?: emptyList<Any?>())) scope.launch { reload() }
            return
        }
        inboundAsked.of(null)
        if (input.inbound == null) return
        val srv = server ?: return
        // The engine gets both addresses, as it compares them with the node's; connections use IPv4 ([InboundOwner]).
        inboundGate.open(srv::tailnetInboundInstance, {
            // Waits for a change being published. One published later has closed already, and this opening with it.
            val saved = store.settledSetup() to store.accounts.value
            val due = inboundReloadDue(ranRestores != store.restoreGeneration, saved, applied to appliedAccounts)
            inboundMay(lastInput, store.inboundChoice.value, inboundNode, starts).takeIf { !due && mayServe() }
        }) { arm, engine, to -> srv.openTailnetInbound(arm, engine, to.node, to.user, Strings(listOfNotNull(to.ip4, to.ip6))) }
    }

    /** This connection stands and nothing is ending it. */
    private fun mayServe() = current === this && !destroyed && !stopDelivered && pausesAhead.none && revokedSession != session && !holding && state.value.phase == VpnState.Phase.On

    private fun watchTailscale() {
        val mine = session
        val engine = state.value.engine
        // A key saved before Android ended the app is tried now: its wait starts here.
        if (lastInput?.setup?.home?.tsAuthKey != null && tsTry.value == null) tsKeyTry.compareAndSet(null, TsKeyAttempt().also { it.saved = true })
        val keyAttempt = tsKeyTry.value?.takeIf { it.saved }
        val currentEngine = { session == mine && state.value.engine == engine && state.value.tsRouting != null }
        val inboundCurrent = { !destroyed && current === this && currentEngine() } // for what is noted about incoming connections only
        val client = Libbox.newStandaloneCommandClient()
        ts = runCatching {
            client.subscribeTailscaleStatus(object : TailscaleStatusHandler {
                /** The engine start ([starts]) Tailscale was last seen Running on: a sign-in it then wants puts the tailnet's rules in doubt ([TsDns.lost]). */
                private var ranOn: Int? = null

                /** What the engine says of this phone's own node, and whether it lets devices in. */
                private fun noteInbound(ep: io.nekohasekai.libbox.TailscaleEndpointStatus, self: TsPeer?, generation: Long) {
                    val running = ep.backendState == "Running"
                    val node = reportedNode(engine, generation, self, ep.selfUserID)
                    if (!inboundCurrent()) return
                    inboundNode = inboundNode.after(ep.backendState, node)
                    val open = node?.ip4?.takeIf { ep.inbound == INBOUND_OPEN }
                    inboundGate.address.value = open
                    inboundGate.noIpv4.value = running && node == null && !self?.ips.isNullOrEmpty()
                    if (!inboundCurrent()) inboundGate.address.compareAndSet(open, null) // it ended meanwhile
                    // Another node than the engine was started for takes the choice back here: the worker may only see the next report.
                    if (running && self != null && lastInput?.inbound?.let { it.node != self.id || it.user != ep.selfUserID } == true)
                        store.inboundSelf(self.id, ep.selfUserID, node?.ip4.orEmpty(), node?.ip6, generation)
                    if (inboundCurrent()) inboundGate.reported(if (running && node != null) ep.inbound == INBOUND_OPEN else null)
                }

                override fun onError(message: String?) { Log.w(TAG, "tailscale: ${logText(message)}") }
                override fun onStatusUpdate(u: TailscaleStatusUpdate) {
                    if (!currentEngine()) return
                    val asOf = store.inboundChoice.value.generation // before anything of the report is used
                    val token = tsDevices.begin() // a clear from here on wins over this status, which may be an old engine's
                    val it = u.endpoints()
                    if (!it.hasNext()) { tsDevices.forget(); taildrop.retire(); if (inboundCurrent()) { inboundNode = null; inboundGate.address.value = null; inboundGate.noIpv4.value = false }; return }
                    val ep = it.next()
                    val self = ep.self?.let(::peer)
                    val groups = buildList {
                        val gs = ep.userGroups()
                        while (gs.hasNext()) {
                            val g = gs.next()
                            val peers = g.peers()
                            add(TsGroup(g.loginName, g.displayName, buildList { while (peers.hasNext()) add(peer(peers.next())) }))
                        }
                    }
                    val nodes = TsDevices.exitNodes(groups)
                    if (!currentEngine()) return
                    noteInbound(ep, self, asOf)
                    tsDevices.publish(token, TsDevices.directory(ep.backendState, self, groups, ep.networkName, ep.canShareFiles))
                    if (ep.backendState != "Running") taildrop.retire() // not Running: a send and the inbox end now
                    val suffix = Compiler.tsSuffix(ep.magicDNSSuffix)
                    val reported = if (ep.backendState == "Running") suffix else store.tsSuffix
                    // How this phone signed in is decided before the screen hears the status, and before the key is erased
                    // (a key the engine ran with is the fallback answer). The label is written first so the screen finds it.
                    val ran = lastInput?.setup?.home?.tsAuthKey
                    val was = store.tsSignIn
                    val now = TsLogin.signIn(ep.backendState, was, if (keyAttempt != null) TsLogin.KEY else tsTry.value, ran != null)
                    if (now != was) store.tsSignIn = now
                    // The first word of a node with no answer saved is that it needs a sign-in: it is new, until the server takes it.
                    if (was == null && now == TsLogin.NONE && reported == null) runCatching { store.tsNew = true }
                    else if (store.tsNew && TsLogin.joined(ep.backendState, was)) store.tsNew = false
                    val authUrl = if (ep.backendState == "Running") "" else ep.authURL
                    state.update { s ->
                        if (session != mine || s.engine != engine || s.tsRouting == null) s
                        else s.copy(tsLoginUrl = authUrl.ifEmpty { null }, tsState = ep.backendState, tsExitNodes = nodes, tsAnnounced = reported)
                    }
                    // After the state holds Running (the checks read it): a send's peer must still be eligible, the inbox opens.
                    if (ep.backendState == "Running") taildrop.recheck()
                    // Signed in: the key is single-use and no longer needed. Only the key the engine ran with goes: a newer
                    // one saved meanwhile stays.
                    if (ep.backendState == "Running") {
                        tsTry.value = null
                        if (tsKeyTry.value === keyAttempt && ran != null) store.update { st ->
                            if (tsKeyTry.value === keyAttempt && st.home.tsAuthKey == ran) st.copy(home = st.home.copy(tsAuthKey = null)) else st
                        }
                        tsKeyTry.compareAndSet(keyAttempt, null)
                    }
                    // The sign-in pages' way around the exit opens with a sign-in link and closes only once signed in: a
                    // restarted engine reports no link at first, which must not close it (each reload restarts Tailscale).
                    // Compared with what the engine runs and what it refused ([InboundGate.signInDue]).
                    val pending = TsLogin.pending(authUrl, ep.backendState, tsLoginPending)
                    if (pending != tsLoginPending) { tsLoginPending = pending; tsLoginTurns++ }
                    if (ep.backendState == "Running" || ep.backendState == "NeedsMachineAuth") tsLoginApp.value = null // signed in: [letOut] puts the browser back on its route
                    // Retry pending recovery. The speed-test queue checks whether a test still owns the switch.
                    if (ep.backendState == "Running" && store.tsTestFrom != null) SpeedTest.restoreNode()
                    // The tailnet's own DNS rules: read (outside the store's lock) only from a Running engine, kept as the
                    // last known copy ([TsDns.publish]), only while this connection runs (checked again under the store's
                    // lock, so a sign-out meanwhile wins). The setup watcher reloads for a changed copy like any other setting.
                    // The rules are the live tailnet settings of the engine running now (the command server's own instance),
                    // never those of the status object that brought the news, and that engine answers "available": false
                    // unless its Tailscale is Running: a late status of an earlier engine can't confirm a copy.
                    val rules = if (ep.backendState == "Running") TsDns.parse(runCatching { server?.tailscaleDNSConfig(Compiler.TS_TAG) }.getOrNull()) else null
                    val lost = TsDns.lost(ranOn, starts, ep.backendState)
                    if (ep.backendState == "Running") ranOn = starts
                    if (store.setup.value.let { TsDns.publish(it, rules, ep.backendState, true, lost) !== it }) store.update { st -> TsDns.publish(st, rules, ep.backendState, session == mine, lost) }
                    // The tailnet's own domain is only known once signed in: reload so DNS routes it to Tailscale. Rules and
                    // domain are saved first, so one restart takes the sign-in, the domain and the rules together.
                    val suffixChanged = ep.backendState == "Running" && suffix != store.tsSuffix
                    if (suffixChanged) store.tsSuffix = suffix
                    val loginDue = inboundGate.signInDue(lastInput?.tsLoginPending, tsLoginPending, tsLoginTurns, store.setup.value, store.accounts.value, rejected)
                    if (loginDue || suffixChanged) scope.launch { reload() }
                }
            })
        }.onFailure { Log.w(TAG, "tailscale status: ${logLine(it)}"); runCatching { client.disconnect() } }.getOrNull()
        // The standalone client holds a Go context until Disconnect: it is closed with the subscription ([closeTs]).
        tsClient = ts?.let { client }
    }

    /**
     * Polls the NetBird client while the engine runs: its peers and exit nodes for the screens, and its networks
     * for the engine, which reloads when they change (they are known only once NetBird runs).
     */
    private fun watchNetbird() {
        nbWatch = scope.launch {
            val me = coroutineContext[Job]
            val reloads = NbReloads()
            val exitMoves = NbExitMoves()
            var cached: Any? = null
            class Ask(val gen: Int, val account: String, val key: String?)
            while (true) {
                // Taken under the lock: which engine (and account and setup key) this poll is for. Stopping happens here
                // too, so a NetBird turned on again meanwhile keeps this poller instead of losing it.
                val ask = lock.withLock {
                    if (!store.setup.value.netbird) {
                        nbExpiry.clear()
                        if (nbWatch === me) { nbWatch = null; state.update { it.copy(nb = null) } }
                        return@launch
                    }
                    lastInput?.setup?.home?.let { h -> h.nbAccount?.takeIf { it == store.setup.value.home.nbAccount }?.let { Ask(generation, it, h.nbSetupKey) } }
                        // The engine runs no NetBird of this account (rolled back, or not applied yet): nothing of another shows.
                        ?: run { nbExpiry.clear(); state.update { it.copy(nb = null) }; null }
                }
                if (ask == null) { delay(5_000); continue } // the engine doesn't run this account (yet)
                val raw = runCatching { Libbox.netbirdStatus() }.getOrNull()
                val st = NbStatus.parse(raw)
                var moved = false
                lock.withLock {
                    // Applied only to the engine it was asked of: a reload or a change of account since drops it.
                    if (ask.gen != generation || store.setup.value.home.nbAccount != ask.account) return@withLock
                    nbExpiry.poll(ask.account, store.setup.value, st, System.currentTimeMillis() / 1000)
                    state.update { it.copy(nb = st.takeIf { s -> s.state != "off" }) }
                    // Its server doesn't take this phone any more: its rules are asked of nobody until it does again.
                    if (st.needsLogin && !store.setup.value.home.nbRefused) store.update { s -> if (s.home.nbAccount == ask.account) s.copy(home = s.home.copy(nbRefused = true)) else s }
                    // The setup key is used once management takes this phone, even if signal hasn't connected yet.
                    if (st.registered && ask.key != null) {
                        if (store.setup.value.home.nbSetupKey == ask.key) store.update { it.afterNbRegistration(ask.account, ask.key) }
                        // Forget it on a rollback too. Erasing it alone needn't interrupt a start waiting for signal.
                        lastInput?.let { input ->
                            val accepted = input.afterNbRegistration(ask.account, ask.key)
                            if (accepted !== input) {
                                lastInput = accepted
                                lastGood = lastGood?.let { Compiler.compile(accepted) }
                            }
                        }
                    }
                    if (!st.running) return@withLock
                    // Remember the running filter's way before replacing the map that gave it.
                    lastInput?.let(Compiler::nbFilter)?.takeIf { ip -> store.setup.value.let { it.home.netbird && it.home.nbFilter != ip && it.prefs.filter.server()?.ip == ip } }?.let { ip ->
                        store.update { s -> if (s.home.nbAccount == ask.account) s.copy(home = s.home.copy(nbFilter = ip)) else s }
                    }
                    nbNets = st.networks
                    nbExits = st.exitNodes.mapTo(HashSet()) { it.id }
                    val exitMoved = exitMoves.due(lastInput?.let(::withdrawnNbExits).orEmpty().isNotEmpty(), returnedNbExit(), SystemClock.elapsedRealtime())
                    // Kept for the next start (routed from its first packet) and the picker; written only when it changed.
                    val map = listOf(ask.account, st.networks, st.exitNodes.map { it.id to it.name })
                    if (map != cached && raw != null && store.saveNbMap(ask.account, raw)) cached = map
                    val dns = st.dnsRoutes
                    val home = store.setup.value.home
                    // A name that is new, or answered by other servers, doesn't wait as long as a network that is gone.
                    fun answers(l: List<app.unbraid.data.TsDnsRoute>) = l.map { r -> r.names to r.servers.map { it.addr } }
                    val nets = movedNb()
                    val named = if (nets) answers(dns) != answers(home.nbDns) else dns != home.nbDns
                    val due = (nets || named) && lastInput?.let { reloads.due(it.nbNets, nbNets, SystemClock.elapsedRealtime(), named) } == true
                    moved = exitMoved || nets && due
                    // Its own DNS rules, saved before the reload is asked for, so that one restart takes both; else they wait with its networks,
                    // and a name NetBird answers already keeps its rule.
                    if (home.nbRefused || dns != home.nbDns && due) store.update { s -> if (s.home.nbAccount == ask.account) s.copy(home = s.home.copy(nbDns = dns, nbRefused = false)) else s }
                }
                if (moved) scope.launch { reload() } // not awaited: a slow provider never holds up the next poll
                delay(5_000)
            }
        }
    }

    /** Counts connections, as one ends ([stopEngine]) and as one starts from off: a stop from outside applies only to the one it was sent for. */
    @Volatile private var session = 0
    /**
     * Android or the engine ended the connection: said, like a failed connect, unless that one had already ended.
     * [mine]: the connection it is about, taken at once: a stop and a new connect may be handled before this gets the lock.
     */
    private fun stoppedOutside(why: String, revoked: Boolean = false, mine: Int = session) {
        // A revoke also ends the blocking tunnel that took over meanwhile ([lose]) and a pause that was being set up
        // ([onRevoke]); the engine stopping for them doesn't.
        scope.launch { lock.withLock {
            val phase = state.value.phase
            if (stopEnds(phase, session == mine, revoked, lost != null && lostFrom == mine, revokedBySystem)) teardown(why)
        } }
    }

    /** Stops the engine and the tunnel; the service itself stays. Caller holds [lock]. */
    private fun stopEngine(keepTun: Boolean = false) {
        shutInbound()
        if (lost != null && !keepTun) getSystemService(NotificationManager::class.java).cancel(2) // its alert is over too
        lost = null; losses = 0
        watch?.cancel(); watch = null
        taildropWatch?.cancel(); taildropWatch = null
        receiveGate.off()
        health?.cancel(); health = null
        pool?.cancel(); pool = null; exhaustedSaid = false
        stopWifiTrust()
        wifiNames.stop()
        state.update { it.copy(notAnswering = emptySet(), tsRouting = null, tsExitNodes = emptyList()) }
        generation++
        session++
        retry?.cancel(); retry = null; retryTicket++; retries = 0; retrying = emptyMap(); net.onChange = null; refusals = emptyMap(); gone = emptyMap(); failing = emptySet(); dnsRoute = null; dnsLeft = null
        closeTs()
        tsDevices.forget()
        stopPing() // the engine that answers a ping goes with it
        nbWatch?.cancel(); nbWatch = null
        nbExpiry.clear()
        state.update { it.copy(nb = null) }
        tsLoginPending = false; tsLoginApp.value = null
        inboundAsked.of(null)
        holding = false
        tunPolicy = null
        restarting = false
        closeEngine()
        closeSocks()
        if (!keepTun) { runCatching { tun?.close() }; tun = null; blocks = false }
        openTable(false)
        forgetLookups(this)
        net.stop()
        installRetry?.cancel(); installRetry = null
        clearMullvadHook()
        applied = null; rejected = null; lastGood = null; builtInstalls = -1; lastInput = null; probe = null; links = emptyMap(); appliedAccounts = emptyMap()
        running = null; tags = emptyMap(); tunnelDns = emptyMap(); tcpOnly = emptySet()
    }

    /** Caller holds [lock]. A failed automatic start has its own [reconnect] notice. */
    private fun teardown(why: String?, reconnect: String? = null) {
        val error = if (why != null && taken) TAKEN else why // not what failed because of it
        AfterUpdate.off(this)
        cancelResume()
        stopEngine()
        state.value = VpnState(error = reconnect ?: error)
        // A failure in the background (resume after a pause, a revoked account) must not pass unnoticed.
        if (error != null) alert(error)
        // The service goes once no command is pending: a connect after this one keeps it and its notification.
        stopWanted = true
        main.post(::stopIfIdle)
    }

    /** The alarm's way in: which pause to end, and the end it was set for, so the start it brings can prove its own. */
    private fun resumeIntent(wake: Long, flags: Int) = PendingIntent.getBroadcast(this, 4, Intent(this, Resume::class.java).putExtra(EXTRA_PAUSE, pauses).putExtra(EXTRA_WAKE, wake), PendingIntent.FLAG_IMMUTABLE or flags)

    /** Wakes this process at [wake] ([EXTRA_WAKE]); true when the alarm is exact. Caller holds [lock]. */
    private fun scheduleResume(wake: Long): Boolean {
        val am = getSystemService(AlarmManager::class.java)
        val at = resumeIntent(wake, PendingIntent.FLAG_UPDATE_CURRENT)
        val exact = am.canScheduleExactAlarms() && runCatching { am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, wake, at) }.isSuccess
        if (!exact) am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, wake, at)
        return exact
    }

    /**
     * Arms again the end a kept pause's note names, for a pause no alarm will end any more: the resume set for it was
     * delivered to an instance that ended before [handle] could act on it ([onDestroy], or a callback of another pause).
     * The note is then all that is left of that end, and it is armed under this process's own numbering, so the start it
     * brings reads as that pause's end and never as Android's own ([resumeIntent]). Caller holds [durable]; false when
     * nothing could be armed, and the pause must end instead ([endHeld]).
     */
    private fun rearmHeld(wake: Long): Boolean {
        if (wake <= 0) return false
        // The start an armed end brings must read as a pause's, never as Android's own ([resumeIntent], [handle]): a
        // process that noted none yet numbers this one, and every later pause counts on from it.
        if (pauses == 0) pauses = 1
        return runCatching { scheduleResume(wake) }.isSuccess
    }

    /**
     * Ends a pause whose end nothing will wake, and says so: its notice goes, the app is off, and the existing notice
     * offers the reconnect the pause's own resume no longer will. Caller holds [durable], so a Stop handed here either
     * ended the pause before this runs or finds it already gone.
     */
    private fun endHeld() {
        endPause()
        if (state.value.phase != VpnState.Phase.Off) state.value = VpnState()
        AfterUpdate.tell(this, AfterUpdate.RESUME)
    }

    /** The notice a pause that outlived its service left; gone with the pause it speaks for. Called under [durable] ([endPause]) and without it: a cancel needs no lock. */
    private fun cancelPausedNotice() { getSystemService(NotificationManager::class.java).cancel(PAUSED_ID) }

    /** Ends the durable pause: its note, its alarm and the notice it left. Caller holds [durable]. */
    private fun endPause() {
        PauseNote.clear(this)
        cancelPausedNotice()
        runCatching { PendingIntent.getBroadcast(this, 4, Intent(this, Resume::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE) }
            .getOrNull()?.let { getSystemService(AlarmManager::class.java).cancel(it) }
    }

    /** Ends a pause: no resume of its own, no note and no alarm for it. Callers hold [lock], except [onStartCommand]'s refused start. */
    private fun cancelResume() {
        resume?.cancel(); resume = null
        synchronized(durable) { endPause() }
    }

    /**
     * A pause's timed resume. The alarm wakes this receiver rather than starting the service itself, so the app runs even
     * when Android refuses the start (the process that paused was replaced by an update or ended meanwhile): the user is
     * then told, instead of the VPN staying off unseen.
     */
    class Resume : android.content.BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            synchronized(durable) { if (PauseNote.stopped(ctx)) { PauseNote.clear(ctx); return } }
            // The end it was set for goes with it: the service checks it against the pause's own note ([handle]).
            val pause = intent.getIntExtra(EXTRA_PAUSE, 0)
            val wake = intent.getLongExtra(EXTRA_WAKE, 0L)
            runCatching { ctx.startService(Intent(ctx, UnbraidVpn::class.java).putExtra(EXTRA_PAUSE, pause).putExtra(EXTRA_WAKE, wake)) }
                // Said only of a pause still noted and reached: an alarm of one since stopped, resumed by hand or
                // replaced is no resume that failed, and this receiver outlives the service that set it.
                .onFailure { if (pause != 0 && due(ctx, wake)) AfterUpdate.tell(ctx, AfterUpdate.RESUME) }
        }

        /** Whether the pause this alarm was set for is still noted and reached. Read with the Stop that would clear it. */
        private fun due(ctx: Context, wake: Long): Boolean = synchronized(durable) {
            if (wake > 0) PauseNote.due(ctx, wake) else PauseNote.due(ctx)
        }
    }

    /**
     * Whether [p] is a pause this instance runs itself: one it times ([resume]), or one until resumed by hand, which
     * only a running service holds — it leaves no note to outlive the service ([PauseNote]), so nothing timed can end
     * or replace it by waking. A start that finds one keeps it: its notice stays, and an alarm of an older pause
     * neither promotes nor ends it. A pause noted with no timer of this instance's ([onDestroy]) is not one; it is
     * taken up again for its noted end ([pause]).
     */
    private fun pausedLive(p: VpnState) = p.phase == VpnState.Phase.Paused &&
        (resume != null || (p.pausedUntil == 0L && synchronized(durable) { PauseNote.wake(this) == null }))

    private fun resumeTimed(resume: () -> Unit) {
        PauseNote.resumeDue(vpnReady(), resume = resume, keepPaused = {
            cancelResume()
            pause(0, again = true, wakeAt = null)
        })
    }

    /** Traffic leaves without the VPN until resumed, by hand or after [minutes]. Caller holds [lock]. */
    private fun pause(minutes: Int) = pause(if (minutes > 0) minutes * 60_000L else 0L, again = false, wakeAt = null)

    /**
     * Pauses for [ms] (0: until resumed by hand). [again]: a pause Android's own start found noted ([PauseNote]), in a
     * new process with no engine running, or the one this instance left to outlive its service. Its end is noted and its
     * alarm set before the engine stops, so a kill at any point after leaves a restart that pauses on, or reconnects.
     */
    private fun pause(ms: Long, again: Boolean, wakeAt: Long?) {
        val phase = state.value.phase
        if (if (again) phase != VpnState.Phase.Off && phase != VpnState.Phase.Paused else phase != VpnState.Phase.On) return
        AfterUpdate.off(this) // paused by the user: an update never turns it back on
        // Read now: what the pause notice promises (apps offline or not) depends on them.
        val flags = if (again) PauseNote.flags(this, state.value) else state.value.flags(isAlwaysOn, isLockdownEnabled)
        // A pause restored keeps the start it already had, so its countdown doesn't begin again.
        val began = state.value.takeIf { again }?.pausedAt?.takeIf { it > 0 }
        val pause = ++pauses
        // One deadline on the clock that counts sleep and ignores clock changes, for the coroutine and the alarm alike; a
        // noted one ([wakeAt]) kept as it was, so a pause restored after a kill never ends later.
        val wake = wakeAt ?: if (ms > 0) SystemClock.elapsedRealtime() + ms else 0L
        val until = if (wake > 0) System.currentTimeMillis() + (wake - SystemClock.elapsedRealtime()) else 0L
        // Only a pause with an end is noted: one until resumed by hand, kept by a note that couldn't be cleared, would never end.
        // Under [durable] with the alarm: a Stop or a revoke that invalidates them either ends this pause before they are
        // written, or clears them after. One it ended, even a restored one, is not recorded or scheduled again.
        val exact = synchronized(durable) {
            if (stopDelivered || revokedBySystem) { endPause(); return }
            if (wake > 0) PauseNote.note(this, wake, flags) else PauseNote.clear(this)
            // The coroutine stalls while the phone sleeps; this alarm wakes this process so background traffic doesn't
            // stay unprotected. On time when Android allows exact alarms; otherwise it may come somewhat later, and the
            // notice says so.
            wake <= 0 || scheduleResume(wake)
        }
        if (!again) stopEngine()
        // Never a Stop's: one handed to this instance and still queued ends this pause too, whoever set it ([onDestroy]).
        stopWanted = false
        // Short steps against the elapsed clock: a single delay doesn't count while the phone sleeps.
        if (wake > 0) resume = scope.launch {
            while (SystemClock.elapsedRealtime() < wake) kotlinx.coroutines.delay((wake - SystemClock.elapsedRealtime()).coerceIn(1, 15_000))
            // A Stop or a revoke handed to this instance meanwhile ends the pause: this timer connects past neither.
            lock.withLock { if (state.value.phase == VpnState.Phase.Paused && pauses == pause && !stopDelivered && !revokedBySystem) resumeTimed { connect(AfterUpdate.RESUME) } }
        }
        val paused = VpnState(VpnState.Phase.Paused, pausedUntil = until, pausedAt = began ?: System.currentTimeMillis(), pausedAbout = !exact, lockdown = flags.lockdown, alwaysOn = flags.alwaysOn)
        cancelPausedNotice() // the service's own notice, under its own id, speaks for the pause from here
        getSystemService(NotificationManager::class.java).notify(1, pausedNotice(paused))
        // Last: whoever sees Paused (a resume refused for lack of consent) finds the alarm and notice to cancel.
        state.value = paused
    }

    /** The notice of pause [p]: until when, on time or about. */
    private fun pausedNotice(p: VpnState): Notification {
        val at = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(p.pausedUntil))
        return notification(if (p.pausedUntil <= 0) "Paused" else if (!p.pausedAbout) "Paused until $at" else "Paused until about $at", paused = p)
    }

    /**
     * The pause a service that ended before showing it left only its note of ([onDestroy]): its end on the elapsed clock
     * put on the wall clock, with the flags noted then. About: nothing certifies an exact alarm for a pause
     * no instance is timing.
     */
    private fun restated(held: Long): VpnState {
        val now = System.currentTimeMillis()
        return PauseNote.flags(this, VpnState(VpnState.Phase.Paused, pausedUntil = now + (held - SystemClock.elapsedRealtime()), pausedAt = now,
            pausedAbout = true))
    }

    override fun onRevoke() {
        val mine = session
        revokedSession = mine // first: a start that finds the note gone finds this too
        kept.forget()
        shutInbound() // before the pause's own cleanup, which may wait
        // Read by the cleanup, which may be all that is left of this instance: the pause ends here, with its note and
        // its alarm. Not of an instance that is no longer the live one: a late revoke ends no newer pause.
        synchronized(durable) { if (current === this) { revokedBySystem = true; endPause() } }
        stoppedOutside(TAKEN, revoked = true, mine = mine)
    }

    override fun onDestroy() {
        // Killed without teardown: never leave a tunnel or an "On" state behind. Cleanup waits for whatever holds the
        // lifecycle lock (a connect finishing its provider calls), so nothing it starts afterwards survives.
        destroyed = true
        shutInbound()
        receiveGate.off() // first: the retirements and the cleanup below may wait, an upload must not finish meanwhile
        if (current === this) { current = null; tsLoginApp.value = null } // what would end a browser's way out goes with this
        taildrop.retire()
        runCatching { unregisterReceiver(installed) }
        asked.update { a -> a?.takeIf { it.n > delivered } } // what it was handed it never will; newer ones go to the next
        // The local timer goes with the scope. A timed pause keeps its note and alarm, which the cleanup decides on: the
        // tunnel it would have protected is already down ([pause]), and Android ending the service ends neither.
        scope.cancel()
        ReceiveNotice.clear(this)
        notice.close() // after the scope; waits for a post already running, and nothing posts after it
        stopWifiTrust()
        wifiNames.stop()
        val before = cleanup
        cleanup = bg.launch {
            before?.join() // an older instance's cleanup first, so it can never undo a newer engine's files
            lock.withLock {
                // Whatever this instance still had waiting (provider answers, a stop from outside) is about its own connection.
                generation++
                session++
                closeTs(); tsDevices.forget() // killed without stopEngine: no list outlives its engine
                nbExpiry.clear()
                receiveGate.off() // again, after any reload that was running when onDestroy closed it
                // Closing the command server alone leaves a running engine (and its own copy of the tunnel) alive.
                closeEngine()
                runCatching { server?.close() }
                closeSocks()
                server = null
                runCatching { tun?.close() }; tun = null
                stopWifiTrust()
                wifiNames.stop()
                net.onNetworkMoved = null
                clearMullvadHook()
                net.quit()
                openTable(false)
                forgetLookups(this@UnbraidVpn)
                failing = emptySet()
                probe = null; links = emptyMap(); running = null; tags = emptyMap(); tunnelDns = emptyMap(); tcpOnly = emptySet()
                // A timed pause still noted, that no Stop and no revoke ended, outlives the service: its note and alarm
                // carry it to its own end, so the start the alarm brings still finds it ([handle]), and its notice stays
                // under its own id so the user can still see the pause and disconnect. Its numbering is left as it is:
                // only that pause's own end counts, and no pause is reset here. The note, not a timer of this instance's,
                // is what a pause is kept by: a service Android started on a stale callback owns none, and must not end
                // one that another instance left. Anything else ends with the service, as it always did.
                // Under [durable]: the decision and its notice are one with the Stop that would invalidate them, so a
                // Stop already handed here never races a notice left for a pause it ended.
                synchronized(durable) {
                    val paused = state.value
                    // Read once: the note's end alone says whether this pause still outlives the service, and by when.
                    val held = PauseNote.wake(this@UnbraidVpn) ?: 0L
                    // A pause holds also when this instance never ran the command that would have said so (Android ended
                    // it first): its state says Off, and its note is all it was left of that pause.
                    val noted = when (paused.phase) {
                        VpnState.Phase.Paused -> paused.pausedUntil > 0
                        VpnState.Phase.Off -> true
                        else -> false
                    }
                    val kept = noted && held > 0 && !stopDelivered && !revokedBySystem
                    // No timer of this instance will resume the pause: its end has come already, and the alarm set for it
                    // was delivered to this instance, or this instance never ran the command that would have taken it up
                    // and its state still says Off, with the note alone left of the pause. Either way that same end is
                    // armed again from the note before the pause is kept, or the pause ends and says so, rather than
                    // outlive the service with nothing to wake it.
                    val needsArm = kept && (paused.phase == VpnState.Phase.Off || held <= SystemClock.elapsedRealtime())
                    if (!kept) {
                        cancelResume() // its note, its alarm and its notice go with the pause they speak for
                        if (state.value.phase != VpnState.Phase.Off) state.value = VpnState()
                    } else if (needsArm && !rearmHeld(held)) endHeld()
                    else {
                        // An instance that never showed the pause (a new one Android ended before its command ran) shows
                        // it from the note, which is what a start the alarm brings finds too ([handle]).
                        val shown = if (paused.phase == VpnState.Phase.Paused) paused else restated(held)
                        if (shown !== paused) state.value = shown
                        getSystemService(NotificationManager::class.java).notify(PAUSED_ID, pausedNotice(shown))
                    }
                }
                AfterUpdate.off(this@UnbraidVpn)
            }
        }
        super.onDestroy()
    }

    // ---- trusted Wi-Fi reader -------------------------------------------------------------------

    /**
     * Watches system location being switched on/off while the reader is active. Permission revocation kills the app
     * process on Android, and grants come from the app's own screen (which sends [ACTION_FLAGS] to refresh).
     */
    private val wifiLocationReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            val mine = synchronized(wifiLock) { if (destroyed || !wifiWatching) null else wifiSession } ?: return
            scope.launch { refreshWifiTrust(reregisterIfUnknown = true, session = mine) }
        }
    }

    /**
     * Watches the "Pause on trusted Wi-Fi" switch, list, home peer, and active underlying network ([AutoSwitch.net])
     * directly (never waits for the debounced settings watcher). Registers the location-bearing Wi-Fi callback and
     * location-mode receiver only while the switch is on, so users who leave it off never ask Android for location info.
     */
    private fun startWifiTrust() {
        wifiWatch?.cancel()
        val mine = synchronized(wifiLock) {
            if (destroyed) return
            wifiWatching = true
            ++wifiSession
        }
        wifiWatch = combine(
            store.setup.map { Triple(it.home.pauseOnWifi, it.home.trustedWifi, it.home.wg?.publicKey) }.distinctUntilChanged(),
            AutoSwitch.net,
        ) { _, _ -> }.onEach {
            refreshWifiTrust(session = mine)
        }.launchIn(scope)
    }

    private fun stopWifiTrust() {
        wifiWatch?.cancel(); wifiWatch = null
        synchronized(wifiLock) {
            wifiWatching = false
            wifiSession++
            unregisterWifiReader()
            trusted = null
            trustedNet = null
            markerServed = false
            resetDue = false
            if (current === null || current === this) wifiStatus.value = WifiStatus()
        }
    }

    /** Caller holds [wifiLock]. Registers the location-mode receiver and Wi-Fi callback if not already active. */
    private fun registerWifiReader() {
        if (!wifiLocationRegistered) {
            wifiLocationRegistered = runCatching {
                registerReceiver(
                    wifiLocationReceiver,
                    android.content.IntentFilter(LocationManager.MODE_CHANGED_ACTION),
                    RECEIVER_NOT_EXPORTED,
                )
            }.isSuccess
        }
        if (wifiCallback == null) registerWifiCallback()
    }

    /** Caller holds [wifiLock]. */
    private fun registerWifiCallback() {
        val cb = object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val change = synchronized(wifiLock) {
                    if (wifiCallback !== this) return
                    val info = caps.transportInfo as? WifiInfo
                    val handle = network.networkHandle
                    val seen = WifiTrust.Seen(handle, WifiTrust.name(info?.ssid), WifiTrust.secured(info?.currentSecurityType ?: WifiInfo.SECURITY_TYPE_UNKNOWN))
                    wifiSeen = wifiSeen + (handle to seen)
                    recomputeWifiTrust()
                }
                if (change != null) pushWifiState(change)
            }

            override fun onLost(network: Network) {
                val change = synchronized(wifiLock) {
                    if (wifiCallback !== this) return
                    wifiSeen = wifiSeen - network.networkHandle
                    recomputeWifiTrust()
                }
                if (change != null) pushWifiState(change)
            }
        }
        wifiCallback = cb
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        if (runCatching { cm.registerNetworkCallback(req, cb) }.isFailure) {
            wifiCallback = null
        }
    }

    /** Caller holds [wifiLock]. */
    private fun unregisterWifiCallback() {
        val cb = wifiCallback
        wifiCallback = null
        wifiSeen = emptyMap()
        if (cb != null) runCatching { cm.unregisterNetworkCallback(cb) }
    }

    /** Caller holds [wifiLock]. */
    private fun unregisterWifiReader() {
        // An owed reset outlives the reader stopping; a new engine clears it when it starts.
        unregisterWifiCallback()
        if (wifiLocationRegistered) {
            wifiLocationRegistered = false
            runCatching { unregisterReceiver(wifiLocationReceiver) }
        }
    }

    private fun refreshWifiTrust(reregisterIfUnknown: Boolean = false, session: Int? = null) {
        val change = synchronized(wifiLock) {
            if (destroyed || !wifiWatching || (session != null && wifiSession != session)) return
            if (!store.setup.value.home.pauseOnWifi) {
                unregisterWifiReader()
            } else {
                val hadCallback = wifiCallback != null
                if (wifiCallback == null || !wifiLocationRegistered) registerWifiReader()
                // If location or permissions were just turned on while already on Wi-Fi, re-register once so Android
                // delivers a fresh WifiInfo instead of keeping the earlier <unknown ssid>.
                if (reregisterIfUnknown && hadCallback && wifiCallback != null) {
                    val current = currentWifi()
                    if (current != null && wifiSeen[current]?.name == null && canReadWifiName()) {
                        unregisterWifiCallback()
                        registerWifiCallback()
                    }
                }
            }
            recomputeWifiTrust()
        }
        if (change != null) pushWifiState(change)
    }

    private fun currentWifi() = AutoSwitch.net.value?.let { WifiTrust.currentWifi(it.kind, it.id) }

    private fun hasPermission(permission: String) =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    private fun hasLocalNetwork() =
        android.os.Build.VERSION.SDK_INT < 37 || hasPermission(app.unbraid.ui.LOCAL_NETWORK)

    private fun isLocationEnabled() =
        runCatching { getSystemService(LocationManager::class.java)?.isLocationEnabled == true }.getOrDefault(false)

    private fun canReadWifiName() =
        hasPermission(Manifest.permission.ACCESS_FINE_LOCATION) &&
            hasPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) &&
            isLocationEnabled()

    /**
     * A change in trust: [lost] when the trusted Wi-Fi ended, [flipped] when the pause itself started or ended rather
     * than moving between two trusted Wi-Fi networks with the pause kept.
     */
    private class WifiChange(val lost: Boolean, val flipped: Boolean)

    /**
     * Caller holds [wifiLock]. Updates [trusted] and returns whether trust was lost or gained, the trusted network
     * changed under it, or null if unchanged.
     */
    private fun recomputeWifiTrust(): WifiChange? {
        val home = store.setup.value.home
        val on = home.pauseOnWifi
        val fine = on && hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        val background = on && hasPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        val locationOn = on && isLocationEnabled()
        val lan = on && hasLocalNetwork()
        val runningKey = lastInput?.setup?.home?.wg?.publicKey
        val samePeer = runningKey != null && runningKey == home.wg?.publicKey
        // The engine that is running routes by its own config: a switch turned on whose reload failed leaves one that
        // still sends home traffic through WireGuard, so the saved setting alone decides nothing.
        val runningPause = lastInput?.setup?.home?.pauseOnWifi == true
        val observing = wifiCallback != null && wifiLocationRegistered
        // Clear cached names whenever location access is unavailable so a later re-enable needs a fresh read.
        wifiSeen = WifiTrust.keepSeen(wifiSeen, fine, background, locationOn)
        val current = currentWifi()
        val seen = WifiTrust.seenFor(wifiSeen, current)
        val next = if (!wifiWatching) null else WifiTrust.decide(
            on, runningPause, home.trustedWifi, fine, background, locationOn, lan, samePeer, observing, seen, current,
        )
        val was = trusted
        resetDue = WifiTrust.resetDueAfter(was, trustedNet, next, current, markerServed, resetDue)
        val diff = next != was || (next != null && current != trustedNet)
        trusted = next
        trustedNet = current
        if (!destroyed) {
            wifiStatus.value = if (!wifiWatching || !on) WifiStatus() else WifiStatus(
                paused = next != null,
                wifi = current != null,
                name = seen?.name,
                secure = seen?.secure == true,
            )
        }
        return if (!diff) null else WifiChange(next == null, flipped = (was != null) != (next != null))
    }

    /** Caller holds [lock]. Never call the engine while holding [wifiLock]. */
    private fun payWifiResetLocked() {
        val srv = server ?: return
        val paid = synchronized(wifiLock) {
            val live = !destroyed && !stopDelivered && !revokedBySystem && state.value.phase == VpnState.Phase.On
            // Claim the owed reset before the engine call, so a refresh in between cannot pay it twice.
            WifiTrust.payReset(resetDue, markerServed, live).also { if (it) resetDue = false }
        }
        if (!paid) return
        if (runCatching { srv.resetNetwork() }.isFailure) synchronized(wifiLock) { resetDue = true }
        else synchronized(wifiLock) { if (trusted == null && !resetDue) markerServed = false }
    }

    /** Recomputes [trusted] for the installed engine and notifies it directly. Caller holds [lock]. */
    private fun syncWifiTrustLocked() {
        val change = synchronized(wifiLock) { recomputeWifiTrust() }
        runCatching { server?.updateWIFIState() }
        payWifiResetLocked()
        // A pause that started or ended does not wait for the watcher: a restore or a rotation consumes the change here,
        // so the running notice is re-posted now, as [pushWifiState] does, in the running setup's own words.
        if (change?.flipped == true && state.value.phase == VpnState.Phase.On && !holding) notify(lastInput?.setup ?: store.setup.value, keepAlert = true)
    }

    /** Tells the running engine to read [readWIFIState] again under [lock], so it never races engine replacement. */
    private fun pushWifiState(change: WifiChange) {
        // Losing trust may not wait for [lock].
        if (change.lost) runCatching { server?.updateWIFIState() }
        scope.launch {
            lock.withLock {
                if (!destroyed && lastInput != null) {
                    runCatching { server?.updateWIFIState() }
                    payWifiResetLocked()
                    // A pause that started or ended reads in the running notice at once, as the engine was just told, in
                    // the running setup's own words. Only a running tunnel has one, a hold alert is no pause text, and
                    // the pause change keeps the problem alert it finds.
                    if (change.flipped && state.value.phase == VpnState.Phase.On && !holding) notify(lastInput?.setup ?: store.setup.value, keepAlert = true)
                }
            }
        }
    }

    // ---- notification -------------------------------------------------------------------------

    private fun notification(text: String, paused: VpnState? = null): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Connection", NotificationManager.IMPORTANCE_LOW))
        fun service(code: Int, i: Intent) = PendingIntent.getService(this, code, i.setClass(this, UnbraidVpn::class.java), PendingIntent.FLAG_IMMUTABLE)
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        // Pausing and disconnecting turn protection off, so neither works from the lock screen; resuming does.
        val action = if (paused != null) Notification.Action.Builder(null, "Resume", service(2, Intent(ACTION_RESUME))).build()
        else Notification.Action.Builder(null, "Pause 15 min", service(3, Intent(ACTION_PAUSE).putExtra(EXTRA_MINUTES, 15))).setAuthenticationRequired(true).build()
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle(if (paused != null) "$APP paused" else APP)
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(action)
            .apply { if (offersDisconnect(paused?.alwaysOn ?: alwaysOnNow())) addAction(Notification.Action.Builder(null, "Disconnect", service(1, Intent(ACTION_STOP))).setAuthenticationRequired(true).build()) }
            .build()
    }

    private fun alert(text: String) = problem(this, text, "$APP is off", 2)

    private fun notify(setup: Setup, keepAlert: Boolean = false) {
        // Only websites whose rule applies, by the tailnet domain the running config was compiled with, and rules that are on.
        val reported = lastInput?.tsSuffix
        val sites = app.unbraid.data.Sites.applied(setup, reported = reported)
        // The profile in use first: a switch made by itself ([AutoSwitch]) shows here, without a sound. The paused Home
        // tunnel is said too, never the Wi-Fi it is paused on.
        val live = state.value.servers
        val routes = setup.activeRoutes.map { r ->
            // [setup] can be the one the engine was given, from before a rename.
            noticeRoute(setup, r.copy(customName = store.setup.value.route(r.id)?.customName), live, setup.apps.count { it.value == r.id } + sites.count { it.value == r.id } + setup.rules.count { it.on && it.to == r.id })
        }
        notice(runningNoticeText(setup, routes, homePaused = trusted != null), keepAlert)
    }

    /** The running notice says [text]; a problem alert from before goes, unless [keepAlert] says this change is no news. */
    private fun notice(text: String, keepAlert: Boolean = false) {
        if (!keepAlert) getSystemService(NotificationManager::class.java).cancel(2)
        getSystemService(NotificationManager::class.java).notify(1, notification(text))
    }

    // ---- PlatformInterface ----------------------------------------------------------------------

    override fun openTun(o: TunOptions): Int {
        val policy = tunPolicy ?: error("VPN service is stopping")
        fun checkPolicy() {
            if (destroyed || tunPolicy !== policy) error("VPN service changed")
            if (taken) error("VPN taken away")
            policy.restore?.let(::requireCurrent)
        }
        checkPolicy()
        // The config has nothing of IPv6: no address, no route and no exclusion.
        check(listOf(o.inet6Address, o.inet6RouteAddress, o.inet6RouteExcludeAddress).none { it.hasNext() }) { "The tunnel takes IPv4 only" }
        val counted = installs.get() // before any user id is read: an app installed after this one gets a new tunnel
        val requested = buildList { if (o.autoRoute) o.excludePackage.forEachString { add(it) } }
        val setup = policy.input?.setup
        fun allowed(pkg: String) = pkg == packageName || setup != null && pkg !in policy.input?.socksCompanions.orEmpty() &&
            Compiler.mayExclude(setup, pkg, packagesSharing(pkg)) { verifiedIdentity(setup, it) }
        val out = requested.filter(::allowed)
        val spec = TunSpec(
            mtu = o.mtu,
            addresses = tunAddresses(o.inet4Address.toList()) + o.inet6Address.toList(),
            dns = buildList { if (o.autoRoute) o.dnsServerAddress.forEachString { add(it) } },
            // From the input being started, not saved settings: a DNS permission the engine refused stays refused here too.
            search = if (o.autoRoute) Compiler.searchDomains(policy.input) else emptyList(),
            routes = if (o.autoRoute) o.inet4RouteAddress.toList().ifEmpty { listOf("0.0.0.0" to 0) } + o.inet6RouteAddress.toList() else emptyList(),
            excluded = if (o.autoRoute) o.inet4RouteExcludeAddress.toList() + o.inet6RouteExcludeAddress.toList() else emptyList(),
            only = buildList { if (o.autoRoute) o.includePackage.forEachString { add(it) } },
            leftOut = out,
        )
        var swapped = false // the last tunnel built left out other apps than the one it replaced
        val refused = HashSet<String>() // the apps the last Builder didn't agree to leave out: they stay inside
        // Told only what [TunSpec] holds: what isn't in there isn't compared either.
        fun builder(t: TunSpec) = Builder().setSession("$APP").setMetered(false).setMtu(t.mtu).also { b ->
            t.addresses.forEach { (ip, bits) -> b.addAddress(ip, bits) }
            t.dns.forEach { b.addDnsServer(it) }
            t.search.forEach { b.addSearchDomain(it) }
            t.routes.forEach { b.addRoute(it.ipPrefix()) }
            t.excluded.forEach { b.excludeRoute(it.ipPrefix()) }
            t.only.forEach { runCatching { b.addAllowedApplication(it) } }
            t.leftOut.forEach { if (runCatching { b.addDisallowedApplication(it) }.isFailure) refused += it }
        }
        fun userIds() = out.associateWith(::uidOf).filterValues { it >= 0 }
        // The user id each has before the tunnel is built: what Android is about to leave out.
        val ids = userIds()
        fun establish(excluded: List<String>): android.os.ParcelFileDescriptor {
            refused.clear()
            val builder = builder(spec.copy(leftOut = excluded))
            checkPolicy()
            blocks = false // Android may already have replaced it when a check below fails
            val pfd = builder.establish() ?: error("VPN permission revoked")
            swapped = leftOut.isNotEmpty() && excluded != leftOut // closed a moment ago, Android may still have the old one
            try { checkPolicy() } catch (e: Exception) {
                // Android has replaced the old tunnel with this one: closed now, apps would be outside until the next. Kept,
                // with no engine behind it, until [lose] or a new start replaces it; closed only when stopping or taken away.
                if (destroyed || taken || tunPolicy !== policy) pfd.close() else {
                    runCatching { tun?.close() }; tun = pfd; leftOut = excluded
                    // So the blocking tunnel can leave out the same ones, checked again there: else Android swaps with a gap.
                    knownIds.putAll(ids.filterKeys { it in excluded })
                }
                throw e
            }
            return pfd
        }
        // Android turns the apps to leave out into user ids only when that list changes: with the same names it keeps the
        // old ids, so an app installed again (with a new user id) would stay inside. Then the tunnel is first built with
        // those apps inside (the safe side, for an instant), so the real list is a change and is read afresh.
        // Each app's user id is remembered from every tunnel built, also while it was away: one back with another id is
        // moved, whatever else changed in the list.
        val moved = ids.filter { (n, id) -> knownIds[n]?.let { it != id } == true || n in unsure }.keys
        val interim = if (tun != null && moved.isNotEmpty()) establish(out - moved).also { tun?.close(); tun = it; leftOut = out - moved } else null
        // The tunnel in place stays if a new one would be the same, also at a second look at the user ids. Then Android
        // is asked: null is what a Builder starts with, so it changes nothing, and the answer is yes only while the tunnel is
        // up and ours. Then the engine: yes once nothing else reads it. Only after that, and last, the tunnel is emptied. If
        // that fails a new one is built all the same, which the engine knows by its descriptor: the old one is still open then.
        val made = policy.input?.let { TunState(spec, ids, counted, it) }
        var takenOut = 0
        val stays = tun?.takeIf { interim == null && kept.take(it, made, SystemClock.elapsedRealtime(), { userIds() == ids && out.all(::allowed) }, { setUnderlyingNetworks(null) }, { checkPolicy(); o.keepTunnel() },
            { takenOut = emptied(it, spec.mtu); true }) }
        Log.i(TAG, "tunnel ${if (stays != null) "kept" else "new"}, ${kept.waited(SystemClock.elapsedRealtime())} ms${if (stays != null) ", $takenOut packets taken out" else ""}")
        // After the last yes no other tunnel is built. What is remembered of the apps left out is still right: only a tunnel built
        // without a change of them has a note.
        if (stays != null && made != null) {
            checkPolicy()
            kept.opened(stays, made, emptySet())
            return stays.fd
        }
        var pfd = establish(out).also { tun?.close(); tun = it; leftOut = out }
        // Looked up again: an app installed or removed while the tunnel was built may have met the builder with another id.
        val after = userIds()
        // One whose id changed in between may have met Android with the old one: not taken as known, built in two steps next.
        val changed = (after.keys + ids.keys).filterTo(HashSet()) { after[it] != ids[it] }
        changed += out.filterNot(::allowed)
        if (changed.isNotEmpty()) {
            val safe = establish(out - changed)
            pfd.close()
            tun = safe
            leftOut = out - changed
            pfd = safe
        }
        // Leaving out other apps, Android puts a new network in place of the old one, and removing the old one may take
        // away what lets apps receive from the new one: under Block they are offline then, with the VPN up (issue 28). The
        // same tunnel once more only changes the network in place, which gives every app its permission again.
        if (swapped && isLockdownEnabled) {
            Log.i(TAG, "tunnel built again: other apps left out under Block")
            pfd = establish(leftOut).also { tun?.close(); tun = it }
        }
        knownIds.keys.retainAll(out.toSet() - changed)
        knownIds.putAll(after - changed)
        unsure = if (changed.isEmpty()) emptySet() else unsure + changed
        if (changed.isNotEmpty()) installs.incrementAndGet().also { scope.launch { reload() } }
        if (interim != null) Log.i(TAG, "tunnel built again: user ids of apps left out changed")
        checkPolicy()
        if (made != null && changed.isEmpty()) kept.opened(pfd, made, refused)
        return pfd.fd
    }
    /** How many packets came out of the [tunnel], which nothing else reads meanwhile and which stays open. None is larger than its [mtu]. */
    private fun emptied(tunnel: ParcelFileDescriptor, mtu: Int): Int = runCatching {
        val packet = ByteArray(mtu)
        val asked = arrayOf(StructPollfd().apply { fd = tunnel.fileDescriptor; events = OsConstants.POLLIN.toShort() })
        // Read only after the plain answer that a packet is there: with any other, a read could wait.
        emptyTunnel({ Os.poll(asked, 0) > 0 && (asked[0].revents == asked[0].events || error("not readable")) }) { Os.read(tunnel.fileDescriptor, packet, 0, mtu) }
    }.onFailure { Log.w(TAG, "tunnel not emptied: ${logLine(it)}") }.getOrThrow()

    private fun uidOf(pkg: String) = runCatching { packageManager.getPackageUid(pkg, 0) }.getOrDefault(-1)
    /** The user id each app left out had when a tunnel was last built with it installed. */
    private val knownIds = java.util.concurrent.ConcurrentHashMap<String, Int>()
    /** Apps whose user id changed while a tunnel was built: the next one leaves them out in two steps. */
    @Volatile private var unsure: Set<String> = emptySet()

    override fun autoDetectInterfaceControl(fd: Int) { protect(fd) }
    override fun usePlatformAutoDetectInterfaceControl() = true

    /** The proxy apps of the setup being started and of the one it replaces: either engine may be asking. */
    private fun proxyApps() = tunInput?.socksCompanions.orEmpty() + lastInput?.socksCompanions.orEmpty()

    override fun findConnectionOwner(proto: Int, src: String, sport: Int, dst: String, dport: Int): ConnectionOwner {
        val uid = cm.getConnectionOwnerUid(proto, InetSocketAddress(src, sport), InetSocketAddress(dst, dport))
        if (uid == Process.INVALID_UID) error("owner not found")
        val names = packageManager.getPackagesForUid(uid).orEmpty().toList()
        val pkgs = tunInput?.setup?.let { setup -> Compiler.ownerNames(setup, names, if (names.size > 1) proxyApps() else emptySet()) { verifiedIdentity(setup, it) } } ?: names
        return ConnectionOwner().apply {
            userId = uid
            // Use the kernel UID and the original package list, before routing can substitute a marker.
            individualApp = individualDnsOwner(Process.isApplicationUid(uid), uid, Process.myUid(), names, pkgs)
            userName = pkgs.firstOrNull().orEmpty()
            setAndroidPackageNames(Strings(pkgs))
        }
    }

    override fun startDefaultInterfaceMonitor(l: InterfaceUpdateListener) = net.listen(l)
    override fun closeDefaultInterfaceMonitor(l: InterfaceUpdateListener) = net.detach(l)
    override fun getInterfaces(): io.nekohasekai.libbox.NetworkInterfaceIterator {
        val list = physicalInterfaces(cm, net.defaultInterface).map { (ni, caps) ->
            io.nekohasekai.libbox.NetworkInterface().apply {
                name = ni.name
                index = ni.index
                mtu = runCatching { ni.mtu }.getOrDefault(1500)
                addresses = Strings(ni.interfaceAddresses.map { "${it.address.hostAddress?.substringBefore('%')}/${it.networkPrefixLength}" })
                // No DNS list: our local resolver asks Android directly, and the engine treats a changed list (Android reorders it
                // on its own) as a new network, closing every connection.
                dnsServer = Strings(emptyList())
                type = when {
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                flags = android.system.OsConstants.IFF_UP or android.system.OsConstants.IFF_RUNNING
                metered = !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
        }.iterator()
        return object : io.nekohasekai.libbox.NetworkInterfaceIterator {
            override fun hasNext() = list.hasNext()
            override fun next() = list.next()
        }
    }
    override fun underNetworkExtension() = false
    override fun underAppStore() = false
    override fun includeAllNetworks() = false
    override fun clearDNSCache() {}
    override fun readWIFIState(): WIFIState? =
        synchronized(wifiLock) { WifiTrust.served(trusted, trustedNet, currentWifi())?.also { markerServed = true } }
            ?.let { WIFIState(it, "") }
    override fun localDNSTransport() = LocalDns { net.network }
    override fun sendNotification(n: io.nekohasekai.libbox.Notification) {}
    override fun cancelNotification(id: String, type: Int) {}
    override fun startNeighborMonitor(l: NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(l: NeighborUpdateListener?) {}
    override fun registerMyInterface(name: String?) {}
    override fun usePlatformShell() = false
    override fun checkPlatformShell() = error("unsupported")
    override fun openShellSession(u: io.nekohasekai.libbox.PlatformUser?, c: String?, e: StringIterator?, t: String?, r: Int, cols: Int) = error("unsupported")
    override fun lookupUser(name: String?) = error("unsupported")
    override fun lookupSFTPServer() = error("unsupported")
    override fun readSystemSSHHostKey() = error("unsupported")
    override fun tailscaleHostname(): String = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME) ?: "unbraid"
    override fun readTailscaleState() = store.tsState
    override fun writeTailscaleState(state: String) { store.tsState = state }
    override fun usePlatformBridge() = false
    override fun createBridge(o: io.nekohasekai.libbox.BridgeOptions?) = error("unsupported")

    // ---- CommandServerHandler -------------------------------------------------------------------

    override fun serviceStop() {
        kept.forget()
        stoppedOutside("$APP's VPN was stopped from outside the app.")
    }
    override fun serviceReload() { scope.launch { reload() } }
    override fun getSystemProxyStatus() = null
    override fun setSystemProxyEnabled(enabled: Boolean) {}
    override fun connectSSHAgent() = error("unsupported")
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String?) { if (app.unbraid.BuildConfig.DEBUG) Log.d(TAG, Redact.clean(message)) }
}

private class Strings(list: List<String>) : StringIterator {
    private val it = list.iterator()
    private val n = list.size
    override fun len() = n
    override fun hasNext() = it.hasNext()
    override fun next() = it.next()
}

private fun io.nekohasekai.libbox.RoutePrefixIterator.toList(): List<Pair<String, Int>> = buildList { while (hasNext()) next().let { add(it.address() to it.prefix()) } }
private inline fun StringIterator.forEachString(f: (String) -> Unit) { while (hasNext()) f(next()) }
private fun Pair<String, Int>.ipPrefix() = IpPrefix(InetAddress.getByName(first), second)

/**
 * The engine's domain table on disk (fake IP → domain, cache.db) and whether a running engine has it open; see
 * [UnbraidVpn.forgetLookups].
 */
internal object LookupTable {
    private var open = false
    /** Set before an engine starts with the table, cleared once it has stopped. */
    @Synchronized fun open(v: Boolean) { open = v }
    @Synchronized fun isOpen() = open
    /** Deletes the table in [dir] unless an engine has it open; true if it was deleted. */
    @Synchronized fun forget(dir: File) = !open && File(dir, "cache.db").delete()
    /**
     * Deletes the table in [dir] also while an engine has it open, just before that engine gives way to one on a new
     * block, which must start from no file; fails unless the file is gone (already gone is fine).
     */
    @Synchronized fun clear(dir: File) { java.nio.file.Files.deleteIfExists(File(dir, "cache.db").toPath()) } // throws unless deleted or never there
    /** The table's size in [dir], 0 when there is none; throws when it can't be read (neither missing nor fine). */
    fun bytes(dir: File): Long = try { java.nio.file.Files.size(File(dir, "cache.db").toPath()) } catch (e: java.nio.file.NoSuchFileException) { 0 }
}

/** A pin check carries the same failures forward without trying those routes. Their timer and backoff still stand. */
internal fun renewBlockedRetry(pinsOnly: Boolean, previous: Map<String, Exception>, blocked: Map<String, Exception>) =
    !pinsOnly || previous != blocked

/** A cached removal answers the next pick without asking the provider, including a one-tunnel Via's entry. */
internal fun retryNeeded(setup: Setup?, blocked: Map<String, Exception>, removed: (app.unbraid.data.Location) -> Boolean) =
    blocked.any { (id, e) ->
        when (e) {
            is AuthException -> false
            is LinkPicker.NetbirdExitGone -> false
            is app.unbraid.data.NoLongerOffered -> setup?.route(id)?.loc?.let(removed) != true
            is LinkPicker.EntryGone -> setup?.let { it.route(it.route(id)?.via) }?.loc?.let(removed) != true
            else -> true
        }
    }

/** One line for Routes: which routes are blocked and why, and that apps on a route that is gone are blocked too. */
internal fun blockedText(setup: Setup, blocked: Map<String, Exception>): String? = listOfNotNull(
    blocked.entries.firstOrNull()?.let { (_, e) ->
        val names = blocked.keys.joinToString { id -> setup.route(id)?.let { it.relay?.kind ?: Redact.routeLabel(it) } ?: id }
        "Traffic via $names is blocked. ${Redact.message(e, "no connection")}"
    },
    "Apps on a route that no longer exists are blocked. Choose a route for them in $APP.".takeIf { Compiler.missing(setup).isNotEmpty() },
).joinToString(" ").ifEmpty { null }

/**
 * The Block setting a tunnel is built for. Android says it only while a tunnel of ours is [up], and no before: then it is
 * taken as it was [last] time, or the first tunnel would leave out the Direct apps and the next one wouldn't. An old note is
 * put right by the health watcher once connected. Not with a [proxy] route, which Block refuses: an old note could keep
 * it from ever connecting.
 */
internal fun blockSetting(android: Boolean, up: Boolean, proxy: Boolean, last: () -> Boolean) = android || !up && !proxy && last()

/** The Block setting the health watcher starts from: the one compiled into the running tunnel ([built]), else Android's. */
internal fun startingLockdown(built: Compiler.Input?, android: Boolean) = built?.lockdown ?: android

internal fun Compiler.Input.usesSocksBridge(id: String, endpoint: Compiler.SocksBridge): Boolean =
    socksBridges[id] == endpoint && links[id] is app.unbraid.data.Socks5Link &&
        setup.activeRoutes.any { it.id == id && it.socks5 != null } && id !in unavailableSocks

/** Decisions about the policy already running in the engine. The service holds its lifecycle lock. */
internal class EnginePolicyRecovery {
    @Volatile private var reduced = false

    fun reduced() { reduced = true }

    fun applied() { reduced = false }

    fun reloadNeeded(restoreChanged: Boolean, inputsChanged: Boolean, rejected: Boolean): Boolean =
        restoreChanged || (inputsChanged || reduced) && !rejected

    /** An undo can restore the same settings without restoring an irrevocably retired listener. */
    fun reserveRetiredBridge(activeInAppliedConfig: Boolean, referencedByEngine: Boolean): Boolean {
        if (activeInAppliedConfig) reduced()
        return activeInAppliedConfig || referencedByEngine
    }
}

/** A start ([on]) or a stop or pause, numbered [n] in the order asked. */
class Ask(val n: Int, val on: Boolean)

/**
 * Whether the VPN is on or about to be, for toggles: the newest request the service hasn't handled yet wins over the
 * phase, so a second quick tap undoes the first instead of repeating it, however long the first one takes.
 */
fun vpnOn(phase: VpnState.Phase, ask: Ask?): Boolean = ask?.on ?: (phase == VpnState.Phase.On || phase == VpnState.Phase.Connecting)

/** A stop or pause the service hasn't handled yet while the tunnel still runs: tiles show it under way, not done. */
fun stopping(phase: VpnState.Phase, ask: Ask?): Boolean = ask?.on == false && (phase == VpnState.Phase.On || phase == VpnState.Phase.Connecting)

/**
 * One logcat line about [e]. Errors from the engine or a library can echo a key with no name the scrubber knows, so
 * release builds keep only their class name; the app's own failures ([Fail]) and debug builds keep the cleaned text.
 */
internal fun logLine(e: Throwable, debug: Boolean = app.unbraid.BuildConfig.DEBUG): String = if (debug || e is Fail) Redact.log(e) else e.javaClass.simpleName

/** Engine text for logcat: cleaned in debug builds, left out in release ones (see [logLine]). */
internal fun logText(text: String?, debug: Boolean = app.unbraid.BuildConfig.DEBUG): String = if (debug) Redact.clean(text) else "(not logged)"
