package app.unbraid

import android.app.Application
import app.unbraid.data.ProtonDirectory
import app.unbraid.data.ProtonRefresh
import app.unbraid.data.Store
import app.unbraid.stats.Stats
import app.unbraid.vpn.VpnState.Phase
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.combine
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.Profiles
import app.unbraid.vpn.Widgets
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import app.unbraid.support.NudgeState
import app.unbraid.support.Nudges
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.temporal.ChronoUnit

/** The app's name, always lowercase: launcher label (@string/app_name), widget, notifications, running text. Change them together. */
const val APP = "unbraid"

/** The logo, only inside the app (Settings header, About, sign-in), its slash always in the accent: see [app.unbraid.ui.wordmarked]. */
const val WORDMARK = "un/braid"

class Unbraid : Application() {
    companion object {
        lateinit var store: Store
            private set
        val themeMode = MutableStateFlow(android.app.UiModeManager.MODE_NIGHT_YES)
        /** The app is on screen: nothing switches profile by itself meanwhile ([app.unbraid.vpn.AutoSwitch]). */
        val foreground = MutableStateFlow(false)
        /** The support card's rules state; null until read from disk. */
        val nudges = MutableStateFlow<NudgeState?>(null)
        private val nudgeLock = Any()

        /** Changes the nudge state and saves it (disk: call off the main thread). Nothing happens before it was read. */
        fun nudge(f: (NudgeState) -> NudgeState) = synchronized(nudgeLock) {
            nudges.value?.let { f(it).also { n -> nudges.value = n; store.nudges = n } }
        }
    }

    override fun onCreate() {
        super.onCreate()
        // Dark until the user picks another theme in Settings, also on a phone that is set to light. Android keeps the choice.
        getSharedPreferences("unbraid_ui", MODE_PRIVATE).let { p ->
            themeMode.value = p.getInt("theme", android.app.UiModeManager.MODE_NIGHT_YES)
            if (!p.contains("theme")) runCatching {
                getSystemService(android.app.UiModeManager::class.java).setApplicationNightMode(android.app.UiModeManager.MODE_NIGHT_YES)
                p.edit().putInt("theme", android.app.UiModeManager.MODE_NIGHT_YES).apply() // noted once Android took it, else tried again
            }
        }
        store = Store(this)
        store.onTaildropFence = { purge -> app.unbraid.vpn.UnbraidVpn.taildropFenced(purge) } // every revocation reaches the engine gate at once
        // Both end incoming connections at once, whatever changed; what may be let in again is judged afterwards.
        store.onInboundFence = { app.unbraid.vpn.UnbraidVpn.closeInbound() }
        store.onSetupAccepted = { _, _ -> app.unbraid.vpn.UnbraidVpn.closeInbound() }
        app.unbraid.data.Catalog.published = store::catalogDate
        app.unbraid.data.Providers.opt = { p, k -> store.setup.value.opt(p, k) }
        val connectivity = getSystemService(android.net.ConnectivityManager::class.java)
        app.unbraid.data.Mullvad.catalogNetwork = { connectivity?.takeIf { it.defaultProxy == null }?.activeNetwork?.networkHandle }
        app.unbraid.data.Mullvad.catalogClock = android.os.SystemClock::elapsedRealtimeNanos
        app.unbraid.data.Mullvad.pinNetwork = {
            runCatching {
                connectivity?.activeNetwork?.takeIf { network ->
                    connectivity.getNetworkCapabilities(network)?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
                }?.networkHandle
            }.getOrNull()
        }
        // A new process runs no engine yet (the VPN service lives in this one): what a crash or a reboot left goes now,
        // the domain table and the netmap cache older versions wrote.
        UnbraidVpn.forgetLookups(this)
        java.io.File(filesDir, "tailscale/profile-data").deleteRecursively()
        // Files other Tailscale devices sent before receiving them was turned off: the engine no longer accepts any.
        // Received files stay only while receiving is allowed and the node they were received as is still here; settings that won't
        // open decide nothing, so nothing is removed on them (the next start asks again).
        if (!app.unbraid.vpn.TaildropReceive.keepAtStart(store.unreadable.value, store.taildropSnapshot().allowed, store.tsStored) && !app.unbraid.vpn.TaildropReceive.purgeFiles(filesDir)) android.util.Log.w("Unbraid", "old received files not deleted")
        // Pending entries a crash left, and held files whose day is over, with no engine needed.
        Thread({ app.unbraid.vpn.MediaSink(this).cleanStale(); app.unbraid.vpn.TaildropReceive.expireHeld(filesDir, System.currentTimeMillis()) }, "taildrop-start").apply { isDaemon = true }.start()
        store.onPurged = {
            // Android's pending entries and the notice go too; the folder is swept again shortly, for a write that was already
            // blocked and lands late (only while nothing changed since).
            val c = this
            app.unbraid.vpn.MediaSink(c).cleanStale(); app.unbraid.vpn.ReceiveNotice.clear(c)
            val at = store.taildropSnapshot()
            Thread({
                Thread.sleep(5_000)
                // On the gate's thread, so the check and the purge are one step no newer arm can come between.
                app.unbraid.vpn.UnbraidVpn.taildropFenced { if (!at.allowed && store.taildropSnapshot() == at) app.unbraid.vpn.TaildropReceive.purgeFiles(filesDir) }
            }, "taildrop-purge").apply { isDaemon = true }.start()
        }
        // What an older arm let in after its revocation's purge, between that arm's drop and the next one.
        app.unbraid.vpn.UnbraidVpn.taildropStalePurge = {
            if (!app.unbraid.vpn.TaildropReceive.purgeFiles(filesDir)) android.util.Log.w("Unbraid", "received files not all removed")
            runCatching { store.onPurged?.invoke() }
        }
        app.unbraid.data.Snapshot.dir = filesDir
        val scope = MainScope()
        // The share target is in the system's list only while sending files is allowed (and never on settings that won't open).
        scope.launch(Dispatchers.IO) {
            app.unbraid.ui.TaildropShare.reconcile(
                combine(store.taildropChoice, store.setup, store.unreadable) { _, _, unreadable ->
                    app.unbraid.ui.TaildropShare.wanted(store.taildropSnapshot().allowed, unreadable)
                },
            ) { app.unbraid.ui.TaildropShare.setEnabled(this@Unbraid, it) }
        }
        scope.launch(Dispatchers.IO) {
            combine(store.accounts, store.unreadable) { _, unreadable -> unreadable }.collect { unreadable ->
                if (!unreadable) {
                    ProtonDirectory.prune(store)
                    ProtonRefresh.schedule(this@Unbraid, ProtonDirectory.hasSavedSession(store))
                }
            }
        }
        scope.launch(Dispatchers.IO) {
            store.unreadable.first { !it }
            ProtonRefresh.onStartup(store) { needed -> ProtonRefresh.request(this@Unbraid, needed) }
        }
        scope.launch(Dispatchers.IO) {
            store.unreadable.first { !it }
            // Waits out a moment when the disk or the dates are not there; the next start tries again after that.
            for (wait in listOf(0L, 2_000L, 15_000L, 60_000L)) {
                kotlinx.coroutines.delay(wait)
                if (store.bindLocalAppChoices(updatedAt = {
                    runCatching { packageManager.getPackageInfo(packageName, 0) }.getOrNull()?.let {
                        it.lastUpdateTime.takeIf { updated -> it.firstInstallTime > 0 && updated > it.firstInstallTime }
                    }
                }, installed = { pkg -> app.unbraid.data.InstallState.read(packageManager, pkg) })) break
            }
        }
        // The home-screen widgets mirror what they show of the connection and the setup, and nothing else redraws them.
        combine(UnbraidVpn.state, store.setup, app.unbraid.vpn.AutoSwitch.net, store.unreadable, UnbraidVpn.wifiStatus) { v, s, n, u, wifi ->
            app.unbraid.vpn.glance(v, s, n?.id, u, wifi.paused)
        }.distinctUntilChanged().onEach { Widgets.update(this) }.launchIn(scope)
        Widgets.previews(this)
        // The launcher shortcuts and quick-settings tiles follow the first three profiles and the one in use.
        // Not while the saved settings won't open (defaults would remove the user's shortcuts); again once they do.
        combine(store.setup.map { s -> s.profiles.take(Profiles.SLOTS).map { it.name } to s.profile }, store.unreadable) { p, u -> p to u }
            .distinctUntilChanged().onEach { (_, u) -> if (!u) Profiles.refresh(this) }.launchIn(scope)
        Profiles.watch(scope)
        app.unbraid.vpn.AutoSwitch.watch(scope, this)
        // Statistics follow the connection while they're on: sessions from the phase, traffic from the running engine.
        Stats.init(this)
        combine(UnbraidVpn.state.map { it.phase }, store.setup.map { it.prefs.stats }) { p, on -> p to on }.distinctUntilChanged().onEach { (p, on) ->
            Stats.phase(if (on) p else Phase.Off)
            if (on && p == Phase.On) Stats.start() else Stats.stop()
        }.launchIn(scope)
        // Days the VPN was connected, for the support card: read once, then noted while connected, also over midnight.
        scope.launch(Dispatchers.IO) {
            val first = runCatching { packageManager.getPackageInfo(packageName, 0).firstInstallTime }.getOrDefault(System.currentTimeMillis())
            synchronized(nudgeLock) { nudges.value = store.nudges.let { if (it.installedAtMs == 0L) it.copy(installedAtMs = first).also { n -> store.nudges = n } else it } }
            UnbraidVpn.state.map { it.phase == Phase.On }.distinctUntilChanged().collectLatest { on ->
                while (on && (nudges.value?.connectedDays?.size ?: 0) < 3) {
                    nudge { Nudges.connectedDay(it, LocalDate.now().toEpochDay()) }
                    delay(ChronoUnit.MILLIS.between(LocalDateTime.now(), LocalDate.now().plusDays(1).atStartOfDay()) + 1_000)
                }
            }
        }
    }
}
