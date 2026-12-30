package app.unbraid

import androidx.compose.animation.core.rememberTransition
import androidx.compose.animation.core.SeekableTransitionState
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.launch
import app.unbraid.ui.sharedRoute
import app.unbraid.ui.BackupHost
import app.unbraid.ui.LocalShared
import app.unbraid.ui.LocalScreen
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.remember
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.material3.MaterialTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.flow.first
import androidx.lifecycle.lifecycleScope
import app.unbraid.ui.Primary
import app.unbraid.ui.Prompt
import app.unbraid.ui.Secondary
import androidx.compose.animation.SharedTransitionLayout
import androidx.activity.compose.PredictiveBackHandler
import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.focusGroup
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.ui.AppsScreen
import app.unbraid.ui.Caption
import app.unbraid.ui.tap
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import app.unbraid.ui.Ink
import app.unbraid.ui.LOCAL_NETWORK
import app.unbraid.ui.NavBar
import app.unbraid.ui.PickerScreen
import app.unbraid.ui.RoutesScreen
import app.unbraid.ui.SettingsScreen
import app.unbraid.ui.StatsScreen
import app.unbraid.ui.SignInScreen
import app.unbraid.ui.UnbraidTheme
import app.unbraid.ui.Tab
import app.unbraid.ui.Type
import app.unbraid.ui.Ui
import app.unbraid.ui.needsLocalNetwork
import app.unbraid.ui.nearbyAfterConnect
import app.unbraid.ui.nearbyLevel
import app.unbraid.ui.nearbyReason
import android.content.Intent
import android.provider.Settings
import androidx.compose.ui.semantics.clearAndSetSemantics
import app.unbraid.ui.AppsDisclosure
import app.unbraid.ui.LeakSheet
import app.unbraid.ui.LimitSheet
import app.unbraid.ui.Onboarding
import app.unbraid.ui.TourStop
import app.unbraid.ui.TourOverlay
import app.unbraid.ui.VpnDisclosure
import app.unbraid.ui.NO_VPN_SCREEN
import app.unbraid.ui.openSystemScreen
import app.unbraid.ui.vpnBlocked
import app.unbraid.vpn.vpnReady
import app.unbraid.ui.Welcome
import app.unbraid.ui.settingsHub
import app.unbraid.ui.settingsNetbird
import app.unbraid.ui.settingsProvider
import app.unbraid.ui.settingsProviders
import app.unbraid.ui.settingsProxy
import app.unbraid.ui.settingsTailscale
import app.unbraid.ui.settingsWifiProfiles
import app.unbraid.ui.ProxyScreen
import app.unbraid.ui.darkTheme
import app.unbraid.ui.dropAbandonedCapture
import app.unbraid.ui.importTarget
import app.unbraid.ui.reselected
import app.unbraid.stats.Stats
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState

/** Why the saved settings won't open: a format from a newer version, or the phone's storage. Nothing is changed either way. */
fun unreadableText(newer: Boolean) =
    if (newer) "These settings were saved by a newer $APP. Update $APP, or start fresh."
    else "The phone's secure storage didn't open them. Trying again often helps. Until then nothing is changed or removed."

internal const val WIDGET_ROUTES = "app.unbraid.WIDGET_ROUTES"
internal const val NETBIRD_SETTINGS = "app.unbraid.NETBIRD_SETTINGS"

/** A null profile opens the live setup. No request leaves the current tab and draft alone. */
internal data class RoutesRequest(val profile: String?, val netbird: Boolean = false) {
    // A widget can bring the app forward, but only a profile shortcut can replace an open form.
    fun canOpen(adding: Boolean, picker: String?, pickerAfter: String?, draft: app.unbraid.ui.ImportDraft, formOpen: Boolean) =
        profile != null || (!formOpen && !adding && picker == null && pickerAfter == null &&
            !draft.socksOpen && draft.wg == null && draft.ovpn == null && draft.link == null && draft.serverLink == null)
}

internal fun routesRequest(action: String?, name: String?, profiles: List<app.unbraid.data.Profile>, flags: Int = 0): RoutesRequest? =
    when (action) {
        WIDGET_ROUTES, NETBIRD_SETTINGS -> if (flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0) RoutesRequest(null, action == NETBIRD_SETTINGS) else null
        app.unbraid.vpn.Profiles.ACTION -> name?.takeIf { n -> profiles.any { it.name == n } }?.let { RoutesRequest(it) }
        else -> null
    }

class MainActivity : ComponentActivity() {
    private val ui: Ui by viewModels()
    internal var formFields = 0

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        // Still unprepared: refused, or another VPN app holds Always-on (Routes then says so). Restarted on settings that
        // won't open, the connect is dropped: the view model is built only once they open.
        if (Unbraid.store.unreadable.value) return@registerForActivityResult
        if (it.resultCode == RESULT_OK) ui.connect() else Onboarding.consentFailed = true
    }
    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { Onboarding.nearbyAnswered() }
    private val nearby = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        Onboarding.nearbyAnswered()
        // No dialog was shown (denied twice before): Android's app page is the only way left, as in Settings.
        if (!granted && !shouldShowRequestPermissionRationale(LOCAL_NETWORK))
            runCatching { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.fromParts("package", packageName, null))) }
    }
    /** A connect started here may still need Nearby devices once the VPN says Block connections without VPN is on. */
    private var nearbyAfter = false

    /**
     * The sheet asking first: "vpn" (the VPN disclosure, before the first connect), "apps" (the installed-apps
     * disclosure, before the list is read) or "leak" (the leak-proof setup, after the first connect).
     */
    private var sheet by mutableStateOf<String?>(null)
    private var connectAfter = false

    /** Connect. Until the VPN disclosure is accepted it comes first, before Android's own VPN consent. */
    fun connect() {
        if (!Onboarding.vpnOk) { connectAfter = true; sheet = "vpn"; return }
        proceed()
    }

    private fun proceed() {
        // Traffic that reaches the local network through unbraid's own sockets needs the permission.
        val ask = listOfNotNull(
            Manifest.permission.POST_NOTIFICATIONS.takeIf { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED },
            LOCAL_NETWORK.takeIf { needsLocalNetwork(ui.setup.value, UnbraidVpn.state.value.lockdown) },
        )
        // Android's own dialog asks it: that counts as asked, at the level Block is at now, and the sheet waits for it.
        if (LOCAL_NETWORK in ask) Onboarding.askingNearby(UnbraidVpn.state.value.lockdown)
        if (ask.isNotEmpty()) permissions.launch(ask.toTypedArray())
        // While unbraid is off it can't know Block connections without VPN: asked once the connect is up, if needed then.
        nearbyAfter = LOCAL_NETWORK !in ask
        val ready = vpnReady({ vpnBlocked() }) { intent ->
            openSystemScreen(NO_VPN_SCREEN) { vpnConsent.launch(intent) }
        }
        if (ready) ui.connect()
    }

    // Android's Always-on and Block connections, and the installed apps, can change while unbraid is in the background.
    override fun onStart() { super.onStart(); Unbraid.foreground.value = true }
    override fun onStop() { super.onStop(); Unbraid.foreground.value = false }

    override fun onResume() { super.onResume(); UnbraidVpn.refreshFlags(this); if (!Unbraid.store.unreadable.value) ui.refreshApps(); Stats.maintain(); if (BuildConfig.UPDATE_CHECK && Onboarding.termsOk && !Unbraid.store.unreadable.value) ui.checkUpdates() }

    // The open sheet and a connect waiting on it outlive a rotation (never a secret here); nothing connects by itself.
    override fun onSaveInstanceState(out: Bundle) { super.onSaveInstanceState(out); out.putString("sheet", sheet); out.putBoolean("connectAfter", connectAfter); out.putBoolean("nearbyAfter", nearbyAfter) }

    // A profile shortcut (or a tile that needed the app) opens Routes on that profile: it switches only on Use, so an
    // intent from anywhere (a launcher fires shortcuts by itself) never changes routes on its own.
    private fun showProfile(intent: Intent) {
        if (Unbraid.store.unreadable.value) return
        val name = if (intent.action == app.unbraid.vpn.Profiles.ACTION) intent.getStringExtra("name") else null
        val request = routesRequest(intent.action, name, ui.setup.value.profiles, intent.flags) ?: return
        request.profile?.let(ui::view)
        ui.routesWanted.value = request
    }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); showProfile(intent); reconnectAfterUpdate(intent) }

    /** The tap on "off after the update": connect, through the usual questions and Android's consent. */
    private fun reconnectAfterUpdate(intent: Intent) {
        if (!app.unbraid.vpn.AfterUpdate.claim(this, intent)) return
        // Settings that won't open: the service keeps apps offline, which needs no question from here.
        if (!Unbraid.store.unreadable.value) connect() else if (vpnReady(blocked = { vpnBlocked() })) UnbraidVpn.start(this)
    }

    /** The saved settings won't open: try again, or (confirmed) start fresh. */
    @Composable
    private fun Unreadable() {
        var busy by remember { mutableStateOf(false) }
        var confirm by remember { mutableStateOf(false) }
        var reset by remember { mutableStateOf("") }
        var failed by remember { mutableStateOf(false) }
        val scope = rememberCoroutineScope()
        val act = { f: () -> Boolean -> busy = true; failed = false; scope.launch { failed = !withContext(Dispatchers.IO) { f() }; busy = false }; Unit }
        Column(Modifier.fillMaxSize().background(Ink.ground).windowInsetsPadding(WindowInsets.systemBars).verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically)) {
            val newer = Unbraid.store.newer
            Text("$APP couldn't open your saved settings.", style = Type.title, color = Ink.text)
            Text(unreadableText(newer), style = Type.body, color = Ink.dim)
            // Trying again can't read a newer format; updating can.
            if (!newer) Primary("Try again", { act(Unbraid.store::reopen) }, busy = busy)
            if (failed) Text("Still couldn't open them. Restarting the phone often helps.", style = Type.caption, color = Ink.bad)
            Secondary("Start fresh", { reset = Unbraid.store.resetFingerprint(); confirm = true }, Modifier.align(Alignment.CenterHorizontally), color = Ink.bad, enabled = !busy)
        }
        if (confirm) Prompt("Start fresh?", "Start fresh", { confirm = false; act { Unbraid.store.startFresh(reset) } }, { confirm = false }, danger = true) {
            Text("Your routes, sign-ins and settings on this phone are removed. You sign in and set up $APP again.", style = Type.body)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        savedInstanceState?.let { sheet = it.getString("sheet"); connectAfter = it.getBoolean("connectAfter"); nearbyAfter = it.getBoolean("nearbyAfter") }
        window.setHideOverlayWindows(true) // no tapjacking over sign-in or connect
        val bars = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT) {
            darkTheme(Unbraid.themeMode.value, !it.getBoolean(R.bool.light_system_bars))
        }
        enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
        super.onCreate(savedInstanceState)
        // A camera picture the killed process never came back for would sit in the cache for good: a start that restored
        // nothing has no camera result on its way, so it goes now, not only when the import form is opened again. A start
        // that did restore may still be waiting for one, and that form keeps what it waits for ([rememberQrScan]).
        if (savedInstanceState == null) dropAbandonedCapture(this)
        Onboarding.init(this)
        if (savedInstanceState == null) { showProfile(intent); reconnectAfterUpdate(intent) }
        // Started on unreadable settings: what onResume and the shortcut skipped runs once they open.
        if (Unbraid.store.unreadable.value) lifecycleScope.launch {
            Unbraid.store.unreadable.first { !it }
            if (BuildConfig.UPDATE_CHECK && Onboarding.termsOk) ui.checkUpdates()
            ui.refreshApps()
            if (savedInstanceState == null) showProfile(intent)
        }
        setContent {
            UnbraidTheme {
              // Saved settings that won't open come first: the view model is only built from what they hold once they do.
              val unreadable by Unbraid.store.unreadable.collectAsStateWithLifecycle()
              if (unreadable) Unreadable()
              else if (!Onboarding.termsOk) {
                // A new install gets the whole welcome; someone updating from before the terms only the terms.
                val fresh = remember { !ui.signedIn.value && !ui.disclosed.value }
                Welcome(fresh, ui::answerUpdates) { Onboarding.acceptTerms(fresh); if (BuildConfig.UPDATE_CHECK) ui.checkUpdates() }
              } else {
                val signedIn by ui.signedIn.collectAsStateWithLifecycle()
                val liveSetup by ui.setup.collectAsStateWithLifecycle()
                var tab by rememberSaveable { mutableStateOf(Tab.Routes) }
                // Picker target: null = closed, "" = new route, otherwise a route id. Prefixed "app:" = new route for that app.
                var picker by rememberSaveable { mutableStateOf<String?>(null) }

                var adding by rememberSaveable { mutableStateOf(false) }
                // The picker left for Settings: Back from the Settings hub returns to it, for the same route or app.
                var pickerAfter by rememberSaveable { mutableStateOf<String?>(null) }
                val vpn by ui.vpn.collectAsStateWithLifecycle()
                val limit by ui.limitAsk.collectAsStateWithLifecycle()
                val disclosed by ui.disclosed.collectAsStateWithLifecycle()
                val routesWanted by ui.routesWanted.collectAsStateWithLifecycle()
                LaunchedEffect(routesWanted) {
                    val request = routesWanted ?: return@LaunchedEffect
                    ui.routesWanted.value = null
                    if (!request.canOpen(adding, picker, pickerAfter, ui.importDraft, formFields > 0)) return@LaunchedEffect
                    if (request.profile == null) ui.view(null) else {
                        if (adding) ui.discardForced()
                        ui.importDraft.clear()
                        picker = null; adding = false; pickerAfter = null
                    }
                    if (request.netbird) { settingsNetbird(false); tab = Tab.Settings }
                    // Already there: a reselect also closes Manage profiles.
                    else if (tab == Tab.Routes) reselected.tryEmit(Tab.Routes) else tab = Tab.Routes
                }

                // The tour: a stop index, -1 = off. A new install gets it once it is set up; Settings replays it.
                var tour by rememberSaveable { mutableStateOf(-1) }
                LaunchedEffect(signedIn) { if (signedIn && Onboarding.tourPending && tour < 0) tour = 0 }
                LaunchedEffect(tour) {
                    if (tour < 0) return@LaunchedEffect
                    if (ui.importDraft.socksOpen) ui.importDraft.clear()
                    picker = null; adding = false
                    TourStop.entries[tour].tab.let { if (it == Tab.Settings && tab != Tab.Settings) settingsHub(); tab = it }
                }
                val endTour = { tour = -1; Onboarding.tourSeen(); tab = Tab.Routes }

                // Leak-proof setup: offered once after the first connect, unless Android's
                // Always-on and Block are already on; never on top of the tour.
                LaunchedEffect(vpn.phase, vpn.alwaysOn, vpn.lockdown, tour, sheet) {
                    if (vpn.phase != VpnState.Phase.Off) Onboarding.consentFailed = false
                    if (vpn.phase != VpnState.Phase.On) return@LaunchedEffect
                    // Protection is checked live each time, so turning blocking off later brings the offer or reminder back.
                    if (!(vpn.alwaysOn && (vpn.lockdown || liveSetup.usesProxy)) && Onboarding.leak == 0 && tour < 0 && sheet == null) sheet = "leak"
                }

                LaunchedEffect(vpn.phase, vpn.lockdown, liveSetup, tour, sheet, Onboarding.nearbyAsking) {
                    val on = vpn.phase == VpnState.Phase.On
                    // Opened with the VPN already on (Always-on), or Block switched on since: ask at this level, once.
                    val level = nearbyLevel(vpn.lockdown)
                    val waiting = nearbyAfter || Onboarding.nearby < level
                    when (nearbyAfterConnect(waiting, on, on && needsLocalNetwork(liveSetup, vpn.lockdown), tour < 0 && sheet == null && !Onboarding.nearbyAsking)) {
                        true -> { nearbyAfter = false; Onboarding.nearbyAsked(level); sheet = "nearby" }
                        false -> nearbyAfter = false
                        null -> Unit
                    }
                }

                // The screen shown; the picker's carries its route, so a closing picker keeps its identity while it leaves.
                val proxy = ui.importDraft.socksOpen
                val under = when {
                    !signedIn -> "signin"
                    adding -> "add"
                    picker != null -> "picker:$picker"
                    else -> tab.name
                }
                val screenNow = if (proxy) "proxy" else under
                // A proxy server was saved: back to where it was added from, its page when that was Settings.
                val proxySaved by ui.proxySaved.collectAsStateWithLifecycle()
                LaunchedEffect(proxySaved) {
                    val (target, id) = proxySaved ?: return@LaunchedEffect
                    ui.proxySaved.value = null
                    if (target == null) settingsProxy(id) else picker = null
                    adding = false
                }
                // Seekable, so the predictive back gesture can drive the real transition (the picker shrinking back into
                // its route) and commit or cancel it.
                val screens = remember { SeekableTransitionState(screenNow) }
                LaunchedEffect(screenNow) { screens.animateTo(screenNow) }
                val scope = rememberCoroutineScope()
                val motion = MaterialTheme.motionScheme
                PredictiveBackHandler(proxy || adding || picker != null) { events ->
                    try {
                        // Leaving Add provider opened from the picker goes back to that picker.
                        events.collect { screens.seekTo(it.progress, targetState = if (proxy) under else if (adding && picker != null) "picker:$picker" else tab.name) }
                        if (proxy) ui.importDraft.clear() else if (adding) adding = false else picker = null
                    } catch (e: CancellationException) {
                        scope.launch { screens.animateTo(screens.currentState) }
                        throw e
                    }
                }
                BackHandler(!proxy && picker == null && !adding && tab != Tab.Routes) {
                    pickerAfter?.let { picker = it; pickerAfter = null } ?: run { tab = Tab.Routes }
                }

                BackupHost(ui)
                val appsState = androidx.compose.runtime.saveable.rememberSaveableStateHolder()
                Box(Modifier.fillMaxSize()) {
                // While touring the app is looked at, not used: TalkBack reads the tour's note only.
                // It ends at the keyboard, so a field being typed in and the last rows of its page can be scrolled to.
                val readOnly = if (tour >= 0) Modifier.clearAndSetSemantics {}
                    .focusProperties { onEnter = { cancelFocusChange() } }.focusGroup() else Modifier
                Column(Modifier.fillMaxSize().background(Ink.ground).imePadding().then(readOnly)) {
                    SharedTransitionLayout(Modifier.weight(1f)) {
                        CompositionLocalProvider(LocalShared provides this) {
                            rememberTransition(screens, label = "screen").AnimatedContent(
                                transitionSpec = { fadeIn(motion.fastEffectsSpec()) togetherWith fadeOut(motion.fastEffectsSpec()) },
                            ) { screen ->
                                CompositionLocalProvider(LocalScreen provides this) {
                                    when {
                                        screen == "proxy" -> ProxyScreen(ui)
                                        screen == "signin" -> SignInScreen(ui, proxy = { ui.openProxy("") })
                                        // From the picker, a file imported there goes to the picker's app or route, and the picker closes.
                                        screen == "add" -> picker.let { p ->
                                            val importFor = importTarget(p, liveSetup)
                                            SignInScreen(ui, importFor, onImported = { adding = false; if (importFor.isNotEmpty()) picker = null }, proxy = { ui.openProxy(if (p == "default") p else importFor.takeIf { p != null }) }) { adding = false }
                                        }
                                        // The route that was tapped grows into its picker (container transform).
                                        screen.startsWith("picker:") -> screen.removePrefix("picker:").let { target ->
                                            Box(Modifier.fillMaxSize().then(sharedRoute(target, RoundedCornerShape(28.dp)))) {
                                                PickerScreen(
                                                    ui, target, close = { picker = null },
                                                    // Both come back here: Add provider closes onto the picker, Back from Settings reopens it.
                                                    settings = { pickerAfter = picker; picker = null; settingsHub(); tab = Tab.Settings }, addProvider = { adding = true },
                                                    servers = { pickerAfter = picker; picker = null; settingsProviders(); tab = Tab.Settings },
                                                )
                                            }
                                        }
                                        screen == Tab.Routes.name -> RoutesScreen(ui, ::connect, leakSetup = { sheet = "leak" }, quiet = tour < 0 && sheet == null && limit == null, openProxy = { settingsProxy(it); tab = Tab.Settings }, openProvider = { settingsProvider(it); tab = Tab.Settings }, openTailscale = { settingsTailscale(it); tab = Tab.Settings }, openNetbird = { settingsNetbird(it); tab = Tab.Settings }, openWifiProfiles = { settingsWifiProfiles(); tab = Tab.Settings }) { picker = it }
                                        // Kept across tabs, as across a rotation: search, filter and system apps stay as left.
                                        screen == Tab.Apps.name -> appsState.SaveableStateProvider(Tab.Apps.name) { AppsScreen(ui, disclose = { sheet = "apps" }) { picker = it } }
                                        screen == Tab.Stats.name -> StatsScreen(ui)
                                        else -> SettingsScreen(ui, addProvider = { adding = true }, tour = { tour = 0 }, connect = ::connect) { picker = "default" }
                                    }
                                }
                            }
                        }
                    }
                    // A change that applied but couldn't be written, wherever it was made: it would be gone after a restart.
                    val unsaved by Unbraid.store.unsaved.collectAsStateWithLifecycle()
                    if (unsaved) Caption("Some of your changes couldn't be saved and would be lost when unbraid restarts. Tap to try saving again.",
                        Modifier.fillMaxWidth().tap({ kotlin.concurrent.thread { Unbraid.store.saveAgain() } }).padding(horizontal = 24.dp, vertical = 12.dp), color = Ink.bad)
                    @OptIn(ExperimentalLayoutApi::class) val typing = WindowInsets.isImeVisible
                    if (signedIn && picker == null && !adding && !proxy && !typing) NavBar(tab) { pickerAfter = null; if (it == tab) reselected.tryEmit(it) else tab = it }
                }
                if (tour >= 0) TourOverlay(
                    tour, disclosed, back = { tour-- }, close = endTour,
                    next = { if (tour == TourStop.entries.lastIndex) endTour() else tour++ },
                )
                }
                // Asked before a route change goes over a provider's connection limit, wherever it was made.
                LimitSheet(ui)
                val refusal by ui.refusal.collectAsStateWithLifecycle()
                refusal?.let { why -> Prompt("Not changed", "OK", { ui.refusal.value = null }, { ui.refusal.value = null }) { Text(why, style = Type.sub) } }
                when (sheet) {
                    "vpn" -> VpnDisclosure(
                        agree = { Onboarding.acceptVpn(); sheet = null; if (connectAfter) { connectAfter = false; proceed() } },
                        dismiss = { sheet = null; connectAfter = false },
                    )
                    // Declined: nothing else changes; Settings, Local & home access keeps offering it.
                    "nearby" -> Prompt("Allow Nearby devices?", "Continue", { sheet = null; Onboarding.askingNearby(vpn.lockdown); nearby.launch(LOCAL_NETWORK) }, { sheet = null }) {
                        Text(nearbyReason(liveSetup, vpn.lockdown), style = Type.body)
                    }
                    "apps" -> AppsDisclosure(agree = { ui.acceptDisclosure(); sheet = null }, dismiss = { sheet = null })
                    "leak" -> {
                        val both = vpn.alwaysOn && (vpn.lockdown || liveSetup.usesProxy)
                        LeakSheet(
                            vpn.alwaysOn, vpn.lockdown, liveSetup.usesProxy,
                            open = { runCatching { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } },
                            later = { if (!both) Onboarding.snoozeLeak(); sheet = null },
                            never = { Onboarding.leak(3); sheet = null },
                            done = { sheet = null },
                        )
                    }
                }
              }
            }
        }
    }
}
