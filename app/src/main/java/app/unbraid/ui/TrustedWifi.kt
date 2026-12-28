package app.unbraid.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.wifi.WifiInfo
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.data.Home
import app.unbraid.data.MOBILE
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.WifiStatus
import app.unbraid.vpn.WifiTrust
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Trusted Wi-Fi settings page (Option D, frames D1-D13): lets the user pause the home WireGuard tunnel on named Wi-Fi
 * networks while keeping the rest of the VPN on. Opening the page requests nothing; while the switch is off, the page
 * shows the permission and copied-name warnings first.
 */

internal const val TRUSTED_WIFI_LEAD = "On Wi-Fi you choose, unbraid reaches home devices directly"
internal const val TRUSTED_WIFI_VPN_STAYS = "The rest of the VPN stays on."
internal const val TRUSTED_WIFI_LOCATION_NOTE = "Android treats Wi-Fi names as location. To recognise your Wi-Fi while the app is closed, unbraid needs precise location and 'Allow all the time'. The Wi-Fi name stays on this phone."
internal const val TRUSTED_WIFI_REMINDER_NOTE = "Android may remind you now and then that unbraid used location in the background."
internal const val TRUSTED_WIFI_COPIED_NOTE = "Another network can copy a trusted Wi-Fi name and make unbraid pause the Home tunnel there too."
internal val COPIED_TRUST_INFO = Info("Trusted Wi-Fi", "A copied Wi-Fi name", TRUSTED_WIFI_COPIED_NOTE)
internal const val TRUSTED_WIFI_EMPTY = "None yet. Nothing is paused until you add one."
internal const val TRUSTED_WIFI_TYPE_HINT = "Exactly as your phone shows it, capitals included."

private const val LABEL_STAYS_ON = "HOME TUNNEL STAYS ON"
private const val LABEL_IN_USE = "HOME TUNNEL IN USE"

/**
 * Inputs the Trusted Wi-Fi page and its Local & home access row judge by: saved setting, live Android permission and
 * location checks, whether Android 17's local-network permission applies, live VPN / Wi-Fi state, and whether the
 * underlying network is cellular ([mobile]).
 */
internal data class TrustedWifiInput(
    val on: Boolean,
    val trusted: List<String> = emptyList(),
    val fine: Boolean = false,
    val background: Boolean = false,
    val locationOn: Boolean = false,
    val showLocalNetwork: Boolean = false,
    val localNetwork: Boolean = true,
    val vpnOn: Boolean = false,
    val wifiStatus: WifiStatus = WifiStatus(),
    val mobile: Boolean = false,
)

/** One requirement row inside a problem card's checklist. */
internal data class CheckItem(val title: String, val done: Boolean, val sub: String? = null)

/** The single repair or re-check button shown on a problem card, or none. */
internal enum class TrustedWifiAction(val label: String, val external: Boolean) {
    PreciseLocation("Allow precise location", false),
    BackgroundLocation("Allow all the time", true),
    LocationOn("Turn on location", true),
    LocalNetwork("Allow local network", false),
    CheckAgain("Check again", false),
}

/** Which of the Option D card states the Trusted Wi-Fi page is currently in. */
internal enum class TrustedWifiKind {
    Off, VpnOff, NeedsPrecise, NeedsBackgroundSetup, NeedsBackgroundDowngraded, LocationOff,
    NeedsLocalNetwork, Paused, OpenWifi, EmptyList, MobileData, NoNetwork, OtherWifi, CantVerify,
}

/** Top card content of the Trusted Wi-Fi page. */
internal data class TrustedWifiCard(
    val kind: TrustedWifiKind, val label: String, val tone: Tone, val headline: String, val body: String,
    val checks: List<CheckItem> = emptyList(), val action: TrustedWifiAction? = null,
    /** What [body] stands for, where it is only a few words. */
    val info: Info? = null,
)

private fun why(text: String) = Info("Trusted Wi-Fi", "Why it doesn't pause", text)

/** State of the "Add the Wi-Fi I'm on now" button and the reason shown underneath while disabled. */
internal data class AddCurrentWifi(val label: String, val addName: String? = null, val reason: String? = null) {
    val enabled get() = addName != null
}

private fun checksFor(i: TrustedWifiInput): List<CheckItem> = buildList {
    add(CheckItem("Precise location", i.fine))
    add(CheckItem("Allow all the time", i.background, if (i.background) null else "Only on Android's own settings page"))
    add(CheckItem("Location switched on", i.locationOn))
    if (i.showLocalNetwork) add(CheckItem("Local network access", i.localNetwork))
}

private fun countSummary(trusted: List<String>) =
    if (trusted.isEmpty()) "On · No trusted Wi-Fi yet"
    else "On · ${trusted.size} ${if (trusted.size == 1) "network" else "networks"}"

/** Chooses the D-state card (overline, tone, headline, body, checklist, and single action) purely from [i]. */
internal fun trustedWifiCard(i: TrustedWifiInput): TrustedWifiCard = when {
    !i.on -> TrustedWifiCard(TrustedWifiKind.Off, "BEFORE YOU TURN IT ON", Tone.Idle, TRUSTED_WIFI_LEAD, TRUSTED_WIFI_VPN_STAYS)
    !i.fine -> TrustedWifiCard(
        TrustedWifiKind.NeedsPrecise, LABEL_STAYS_ON, Tone.Warn, "Precise location isn't allowed yet",
        "Never pauses without it", checksFor(i), TrustedWifiAction.PreciseLocation,
        why("unbraid can't read the Wi-Fi name without it, so it never pauses."),
    )
    !i.background && i.trusted.isEmpty() -> TrustedWifiCard(
        TrustedWifiKind.NeedsBackgroundSetup, LABEL_STAYS_ON, Tone.Warn, "One more step in Android settings",
        "Android offers Allow all the time only on its own settings page. Choose it there, then come back.", checksFor(i), TrustedWifiAction.BackgroundLocation,
    )
    !i.background -> TrustedWifiCard(
        TrustedWifiKind.NeedsBackgroundDowngraded, LABEL_STAYS_ON, Tone.Warn, "Location is allowed only while using the app",
        "Never pauses with this setting", checksFor(i), TrustedWifiAction.BackgroundLocation,
        why("unbraid can't read the Wi-Fi name in the background, so it never pauses."),
    )
    !i.locationOn -> TrustedWifiCard(
        TrustedWifiKind.LocationOff, LABEL_STAYS_ON, Tone.Warn, "Location is switched off",
        "Never pauses while location is off", checksFor(i), TrustedWifiAction.LocationOn,
        why("Android hides the Wi-Fi name while location is off, so unbraid never pauses."),
    )
    i.showLocalNetwork && !i.localNetwork -> TrustedWifiCard(
        TrustedWifiKind.NeedsLocalNetwork, LABEL_STAYS_ON, Tone.Warn, "Local network access isn't allowed yet",
        "Never pauses without it", checksFor(i), TrustedWifiAction.LocalNetwork,
        why("Android blocks direct access to home devices without it, so unbraid never pauses."),
    )
    !i.vpnOn -> TrustedWifiCard(
        TrustedWifiKind.VpnOff, "UNBRAID IS OFF", Tone.Idle, "Nothing is routed right now",
        "Home tunnel off. List kept.",
        info = Info("Trusted Wi-Fi", "While unbraid is off", "The Home tunnel isn't running. Your trusted Wi-Fi list is kept for when you connect."),
    )
    i.wifiStatus.paused -> TrustedWifiCard(
        TrustedWifiKind.Paused, "HOME TUNNEL PAUSED", Tone.Good, i.wifiStatus.name?.let { "On $it" } ?: "On a trusted Wi-Fi",
        "Home is reached outside the tunnel",
        info = Info("Trusted Wi-Fi", "Paused at home", "Home devices are reached directly.", listOf("This traffic counts as Direct in Stats.", TRUSTED_WIFI_VPN_STAYS)),
    )
    i.wifiStatus.wifi && i.wifiStatus.name != null && !i.wifiStatus.secure -> TrustedWifiCard(
        TrustedWifiKind.OpenWifi, LABEL_STAYS_ON, Tone.Warn, "This Wi-Fi isn't secure enough",
        "No pause on open or WEP Wi-Fi", info = why("unbraid never pauses on open or WEP Wi-Fi. Another network could copy this one's name."),
    )
    i.trusted.isEmpty() -> TrustedWifiCard(
        TrustedWifiKind.EmptyList, LABEL_IN_USE, Tone.Idle, "No trusted Wi-Fi yet",
        i.wifiStatus.name?.takeIf { i.wifiStatus.wifi }?.let { "You're on $it. Add it below to trust it." }
            ?: "Add a Wi-Fi name below",
        info = Info("Trusted Wi-Fi", "What trusting does", "On trusted Wi-Fi, home devices are reached directly.", listOf(TRUSTED_WIFI_VPN_STAYS)),
    )
    !i.wifiStatus.wifi && i.mobile -> TrustedWifiCard(
        TrustedWifiKind.MobileData, LABEL_IN_USE, Tone.Idle, "Mobile data", "Home goes through the tunnel.",
    )
    !i.wifiStatus.wifi -> TrustedWifiCard(
        TrustedWifiKind.NoNetwork, "NO NETWORK", Tone.Idle, "No connection right now", "Home goes through the tunnel once you're back online.",
    )
    i.wifiStatus.name != null && i.wifiStatus.name !in i.trusted -> TrustedWifiCard(
        TrustedWifiKind.OtherWifi, LABEL_IN_USE, Tone.Idle, "${i.wifiStatus.name} isn't on your list", "Home goes through the tunnel, as everywhere else.",
    )
    else -> TrustedWifiCard(
        TrustedWifiKind.CantVerify, LABEL_STAYS_ON, Tone.Warn, "Can't verify this Wi-Fi",
        "Not sure, so not paused", checksFor(i), TrustedWifiAction.CheckAgain,
        why("Android didn't give a Wi-Fi name, or the connection is changing. unbraid pauses only when it is sure."),
    )
}

/**
 * Summary line and problem flag for the "Pause on trusted Wi-Fi" row on Local & home access (D1), derived from the same
 * state calculation as [trustedWifiCard] so the row and page never disagree.
 */
internal fun trustedWifiRow(i: TrustedWifiInput): Pair<String, Boolean> = when (trustedWifiCard(i).kind) {
    TrustedWifiKind.Off -> "Off" to false
    TrustedWifiKind.NeedsPrecise -> "Precise location isn't allowed" to true
    TrustedWifiKind.NeedsBackgroundSetup, TrustedWifiKind.NeedsBackgroundDowngraded -> "Needs Allow all the time" to true
    TrustedWifiKind.LocationOff -> "Location is switched off" to true
    TrustedWifiKind.NeedsLocalNetwork -> "Local network access isn't allowed" to true
    TrustedWifiKind.Paused -> (i.wifiStatus.name?.let { "Paused on $it" } ?: countSummary(i.trusted)) to false
    TrustedWifiKind.OpenWifi -> if (i.wifiStatus.name in i.trusted) "This Wi-Fi isn't secure enough" to true else countSummary(i.trusted) to false
    TrustedWifiKind.CantVerify -> "Can't verify this Wi-Fi" to true
    TrustedWifiKind.VpnOff, TrustedWifiKind.EmptyList, TrustedWifiKind.OtherWifi,
    TrustedWifiKind.MobileData, TrustedWifiKind.NoNetwork -> countSummary(i.trusted) to false
}

/** Label, added name, and disabled reason for the "Add the Wi-Fi I'm on now" button. */
internal fun addCurrentWifi(i: TrustedWifiInput): AddCurrentWifi {
    val canRead = i.fine && i.background && i.locationOn
    val name = i.wifiStatus.name?.takeIf { canRead }
    return when {
        !canRead -> AddCurrentWifi("Add the Wi-Fi I'm on now", reason = "Can't read the Wi-Fi name")
        !i.wifiStatus.wifi -> AddCurrentWifi("Add the Wi-Fi I'm on now", reason = "Not on Wi-Fi")
        name.isNullOrBlank() -> AddCurrentWifi("Add the Wi-Fi I'm on now", reason = "Can't read the Wi-Fi name")
        !i.wifiStatus.secure -> AddCurrentWifi("Add the Wi-Fi I'm on now", reason = "This Wi-Fi isn't secure enough")
        name in i.trusted -> AddCurrentWifi("Add the Wi-Fi I'm on now", reason = "Already trusted")
        else -> AddCurrentWifi("Add the Wi-Fi I'm on now · $name", addName = name)
    }
}

/** Validates a typed or detected Wi-Fi name verbatim (never trims); null if blank, placeholder, control-bearing, or duplicate. */
internal fun cleanWifiName(raw: String, existing: List<String>): String? =
    if (raw.isBlank() || raw == "<unknown ssid>" || raw.any { it.isISOControl() } || raw in existing) null else raw

/** Reads fine location, background location, and system location state only while [on] is true. */
internal fun Context.readTrustedWifiChecks(on: Boolean): Triple<Boolean, Boolean, Boolean> {
    if (!on) return Triple(false, false, false)
    val fine = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
    val bg = checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED
    val loc = runCatching { getSystemService(LocationManager::class.java)?.isLocationEnabled == true }.getOrDefault(false)
    return Triple(fine, bg, loc)
}

/**
 * Picks the Wi-Fi status for the page's own reader from the network actually in use — never the first Wi-Fi seen.
 * When our VPN tracks an underlying network ([vpnNet]), uses that handle (only if its kind is Wi-Fi); when off, uses
 * Android's [ConnectivityManager.activeNetwork] (only if it is Wi-Fi and not a VPN). When the active network cannot be
 * established, returns `WifiStatus(wifi = true, name = null)` so Add disables with "Can't read the Wi-Fi name".
 */
internal fun resolvePageWifi(
    vpnNet: AutoSwitch.Net?, activeHandle: Long?, activeIsWifi: Boolean, activeUnknown: Boolean, seen: Map<Long, WifiTrust.Seen>,
): WifiStatus {
    if (vpnNet != null) {
        val handle = WifiTrust.currentWifi(vpnNet.kind, vpnNet.id)
        return when {
            handle != null -> seen[handle].let { WifiStatus(wifi = true, name = it?.name, secure = it?.secure == true) }
            vpnNet.kind == null -> WifiStatus(wifi = true)
            else -> WifiStatus()
        }
    }
    return when {
        activeUnknown -> WifiStatus(wifi = true)
        activeIsWifi && activeHandle != null -> seen[activeHandle].let { WifiStatus(wifi = true, name = it?.name, secure = it?.secure == true) }
        else -> WifiStatus()
    }
}

private fun readPageWifi(cm: ConnectivityManager, vpnNet: AutoSwitch.Net?, seen: Map<Long, WifiTrust.Seen>): WifiStatus {
    if (vpnNet != null) return resolvePageWifi(vpnNet, null, activeIsWifi = false, activeUnknown = false, seen = seen)
    val net = runCatching { cm.activeNetwork }.getOrNull() ?: return WifiStatus()
    val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull()
    val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    return resolvePageWifi(null, net.networkHandle, caps != null && !isVpn && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI), caps == null || isVpn, seen)
}

private class PageWifiReader {
    val flow = MutableStateFlow(WifiStatus())
    val seen = mutableMapOf<Long, WifiTrust.Seen>()
    var active: ConnectivityManager.NetworkCallback? = null
    var defaultNetwork: ConnectivityManager.NetworkCallback? = null
    fun clearLocked() { active = null; defaultNetwork = null; seen.clear(); flow.value = WifiStatus() }
}

/**
 * Reads the active Wi-Fi name and security while the page is visible (ON_START..ON_STOP) with the switch on and the VPN
 * off, so "Add the Wi-Fi I'm on now" still works before connecting. Unregisters on ON_STOP and ignores late callbacks.
 */
@Composable
internal fun rememberPageWifiStatus(active: Boolean, vpnNet: AutoSwitch.Net?, tick: Int): WifiStatus {
    val context = LocalContext.current
    val reader = remember { PageWifiReader() }
    val status by reader.flow.collectAsStateWithLifecycle()

    LaunchedEffect(active, vpnNet) {
        if (!active) return@LaunchedEffect
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return@LaunchedEffect
        synchronized(reader) { if (reader.active != null) reader.flow.value = readPageWifi(cm, vpnNet, reader.seen) }
    }

    LifecycleStartEffect(context, active, tick) {
        val cm = if (active) context.getSystemService(ConnectivityManager::class.java) else null
        if (cm == null) {
            synchronized(reader) { reader.clearLocked() }
            return@LifecycleStartEffect onStopOrDispose {}
        }
        val cb = object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val info = caps.transportInfo as? WifiInfo
                val h = network.networkHandle
                val entry = WifiTrust.Seen(h, WifiTrust.name(info?.ssid), WifiTrust.secured(info?.currentSecurityType ?: WifiInfo.SECURITY_TYPE_UNKNOWN))
                synchronized(reader) {
                    if (reader.active !== this) return
                    reader.seen[h] = entry
                    reader.flow.value = readPageWifi(cm, AutoSwitch.net.value, reader.seen)
                }
            }

            override fun onLost(network: Network) {
                synchronized(reader) {
                    if (reader.active !== this) return
                    reader.seen.remove(network.networkHandle)
                    reader.flow.value = readPageWifi(cm, AutoSwitch.net.value, reader.seen)
                }
            }
        }
        synchronized(reader) {
            reader.active = cb
            reader.seen.clear()
            reader.flow.value = readPageWifi(cm, AutoSwitch.net.value, reader.seen)
        }
        val req = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        val registered = runCatching { cm.registerNetworkCallback(req, cb) }.isSuccess
        if (!registered) synchronized(reader) { if (reader.active === cb) reader.active = null }
        // activeNetwork can move to mobile data while Wi-Fi stays connected: re-read on any default-network change.
        val defaultCb = object : ConnectivityManager.NetworkCallback() {
            private fun refresh() {
                synchronized(reader) {
                    if (reader.defaultNetwork !== this) return
                    reader.flow.value = readPageWifi(cm, AutoSwitch.net.value, reader.seen)
                }
            }
            override fun onAvailable(network: Network) = refresh()
            override fun onLost(network: Network) = refresh()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = refresh()
        }
        synchronized(reader) { reader.defaultNetwork = defaultCb }
        val defaultRegistered = runCatching { cm.registerDefaultNetworkCallback(defaultCb) }.isSuccess
        if (!defaultRegistered) synchronized(reader) { if (reader.defaultNetwork === defaultCb) reader.defaultNetwork = null }
        onStopOrDispose {
            synchronized(reader) { reader.clearLocked() }
            if (registered) runCatching { cm.unregisterNetworkCallback(cb) }
            if (defaultRegistered) runCatching { cm.unregisterNetworkCallback(defaultCb) }
        }
    }
    return status
}

/** Shared Android location-permission and location-settings actions for Wi-Fi-name pages. */
internal class WifiPermissionActions(
    val onTurnedOn: () -> Unit,
    val askPrecise: () -> Unit,
    val askBackground: () -> Unit,
    val openLocationSettings: () -> Unit,
)

@Composable
internal fun rememberWifiPermissionActions(onRecheck: () -> Unit): WifiPermissionActions {
    val context = LocalContext.current
    val activity = LocalActivity.current
    var openSettingsIfDenied by remember { mutableStateOf(false) }

    fun openAppSettings() {
        runCatching { context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null))) }
    }

    val askLocation = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
        onRecheck()
        val granted = results[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
            context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!granted && openSettingsIfDenied && activity?.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION) == false) openAppSettings()
        openSettingsIfDenied = false
    }

    // On Android 11+ this request opens the app's own location page with "Allow all the time" on it.
    val askBackground = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        onRecheck()
        val allowed = granted || context.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!allowed && activity?.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == false) openAppSettings()
    }

    fun askPrecise() {
        openSettingsIfDenied = true
        askLocation.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
    }

    return WifiPermissionActions(
        onTurnedOn = {
            if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
                openSettingsIfDenied = false
                askLocation.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
            } else onRecheck()
        },
        askPrecise = ::askPrecise,
        // Android only offers background location once precise location is granted; cards offer this action only then.
        askBackground = {
            if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED)
                askBackground.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
            else askPrecise()
        },
        openLocationSettings = { runCatching { context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)) } },
    )
}

/**
 * Settings › Local & home access › Trusted Wi-Fi (frames D2-D13).
 * Opening the page requests nothing; turning the switch on requests precise location, and returning from Android
 * settings re-checks everything via the shared SettingsScreen resume hook.
 */
@Composable
internal fun TrustedWifiPage(
    ui: Ui, home: Home, vpnOn: Boolean, vpnNet: AutoSwitch.Net?, wifiStatus: WifiStatus,
    checks: Triple<Boolean, Boolean, Boolean>, checkTick: Int, showLocalNetwork: Boolean, localNetwork: Boolean,
    onAskLocalNetwork: () -> Unit, onRecheck: () -> Unit, onBack: () -> Unit,
) {
    val permissions = rememberWifiPermissionActions(onRecheck)
    var typing by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(home.pauseOnWifi) { if (!home.pauseOnWifi) typing = false }

    val (fine, bg, loc) = checks
    val offStatus = rememberPageWifiStatus(home.pauseOnWifi && fine && bg && loc && !vpnOn, vpnNet, checkTick)
    val liveWifi = if (vpnOn) wifiStatus else offStatus
    val input = TrustedWifiInput(
        on = home.pauseOnWifi, trusted = home.trustedWifi, fine = fine, background = bg, locationOn = loc,
        showLocalNetwork = showLocalNetwork, localNetwork = localNetwork, vpnOn = vpnOn,
        wifiStatus = liveWifi, mobile = vpnNet?.kind == MOBILE,
    )
    val card = trustedWifiCard(input)
    val add = addCurrentWifi(input)

    fun addWifi(raw: String) {
        cleanWifiName(raw, ui.setup.value.home.trustedWifi)?.let { n ->
            ui.setHome { h -> if (n in h.trustedWifi) h else h.copy(trustedWifi = h.trustedWifi + n) }
        }
    }

    fun onToggle() {
        if (home.pauseOnWifi) {
            ui.setHome { it.copy(pauseOnWifi = false) }
        } else {
            ui.setHome { it.copy(pauseOnWifi = true) }
            permissions.onTurnedOn()
        }
    }

    fun onAction(action: TrustedWifiAction) = when (action) {
        TrustedWifiAction.PreciseLocation -> permissions.askPrecise()
        TrustedWifiAction.BackgroundLocation -> permissions.askBackground()
        TrustedWifiAction.LocationOn -> permissions.openLocationSettings()
        TrustedWifiAction.LocalNetwork -> onAskLocalNetwork()
        TrustedWifiAction.CheckAgain -> onRecheck()
    }

    Page("Trusted Wi-Fi", onBack, over = "Local & home access") {
        item(key = "card") { TrustedWifiStatusCard(card, ::onAction) }
        item(key = "switch-gap") { Gap(12.dp) }
        item(key = "switch") {
            GroupRow(
                0, 1, "Pause on trusted Wi-Fi", if (home.pauseOnWifi) "On" else "Off",
                onClick = ::onToggle, leading = { WifiTile() }, checked = home.pauseOnWifi, trailing = { Toggle(home.pauseOnWifi) },
            )
        }
        if (home.pauseOnWifi) {
            item(key = "list-label") { SectionLabel("Trusted Wi-Fi") }
            if (home.trustedWifi.isEmpty()) {
                item(key = "list-empty") { Text(TRUSTED_WIFI_EMPTY, style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp)) }
            } else {
                home.trustedWifi.forEachIndexed { i, name ->
                    item(key = "wifi:$i:$name") {
                        val here = card.kind == TrustedWifiKind.Paused && liveWifi.name == name
                        GroupRow(
                            i, home.trustedWifi.size, name, if (here) "You're on it now" else null,
                            subColor = if (here) Ink.good else Ink.dim,
                            leading = { WifiTile(if (here) Ink.good else Ink.text) },
                            trailing = {
                                IconTap(Icons.close, "Remove $name", {
                                    ui.setHome { h -> h.copy(trustedWifi = h.trustedWifi.filter { it != name }) }
                                }, tint = Ink.dim)
                            },
                        )
                    }
                }
            }
            item(key = "add-controls") {
                Column(
                    Modifier.padding(horizontal = Gutter).padding(top = 12.dp).fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Primary(add.label, { add.addName?.let(::addWifi) }, enabled = add.enabled, leading = Icons.add)
                    add.reason?.let { why -> Text(why, style = Type.caption, color = Ink.dim, modifier = Modifier.padding(top = 6.dp)) }
                    Secondary("Type a name", { typing = true }, color = Ink.dim)
                }
            }
        }
    }

    if (typing) {
        var text by rememberSaveable { mutableStateOf("") }
        val clean = cleanWifiName(text, home.trustedWifi)
        val duplicate = text.isNotBlank() && text in home.trustedWifi
        fun submit() { cleanWifiName(text, ui.setup.value.home.trustedWifi)?.let { n -> addWifi(n); typing = false } }
        Prompt("Type a Wi-Fi name", "Add", ::submit, { typing = false }, enabled = clean != null) {
            OutlinedTextField(
                value = text, onValueChange = { text = it.replace("\n", "").replace("\r", "").take(64) },
                modifier = Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("Wi-Fi name", style = Type.caption) }, textStyle = Type.body, isError = duplicate,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { submit() }),
                shape = RoundedCornerShape(12.dp), colors = inkFieldColors(),
            )
            Text(if (duplicate) "Already on your list." else TRUSTED_WIFI_TYPE_HINT, style = Type.sub, color = if (duplicate) Ink.bad else Ink.dim)
            Text(TRUSTED_WIFI_COPIED_NOTE, style = Type.sub, color = Ink.text)
        }
    }
}

@Composable
private fun TrustedWifiStatusCard(card: TrustedWifiCard, onAction: (TrustedWifiAction) -> Unit) = Column(
    Modifier.padding(horizontal = Gutter).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink.hero).padding(20.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
) {
    Text(card.label, style = Type.overline, color = when (card.tone) { Tone.Good -> Ink.good; Tone.Warn -> Ink.accent; else -> Ink.dim })
    Text(card.headline, style = Type.title.copy(fontSize = 22.sp, lineHeight = 28.sp), color = Ink.text)
    // Paused: home traffic leaves the tunnel, so its line keeps the triangle.
    if (card.info == null) Text(card.body, style = Type.sub, color = Ink.dim) else InfoNote(card.body, card.info, warn = card.kind == TrustedWifiKind.Paused)
    if (card.kind == TrustedWifiKind.Off) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            WarningLine(WifiIcons.location, TRUSTED_WIFI_LOCATION_NOTE)
            WarningLine(WifiIcons.notifications, TRUSTED_WIFI_REMINDER_NOTE)
            InfoNote("Copied names can bypass the tunnel", COPIED_TRUST_INFO, warn = true)
        }
    }
    if (card.checks.isNotEmpty()) WifiChecklist(card.checks)
    card.action?.let { act ->
        Primary(act.label, { onAction(act) }, Modifier.padding(top = 4.dp), trailing = Icons.external.takeIf { act.external })
    }
}

@Composable
internal fun WifiChecklist(checks: List<CheckItem>) = Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
    checks.forEach { c ->
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
            Icon(if (c.done) Icons.checkCircle else WifiIcons.unchecked, null, Modifier.size(22.dp), tint = if (c.done) Ink.good else Ink.accent)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(c.title, style = Type.sub.copy(fontSize = 15.sp, lineHeight = 22.sp), color = Ink.text)
                c.sub?.let { Text(it, style = Type.caption, color = Ink.dim) }
            }
        }
    }
}

@Composable
internal fun WifiTile(tint: Color = Ink.text) = Box(
    Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop), Alignment.Center,
) { Icon(WifiIcons.wifi, null, Modifier.size(22.dp), tint = tint) }

@Composable
internal fun WarningLine(icon: ImageVector, text: String) = Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
    Icon(icon, null, Modifier.padding(top = 1.dp).size(20.dp), tint = Ink.dim)
    Text(text, style = Type.sub, color = Ink.text, modifier = Modifier.weight(1f))
}

/** Material Symbols Rounded vectors needed by the Trusted Wi-Fi screen, built with [Icons.symbol]. */
internal object WifiIcons {
    val wifi = Icons.symbol("wifi", "M480-120q-42 0-71-29t-29-71q0-42 29-71t71-29q42 0 71 29t29 71q0 42-29 71t-71 29ZM254-346l-84-86q59-59 138.5-93.5T480-560q92 0 171.5 35T790-430l-84 84q-44-44-102-69t-124-25q-66 0-124 25t-102 69ZM84-516 0-600q92-94 215-147t265-53q142 0 265 53t215 147l-84 84q-77-77-178.5-120.5T480-680q-116 0-217.5 43.5T84-516Z")
    val location = Icons.symbol("location", "M480-480q33 0 56.5-23.5T560-560q0-33-23.5-56.5T480-640q-33 0-56.5 23.5T400-560q0 33 23.5 56.5T480-480Zm0 294q122-112 181-203.5T720-552q0-109-69.5-178.5T480-800q-101 0-170.5 69.5T240-552q0 71 59 162.5T480-186Zm0 106Q319-217 239.5-334.5T160-552q0-150 96.5-239T480-880q127 0 223.5 89T800-552q0 100-79.5 217.5T480-80Z")
    val notifications = Icons.symbol("notifications", "M160-200v-80h80v-280q0-83 50-147.5T420-792v-28q0-25 17.5-42.5T480-880q25 0 42.5 17.5T540-820v28q80 20 130 84.5T720-560v280h80v80H160Zm320 120q-33 0-56.5-23.5T400-160h160q0 33-23.5 56.5T480-80ZM320-280h320v-280q0-66-47-113t-113-47q-66 0-113 47t-47 113v280Z")
    val warning = Icons.symbol("warning", "M40-120l440-760 440 760H40Zm138-80h604L480-720 178-200Zm302-40q17 0 28.5-11.5T520-280q0-17-11.5-28.5T480-320q-17 0-28.5 11.5T440-280q0 17 11.5 28.5T480-240Zm-40-120h80v-200h-80v200Z")
    val unchecked = Icons.symbol("unchecked", "M480-80q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Zm0-80q134 0 227-93t93-227q0-134-93-227t-227-93q-134 0-227 93t-93 227q0 134 93 227t227 93Z")
}
