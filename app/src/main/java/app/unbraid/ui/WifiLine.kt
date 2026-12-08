package app.unbraid.ui

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.APP
import app.unbraid.data.MAX_WIFI_RULES
import app.unbraid.data.MOBILE
import app.unbraid.data.Setup
import app.unbraid.data.WIFI
import app.unbraid.data.wifiRuleName
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.WifiStatus
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Pure helpers and composables for the single Wi-Fi network line shown under the profile strip on Routes while
 * switching by Wi-Fi name ([Setup.perWifi]) is turned on and the phone is on Wi-Fi.
 *
 * When [Setup.perWifi] is off, or the phone is not on Wi-Fi, nothing is read or rendered so Routes stays unchanged.
 */

internal const val WIFI_LINE_ASSIGN = "Assign profile"
internal const val WIFI_LINE_FIX = "Fix"
internal const val WIFI_LINE_UNREADABLE = "Can't read Wi-Fi name"
internal const val OPEN_WIFI_LINE_NOTE = "No password: can't have its own profile"

/**
 * How long the Routes line waits for the page reader's first reading after it restarts (on every return to the app),
 * before it takes a missing name to mean the name can't be read.
 */
private const val WIFI_READING_WAIT = 800L

internal const val WIFI_PICKER_OVERLINE = "Assign profile"
internal const val WIFI_PICKER_SUB = "When the phone joins this Wi-Fi, switch to"
internal const val WIFI_PICKER_USUAL = "Use the usual Wi-Fi rule"
internal const val WIFI_PICKER_IN_USE = "In use now"
internal const val WIFI_PICKER_REMOVE = "Remove"
internal const val WIFI_PICKER_NO_SWITCH_NOTE =
    "Save only records the rule. Nothing switches while $APP is open on screen. While $APP is connected and the phone is on this Wi-Fi, it checks the rule a few seconds after you leave $APP."
internal const val WIFI_PICKER_COPIED_NOTE =
    "Any network with exactly this name gets this profile, and a name can be copied."

/** State of the one Wi-Fi network line under the Routes profile strip, or null when hidden. */
internal sealed interface WifiLine {
    /** Current secured Wi-Fi already has its own profile rule (tapping opens the picker to change or remove it). */
    data class Assigned(val name: String, val profile: String) : WifiLine {
        val suffix: String get() = " · assigned to $profile"
        val text: String get() = "$name$suffix"
    }

    /** Current secured Wi-Fi has no rule of its own yet. Offers [WIFI_LINE_ASSIGN]. */
    data class Unassigned(val name: String) : WifiLine {
        val action: String get() = WIFI_LINE_ASSIGN
    }

    /** Current Wi-Fi has no password (open or Enhanced Open). Shows a dim note and no action. */
    data class Open(val name: String, val note: String = OPEN_WIFI_LINE_NOTE) : WifiLine {
        val suffix: String get() = " · $note"
        val text: String get() = "$name$suffix"
    }

    /** On Wi-Fi while [Setup.perWifi] is on, but the name can't be read. Offers [WIFI_LINE_FIX]. */
    data object Unreadable : WifiLine {
        val text: String get() = WIFI_LINE_UNREADABLE
        val action: String get() = WIFI_LINE_FIX
    }
}

/** One profile choice inside the Routes Wi-Fi assign sheet. */
internal data class WifiAssignOption(
    val name: String,
    val sub: String? = null,
)

/**
 * Pure state of the Routes Wi-Fi assign picker sheet for [wifi].
 * At the [MAX_WIFI_RULES] cap when assigning a new name ([wifi] not yet in [Setup.onWifi]), [atCap] is true,
 * [message] is [WIFI_RULES_FULL], and [options] is empty.
 */
internal data class WifiAssignPickerState(
    val wifi: String,
    val assigned: String?,
    val options: List<WifiAssignOption>,
    val usualRuleSub: String,
    val atCap: Boolean,
    val message: String?,
) {
    val canRemove: Boolean get() = assigned != null
}

/**
 * Effective network kind for the Routes network line. While our VPN tracks an underlying network ([vpnNet]), its kind
 * decides. Without it, the transport-only reader decides ([onWifiWithoutLocation]): another app's VPN may then be
 * Android's active network, which the page reader can only report as Wi-Fi with no name even on mobile data. When the
 * transport reader, which skips VPN networks, doesn't say Wi-Fi, no Wi-Fi counts: [MOBILE] keeps [wifiLine] from
 * falling back to that page reading (null when nothing claims Wi-Fi at all).
 */
internal fun wifiLineKind(
    vpnNet: AutoSwitch.Net?,
    liveWifi: WifiStatus,
    onWifiWithoutLocation: Boolean = false,
): String? = vpnNet?.kind ?: when {
    onWifiWithoutLocation -> WIFI
    liveWifi.wifi -> MOBILE
    else -> null
}

/**
 * Resolves the single network line shown under the Routes profile strip, or null when it must stay hidden
 * ([perWifi] off, mobile data, or no Wi-Fi).
 *
 * [pending] means names can be read but the reader hasn't said which network is there yet, since it restarts on every
 * return to the app: the line then stays hidden instead of saying the name can't be read. [WifiLine.Unreadable] shows
 * once that first reading arrives without a name, and straight away when names can't be read at all.
 */
internal fun wifiLine(
    perWifi: Boolean,
    kind: String?,
    seen: WifiStatus?,
    setup: Setup,
    pending: Boolean = false,
): WifiLine? {
    if (!perWifi) return null
    val onWifi = kind == WIFI || (kind == null && seen?.wifi == true)
    if (!onWifi) return null
    val name = seen?.takeIf { it.wifi }?.name?.let(::wifiRuleName)
        ?: return if (pending) null else WifiLine.Unreadable
    if (!seen.secure) return WifiLine.Open(name)
    val profile = setup.onWifi[name]
    return if (profile != null) WifiLine.Assigned(name, profile) else WifiLine.Unassigned(name)
}

/** Resolves the profile choices and cap/empty message for the Routes Wi-Fi assign sheet. */
internal fun wifiAssignPicker(wifi: String, setup: Setup): WifiAssignPickerState {
    val assigned = setup.onWifi[wifi]
    val usualRuleSub = "$ANY_OTHER_WIFI: ${setup.onNet[WIFI] ?: "Don't switch"}"
    val atCap = assigned == null && setup.onWifi.size >= MAX_WIFI_RULES
    if (atCap) {
        return WifiAssignPickerState(
            wifi = wifi,
            assigned = null,
            options = emptyList(),
            usualRuleSub = usualRuleSub,
            atCap = true,
            message = WIFI_RULES_FULL,
        )
    }
    val options = wifiPickerProfiles(setup).map { name ->
        WifiAssignOption(name = name, sub = if (name == setup.profile) WIFI_PICKER_IN_USE else null)
    }
    return WifiAssignPickerState(
        wifi = wifi,
        assigned = assigned,
        options = options,
        usualRuleSub = usualRuleSub,
        atCap = false,
        message = if (options.isEmpty()) NO_READY_PROFILES else null,
    )
}

/** Slashed Wi-Fi icon (Material Symbols 960x960 coordinate space), for when the Wi-Fi name can't be read. */
internal val wifiOffIcon = Icons.symbol(
    "wifiOff",
    "M480-120q-42 0-71-29t-29-71q0-42 29-71t71-29q42 0 71 29t29 71q0 42-29 71t-71 29Z" +
        "M820-84q-11 11-28 11t-28-11L84-764q-11-11-11.5-27.5T84-820q11-11 28-11t28 11l680 680q11 11 11.5 27.5T820-84Z" +
        "M876-516q-77-77-178.5-120.5T480-680q-33 0-64 4t-61 11l-93-93q51-20 105-31t113-11q142 0 265 53t215 147l-84 84Z" +
        "M84-516 0-600q28-28 59-52.5T124-694l82 82q-33 19-64 43.5T84-516Z" +
        "M706-346q-31-31-69-52.5T556-428L438-546q21-7 42-10.5t44-3.5q77 0 144.5 29.5T790-430l-84 84Z" +
        "M254-346l-84-86q26-26 56-47t63-36l84 84q-32 14-62 34.5T254-346Z",
)

private class WifiTransportReader {
    val flow = MutableStateFlow(false)
    var active: ConnectivityManager.NetworkCallback? = null
    fun clearLocked() { active = null; flow.value = false }
}

/**
 * Checks whether Android's active network is Wi-Fi without requesting location info, used only while [active] is true
 * (switching by Wi-Fi name is on and the VPN isn't tracking an underlying network of its own). Skips VPN networks, so
 * another app's VPN, which Android makes the active network, doesn't read as Wi-Fi. Unregisters on ON_STOP and
 * ignores late callbacks.
 */
@Composable
private fun rememberOnWifiWithoutLocation(active: Boolean, tick: Int): Boolean {
    val context = LocalContext.current
    val reader = remember { WifiTransportReader() }
    val onWifi by reader.flow.collectAsStateWithLifecycle()

    fun read(cm: ConnectivityManager): Boolean {
        val net = runCatching { cm.activeNetwork }.getOrNull() ?: return false
        val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: return false
        return !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    }

    LifecycleStartEffect(context, active, tick) {
        val cm = if (active) context.getSystemService(ConnectivityManager::class.java) else null
        if (cm == null) {
            synchronized(reader) { reader.clearLocked() }
            return@LifecycleStartEffect onStopOrDispose {}
        }
        val cb = object : ConnectivityManager.NetworkCallback() {
            private fun refresh() {
                synchronized(reader) {
                    if (reader.active !== this) return
                    reader.flow.value = read(cm)
                }
            }
            override fun onAvailable(network: Network) = refresh()
            override fun onLost(network: Network) = refresh()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = refresh()
        }
        synchronized(reader) {
            reader.active = cb
            reader.flow.value = read(cm)
        }
        val registered = runCatching { cm.registerDefaultNetworkCallback(cb) }.isSuccess
        if (!registered) synchronized(reader) { if (reader.active === cb) reader.active = null }
        onStopOrDispose {
            synchronized(reader) { reader.clearLocked() }
            if (registered) runCatching { cm.unregisterNetworkCallback(cb) }
        }
    }
    return onWifi
}

/**
 * Observes the current Wi-Fi network line for Routes only while [Setup.perWifi] is on.
 * With the switch off, returns null immediately without reading permissions or registering network callbacks.
 */
@Composable
internal fun rememberCurrentWifiLine(
    setup: Setup,
    vpnOn: Boolean,
    vpnNet: AutoSwitch.Net?,
    resumed: Int,
): WifiLine? {
    if (!setup.perWifi) return null
    val context = LocalContext.current
    val (fine, bg, loc) = remember(resumed) { context.readTrustedWifiChecks(true) }
    val canRead = fine && bg && loc
    val vpnWifi by UnbraidVpn.wifiNow.collectAsStateWithLifecycle()
    val pageWifi = rememberPageWifiStatus(canRead, vpnNet, resumed)
    val liveWifi = remember(canRead, vpnOn, vpnNet, vpnWifi, pageWifi) {
        effectivePageWifi(canRead, vpnOn, vpnNet, vpnWifi, pageWifi)
    }
    // While our VPN tracks no network of its own, only the transport reader can tell Wi-Fi from another app's VPN.
    val transportWifi = rememberOnWifiWithoutLocation(vpnNet == null, resumed)
    val kind = wifiLineKind(vpnNet, liveWifi, transportWifi)
    // The page reader clears what it knew on every resume and reads again: until its first reading arrives the line
    // waits, rather than flashing "Can't read Wi-Fi name" on each return to the app.
    val pending by produceState(canRead && liveWifi.name == null, canRead, resumed, liveWifi.name) {
        value = canRead && liveWifi.name == null
        if (value) {
            delay(WIFI_READING_WAIT)
            value = false
        }
    }
    return remember(setup, kind, liveWifi, pending) { wifiLine(true, kind, liveWifi, setup, pending) }
}

/** Single network line shown directly under the profile strip (and under the preview bar when open). */
@Composable
internal fun WifiLineRow(
    line: WifiLine,
    onPick: (String) -> Unit,
    onFix: () -> Unit,
) {
    when (line) {
        is WifiLine.Assigned -> Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .clickable(role = Role.Button, onClickLabel = "Change profile for ${line.name}") { onPick(line.name) }
                .padding(horizontal = 24.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(wifiLockIcon, null, Modifier.size(16.dp), tint = Ink.dim)
            Text(
                buildAnnotatedString {
                    withStyle(SpanStyle(color = Ink.text, fontWeight = FontWeight.Medium)) { append(line.name) }
                    append(line.suffix)
                },
                style = Type.caption,
                color = Ink.dim,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
        }

        is WifiLine.Unassigned -> Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .padding(start = 24.dp, end = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(wifiLockIcon, null, Modifier.size(16.dp), tint = Ink.dim)
            Text(
                line.name,
                style = Type.caption.copy(fontWeight = FontWeight.Medium),
                color = Ink.text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            WifiLineAction(line.action) { onPick(line.name) }
        }

        is WifiLine.Open -> Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = 36.dp)
                .padding(horizontal = 24.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(WifiIcons.wifi, null, Modifier.size(16.dp), tint = Ink.dim)
            Text(
                buildAnnotatedString {
                    withStyle(SpanStyle(color = Ink.text, fontWeight = FontWeight.Medium)) { append(line.name) }
                    append(line.suffix)
                },
                style = Type.caption,
                color = Ink.dim,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
        }

        is WifiLine.Unreadable -> Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .padding(start = 24.dp, end = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(wifiOffIcon, null, Modifier.size(16.dp), tint = Ink.accent)
            Text(
                line.text,
                style = Type.caption.copy(fontWeight = FontWeight.Medium),
                color = Ink.text,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            WifiLineAction(line.action, onFix)
        }
    }
}

@Composable
private fun WifiLineAction(label: String, onClick: () -> Unit) = Box(
    Modifier
        .heightIn(min = 48.dp)
        .clip(RoundedCornerShape(24.dp))
        .clickable(role = Role.Button, onClick = onClick)
        .padding(horizontal = 12.dp),
    contentAlignment = Alignment.Center,
) {
    Text(label, style = Label, color = Ink.accent, maxLines = 1)
}

/**
 * Bottom sheet to assign, change, or remove the profile for the current Wi-Fi name.
 * Saving only records the rule and never switches the active profile while the app is open.
 * [error] is what a refused save says (the cap reached meanwhile, or a name that can't be a rule).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun WifiAssignSheet(
    state: WifiAssignPickerState,
    onSave: (String?) -> Unit,
    onDismiss: () -> Unit,
    error: String? = null,
) {
    var selected by rememberSaveable(state.wifi, state.assigned) { mutableStateOf(state.assigned) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = fullSheet(),
        containerColor = Ink.surface,
        contentColor = Ink.text,
    ) {
        Column(
            Modifier
                .verticalScroll(rememberScrollState())
                .padding(start = 24.dp, end = 24.dp, bottom = 24.dp),
        ) {
            Text(WIFI_PICKER_OVERLINE.uppercase(), style = Type.overline, color = Ink.dim)
            Row(
                Modifier.padding(top = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(wifiLockIcon, null, Modifier.size(24.dp), tint = Ink.text)
                Text(
                    state.wifi,
                    style = Type.title.copy(fontSize = 24.sp, lineHeight = 30.sp),
                    color = Ink.text,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            // A save the app refused says why here, and the sheet stays open for another try.
            error?.let {
                Text(it, style = Type.caption, color = Ink.bad, modifier = Modifier.padding(top = 8.dp))
            }
            if (state.atCap || state.options.isEmpty()) {
                Text(
                    state.message ?: WIFI_RULES_FULL,
                    style = Type.sub,
                    color = Ink.dim,
                    modifier = Modifier.padding(top = 12.dp, bottom = 16.dp),
                )
                Row(
                    Modifier.fillMaxWidth().padding(top = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (state.canRemove) {
                        Secondary(WIFI_PICKER_REMOVE, { onSave(null) }, color = Ink.bad)
                        Box(Modifier.weight(1f))
                    }
                    Secondary("Close", onDismiss, color = Ink.text)
                }
            } else {
                Text(
                    WIFI_PICKER_SUB,
                    style = Type.sub,
                    color = Ink.dim,
                    modifier = Modifier.padding(top = 4.dp, bottom = 10.dp),
                )
                Column(Modifier.fillMaxWidth().selectableGroup()) {
                    state.options.forEach { opt ->
                        WifiAssignRadioRow(
                            title = opt.name,
                            sub = opt.sub,
                            selected = selected == opt.name,
                            onSelect = { selected = opt.name },
                        )
                    }
                    WifiAssignRadioRow(
                        title = WIFI_PICKER_USUAL,
                        sub = state.usualRuleSub,
                        selected = selected == null,
                        onSelect = { selected = null },
                    )
                }
                WifiAssignNote(Icons.info, WIFI_PICKER_NO_SWITCH_NOTE, Modifier.padding(top = 12.dp))
                WifiAssignNote(WifiIcons.warning, WIFI_PICKER_COPIED_NOTE, Modifier.padding(top = 8.dp))
                Row(
                    Modifier.fillMaxWidth().padding(top = 20.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (state.canRemove) {
                        Secondary(WIFI_PICKER_REMOVE, { onSave(null) }, color = Ink.bad)
                        Box(Modifier.weight(1f))
                    }
                    Secondary("Cancel", onDismiss, color = Ink.dim)
                    Primary(
                        text = "Save",
                        onClick = { onSave(selected) },
                        modifier = Modifier
                            .widthIn(min = if (state.canRemove) 112.dp else 150.dp)
                            .width(IntrinsicSize.Max),
                        enabled = selected != null || state.canRemove,
                    )
                }
            }
        }
    }
}

@Composable
private fun WifiAssignRadioRow(
    title: String,
    sub: String?,
    selected: Boolean,
    onSelect: () -> Unit,
) = Row(
    Modifier
        .fillMaxWidth()
        .heightIn(min = 56.dp)
        .clip(RoundedCornerShape(12.dp))
        .selectable(selected, role = Role.RadioButton, onClick = onSelect)
        .padding(horizontal = 4.dp, vertical = 6.dp),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.spacedBy(14.dp),
) {
    RadioButton(
        selected = selected,
        onClick = null,
        colors = RadioButtonDefaults.colors(selectedColor = Ink.accent, unselectedColor = Ink.dim),
    )
    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
        Text(title, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
        sub?.let { Text(it, style = Type.caption, color = Ink.dim, maxLines = 2, overflow = TextOverflow.Ellipsis) }
    }
}

@Composable
private fun WifiAssignNote(icon: ImageVector, text: String, modifier: Modifier = Modifier) = Row(
    modifier.fillMaxWidth(),
    horizontalArrangement = Arrangement.spacedBy(10.dp),
    verticalAlignment = Alignment.Top,
) {
    Icon(icon, null, Modifier.padding(top = 1.dp).size(18.dp), tint = Ink.dim)
    Text(text, style = Type.caption, color = Ink.dim, modifier = Modifier.weight(1f))
}
