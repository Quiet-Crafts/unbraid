package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.unbraid.APP
import app.unbraid.data.BEFORE_RESTORE
import app.unbraid.data.MAX_WIFI_RULES
import app.unbraid.data.MOBILE
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Setup
import app.unbraid.data.WIFI
import app.unbraid.data.wifiRuleName
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.WifiStatus
import app.unbraid.vpn.WifiTrust

/**
 * Pure helpers and composables for the "Switch by itself" section on the Profiles page when switching by Wi-Fi name
 * ([Setup.perWifi]) is turned on, plus the shared short caption and info dialog.
 */

internal const val ANY_OTHER_WIFI = "Any other Wi-Fi"
internal const val ANY_OTHER_WIFI_SUB = "Public ones too, and a cable"
internal const val ADD_CURRENT_WIFI = "Add the Wi-Fi I'm on now"
internal const val OPEN_WIFI_REASON = "No password: this Wi-Fi can't get its own profile"
internal const val NOT_ON_WIFI = "Not on a Wi-Fi now"
internal const val CANT_READ_WIFI = "Can't read the Wi-Fi name: check Settings, Profiles by Wi-Fi"
internal const val WIFI_RULES_FULL = "$APP keeps up to $MAX_WIFI_RULES Wi-Fi names."
internal const val WIFI_NAME_BLANK = "Type a Wi-Fi name."
internal const val WIFI_NAME_TOO_LONG = "A Wi-Fi name is at most 32 bytes."
internal const val WIFI_NAME_CONTROL = "A Wi-Fi name can't have control characters."
internal const val WIFI_NAME_INVALID = "That isn't a valid Wi-Fi name."
internal const val NO_READY_PROFILES = "No profile is ready to switch to yet."
internal const val SWITCH_BY_ITSELF_SHORT_NOTE = "Switches by itself a few seconds after the network changes, never while $APP is open."
internal const val SWITCH_BY_ITSELF_INFO_TITLE = "Switch by itself"
internal const val SWITCH_BY_ITSELF_INFO_LABEL = "About switching by itself"
internal const val SWITCH_BY_ITSELF_INFO_OK = "OK"
internal const val SWITCH_BY_ITSELF_FOOTER_NOTE = "The first three are also Quick Settings tiles and launcher shortcuts. Removing a route moves its apps to each profile's default route. A profile whose default it is needs a new default first."

internal const val ON_NET_PER_WIFI_NOTE = "Switches while $APP is connected, a few seconds after the phone moves to another network, and not while $APP is open on screen. " +
    "A Wi-Fi with its own profile wins over Any other Wi-Fi. The name must match exactly, and another network can copy a name. " +
    "A profile you pick by hand stays while the phone stays on the network you picked it on, also if you turn $APP off and on. " +
    "It ends when the phone joins another network or rejoins this one, when you change the profile for that kind of network, when you restore a backup, or when $APP restarts. " +
    "Every app reconnects for a moment."

/** What kind of row sits in the "Switch by itself" group. */
internal enum class SwitchRuleKind { NamedWifi, Wifi, Mobile }

/** One row in the "Switch by itself" group. */
internal data class SwitchRuleRow(
    val kind: SwitchRuleKind,
    /** Exact Wi-Fi name for [SwitchRuleKind.NamedWifi], [WIFI] for [SwitchRuleKind.Wifi], [MOBILE] for [SwitchRuleKind.Mobile]. */
    val key: String,
    val title: String,
    val sub: String?,
    val profile: String?,
)

/** State of the "Add the Wi-Fi I'm on now" button and the line underneath it. */
internal data class AddCurrentWifiRow(
    val title: String,
    val sub: String,
    val addName: String? = null,
    val locked: Boolean = false,
) {
    val enabled get() = addName != null
}

/** Confirmation dialog copy when adding a Wi-Fi name that already belongs to another profile. */
internal data class ReassignPrompt(
    val wifi: String,
    val from: String,
    val to: String,
    val title: String,
    val body: String,
    val confirm: String,
)

/** Result of validating a typed Wi-Fi name against [wifiRuleName] (verbatim, no trimming). */
internal data class TypedWifiName(val name: String?, val error: String?)

/** Copy for the "Switch by itself" info dialog: [body] is the full switching text, [footer] the second paragraph. */
internal data class SwitchByItselfInfo(
    val title: String,
    val body: String,
    val footer: String,
    val confirm: String,
)

/**
 * Rows of the "Switch by itself" group. When [Setup.perWifi] is off, returns only the existing "On Wi-Fi" and
 * "On mobile data" rows, unchanged. When on, lists every named Wi-Fi (sorted by name), then "Any other Wi-Fi", then
 * "On mobile data".
 */
internal fun wifiRuleRows(setup: Setup): List<SwitchRuleRow> {
    if (!setup.perWifi) {
        return NETS.map { (kind, label) ->
            SwitchRuleRow(
                kind = if (kind == WIFI) SwitchRuleKind.Wifi else SwitchRuleKind.Mobile,
                key = kind,
                title = label,
                sub = onNetSub(setup, kind),
                profile = setup.onNet[kind],
            )
        }
    }
    val readyNames = setup.saved.filter { it.ready }.mapTo(HashSet()) { it.name }
    val named = setup.onWifi.entries
        .sortedWith(compareBy<Map.Entry<String, String>>({ it.key.lowercase() }, { it.key }))
        .map { (wifi, profile) ->
            SwitchRuleRow(
                kind = SwitchRuleKind.NamedWifi,
                key = wifi,
                title = wifi,
                sub = if (profile !in readyNames) "This profile needs a default route first" else null,
                profile = profile,
            )
        }
    val wifiProfile = setup.onNet[WIFI]
    val wifiRow = SwitchRuleRow(
        kind = SwitchRuleKind.Wifi,
        key = WIFI,
        title = ANY_OTHER_WIFI,
        sub = if (wifiProfile != null && wifiProfile !in readyNames) "This profile needs a default route first" else ANY_OTHER_WIFI_SUB,
        profile = wifiProfile,
    )
    val mobileRow = SwitchRuleRow(
        kind = SwitchRuleKind.Mobile,
        key = MOBILE,
        title = NETS.first { it.first == MOBILE }.second,
        sub = onNetSub(setup, MOBILE),
        profile = setup.onNet[MOBILE],
    )
    return named + wifiRow + mobileRow
}

/** Short caption shown inline under "Switch by itself" for both per-Wi-Fi on and off. */
internal fun switchByItselfShortNote(perWifi: Boolean): String = SWITCH_BY_ITSELF_SHORT_NOTE

/** Full explanation shown in the "Switch by itself" info dialog: per-Wi-Fi wording when [perWifi] is on, [ON_NET_NOTE] when off. */
internal fun switchByItselfNote(perWifi: Boolean): String = if (perWifi) ON_NET_PER_WIFI_NOTE else ON_NET_NOTE

/** Second paragraph of the "Switch by itself" info dialog, the same in both switch states. */
internal fun switchByItselfFooter(perWifi: Boolean): String = SWITCH_BY_ITSELF_FOOTER_NOTE

/** Dialog copy shown when tapping the info button next to "Switch by itself". */
internal fun switchByItselfInfo(perWifi: Boolean): SwitchByItselfInfo = SwitchByItselfInfo(
    title = SWITCH_BY_ITSELF_INFO_TITLE,
    body = switchByItselfNote(perWifi),
    footer = switchByItselfFooter(perWifi),
    confirm = SWITCH_BY_ITSELF_INFO_OK,
)

/** Title of the picker prompt for a kind of network ([WIFI] or [MOBILE]). */
internal fun onNetPickerTitle(kind: String, perWifi: Boolean): String = when {
    perWifi && kind == WIFI -> "On any other Wi-Fi, switch to"
    else -> "On ${NETS.first { it.first == kind }.second.removePrefix("On ")}, switch to"
}

/** Title of the picker prompt for a named Wi-Fi. */
internal fun wifiPickerTitle(name: String): String = "On $name, switch to"

/**
 * Ready profiles that Wi-Fi and per-Wi-Fi network pickers offer: excludes profiles without a default route,
 * [PREVIOUS], and [BEFORE_RESTORE].
 */
internal fun wifiPickerProfiles(setup: Setup): List<String> = setup.saved
    .filter { p -> p.ready && !p.name.equals(PREVIOUS, ignoreCase = true) && !p.name.equals(BEFORE_RESTORE, ignoreCase = true) }
    .map { it.name }

/**
 * State of the "Add the Wi-Fi I'm on now" row from the current Wi-Fi [status] and whether location access allows
 * reading Wi-Fi names ([canRead]).
 */
internal fun addCurrentWifiRow(status: WifiStatus, canRead: Boolean = true): AddCurrentWifiRow {
    val valid = status.name?.let(::wifiRuleName)
    return when {
        !canRead -> AddCurrentWifiRow(ADD_CURRENT_WIFI, CANT_READ_WIFI)
        !status.wifi -> AddCurrentWifiRow(ADD_CURRENT_WIFI, NOT_ON_WIFI)
        valid == null -> AddCurrentWifiRow(ADD_CURRENT_WIFI, CANT_READ_WIFI)
        !status.secure -> AddCurrentWifiRow(ADD_CURRENT_WIFI, OPEN_WIFI_REASON)
        else -> AddCurrentWifiRow(ADD_CURRENT_WIFI, valid, addName = valid, locked = true)
    }
}

/**
 * Resolves the live Wi-Fi status shown on the Profiles page while [canRead] is true: prefers the page reader's
 * [pageWifi] once it has a name, falling back to the VPN service's [vpnWifi] when the VPN is connected on the same
 * underlying Wi-Fi handle.
 */
internal fun effectivePageWifi(
    canRead: Boolean,
    vpnOn: Boolean,
    vpnNet: AutoSwitch.Net?,
    vpnWifi: WifiTrust.Seen?,
    pageWifi: WifiStatus,
): WifiStatus {
    if (!canRead) return WifiStatus()
    if (pageWifi.name != null) return pageWifi
    if (vpnOn && vpnNet != null && vpnWifi != null) {
        val handle = WifiTrust.currentWifi(vpnNet.kind, vpnNet.id)
        if (handle != null && vpnWifi.network == handle) {
            return WifiStatus(wifi = true, name = vpnWifi.name, secure = vpnWifi.secure)
        }
    }
    return pageWifi
}

/**
 * Validates a typed Wi-Fi name using the single [wifiRuleName] rule (verbatim, never trimmed, max 32 UTF-8 bytes).
 * An empty field returns no error yet; any non-empty invalid value carries a short inline error.
 */
internal fun typedWifiName(raw: String): TypedWifiName {
    if (raw.isEmpty()) return TypedWifiName(null, null)
    wifiRuleName(raw)?.let { return TypedWifiName(it, null) }
    val error = when {
        raw.isBlank() -> WIFI_NAME_BLANK
        raw.any(Char::isISOControl) -> WIFI_NAME_CONTROL
        raw.toByteArray(Charsets.UTF_8).size > 32 -> WIFI_NAME_TOO_LONG
        else -> WIFI_NAME_INVALID
    }
    return TypedWifiName(null, error)
}

/**
 * Confirmation prompt when adding [name] with profile [to] while it is already assigned to another profile [from].
 * Null when [name] had no profile yet or already points to [to].
 */
internal fun reassignPrompt(name: String, from: String?, to: String): ReassignPrompt? {
    if (from == null || from == to) return null
    return ReassignPrompt(
        wifi = name,
        from = from,
        to = to,
        title = "Move $name to $to?",
        body = "$name is assigned to $from now. While $APP is connected, it switches to $to instead: a few seconds after you leave $APP if the phone is on it now, otherwise the next time the phone joins it.",
        confirm = "Move to $to",
    )
}

/** Inline error when [Ui.setOnWifi] returns false (cap of [MAX_WIFI_RULES] or invalid name). */
internal fun wifiRuleSaveError(setup: Setup, wifi: String): String {
    val checked = typedWifiName(wifi)
    return when {
        checked.name == null -> checked.error ?: WIFI_NAME_INVALID
        checked.name !in setup.onWifi && setup.onWifi.size >= MAX_WIFI_RULES -> WIFI_RULES_FULL
        else -> WIFI_RULES_FULL
    }
}

/** Wi-Fi with padlock icon (Material Symbols 960x960 coordinate space), for password-protected Wi-Fi rules. */
internal val wifiLockIcon = Icons.symbol(
    "wifiLock",
    "M480-120q-42 0-71-29t-29-71q0-42 29-71t71-29q42 0 71 29t29 71q0 42-29 71t-71 29Z" +
        "M254-346l-84-86q59-59 138.5-93.5T480-560q105 0 195 62l-69 98q-60-40-126-40q-66 0-124 25t-102 69Z" +
        "M84-516 0-600q92-94 215-147t265-53q142 0 265 53t215 147l-84 84q-77-77-178.5-120.5T480-680q-116 0-217.5 43.5T84-516Z" +
        "M720-80q-17 0-28.5-11.5T680-120v-120q0-17 11.5-28.5T720-280v-40q0-33 23.5-56.5T800-400q33 0 56.5 23.5T880-320v40" +
        "q17 0 28.5 11.5T920-240v120q0 17-11.5 28.5T880-80H720Zm40-200h80v-40q0-17-11.5-28.5T800-360q-17 0-28.5 11.5T760-320v40Z",
)

@Composable
private fun WifiLockTile() = Box(
    Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop),
    contentAlignment = Alignment.Center,
) { Icon(wifiLockIcon, null, Modifier.size(22.dp), tint = Ink.text) }

/** Renders the per-Wi-Fi "Switch by itself" section items when [Setup.perWifi] is on. */
internal fun LazyListScope.perWifiSwitchSection(
    setup: Setup,
    add: AddCurrentWifiRow,
    error: String?,
    onPickNet: (String) -> Unit,
    onPickWifi: (String) -> Unit,
    onRemoveWifi: (String) -> Unit,
    onAddCurrent: (String) -> Unit,
    onTypeName: () -> Unit,
) {
    val rows = wifiRuleRows(setup)
    itemsIndexed(
        rows,
        key = { _, r -> if (r.kind == SwitchRuleKind.NamedWifi) "wifi:" + r.key else "net:" + r.key },
    ) { i, row ->
        when (row.kind) {
            SwitchRuleKind.NamedWifi -> WifiRuleRowView(
                i = i,
                n = rows.size,
                row = row,
                onPick = { onPickWifi(row.key) },
                onRemove = { onRemoveWifi(row.key) },
            )
            SwitchRuleKind.Wifi, SwitchRuleKind.Mobile -> GroupRow(
                i = i,
                n = rows.size,
                title = row.title,
                sub = row.sub,
                onClick = { onPickNet(row.key) },
                leading = {
                    if (row.kind == SwitchRuleKind.Wifi) WifiTile()
                    else Box(Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop), contentAlignment = Alignment.Center) {
                        Icon(Icons.phone, null, Modifier.size(22.dp), tint = Ink.text)
                    }
                },
                trailing = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            row.profile ?: "Don't switch",
                            style = Label,
                            color = if (row.profile == null) Ink.dim else Ink.text,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Icon(Icons.chevron, null, Modifier.size(20.dp), tint = Ink.dim)
                    }
                },
            )
        }
    }
    item(key = "wifiAdd") { AddWifiControls(add, error, onAddCurrent, onTypeName) }
    item(key = "netNote") { Caption(switchByItselfShortNote(true)) }
}

/** One named Wi-Fi row in the "Switch by itself" group: tap row to pick profile, tap close to remove. */
@Composable
internal fun WifiRuleRowView(
    i: Int,
    n: Int,
    row: SwitchRuleRow,
    onPick: () -> Unit,
    onRemove: () -> Unit,
) {
    val source = remember { MutableInteractionSource() }
    val press = squish(source)
    Row(
        Modifier.padding(horizontal = Gutter, vertical = 1.dp)
            .graphicsLayer { scaleX = press.value; scaleY = press.value }
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clip(groupShape(i, n))
            .background(Ink.surface)
            .padding(end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(
            Modifier.weight(1f)
                .heightIn(min = 64.dp)
                .clickable(source, ripple(), onClickLabel = "Change", role = Role.Button, onClick = onPick)
                .padding(start = 16.dp, end = 4.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            WifiLockTile()
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(row.title, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                row.sub?.let { Text(it, style = Type.caption, color = Ink.dim) }
            }
            Text(row.profile.orEmpty(), style = Label, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        IconTap(Icons.close, "Remove ${row.title}", onRemove, tint = Ink.dim)
    }
}

/** "Add the Wi-Fi I'm on now" pill, current Wi-Fi or reason line underneath, and "Type a name" button. */
@Composable
internal fun AddWifiControls(
    add: AddCurrentWifiRow,
    error: String?,
    onAddCurrent: (String) -> Unit,
    onTypeName: () -> Unit,
) = Column(
    Modifier.padding(horizontal = Gutter).padding(top = 12.dp).fillMaxWidth(),
    horizontalAlignment = Alignment.CenterHorizontally,
    verticalArrangement = Arrangement.spacedBy(2.dp),
) {
    val enabled = add.enabled
    Box(
        Modifier.fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(RoundedCornerShape(26.dp))
            .background(Ink.surfaceHigh)
            .clickable(enabled = enabled, role = Role.Button) { add.addName?.let(onAddCurrent) },
        contentAlignment = Alignment.Center,
    ) {
        Row(
            Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(Icons.add, null, Modifier.size(20.dp), tint = if (enabled) Ink.accent else Ink.faint)
            Text(
                add.title,
                style = Type.title.copy(fontSize = 15.sp),
                color = if (enabled) Ink.text else Ink.faint,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
    Row(
        Modifier.padding(top = 6.dp, start = 8.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterHorizontally),
    ) {
        if (add.locked) Icon(wifiLockIcon, null, Modifier.size(14.dp), tint = Ink.dim)
        Text(
            add.sub,
            style = Type.caption,
            color = Ink.dim,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center,
        )
    }
    error?.let {
        Text(it, style = Type.caption, color = Ink.bad, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 4.dp))
    }
    Secondary("Type a name", onTypeName, color = Ink.dim)
}

/** Profile picker prompt for a named Wi-Fi ("On <wifi>, switch to"). */
@Composable
internal fun WifiProfilePickerDialog(
    wifi: String,
    current: String?,
    options: List<String>,
    onChoose: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    Prompt(wifiPickerTitle(wifi), "Done", onDismiss, onDismiss) {
        if (options.isEmpty()) {
            Text(NO_READY_PROFILES, style = Type.sub, color = Ink.dim)
        } else {
            Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()).selectableGroup()) {
                options.forEach { name ->
                    val on = current == name
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(on, role = Role.RadioButton) { onChoose(name) },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.check, null, Modifier.size(20.dp), tint = if (on) Ink.accent else Color.Transparent)
                        Text(name, style = Type.body, color = Ink.text)
                    }
                }
            }
        }
    }
}

/** Prompt to type a Wi-Fi name verbatim (max 32 UTF-8 bytes via [wifiRuleName]), then pick its profile. */
@Composable
internal fun TypeWifiNameDialog(
    onNext: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var text by rememberSaveable { mutableStateOf("") }
    val checked = typedWifiName(text)
    fun submit() { checked.name?.let(onNext) }
    Prompt("Type a Wi-Fi name", "Next", ::submit, onDismiss, enabled = checked.name != null) {
        OutlinedTextField(
            value = text,
            onValueChange = { text = it.replace("\n", "").replace("\r", "").take(64) },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("Wi-Fi name", style = Type.caption) },
            textStyle = Type.body,
            isError = checked.error != null,
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { submit() }),
            shape = RoundedCornerShape(12.dp),
            colors = inkFieldColors(),
        )
        Text(
            checked.error ?: TRUSTED_WIFI_TYPE_HINT,
            style = Type.sub,
            color = if (checked.error != null) Ink.bad else Ink.dim,
        )
        Text(WIFI_PROFILES_COPIED_NOTE, style = Type.sub, color = Ink.text)
    }
}

/** Confirmation dialog when adding a Wi-Fi that already has another profile. */
@Composable
internal fun ReassignWifiDialog(
    prompt: ReassignPrompt,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    Prompt(prompt.title, prompt.confirm, onConfirm, onDismiss) {
        Text(prompt.body, style = Type.sub)
    }
}

/** Full "Switch by itself" explanation dialog opened from the section's info button. */
@Composable
internal fun SwitchByItselfInfoDialog(
    info: SwitchByItselfInfo,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = Ink.surface,
        titleContentColor = Ink.text,
        textContentColor = Ink.dim,
        title = { Text(info.title, style = Type.title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(info.body, style = Type.sub)
                Text(info.footer, style = Type.sub)
            }
        },
        confirmButton = { Secondary(info.confirm, onDismiss) },
    )
}
