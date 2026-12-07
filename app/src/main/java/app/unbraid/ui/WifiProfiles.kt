package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Profiles by Wi-Fi settings page: lets the user switch profiles automatically by Wi-Fi name. Opening the page
 * requests nothing; while the switch is off, the page explains the location requirement, reminder, copied-name risk,
 * and password-only rule before opt-in.
 */

internal const val WIFI_PROFILES_LEAD = "Give a Wi-Fi its own profile, by name"
internal const val WIFI_PROFILES_OFF_BODY = "Off, nothing changes: one profile for every Wi-Fi, one for mobile data."
internal const val WIFI_PROFILES_LOCATION_NOTE = "Android treats Wi-Fi names as location. To read the name while the app is closed, unbraid needs precise location and 'Allow all the time'. Saved Wi-Fi names are included when you export a backup."
internal const val WIFI_PROFILES_REMINDER_NOTE = "Android may remind you now and then that unbraid used location in the background."
internal const val WIFI_PROFILES_COPIED_NOTE = "Another network can copy a Wi-Fi name. unbraid would then switch to that name's profile there too."
internal const val WIFI_PROFILES_PASSWORD_NOTE = "Only Wi-Fi networks with a password switch by name."
internal const val WIFI_PROFILES_CAPTION = "Assign Wi-Fi names on the Profiles page or from Routes. Turning this off keeps them for later."

private const val LABEL_BEFORE = "BEFORE YOU TURN IT ON"
private const val LABEL_NOT_SWITCHING = "NOT SWITCHING BY NAME YET"

/**
 * Inputs the Profiles by Wi-Fi page and its Settings row judge by: saved switch, count of named Wi-Fi rules, and live
 * Android location permissions and system location state. Android 17's local-network permission is not needed here.
 */
internal data class WifiProfilesInput(
    val on: Boolean,
    val count: Int = 0,
    val fine: Boolean = false,
    val background: Boolean = false,
    val locationOn: Boolean = false,
)

/** The single repair button shown on a missing-permission card. */
internal enum class WifiProfilesAction(val label: String, val external: Boolean) {
    PreciseLocation("Allow precise location", false),
    BackgroundLocation("Allow all the time", true),
    LocationOn("Turn on location", true),
}

/** Which card the Profiles by Wi-Fi page shows, when any. */
internal enum class WifiProfilesKind { Off, NeedsPrecise, NeedsBackground, LocationOff }

/** Top card content of the Profiles by Wi-Fi page. */
internal data class WifiProfilesCard(
    val kind: WifiProfilesKind,
    val label: String,
    val tone: Tone,
    val headline: String,
    val body: String,
    val checks: List<CheckItem> = emptyList(),
    val action: WifiProfilesAction? = null,
)

private fun checksFor(i: WifiProfilesInput): List<CheckItem> = listOf(
    CheckItem("Precise location", i.fine, if (i.fine) "Already allowed" else null),
    CheckItem("Allow all the time", i.background, if (i.background) null else "Only on Android's own settings page"),
    CheckItem("Location switched on", i.locationOn),
)

/** Chooses the card to show on Profiles by Wi-Fi, or null when on with every requirement met. */
internal fun wifiProfilesCard(i: WifiProfilesInput): WifiProfilesCard? = when {
    !i.on -> WifiProfilesCard(
        WifiProfilesKind.Off, LABEL_BEFORE, Tone.Idle, WIFI_PROFILES_LEAD, WIFI_PROFILES_OFF_BODY,
    )
    !i.fine -> WifiProfilesCard(
        WifiProfilesKind.NeedsPrecise, LABEL_NOT_SWITCHING, Tone.Warn,
        "Precise location isn't allowed yet",
        "Until then unbraid can't read the Wi-Fi name, so every Wi-Fi gets the same profile, as before.",
        checksFor(i), WifiProfilesAction.PreciseLocation,
    )
    !i.background -> WifiProfilesCard(
        WifiProfilesKind.NeedsBackground, LABEL_NOT_SWITCHING, Tone.Warn,
        "'Allow all the time' is still needed",
        "Until then unbraid can't read the Wi-Fi name while it is closed, so every Wi-Fi gets the same profile, as before.",
        checksFor(i), WifiProfilesAction.BackgroundLocation,
    )
    !i.locationOn -> WifiProfilesCard(
        WifiProfilesKind.LocationOff, LABEL_NOT_SWITCHING, Tone.Warn,
        "Location is switched off",
        "Android hides the Wi-Fi name while location is off, so every Wi-Fi gets the same profile, as before.",
        checksFor(i), WifiProfilesAction.LocationOn,
    )
    else -> null
}

/**
 * Summary line and problem flag for the "Profiles by Wi-Fi" row on Settings, derived from [wifiProfilesCard] so the
 * row and the page never disagree.
 */
internal fun wifiProfilesRow(i: WifiProfilesInput): Pair<String, Boolean> = when (wifiProfilesCard(i)?.kind) {
    WifiProfilesKind.Off -> "Off" to false
    WifiProfilesKind.NeedsPrecise -> "On · needs precise location" to true
    WifiProfilesKind.NeedsBackground -> "On · needs 'Allow all the time'" to true
    WifiProfilesKind.LocationOff -> "On · location is switched off" to true
    null -> when {
        i.count <= 0 -> "On · no Wi-Fi names yet"
        i.count == 1 -> "On · 1 Wi-Fi name"
        else -> "On · ${i.count} Wi-Fi names"
    } to false
}

/**
 * Settings › Profiles by Wi-Fi.
 * Opening the page requests nothing; turning the switch on requests precise location if missing, and returning from
 * Android settings re-checks everything via the shared SettingsScreen resume hook.
 */
@Composable
internal fun WifiProfilesPage(
    ui: Ui,
    perWifi: Boolean,
    checks: Triple<Boolean, Boolean, Boolean>,
    onRecheck: () -> Unit,
    onBack: () -> Unit,
) {
    val permissions = rememberWifiPermissionActions(onRecheck)
    val (fine, bg, loc) = checks
    val card = wifiProfilesCard(WifiProfilesInput(on = perWifi, fine = fine, background = bg, locationOn = loc))

    fun onToggle() {
        if (perWifi) {
            ui.setPerWifi(false)
        } else {
            ui.setPerWifi(true)
            permissions.onTurnedOn()
        }
    }

    fun onAction(action: WifiProfilesAction) = when (action) {
        WifiProfilesAction.PreciseLocation -> permissions.askPrecise()
        WifiProfilesAction.BackgroundLocation -> permissions.askBackground()
        WifiProfilesAction.LocationOn -> permissions.openLocationSettings()
    }

    Page("Profiles by Wi-Fi", onBack) {
        if (card != null) {
            item(key = "card") { WifiProfilesStatusCard(card, ::onAction) }
            item(key = "switch-gap") { Gap(12.dp) }
        } else {
            item(key = "top-gap") { Gap(12.dp) }
        }
        item(key = "switch") {
            GroupRow(
                0, 1, "Switch profiles by Wi-Fi name", if (perWifi) "On" else "Off",
                onClick = ::onToggle, leading = { WifiTile() }, checked = perWifi, trailing = { Toggle(perWifi) },
            )
        }
        if (perWifi) {
            item(key = "caption") { Caption(WIFI_PROFILES_CAPTION, modifier = Modifier.padding(top = 4.dp)) }
        }
    }
}

@Composable
private fun WifiProfilesStatusCard(card: WifiProfilesCard, onAction: (WifiProfilesAction) -> Unit) = Column(
    Modifier.padding(horizontal = Gutter).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink.surfaceTop).padding(20.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
) {
    Text(card.label, style = Type.overline, color = when (card.tone) { Tone.Good -> Ink.good; Tone.Warn -> Ink.accent; else -> Ink.dim })
    Text(card.headline, style = Type.title.copy(fontSize = 22.sp, lineHeight = 28.sp), color = Ink.text)
    Text(card.body, style = Type.sub, color = Ink.dim)
    if (card.kind == WifiProfilesKind.Off) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            WarningLine(WifiIcons.location, WIFI_PROFILES_LOCATION_NOTE)
            WarningLine(WifiIcons.notifications, WIFI_PROFILES_REMINDER_NOTE)
            WarningLine(WifiIcons.warning, WIFI_PROFILES_COPIED_NOTE)
            WarningLine(Icons.lock, WIFI_PROFILES_PASSWORD_NOTE)
        }
    }
    if (card.checks.isNotEmpty()) WifiChecklist(card.checks)
    card.action?.let { act ->
        Primary(act.label, { onAction(act) }, Modifier.padding(top = 4.dp), trailing = Icons.external.takeIf { act.external })
    }
}
