package app.unbraid

import app.unbraid.data.BEFORE_RESTORE
import app.unbraid.data.Location
import app.unbraid.data.MAX_WIFI_RULES
import app.unbraid.data.MOBILE
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.WIFI
import app.unbraid.ui.NO_READY_PROFILES
import app.unbraid.ui.OPEN_WIFI_LINE_NOTE
import app.unbraid.ui.WIFI_LINE_ASSIGN
import app.unbraid.ui.WIFI_LINE_FIX
import app.unbraid.ui.WIFI_LINE_UNREADABLE
import app.unbraid.ui.WIFI_NAME_INVALID
import app.unbraid.ui.WIFI_NAME_TOO_LONG
import app.unbraid.ui.WIFI_PICKER_COPIED_NOTE
import app.unbraid.ui.WIFI_PICKER_IN_USE
import app.unbraid.ui.WIFI_PICKER_NO_SWITCH_NOTE
import app.unbraid.ui.WIFI_PICKER_OVERLINE
import app.unbraid.ui.WIFI_PICKER_REMOVE
import app.unbraid.ui.WIFI_PICKER_SUB
import app.unbraid.ui.WIFI_PICKER_USUAL
import app.unbraid.ui.WIFI_RULES_FULL
import app.unbraid.ui.WifiAssignOption
import app.unbraid.ui.WifiLine
import app.unbraid.ui.wifiAssignPicker
import app.unbraid.ui.wifiLine
import app.unbraid.ui.wifiLineKind
import app.unbraid.ui.wifiRuleSaveError
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.WifiStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure line states, picker states, cap handling, and wording for the Routes Wi-Fi network line. */
class WifiLineTest {
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val us = Route("us", Location("nord", 228, "US", "United States"))
    private val itRoute = Route("it", Location("nord", 106, "IT", "Italy"))

    private fun sampleSetup(
        perWifi: Boolean = true,
        profile: String? = "Mobile",
        onWifi: Map<String, String> = emptyMap(),
        onNet: Map<String, String> = mapOf(WIFI to "Mobile"),
        profiles: List<Profile> = listOf(
            Profile("Home", "nl"),
            Profile("Mobile", "us"),
            Profile("Work", "it"),
        ),
    ) = Setup(
        routes = listOf(nl, us, itRoute),
        defaultRoute = "us",
        profiles = profiles,
        profile = profile,
        perWifi = perWifi,
        onWifi = onWifi,
        onNet = onNet,
    )

    @Test fun hiddenWhenOffOrNotOnWifi() {
        val setup = sampleSetup(perWifi = true, onWifi = mapOf("Home-5G" to "Home"))
        val secured = WifiStatus(wifi = true, name = "Home-5G", secure = true)

        // Switch off: always hidden, even on a known secured Wi-Fi.
        assertNull(wifiLine(perWifi = false, kind = WIFI, seen = secured, setup = setup.copy(perWifi = false)))
        assertNull(wifiLine(perWifi = false, kind = WIFI, seen = null, setup = setup.copy(perWifi = false)))

        // Mobile data: hidden even if a stale Wi-Fi reading is still around.
        assertNull(wifiLine(perWifi = true, kind = MOBILE, seen = secured, setup = setup))
        assertNull(wifiLine(perWifi = true, kind = MOBILE, seen = null, setup = setup))
        assertEquals(MOBILE, wifiLineKind(AutoSwitch.Net(MOBILE, 7L), secured, onWifiWithoutLocation = true))

        // No Wi-Fi / offline.
        assertNull(wifiLine(perWifi = true, kind = null, seen = null, setup = setup))
        assertNull(wifiLine(perWifi = true, kind = null, seen = WifiStatus(wifi = false), setup = setup))
        assertNull(wifiLineKind(null, WifiStatus(wifi = false), onWifiWithoutLocation = false))
    }

    @Test fun assignedSaysItsProfile() {
        val setup = sampleSetup(perWifi = true, profile = "Home", onWifi = mapOf("Home-5G" to "Home"))
        val seen = WifiStatus(wifi = true, name = "Home-5G", secure = true)

        val line = wifiLine(perWifi = true, kind = WIFI, seen = seen, setup = setup)
        assertEquals(WifiLine.Assigned("Home-5G", "Home"), line)
        val assigned = line as WifiLine.Assigned
        assertEquals("Home-5G · assigned to Home", assigned.text)
        assertEquals(" · assigned to Home", assigned.suffix)

        // Also resolves when the VPN is off and the page reader saw the active Wi-Fi.
        assertEquals(WifiLine.Assigned("Home-5G", "Home"), wifiLine(perWifi = true, kind = null, seen = seen, setup = setup))

        // Picker for an assigned network starts on its profile, offers Remove, and keeps ready non-special profiles.
        val picker = wifiAssignPicker("Home-5G", setup)
        assertEquals("Home-5G", picker.wifi)
        assertEquals("Home", picker.assigned)
        assertTrue(picker.canRemove)
        assertFalse(picker.atCap)
        assertNull(picker.message)
        assertEquals("Any other Wi-Fi: Mobile", picker.usualRuleSub)
        assertEquals(
            listOf(
                WifiAssignOption("Home", WIFI_PICKER_IN_USE),
                WifiAssignOption("Mobile", null),
                WifiAssignOption("Work", null),
            ),
            picker.options,
        )

        // Without an "Any other Wi-Fi" rule, the usual-rule subtitle says "Don't switch".
        val noDefaultWifi = wifiAssignPicker("Home-5G", setup.copy(onNet = emptyMap()))
        assertEquals("Any other Wi-Fi: Don't switch", noDefaultWifi.usualRuleSub)
    }

    /** The note names the two moments a switch can come, and never a switch while the app is on screen. */
    @Test fun pickerNoteSaysWhenTheSwitchComes() {
        assertEquals(
            "Save only records the rule. Nothing switches while unbraid is open on screen. While unbraid is connected and the phone is on this Wi-Fi, it checks the rule a few seconds after you leave unbraid.",
            WIFI_PICKER_NO_SWITCH_NOTE,
        )
    }

    @Test fun unassignedOffersAssign() {
        val setup = sampleSetup(
            perWifi = true,
            profile = "Mobile",
            onWifi = mapOf("Home-5G" to "Home"),
            profiles = listOf(
                Profile("Home", "nl"),
                Profile("Mobile", "us"),
                Profile("Work", "it"),
                Profile(PREVIOUS, "nl"),
                Profile(BEFORE_RESTORE, "us"),
                Profile("Empty", ""),
            ),
        )
        val seen = WifiStatus(wifi = true, name = "Hotel-Guest", secure = true)

        val line = wifiLine(perWifi = true, kind = WIFI, seen = seen, setup = setup)
        assertEquals(WifiLine.Unassigned("Hotel-Guest"), line)
        assertEquals(WIFI_LINE_ASSIGN, (line as WifiLine.Unassigned).action)
        assertEquals("Assign profile", line.action)

        // Works with VPN off too.
        assertEquals(WifiLine.Unassigned("Hotel-Guest"), wifiLine(perWifi = true, kind = null, seen = seen, setup = setup))

        // Picker excludes Previous, Old setup, and unready profiles, marks the active one, and has no Remove action.
        val picker = wifiAssignPicker("Hotel-Guest", setup)
        assertNull(picker.assigned)
        assertFalse(picker.canRemove)
        assertFalse(picker.atCap)
        assertNull(picker.message)
        assertEquals(
            listOf(
                WifiAssignOption("Home", null),
                WifiAssignOption("Mobile", "In use now"),
                WifiAssignOption("Work", null),
            ),
            picker.options,
        )

        // No ready profiles shows the shared empty-profiles note.
        val emptyPicker = wifiAssignPicker("Hotel-Guest", setup.copy(profiles = listOf(Profile("Empty", "")), profile = null))
        assertTrue(emptyPicker.options.isEmpty())
        assertFalse(emptyPicker.atCap)
        assertEquals(NO_READY_PROFILES, emptyPicker.message)

        // Exact F5 copy and no stray dashes (only "Wi-Fi" has a hyphen).
        val uiTexts = listOf(
            WIFI_LINE_ASSIGN,
            WIFI_LINE_FIX,
            WIFI_LINE_UNREADABLE,
            OPEN_WIFI_LINE_NOTE,
            WIFI_PICKER_OVERLINE,
            WIFI_PICKER_SUB,
            WIFI_PICKER_USUAL,
            WIFI_PICKER_IN_USE,
            WIFI_PICKER_REMOVE,
            WIFI_PICKER_NO_SWITCH_NOTE,
            WIFI_PICKER_COPIED_NOTE,
            picker.usualRuleSub,
        )
        for (t in uiTexts) {
            val withoutWifi = t.replace("Wi-Fi", "")
            assertFalse("Unexpected dash in: $t", withoutWifi.contains('-') || withoutWifi.contains('–') || withoutWifi.contains('—'))
        }
    }

    @Test fun openWifiHasNoAction() {
        val setup = sampleSetup(perWifi = true, onWifi = mapOf("Home-5G" to "Home"))

        val open = wifiLine(perWifi = true, kind = WIFI, seen = WifiStatus(wifi = true, name = "CafeFree", secure = false), setup = setup)
        assertEquals(WifiLine.Open("CafeFree", "No password: can't have its own profile"), open)
        assertEquals("CafeFree · No password: can't have its own profile", (open as WifiLine.Open).text)

        // An open look-alike with the same name as a saved rule still shows as open with no action, never assigned.
        val lookalike = wifiLine(perWifi = true, kind = WIFI, seen = WifiStatus(wifi = true, name = "Home-5G", secure = false), setup = setup)
        assertEquals(WifiLine.Open("Home-5G", OPEN_WIFI_LINE_NOTE), lookalike)
    }

    @Test fun unreadableOffersFix() {
        val setup = sampleSetup(perWifi = true)

        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = WIFI, seen = null, setup = setup))
        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = WIFI, seen = WifiStatus(wifi = true, name = null, secure = false), setup = setup))
        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = WIFI, seen = WifiStatus(wifi = true, name = "<unknown ssid>", secure = true), setup = setup))
        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = WIFI, seen = WifiStatus(wifi = true, name = "a".repeat(33), secure = true), setup = setup))
        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = null, seen = WifiStatus(wifi = true, name = null, secure = false), setup = setup))

        // VPN off, permission missing, active transport is Wi-Fi: kind resolves to WIFI so Unreadable is shown.
        val offKind = wifiLineKind(vpnNet = null, liveWifi = WifiStatus(), onWifiWithoutLocation = true)
        assertEquals(WIFI, offKind)
        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = offKind, seen = WifiStatus(), setup = setup))

        assertEquals("Can't read Wi-Fi name", WifiLine.Unreadable.text)
        assertEquals("Fix", WifiLine.Unreadable.action)
    }

    @Test fun assigningAtTheCapSaysSo() {
        val fullRules = (1..MAX_WIFI_RULES).associate { "Wifi$it" to "Home" }
        val setup = sampleSetup(perWifi = true, onWifi = fullRules)

        // Assigning a new Wi-Fi name at the 64-name cap shows the cap message instead of the profile list.
        val newPicker = wifiAssignPicker("Hotel-Guest", setup)
        assertTrue(newPicker.atCap)
        assertFalse(newPicker.canRemove)
        assertTrue(newPicker.options.isEmpty())
        assertEquals("unbraid keeps up to 64 Wi-Fi names.", newPicker.message)
        assertEquals(WIFI_RULES_FULL, newPicker.message)

        // Changing or removing an already-assigned Wi-Fi at the cap still offers the profile list.
        val existingPicker = wifiAssignPicker("Wifi1", setup)
        assertFalse(existingPicker.atCap)
        assertTrue(existingPicker.canRemove)
        assertEquals("Home", existingPicker.assigned)
        assertNull(existingPicker.message)
        assertEquals(listOf("Home", "Mobile", "Work"), existingPicker.options.map { it.name })
    }

    @Test fun noFlashBeforeTheFirstReading() {
        val setup = sampleSetup(perWifi = true, onWifi = mapOf("Home-5G" to "Home"))
        // Back on Routes: the page reader has restarted and cleared what it knew, so it only says that a network is
        // there, with no name, until its first reading arrives for the active one.
        val placeholder = WifiStatus(wifi = true, name = null)

        // Nothing is claimed meanwhile: no Unreadable and no stale name.
        assertNull(wifiLine(perWifi = true, kind = WIFI, seen = placeholder, setup = setup, pending = true))
        assertNull(wifiLine(perWifi = true, kind = null, seen = placeholder, setup = setup, pending = true))
        assertNull(wifiLine(perWifi = true, kind = null, seen = null, setup = setup, pending = true))

        // The first reading arrives with the name: the line shows at once, pending or not.
        val read = WifiStatus(wifi = true, name = "Home-5G", secure = true)
        assertEquals(WifiLine.Assigned("Home-5G", "Home"), wifiLine(perWifi = true, kind = WIFI, seen = read, setup = setup, pending = true))
        assertEquals(WifiLine.Assigned("Home-5G", "Home"), wifiLine(perWifi = true, kind = WIFI, seen = read, setup = setup))

        // A reading that arrives with no name is Unreadable, with Fix, once the wait is over.
        assertEquals(WifiLine.Unreadable, wifiLine(perWifi = true, kind = WIFI, seen = placeholder, setup = setup, pending = false))

        // Off Wi-Fi nothing shows either way.
        assertNull(wifiLine(perWifi = true, kind = MOBILE, seen = placeholder, setup = setup, pending = true))
    }

    @Test fun anotherVpnDoesNotLookLikeWifi() {
        // unbraid is off and another app's VPN is the active network: the page reader can't see the transport, so it
        // reports Wi-Fi with no name even on mobile data.
        val pageSeen = WifiStatus(wifi = true, name = null)
        val setup = sampleSetup(perWifi = true, onWifi = mapOf("Home-5G" to "Home"))

        // The transport reader skips VPN networks and says it is not Wi-Fi: no Wi-Fi counts, so the line stays hidden.
        val offWifi = wifiLineKind(vpnNet = null, liveWifi = pageSeen, onWifiWithoutLocation = false)
        assertEquals(MOBILE, offWifi)
        assertNull(wifiLine(perWifi = true, kind = offWifi, seen = pageSeen, setup = setup))
        assertNull(wifiLine(perWifi = true, kind = offWifi, seen = pageSeen, setup = setup, pending = true))

        // On Wi-Fi the same page reader resolves the name, once the transport reader says it is Wi-Fi.
        val onWifi = wifiLineKind(vpnNet = null, liveWifi = pageSeen, onWifiWithoutLocation = true)
        assertEquals(WIFI, onWifi)
        val read = WifiStatus(wifi = true, name = "Home-5G", secure = true)
        assertEquals(WifiLine.Assigned("Home-5G", "Home"), wifiLine(perWifi = true, kind = onWifi, seen = read, setup = setup))

        // unbraid's own VPN tracks the network: its kind decides and the transport reader isn't asked.
        assertEquals(WIFI, wifiLineKind(AutoSwitch.Net(WIFI, 4L), pageSeen, onWifiWithoutLocation = false))
        assertEquals(MOBILE, wifiLineKind(AutoSwitch.Net(MOBILE, 5L), WifiStatus(wifi = true), onWifiWithoutLocation = true))
    }

    @Test fun refusedSaveSaysWhyInTheSheet() {
        val fullRules = (1..MAX_WIFI_RULES).associate { "Wifi$it" to "Home" }
        val setup = sampleSetup(perWifi = true, onWifi = fullRules)

        // The cap was reached between drawing the sheet and saving: the sheet says so instead of nothing.
        assertEquals(WIFI_RULES_FULL, wifiRuleSaveError(setup, "Hotel-Guest"))
        // A name that can't be a rule says what is wrong with it.
        assertEquals(WIFI_NAME_TOO_LONG, wifiRuleSaveError(setup, "a".repeat(33)))
        assertEquals(WIFI_NAME_INVALID, wifiRuleSaveError(setup, "<unknown ssid>"))
    }
}
