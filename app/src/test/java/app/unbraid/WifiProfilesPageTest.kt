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
import app.unbraid.data.wifiRuleName
import app.unbraid.ui.ADD_CURRENT_WIFI
import app.unbraid.ui.ANY_OTHER_WIFI
import app.unbraid.ui.ANY_OTHER_WIFI_SUB
import app.unbraid.ui.CANT_READ_WIFI
import app.unbraid.ui.NO_READY_PROFILES
import app.unbraid.ui.NOT_ON_WIFI
import app.unbraid.ui.ON_NET_NOTE
import app.unbraid.ui.ON_NET_PER_WIFI_NOTE
import app.unbraid.ui.OPEN_WIFI_REASON
import app.unbraid.ui.SWITCH_BY_ITSELF_FOOTER_NOTE
import app.unbraid.ui.SWITCH_BY_ITSELF_INFO_LABEL
import app.unbraid.ui.SWITCH_BY_ITSELF_INFO_OK
import app.unbraid.ui.SWITCH_BY_ITSELF_INFO_TITLE
import app.unbraid.ui.SWITCH_BY_ITSELF_SHORT_NOTE
import app.unbraid.ui.SwitchRuleKind
import app.unbraid.ui.SwitchRuleRow
import app.unbraid.ui.WIFI_NAME_BLANK
import app.unbraid.ui.WIFI_NAME_CONTROL
import app.unbraid.ui.WIFI_NAME_INVALID
import app.unbraid.ui.WIFI_NAME_TOO_LONG
import app.unbraid.ui.WIFI_RULES_FULL
import app.unbraid.ui.addCurrentWifiRow
import app.unbraid.ui.effectivePageWifi
import app.unbraid.ui.onNetPickerTitle
import app.unbraid.ui.reassignPrompt
import app.unbraid.ui.switchByItselfFooter
import app.unbraid.ui.switchByItselfInfo
import app.unbraid.ui.switchByItselfNote
import app.unbraid.ui.switchByItselfShortNote
import app.unbraid.ui.typedWifiName
import app.unbraid.ui.wifiPickerProfiles
import app.unbraid.ui.wifiPickerTitle
import app.unbraid.ui.wifiRuleRows
import app.unbraid.ui.wifiRuleSaveError
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.WifiStatus
import app.unbraid.vpn.WifiTrust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure row lists, pickers, validation, and wording for the Profiles page's per-Wi-Fi "Switch by itself" section. */
class WifiProfilesPageTest {
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val us = Route("us", Location("nord", 228, "US", "United States"))
    private val itRoute = Route("it", Location("nord", 106, "IT", "Italy"))

    private fun sampleSetup(
        perWifi: Boolean = true,
        onWifi: Map<String, String> = emptyMap(),
        onNet: Map<String, String> = emptyMap(),
        profiles: List<Profile> = listOf(
            Profile("Home", "nl"),
            Profile("Mobile", "us"),
            Profile("Work", "it"),
        ),
    ) = Setup(
        routes = listOf(nl, us, itRoute),
        defaultRoute = "nl",
        profiles = profiles,
        profile = profiles.firstOrNull { it.ready }?.name,
        perWifi = perWifi,
        onWifi = onWifi,
        onNet = onNet,
    )

    @Test fun offShowsTheSectionAsToday() {
        val setup = sampleSetup(
            perWifi = false,
            onWifi = mapOf("Home-5G" to "Home", "Office" to "Work"),
            onNet = mapOf(WIFI to "Home"),
        )
        val rows = wifiRuleRows(setup)
        assertEquals(
            listOf(
                SwitchRuleRow(SwitchRuleKind.Wifi, WIFI, "On Wi-Fi", "Any Wi-Fi, public ones too, and a cable", "Home"),
                SwitchRuleRow(SwitchRuleKind.Mobile, MOBILE, "On mobile data", null, null),
            ),
            rows,
        )
        assertEquals(ON_NET_NOTE, switchByItselfNote(false))
        assertTrue(switchByItselfNote(false).contains("unbraid can't tell one Wi-Fi from another: each one gets the Wi-Fi profile."))
        assertEquals("On Wi-Fi, switch to", onNetPickerTitle(WIFI, perWifi = false))
        assertEquals("On mobile data, switch to", onNetPickerTitle(MOBILE, perWifi = false))
    }

    @Test fun namedRowsSortedThenAnyOtherThenMobile() {
        val setup = sampleSetup(
            perWifi = true,
            onWifi = mapOf("Office" to "Work", "Home-5G" to "Home", "cafe" to "Mobile"),
            onNet = mapOf(WIFI to "Mobile"),
        )
        val rows = wifiRuleRows(setup)
        assertEquals(
            listOf(
                SwitchRuleRow(SwitchRuleKind.NamedWifi, "cafe", "cafe", null, "Mobile"),
                SwitchRuleRow(SwitchRuleKind.NamedWifi, "Home-5G", "Home-5G", null, "Home"),
                SwitchRuleRow(SwitchRuleKind.NamedWifi, "Office", "Office", null, "Work"),
                SwitchRuleRow(SwitchRuleKind.Wifi, WIFI, "Any other Wi-Fi", "Public ones too, and a cable", "Mobile"),
                SwitchRuleRow(SwitchRuleKind.Mobile, MOBILE, "On mobile data", null, null),
            ),
            rows,
        )

        // Exact-case ties stay deterministic and distinct.
        val tied = wifiRuleRows(sampleSetup(perWifi = true, onWifi = mapOf("home" to "Work", "Home" to "Home")))
        assertEquals(listOf("Home", "home"), tied.filter { it.kind == SwitchRuleKind.NamedWifi }.map { it.key })

        // Unready assigned profiles surface the same warning line as network rules.
        val withEmpty = sampleSetup(
            perWifi = true,
            profiles = listOf(Profile("Home", "nl"), Profile("Empty", "")),
            onWifi = mapOf("Home-5G" to "Empty"),
            onNet = mapOf(WIFI to "Empty"),
        )
        val emptyRows = wifiRuleRows(withEmpty)
        assertEquals("This profile needs a default route first", emptyRows[0].sub)
        assertEquals("This profile needs a default route first", emptyRows[1].sub)

        // Exact per-Wi-Fi caption and picker titles.
        assertEquals(
            "Switches while unbraid is connected, a few seconds after the phone moves to another network, and not while unbraid is open on screen. " +
                "A Wi-Fi with its own profile wins over Any other Wi-Fi. The name must match exactly, and another network can copy a name. " +
                "A profile you pick by hand stays while the phone stays on the network you picked it on, also if you turn unbraid off and on. " +
                "It ends when the phone joins another network or rejoins this one, when you change the profile for that kind of network, when you restore a backup, or when unbraid restarts. " +
                "Every app reconnects for a moment.",
            switchByItselfNote(true),
        )
        assertEquals("On any other Wi-Fi, switch to", onNetPickerTitle(WIFI, perWifi = true))
        assertEquals("On mobile data, switch to", onNetPickerTitle(MOBILE, perWifi = true))
        assertEquals("On Home-5G, switch to", wifiPickerTitle("Home-5G"))
    }

    @Test fun shortCaptionAndInfoDialogShowRightTextForOffAndOn() {
        val expectedShort = "Switches by itself a few seconds after the network changes, never while unbraid is open."
        assertEquals(expectedShort, SWITCH_BY_ITSELF_SHORT_NOTE)
        assertEquals(expectedShort, switchByItselfShortNote(false))
        assertEquals(expectedShort, switchByItselfShortNote(true))
        assertEquals("About switching by itself", SWITCH_BY_ITSELF_INFO_LABEL)

        // The notes that used to sit at the bottom of the page now form the dialog's second paragraph, in both states.
        val expectedFooter = "The first three are also Quick Settings tiles and launcher shortcuts. " +
            "Removing a route moves its apps to each profile's default route. A profile whose default it is needs a new default first."
        assertEquals(expectedFooter, SWITCH_BY_ITSELF_FOOTER_NOTE)
        assertEquals(expectedFooter, switchByItselfFooter(false))
        assertEquals(expectedFooter, switchByItselfFooter(true))
        assertFalse(switchByItselfShortNote(false).contains(expectedFooter))
        assertFalse(switchByItselfShortNote(true).contains(expectedFooter))

        val offDialog = switchByItselfInfo(false)
        assertEquals("Switch by itself", offDialog.title)
        assertEquals(ON_NET_NOTE, offDialog.body)
        assertEquals(expectedFooter, offDialog.footer)
        assertEquals("OK", offDialog.confirm)

        val onDialog = switchByItselfInfo(true)
        assertEquals("Switch by itself", onDialog.title)
        assertEquals(ON_NET_PER_WIFI_NOTE, onDialog.body)
        assertEquals(expectedFooter, onDialog.footer)
        assertEquals("OK", onDialog.confirm)
    }

    @Test fun currentWifiAddableOnlyWithAPassword() {
        val secured = addCurrentWifiRow(WifiStatus(wifi = true, name = "Hotel-Guest", secure = true))
        assertTrue(secured.enabled)
        assertEquals(ADD_CURRENT_WIFI, secured.title)
        assertEquals("Hotel-Guest", secured.addName)
        assertEquals("Hotel-Guest", secured.sub)
        assertTrue(secured.locked)

        val open = addCurrentWifiRow(WifiStatus(wifi = true, name = "CafeFree", secure = false))
        assertFalse(open.enabled)
        assertNull(open.addName)
        assertFalse(open.locked)
        assertEquals("No password: this Wi-Fi can't get its own profile", open.sub)
    }

    @Test fun unreadableOrNotOnWifiSaysSo() {
        val notOnWifi = addCurrentWifiRow(WifiStatus(wifi = false))
        assertFalse(notOnWifi.enabled)
        assertNull(notOnWifi.addName)
        assertFalse(notOnWifi.locked)
        assertEquals("Not on a Wi-Fi now", notOnWifi.sub)

        val unreadable = addCurrentWifiRow(WifiStatus(wifi = true, name = null, secure = false))
        assertFalse(unreadable.enabled)
        assertNull(unreadable.addName)
        assertEquals("Can't read the Wi-Fi name: check Settings, Profiles by Wi-Fi", unreadable.sub)

        val placeholder = addCurrentWifiRow(WifiStatus(wifi = true, name = "<unknown ssid>", secure = true))
        assertFalse(placeholder.enabled)
        assertNull(placeholder.addName)
        assertEquals(CANT_READ_WIFI, placeholder.sub)

        val tooLong = addCurrentWifiRow(WifiStatus(wifi = true, name = "a".repeat(33), secure = true))
        assertFalse(tooLong.enabled)
        assertNull(tooLong.addName)
        assertEquals(CANT_READ_WIFI, tooLong.sub)

        // Missing location permission or location off says so even if the page reader isn't active.
        val noPerm = addCurrentWifiRow(WifiStatus(wifi = false), canRead = false)
        assertFalse(noPerm.enabled)
        assertNull(noPerm.addName)
        assertEquals(CANT_READ_WIFI, noPerm.sub)

        val noPermWithName = addCurrentWifiRow(WifiStatus(wifi = true, name = "Hotel-Guest", secure = true), canRead = false)
        assertFalse(noPermWithName.enabled)
        assertNull(noPermWithName.addName)
        assertEquals(CANT_READ_WIFI, noPermWithName.sub)

        // Live status helper never exposes a name when canRead is false, and only falls back to a matching VPN handle.
        val vpnNet = AutoSwitch.Net(WIFI, 42L)
        val seen = WifiTrust.Seen(42L, "Home-5G", secure = true)
        assertEquals(WifiStatus(), effectivePageWifi(canRead = false, vpnOn = true, vpnNet = vpnNet, vpnWifi = seen, pageWifi = WifiStatus(wifi = true, name = "Home-5G", secure = true)))
        assertEquals(
            WifiStatus(wifi = true, name = "Home-5G", secure = true),
            effectivePageWifi(canRead = true, vpnOn = true, vpnNet = vpnNet, vpnWifi = seen, pageWifi = WifiStatus(wifi = true)),
        )
        assertEquals(
            WifiStatus(wifi = true),
            effectivePageWifi(canRead = true, vpnOn = true, vpnNet = AutoSwitch.Net(WIFI, 99L), vpnWifi = seen, pageWifi = WifiStatus(wifi = true)),
        )
    }

    @Test fun reassignAsksFirst() {
        assertNull(reassignPrompt("Hotel-Guest", null, "Work"))
        assertNull(reassignPrompt("Home-5G", "Home", "Home"))

        val prompt = reassignPrompt("Home-5G", "Home", "Work")
        assertNotNull(prompt)
        assertEquals("Move Home-5G to Work?", prompt!!.title)
        assertEquals(
            "Home-5G is assigned to Home now. While unbraid is connected, it switches to Work instead: a few seconds after you leave unbraid if the phone is on it now, otherwise the next time the phone joins it.",
            prompt.body,
        )
        assertEquals("Move to Work", prompt.confirm)
    }

    @Test fun pickersLeaveOutPreviousAndTheRestoreName() {
        val setup = sampleSetup(
            perWifi = true,
            profiles = listOf(
                Profile("Home", "nl"),
                Profile(PREVIOUS, "us"),
                Profile(BEFORE_RESTORE, "it"),
                Profile("previous", "nl"),
                Profile("old setup", "us"),
                Profile("Empty", ""),
                Profile("Work", "it"),
            ),
        )
        assertEquals(listOf("Home", "Work"), wifiPickerProfiles(setup))

        // Cap-of-64 and invalid-name save error messages.
        val full = sampleSetup(
            perWifi = true,
            onWifi = (1..MAX_WIFI_RULES).associate { "Wifi$it" to "Home" },
        )
        assertEquals("unbraid keeps up to 64 Wi-Fi names.", wifiRuleSaveError(full, "Wifi65"))
        assertEquals(WIFI_NAME_TOO_LONG, wifiRuleSaveError(full, "a".repeat(33)))
    }

    @Test fun typedNameUsesTheOneNameRule() {
        // Empty input has no name and no inline error yet.
        val empty = typedWifiName("")
        assertNull(empty.name)
        assertNull(empty.error)

        // Exact match with wifiRuleName: spaces are never trimmed.
        val padded = typedWifiName(" Home 5G ")
        assertEquals(wifiRuleName(" Home 5G "), padded.name)
        assertEquals(" Home 5G ", padded.name)
        assertNull(padded.error)

        // Blank, placeholder, control characters, and >32 UTF-8 bytes are rejected with inline errors.
        val blank = typedWifiName("   ")
        assertNull(blank.name)
        assertEquals(WIFI_NAME_BLANK, blank.error)

        val unknown = typedWifiName("<unknown ssid>")
        assertNull(unknown.name)
        assertEquals(WIFI_NAME_INVALID, unknown.error)

        val control = typedWifiName("Home\u0007")
        assertNull(control.name)
        assertEquals(WIFI_NAME_CONTROL, control.error)

        val exact32Ascii = typedWifiName("a".repeat(32))
        assertEquals("a".repeat(32), exact32Ascii.name)
        assertNull(exact32Ascii.error)

        val over32Ascii = typedWifiName("a".repeat(33))
        assertNull(over32Ascii.name)
        assertEquals(WIFI_NAME_TOO_LONG, over32Ascii.error)

        val exact32Utf8 = typedWifiName("é".repeat(16))
        assertEquals("é".repeat(16), exact32Utf8.name)
        assertNull(exact32Utf8.error)

        val over32Utf8 = typedWifiName("é".repeat(17))
        assertNull(over32Utf8.name)
        assertEquals(WIFI_NAME_TOO_LONG, over32Utf8.error)

        // No stray dashes in any UI copy (only "Wi-Fi" has a hyphen).
        val prompt = reassignPrompt("Office", "Home", "Work")!!
        val uiTexts = listOf(
            ANY_OTHER_WIFI,
            ANY_OTHER_WIFI_SUB,
            ADD_CURRENT_WIFI,
            OPEN_WIFI_REASON,
            NOT_ON_WIFI,
            CANT_READ_WIFI,
            WIFI_RULES_FULL,
            WIFI_NAME_BLANK,
            WIFI_NAME_TOO_LONG,
            WIFI_NAME_CONTROL,
            WIFI_NAME_INVALID,
            NO_READY_PROFILES,
            ON_NET_PER_WIFI_NOTE,
            SWITCH_BY_ITSELF_SHORT_NOTE,
            SWITCH_BY_ITSELF_FOOTER_NOTE,
            SWITCH_BY_ITSELF_INFO_TITLE,
            SWITCH_BY_ITSELF_INFO_LABEL,
            SWITCH_BY_ITSELF_INFO_OK,
            onNetPickerTitle(WIFI, true),
            onNetPickerTitle(MOBILE, true),
            wifiPickerTitle("Office"),
            prompt.title,
            prompt.body,
            prompt.confirm,
        )
        for (t in uiTexts) {
            val withoutWifi = t.replace("Wi-Fi", "")
            assertFalse("Unexpected dash in: $t", withoutWifi.contains('-') || withoutWifi.contains('–') || withoutWifi.contains('—'))
        }
    }
}
