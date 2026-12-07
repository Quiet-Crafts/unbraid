package app.unbraid

import app.unbraid.ui.CheckItem
import app.unbraid.ui.Tone
import app.unbraid.ui.WIFI_PROFILES_CAPTION
import app.unbraid.ui.WIFI_PROFILES_COPIED_NOTE
import app.unbraid.ui.WIFI_PROFILES_LEAD
import app.unbraid.ui.WIFI_PROFILES_LOCATION_NOTE
import app.unbraid.ui.WIFI_PROFILES_OFF_BODY
import app.unbraid.ui.WIFI_PROFILES_PASSWORD_NOTE
import app.unbraid.ui.WIFI_PROFILES_REMINDER_NOTE
import app.unbraid.ui.WifiProfilesAction
import app.unbraid.ui.WifiProfilesInput
import app.unbraid.ui.WifiProfilesKind
import app.unbraid.ui.wifiProfilesCard
import app.unbraid.ui.wifiProfilesRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure state and wording choices for the Profiles by Wi-Fi settings page and its Settings row. */
class WifiProfilesTextsTest {
    private fun ready(
        on: Boolean = true,
        count: Int = 2,
        fine: Boolean = true,
        background: Boolean = true,
        locationOn: Boolean = true,
    ) = WifiProfilesInput(on = on, count = count, fine = fine, background = background, locationOn = locationOn)

    @Test fun offShowsTheBeforeCard() {
        val c = wifiProfilesCard(ready(on = false, count = 0, fine = false, background = false, locationOn = false))
        assertNotNull(c)
        assertEquals(WifiProfilesKind.Off, c!!.kind)
        assertEquals("BEFORE YOU TURN IT ON", c.label)
        assertEquals(Tone.Idle, c.tone)
        assertEquals(WIFI_PROFILES_LEAD, c.headline)
        assertEquals("Give a Wi-Fi its own profile, by name", c.headline)
        assertEquals(WIFI_PROFILES_OFF_BODY, c.body)
        assertEquals("Off, nothing changes: one profile for every Wi-Fi, one for mobile data.", c.body)
        assertTrue(c.checks.isEmpty())
        assertNull(c.action)

        // Even if permissions are already allowed from elsewhere, turning the feature off still shows the opt-in card.
        val alreadyAllowed = wifiProfilesCard(ready(on = false))
        assertEquals(WifiProfilesKind.Off, alreadyAllowed?.kind)
    }

    @Test fun onWithAllAllowedShowsNoCard() {
        assertNull(wifiProfilesCard(ready(on = true, count = 0)))
        assertNull(wifiProfilesCard(ready(on = true, count = 3)))
        assertEquals(
            "Assign Wi-Fi names on the Profiles page or from Routes. Turning this off keeps them for later.",
            WIFI_PROFILES_CAPTION,
        )
    }

    @Test fun onWithoutAllTheTimeAsksForIt() {
        val bg = wifiProfilesCard(ready(on = true, fine = true, background = false, locationOn = true))
        assertNotNull(bg)
        assertEquals(WifiProfilesKind.NeedsBackground, bg!!.kind)
        assertEquals("NOT SWITCHING BY NAME YET", bg.label)
        assertEquals(Tone.Warn, bg.tone)
        assertEquals("'Allow all the time' is still needed", bg.headline)
        assertEquals(
            "Until then unbraid can't read the Wi-Fi name while it is closed, so every Wi-Fi gets the same profile, as before.",
            bg.body,
        )
        assertEquals(
            listOf(
                CheckItem("Precise location", true, "Already allowed"),
                CheckItem("Allow all the time", false, "Only on Android's own settings page"),
                CheckItem("Location switched on", true, null),
            ),
            bg.checks,
        )
        assertEquals(WifiProfilesAction.BackgroundLocation, bg.action)
        assertEquals("Allow all the time", bg.action?.label)
        assertTrue(bg.action!!.external)

        // Precise location missing asks in-app first; location off opens system location settings.
        val fine = wifiProfilesCard(ready(on = true, fine = false, background = false, locationOn = true))
        assertNotNull(fine)
        assertEquals(WifiProfilesKind.NeedsPrecise, fine!!.kind)
        assertEquals("NOT SWITCHING BY NAME YET", fine.label)
        assertEquals(Tone.Warn, fine.tone)
        assertEquals(3, fine.checks.size)
        assertFalse(fine.checks[0].done)
        assertNull(fine.checks[0].sub)
        assertFalse(fine.checks[1].done)
        assertTrue(fine.checks[2].done)
        assertEquals(WifiProfilesAction.PreciseLocation, fine.action)
        assertFalse(fine.action!!.external)

        val loc = wifiProfilesCard(ready(on = true, fine = true, background = true, locationOn = false))
        assertNotNull(loc)
        assertEquals(WifiProfilesKind.LocationOff, loc!!.kind)
        assertEquals("NOT SWITCHING BY NAME YET", loc.label)
        assertEquals(Tone.Warn, loc.tone)
        assertEquals(3, loc.checks.size)
        assertTrue(loc.checks[0].done)
        assertTrue(loc.checks[1].done)
        assertNull(loc.checks[1].sub)
        assertFalse(loc.checks[2].done)
        assertEquals(WifiProfilesAction.LocationOn, loc.action)
        assertTrue(loc.action!!.external)
    }

    @Test fun rowSaysOffOnAndCount() {
        assertEquals("Off" to false, wifiProfilesRow(ready(on = false, count = 0, fine = false, background = false, locationOn = false)))
        assertEquals("Off" to false, wifiProfilesRow(ready(on = false, count = 2)))
        assertEquals("On · no Wi-Fi names yet" to false, wifiProfilesRow(ready(on = true, count = 0)))
        assertEquals("On · 1 Wi-Fi name" to false, wifiProfilesRow(ready(on = true, count = 1)))
        assertEquals("On · 3 Wi-Fi names" to false, wifiProfilesRow(ready(on = true, count = 3)))
    }

    @Test fun rowFlagsAMissingPermission() {
        assertEquals("On · needs precise location" to true, wifiProfilesRow(ready(on = true, count = 2, fine = false, background = false, locationOn = true)))
        assertEquals("On · needs 'Allow all the time'" to true, wifiProfilesRow(ready(on = true, count = 2, fine = true, background = false, locationOn = true)))
        assertEquals("On · needs 'Allow all the time'" to true, wifiProfilesRow(ready(on = true, count = 0, fine = true, background = false, locationOn = true)))
        assertEquals("On · location is switched off" to true, wifiProfilesRow(ready(on = true, count = 2, fine = true, background = true, locationOn = false)))
    }

    @Test fun theCopiedNameAndPasswordNotesAreSaid() {
        assertEquals(
            "Android treats Wi-Fi names as location. To read the name while the app is closed, unbraid needs precise location and 'Allow all the time'. Saved Wi-Fi names are included when you export a backup.",
            WIFI_PROFILES_LOCATION_NOTE,
        )
        assertEquals(
            "Android may remind you now and then that unbraid used location in the background.",
            WIFI_PROFILES_REMINDER_NOTE,
        )
        assertEquals(
            "Another network can copy a Wi-Fi name. unbraid would then switch to that name's profile there too.",
            WIFI_PROFILES_COPIED_NOTE,
        )
        assertEquals(
            "Only Wi-Fi networks with a password switch by name.",
            WIFI_PROFILES_PASSWORD_NOTE,
        )

        val cards = listOfNotNull(
            wifiProfilesCard(ready(on = false)),
            wifiProfilesCard(ready(on = true, fine = false)),
            wifiProfilesCard(ready(on = true, background = false)),
            wifiProfilesCard(ready(on = true, locationOn = false)),
        )
        val texts = listOf(
            WIFI_PROFILES_LEAD,
            WIFI_PROFILES_OFF_BODY,
            WIFI_PROFILES_LOCATION_NOTE,
            WIFI_PROFILES_REMINDER_NOTE,
            WIFI_PROFILES_COPIED_NOTE,
            WIFI_PROFILES_PASSWORD_NOTE,
            WIFI_PROFILES_CAPTION,
            wifiProfilesRow(ready(on = false)).first,
            wifiProfilesRow(ready(on = true, count = 0)).first,
            wifiProfilesRow(ready(on = true, count = 1)).first,
            wifiProfilesRow(ready(on = true, count = 2)).first,
            wifiProfilesRow(ready(on = true, fine = false)).first,
            wifiProfilesRow(ready(on = true, background = false)).first,
            wifiProfilesRow(ready(on = true, locationOn = false)).first,
        ) + cards.flatMap { c ->
            listOfNotNull(c.label, c.headline, c.body, c.action?.label) +
                c.checks.flatMap { listOfNotNull(it.title, it.sub) }
        }
        for (t in texts) {
            val withoutWifi = t.replace("Wi-Fi", "")
            assertFalse("Unexpected dash in: $t", withoutWifi.contains('-') || withoutWifi.contains('–') || withoutWifi.contains('—'))
        }
    }
}
