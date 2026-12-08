package app.unbraid

import app.unbraid.data.Profile
import app.unbraid.data.Setup
import app.unbraid.ui.backupWifiNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/** The save step's caption for the profiles by Wi-Fi name a backup holds: how many, never which. */
class BackupNoteTest {
    private fun setup(onWifi: Map<String, String>, perWifi: Boolean) =
        Setup(profiles = listOf(Profile("Home", "nl"), Profile("Work", "us")), perWifi = perWifi, onWifi = onWifi)

    @Test fun noWifiRulesIsNoNote() {
        assertNull(backupWifiNote(Setup()))
        assertNull(backupWifiNote(setup(emptyMap(), perWifi = true)))
    }

    @Test fun oneWifiNetworkReadsSingular() {
        assertEquals(
            "Includes the profiles of 1 Wi-Fi network, by name.",
            backupWifiNote(setup(mapOf("Home-5G" to "Home"), perWifi = true)),
        )
    }

    @Test fun threeWifiNetworksReadPlural() {
        assertEquals(
            "Includes the profiles of 3 Wi-Fi networks, by name.",
            backupWifiNote(setup(mapOf("Home-5G" to "Home", "Work-2" to "Work", "Hotel" to "Home"), perWifi = true)),
        )
    }

    @Test fun rulesCountWhileTheSwitchIsOff() {
        assertEquals(
            "Includes the profiles of 2 Wi-Fi networks, by name.",
            backupWifiNote(setup(mapOf("Home-5G" to "Home", "Work-2" to "Work"), perWifi = false)),
        )
    }

    @Test fun theNoteNeverNamesAWifi() {
        val note = backupWifiNote(setup(mapOf("Secret-SSID" to "Home"), perWifi = true))
        assertFalse(note!!.contains("Secret-SSID"))
    }
}
