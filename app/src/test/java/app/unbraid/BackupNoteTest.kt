package app.unbraid

import app.unbraid.data.DnsRule
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Setup
import app.unbraid.ui.appChoices
import app.unbraid.ui.backupNeedsTailscale
import app.unbraid.ui.backupWifiNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupNoteTest {
    @Test fun aNameRuleAloneCanNeedATailscaleSignIn() {
        fun through(via: String) = Setup(prefs = Prefs(dnsRules = listOf(DnsRule("home.example", "100.101.102.103", via))))
        assertTrue(backupNeedsTailscale(through("ts")))
        assertFalse(backupNeedsTailscale(through("nb")))
        assertFalse(backupNeedsTailscale(through("wg")))
    }

    /** The save step's caption for the profiles by Wi-Fi name a backup holds: how many, never which. */
    private fun setup(onWifi: Map<String, String>, perWifi: Boolean) =
        Setup(profiles = listOf(Profile("Home", "nl"), Profile("Work", "us")), perWifi = perWifi, onWifi = onWifi)

    @Test fun restoringCountsChoicesAcrossProfilesAndTheLiveSetupOnce() {
        val work = Profile("Work", "us", mapOf("com.a" to "nl", "com.b" to "nl", "com.c" to "nl"))
        val home = Setup(profile = "Home", profiles = listOf(Profile("Home", "nl"), work))
        assertEquals(3, appChoices(home))
        assertEquals(3, appChoices(home.use("Work")))
        val edited = home.copy(apps = mapOf("com.a" to "us"))
        assertEquals(4, appChoices(edited))
        assertEquals(4, appChoices(edited.copy(profile = null)))
        assertEquals(1, appChoices(Setup(apps = edited.apps)))
        assertEquals(3, appChoices(Setup(defaultRoute = "us", apps = work.apps, profiles = listOf(work))))
    }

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
