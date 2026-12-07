package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.DnsRule
import app.unbraid.data.Location
import app.unbraid.data.MAX_WIFI_RULES
import app.unbraid.data.MOBILE
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.VERSION
import app.unbraid.data.WIFI
import app.unbraid.data.newSetup
import app.unbraid.data.restoredFrom
import app.unbraid.data.wifiRuleName
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Profiles by Wi-Fi name, batch 1: the saved fields, the name rule, renaming and forgetting, and a backup of both. */
class WifiProfilesModelTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    /** Two profiles to set Wi-Fi names to, and no app of its own, so a restore waits for nothing. */
    private fun base() = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"))),
        defaultRoute = "nl", profiles = listOf(Profile("Home", "nl"), Profile("Work", "us")), profile = "Home", version = VERSION,
    )

    private val names = mapOf("Home-5G" to "Home", "Cafe Bianco" to "Work", "Home-5G·2" to "Home")

    /** The same Json as the store writes settings with: every value written, defaults too. */
    private val explicit = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private fun stamp(s: Setup) = Json.parseToJsonElement(String(Backup.export(s, "3.4.2", 0))).jsonObject["setup"]!!.jsonObject["version"]!!.jsonPrimitive.content

    private fun refused(s: Setup) = runCatching { Backup.read(Backup.export(s, "3.4.2", 0)) }.exceptionOrNull() as? Backup.Failed

    /** The switch and the names come back from a backup, and a restore uses them as it uses onNet. */
    @Test fun backupRoundTripKeepsNamesAndSwitch() {
        for (on in listOf(true, false)) {
            val s = base().copy(perWifi = on, onWifi = names)
            val back = Backup.read(Backup.export(s, "3.4.2", 0)).setup
            assertEquals(on, back.perWifi)
            assertEquals(names, back.onWifi)
            // Restored over another phone's setup, the file's switch and names are the ones used.
            val elsewhere = Setup(routes = listOf(Route("de", Location("nord", 81, "DE", "Germany"))), defaultRoute = "de", version = VERSION)
            val there = elsewhere.restoredFrom(back, null, 1000)!!
            assertEquals(on, there.perWifi)
            assertEquals(names, there.onWifi)
            // Kept beside the setup it replaces, the kept profile brings no names of its own: the rules are the backup's, as onNet is.
            val here = base().copy(perWifi = !on, onWifi = mapOf("Old-Net" to "Home"), onNet = mapOf(WIFI to "Home"))
            val there2 = base().copy(perWifi = on, onWifi = names, onNet = mapOf(MOBILE to "Work"))
            val kept = here.restoredFrom(there2, PREVIOUS, 1000)!!
            assertEquals(kept.onNet, there2.onNet)
            assertEquals(on, kept.perWifi)
            assertEquals(names, kept.onWifi)
            assertTrue(kept.profiles.any { it.name == PREVIOUS })
            // Off with the names kept: saved, read back and backed up, both stay.
            val dir = tmp.newFolder()
            assertTrue(Store(dir) { key }.update { s })
            val saved = Store(dir) { key }.setup.value
            assertEquals(on, saved.perWifi)
            assertEquals(names, saved.onWifi)
        }
        // Off is a choice of its own, not the absence of one: the names are still the ones that come back.
        val off = Backup.read(Backup.export(base().copy(perWifi = false, onWifi = names), "3.4.2", 0)).setup
        assertFalse(off.perWifi)
        assertEquals(names, off.onWifi)
    }

    /** A renamed profile's Wi-Fi names follow its new name; a forgotten profile's names go, and the switch stays as it was. */
    @Test fun renameAndForgetCarryTheNames() {
        val s = base().copy(perWifi = true, onWifi = names)
        val renamed = s.rename("Home", "Flat")
        assertEquals(mapOf("Home-5G" to "Flat", "Cafe Bianco" to "Work", "Home-5G·2" to "Flat"), renamed.onWifi)
        assertTrue(renamed.perWifi)
        // Another profile's names follow it alone: the others stay where they point.
        assertEquals(mapOf("Home-5G" to "Home", "Cafe Bianco" to "Desk", "Home-5G·2" to "Home"), s.rename("Work", "Desk").onWifi)
        val forgotten = s.forget("Home")
        assertEquals(mapOf("Cafe Bianco" to "Work"), forgotten.onWifi)
        assertTrue(forgotten.perWifi)
        assertTrue(s.forget("Work").onWifi.values.all { it == "Home" })
        // A profile that no name is set to takes nothing with it.
        assertEquals(s.onWifi, s.forget("Desk").onWifi)
    }

    /** Format 12 says the phone switches by Wi-Fi name; a setup that doesn't use it is saved exactly as before. */
    @Test fun onlyASetupWithWiFiNamesIsSavedAsFormat12() {
        val plain = newSetup()
        assertEquals(2, plain.stamped.version)
        assertEquals(2, plain.copy(perWifi = false, onWifi = emptyMap()).stamped.version)
        // The switch alone, or one named network: the newer number.
        assertEquals(12, plain.copy(perWifi = true).stamped.version)
        val ruled = plain.copy(profiles = listOf(Profile("Home", "nl")), profile = "Home", onWifi = mapOf("Home-5G" to "Home"))
        assertEquals(12, ruled.stamped.version)
        // An unchanged setup keeps the number it always said, and the number a rule of another kind earned it.
        val dns = Setup(version = VERSION, prefs = Prefs(dnsRules = listOf(DnsRule("lan", "192.168.1.1", "wg"))))
        assertEquals(11, dns.stamped.version)
        assertEquals(12, dns.copy(profiles = listOf(Profile("Home", "nl")), profile = "Home", onWifi = mapOf("Home-5G" to "Home")).stamped.version)
        assertEquals(2, Setup(version = 11).stamped.version)
        // A backup of it says 12; without the fields it keeps the number it always said.
        assertEquals("12", stamp(ruled))
        assertEquals("12", stamp(plain.copy(perWifi = true)))
        assertEquals("2", stamp(plain))
        // A file that holds names yet says it comes from a build without them is refused, not migrated.
        val text = String(Backup.export(ruled.copy(perWifi = true), "3.4.2", 0)).replace("\"version\":12", "\"version\":11")
        val f = runCatching { Backup.read(text.toByteArray()) }.exceptionOrNull() as? Backup.Failed
        assertEquals(Backup.Reason.Invalid, f?.reason)
        assertEquals("This backup can't be restored: profiles by Wi-Fi name need the newer setup format", f?.message)
    }

    /**
     * A setup that uses none of the fields writes the same file as before they existed: the store writes every default,
     * so these two are left out while they hold theirs, and what is written reads back unchanged.
     */
    @Test fun aSetupWithoutWiFiFieldsIsWrittenAsBefore() {
        val s = base().copy(prefs = Prefs(lan = false), onNet = mapOf(WIFI to "Work"))
        val text = explicit.encodeToString(Setup.serializer(), s.stamped)
        assertFalse(text, "\"perWifi\"" in text)
        assertFalse(text, "\"onWifi\"" in text)
        // Byte for byte what reading that file gives back: nothing is added on the way in or out.
        assertEquals(text, explicit.encodeToString(Setup.serializer(), explicit.decodeFromString(Setup.serializer(), text).stamped))
        // A backup of it holds neither key either, and says the number it always said.
        val plain = String(Backup.export(s, "3.4.2", 0))
        assertFalse(plain, "perWifi" in plain)
        assertFalse(plain, "onWifi" in plain)
        assertEquals("2", stamp(s))
        // Used, both are written, and a file with neither key reads as off with no names.
        val used = String(Backup.export(s.copy(perWifi = true, onWifi = names), "3.4.2", 0))
        assertTrue(used, "\"perWifi\":true" in used)
        assertTrue(used, "\"onWifi\":{" in used)
        val older = Json { ignoreUnknownKeys = true }.decodeFromString(Setup.serializer(), """{"version":11,"defaultRoute":"nl"}""")
        assertFalse(older.perWifi)
        assertEquals(emptyMap<String, String>(), older.onWifi)
    }

    /** A Wi-Fi name is kept exactly as Android shows it, and refused when it can't be one. */
    @Test fun aWiFiNameIsKeptOrRefusedAsAndroidShowsIt() {
        // Case and spaces stay, at either end too: never trimmed, so a rule matches that network and no other.
        assertEquals("Home 5G", wifiRuleName("Home 5G"))
        assertEquals("HOME-5G", wifiRuleName("HOME-5G"))
        assertEquals(" Home ", wifiRuleName(" Home "))
        assertEquals("Double  space", wifiRuleName("Double  space"))
        assertEquals("Cafe\u0301 Bianco", wifiRuleName("Cafe\u0301 Bianco")) // as written, not folded to é
        // Nothing at all, Android's placeholder, a control character: no name.
        assertNull(wifiRuleName(""))
        assertNull(wifiRuleName("   "))
        assertNull(wifiRuleName("<unknown ssid>"))
        assertNull(wifiRuleName("Café\u0000"))
        assertNull(wifiRuleName("Home\t5G"))
        assertNull(wifiRuleName("Home\n5G"))
        // At most the 32 bytes a Wi-Fi name can be, counted in bytes of UTF-8, not in characters.
        assertEquals("a".repeat(32), wifiRuleName("a".repeat(32)))
        assertNull(wifiRuleName("a".repeat(33)))
        assertEquals("é".repeat(16), wifiRuleName("é".repeat(16))) // 32 bytes
        assertNull(wifiRuleName("é".repeat(17))) // 34 bytes
        assertEquals("🏠".repeat(8), wifiRuleName("🏠".repeat(8))) // 32 bytes
        assertNull(wifiRuleName("🏠".repeat(9))) // 36 bytes
        assertEquals(32, wifiRuleName("🏠".repeat(8))!!.toByteArray(Charsets.UTF_8).size)
        assertEquals("home-5g", wifiRuleName("home-5g")) // the case Android shows, never folded
    }

    /** A backup naming a profile that isn't there, or a name that can't be one, or too many, is refused; a name never shows in why. */
    @Test fun aBackupWithADamagedWiFiRuleIsRefused() {
        val s = base().copy(perWifi = true, onWifi = mapOf("Home-5G" to "Home"))
        assertEquals(s.onWifi, Backup.read(Backup.export(s, "3.4.2", 0)).setup.onWifi)
        val nobody = refused(s.copy(onWifi = mapOf("Home-5G" to "Nobody")))!!
        assertEquals("This backup can't be restored: a Wi-Fi name switches to a profile that isn't there", nobody.message)
        val placeholder = refused(s.copy(onWifi = mapOf("<unknown ssid>" to "Home")))!!
        assertEquals("This backup can't be restored: a Wi-Fi name for a profile can't be used", placeholder.message)
        // The name itself is never printed: it is this phone's surroundings.
        assertFalse("<unknown ssid>" in placeholder.message!!)
        assertTrue(refused(s.copy(onWifi = mapOf("Home\u0000" to "Home"))) != null)
        assertTrue(refused(s.copy(onWifi = mapOf("a".repeat(33) to "Home"))) != null)
        assertTrue(refused(s.copy(onWifi = mapOf("Home-5G" to "", "work" to "Work"))) != null) // an empty profile name is not a profile
        // The same rule, as a restore preview checks a setup on its own.
        assertTrue(runCatching { Backup.valid(s.copy(onWifi = mapOf("Home-5G" to "Nobody"))) }.exceptionOrNull() is Backup.Failed)
        assertEquals(s.onWifi, Backup.valid(s).onWifi)
        // The most a setup holds is MAX_WIFI_RULES; one more is refused.
        val many = (1..MAX_WIFI_RULES).associate { "Wi-Fi $it" to "Home" }
        assertEquals(MAX_WIFI_RULES, Backup.read(Backup.export(s.copy(onWifi = many), "3.4.2", 0)).setup.onWifi.size)
        val tooMany = refused(s.copy(onWifi = (1..MAX_WIFI_RULES + 1).associate { "Wi-Fi $it" to "Home" }))!!
        assertEquals("This backup can't be restored: it holds more Wi-Fi names than unbraid keeps", tooMany.message)
    }

    /** The switch off with names kept is not the same setup as one that never had them: both are saved apart. */
    @Test fun aSwitchOffWithNamesIsNotAnEmptyRuleSet() {
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        val off = base().copy(perWifi = false, onWifi = mapOf("Home-5G" to "Home"))
        assertTrue(store.update { off })
        val file = File(dir, "setup.bin")
        assertTrue(file.exists())
        assertEquals(off.onWifi, Store(dir) { key }.setup.value.onWifi)
        // Turned on, the same names go with it; turned off again, they are still there.
        assertTrue(Store(dir) { key }.update { it.copy(perWifi = true) })
        assertTrue(Store(dir) { key }.setup.value.perWifi)
        assertTrue(Store(dir) { key }.update { it.copy(perWifi = false) })
        val back = Store(dir) { key }.setup.value
        assertFalse(back.perWifi)
        assertEquals(off.onWifi, back.onWifi)
    }
}
