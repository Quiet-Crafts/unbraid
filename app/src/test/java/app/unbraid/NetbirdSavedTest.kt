package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Filters
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.VERSION
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * What NetBird adds to a saved setup: nothing at all for a phone that never uses it, its own format only while something
 * of it is really saved, and one field for the domain the user allowed it to answer under.
 */
class NetbirdSavedTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    /** A real store on a real folder: its own encoder, which writes every default, is what a saved setup goes through. */
    private val store by lazy { Store(tmp.newFolder()) { key } }
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))

    /** A setup that never touched NetBird. */
    private val plain = Setup(routes = listOf(nl), defaultRoute = "nl", prefs = Prefs(lan = false), version = VERSION)

    /** Every key of a JSON text, at every depth. */
    private fun keys(e: JsonElement): List<String> = when (e) {
        is JsonObject -> e.keys.toList() + e.values.flatMap(::keys)
        is JsonArray -> e.flatMap(::keys)
        else -> emptyList()
    }

    /**
     * A setup that never touched NetBird writes the file it wrote before NetBird, both as the store saves it and as a
     * backup carries it: no key of its own, in any object, at any depth.
     */
    @Test
    fun aSetupWithoutNetBirdWritesNoNetBirdField() {
        // The store writes every default, nulls too: only a field marked never-written stays out of the file it saves.
        assertTrue("the setup is saved", store.update { plain })
        for ((what, text) in listOf("saved settings" to store.explicit.encodeToString(Setup.serializer(), plain.stamped),
            "backup" to String(Backup.export(plain, "3.5.0", 0)))) {
            val all = keys(Json.parseToJsonElement(text))
            assertTrue(what, all.isNotEmpty())
            assertEquals(what, emptyList<String>(), all.filter { it.startsWith("nb") || "netbird" in it.lowercase() })
        }
    }

    /**
     * The domain reported by the user's own NetBird server whose names the user said it may answer, saved when set and
     * left out at its default. It is this phone's own, as Tailscale's allowed suffix is: no backup carries either, and
     * another server or a sign-out takes the yes with it.
     */
    @Test
    fun theDomainTheUserAllowedIsSavedAndGoesWithItsServer() {
        val signedIn = Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "A".repeat(43) + "=")
        val named = plain.copy(home = signedIn.copy(nbSuffixAllowed = "corp.example"))
        val text = store.explicit.encodeToString(Setup.serializer(), named.stamped)
        assertTrue(text, "\"nbSuffixAllowed\":\"corp.example\"" in text)
        assertEquals("corp.example", store.explicit.decodeFromString(Setup.serializer(), text).home.nbSuffixAllowed)
        assertNull(store.explicit.decodeFromString(Setup.serializer(), store.explicit.encodeToString(Setup.serializer(), plain)).home.nbSuffixAllowed)
        // Another server's names were not allowed by this yes; a sign-out leaves nobody to answer them.
        assertNull(named.home.nbServer("https://other.example.org").nbSuffixAllowed)
        assertEquals(named.home, named.home.nbServer("https://nb.example.org"))
        assertNull(named.home.withoutNetbird().nbSuffixAllowed)
        // A backup holds neither this phone's allowed domains nor the sign-ins they belong to.
        val headscale = plain.copy(home = Home(tailscale = true, tsControlUrl = "https://hs.example.com", tsSuffixAllowed = "corp.example"))
        for (s in listOf(named, headscale)) {
            val kept = Backup.read(Backup.export(s, "3.5.0", 0)).setup.home
            assertNull(kept.nbSuffixAllowed)
            assertNull(kept.tsSuffixAllowed)
        }
    }

    /** Only this phone remembers a filter reached through NetBird, until the server changes or Reach is turned off. */
    @Test fun filterSelectionSurvivesRestart() {
        val dir = tmp.newFolder()
        val ip = "192.168.77.53"
        val h = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "A".repeat(43) + "=", nbFilter = ip)
        val s = plain.copy(home = h, prefs = Prefs(filter = Filter(Filters.OWN, ip, routes = true)))
        assertTrue(Store(dir) { key }.update { s })
        val again = Store(dir) { key }
        assertEquals(ip, again.setup.value.home.nbFilter)
        assertEquals(13, again.setup.value.stamped.version)
        assertNull(Backup.read(Backup.export(s, "3.5.0", 0)).setup.home.nbFilter)
        assertTrue(again.update { it.copy(prefs = Prefs(filter = Filter(Filters.OWN, "192.168.77.1", routes = true))) })
        assertNull(again.setup.value.home.nbFilter)
        assertTrue(again.update { s })
        assertTrue(again.update { it.copy(home = h.copy(netbird = false)) })
        assertNull(again.setup.value.home.nbFilter)
        assertNull(h.withoutNetbird().nbFilter)
        assertNull(h.nbServer("https://other.example.org").nbFilter)
    }

    /**
     * Format 13 only while something of NetBird is really saved that a build from before it would misread: an exit
     * route, a rule through it, a key, the switch. A server address left behind after signing out is not.
     */
    @Test
    fun onlyWhatAnOlderBuildWouldMisreadEarnsFormat13() {
        assertEquals(2, plain.copy(home = Home(nbManagementUrl = "https://nb.example.org")).stamped.version)
        // What is saved once signed in, kept after a sign-out that keeps only the server: no newer format for it.
        assertEquals(2, plain.copy(home = Home(nbManagementUrl = "https://nb.example.org", nbHost = "phone",
            nbSuffixAllowed = "corp.example")).stamped.version)
        val key = "A".repeat(43) + "="
        val exit = Route("nb", nbExit = "exit-home")
        for ((what, s) in listOf(
            "the switch" to plain.copy(home = Home(netbird = true)),
            "a setup key" to plain.copy(home = Home(nbSetupKey = key)),
            "a device key" to plain.copy(home = Home(nbPrivateKey = key)),
            "an exit route" to plain.copy(routes = listOf(nl, exit), apps = mapOf("org.example.a" to "nb")),
            "a rule through NetBird" to plain.copy(prefs = plain.prefs.copy(dnsRules = listOf(DnsRule("corp.example", "192.168.50.53", "nb")))),
        )) assertEquals(what, 13, s.stamped.version)
    }
}
