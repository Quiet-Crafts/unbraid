package app.unbraid

import app.unbraid.data.Location
import app.unbraid.data.MOBILE
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.VERSION
import app.unbraid.data.WIFI
import app.unbraid.vpn.AutoSwitch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The rules one key names: a Wi-Fi's own rule only while it is secured and known, and the switch off changing nothing. */
class WifiRulesTest {
    private val setup = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"))),
        defaultRoute = "nl", profiles = listOf(Profile("Home", "nl"), Profile("Work", "us")), profile = "Home",
        onNet = mapOf(WIFI to "Home", MOBILE to "Work"), perWifi = true, onWifi = mapOf("Home-5G" to "Work", "Cafe Bianco" to "Home"), version = VERSION,
    )

    private val rules = AutoSwitch.rules(setup)

    private fun key(kind: String?, name: String?, secure: Boolean = true, r: Map<String, String> = rules) = AutoSwitch.ruleKey(kind, name, secure, r)

    /** A secured Wi-Fi the setup names takes its own profile, over the any-Wi-Fi rule. */
    @Test fun aNamedSecuredWifiTakesItsProfile() {
        assertEquals("Work", rules[key(WIFI, "Home-5G")!!])
        assertEquals("Home", rules[key(WIFI, "Cafe Bianco")!!])
        // A secured Wi-Fi with no rule of its own takes the any-Wi-Fi one.
        assertEquals(WIFI, key(WIFI, "Neighbour"))
        assertEquals("Home", rules.getValue(key(WIFI, "Neighbour")!!))
    }

    /** Switch off, an open network of that name, or a name that couldn't be read: the any-Wi-Fi rule decides. */
    @Test fun offOrOpenOrUnreadableFallsBackToAnyWifi() {
        // The switch off: the named keys are not there at all, so a Wi-Fi takes the any-Wi-Fi rule.
        val off = AutoSwitch.rules(setup.copy(perWifi = false))
        assertEquals(setup.onNet, off)
        assertEquals(WIFI, key(WIFI, "Home-5G", r = off))
        // Open (no password), the same name is only a name: the any-Wi-Fi rule applies.
        assertEquals(WIFI, key(WIFI, "Home-5G", secure = false))
        // Name unknown: nothing to match.
        assertEquals(WIFI, key(WIFI, null))
    }

    /** Only Wi-Fi has named rules: mobile data and a network of no known kind keep their own key. */
    @Test fun mobileAndEthernetIgnoreNames() {
        assertEquals(MOBILE, key(MOBILE, "Home-5G"))
        assertNull(key(null, "Home-5G"))
        // Mobile data with no rule: its kind is all there is, and the setup decides there is nothing to do.
        assertEquals(MOBILE, key(MOBILE, "Home-5G", r = emptyMap()))
        // A kind that is not Wi-Fi is never looked up under a name, even one no kind claims.
        assertEquals("other", key("other", "Home-5G"))
    }

    /** The switch off gives exactly onNet; on, the names are kept verbatim, however they read. */
    @Test fun theSwitchOffGivesOnNetAndNamesStayVerbatim() {
        assertEquals(setup.onNet, AutoSwitch.rules(setup.copy(perWifi = false)))
        // Names kept as they are: spaces, case, one that starts with the prefix itself, one equal to a kind.
        val odd = mapOf("wifi:Home" to "Work", "mobile" to "Home", "Home 5G" to "Work", "cafe bianco" to "Home", "Wi-Fi" to "Work")
        val s = setup.copy(onWifi = odd)
        val r = AutoSwitch.rules(s)
        assertEquals(setup.onNet + odd.mapKeys { (n, _) -> AutoSwitch.WIFI_NAME + n }, r)
        assertEquals("Work", r[AutoSwitch.WIFI_NAME + "wifi:Home"])
        // A name that is a kind's word is still its own key, and doesn't change that kind's rule.
        assertEquals("Home", r[AutoSwitch.WIFI_NAME + "mobile"])
        assertEquals("Work", r[MOBILE])
        assertEquals(AutoSwitch.WIFI_NAME + "wifi:Home", key(WIFI, "wifi:Home", r = r))
        assertEquals(AutoSwitch.WIFI_NAME + "cafe bianco", key(WIFI, "cafe bianco", r = r))
        // The prefix is a key's, never a name's: a Wi-Fi called "mobile" takes its named rule, not mobile data's.
        assertEquals(AutoSwitch.WIFI_NAME + "mobile", key(WIFI, "mobile", r = r))
    }
}
