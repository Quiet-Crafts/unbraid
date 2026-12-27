package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.PROTECT
import app.unbraid.data.ROTATE_OPT
import app.unbraid.data.Setup
import app.unbraid.ui.Fetch
import app.unbraid.ui.changesCountries
import app.unbraid.ui.mullvadCountriesChanged
import app.unbraid.ui.startFetch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CatalogFetchTest {
    @Test fun anEmptyReplyOffersRetry() {
        val message = "No locations returned."
        val failure = Fetch.Failed(app.unbraid.data.Http.explainList(app.unbraid.vpn.Fail(message), "NordVPN"))
        assertEquals(message to true, app.unbraid.ui.noLocations(false, failure, "Standard"))
    }

    @Test fun restoreAndManualEditsRefreshOnlyChangedMullvadLocationOptions() {
        fun options(vararg values: Pair<String, String>) = Setup(opts = mapOf("mullvad" to mapOf(*values)))
        val defaults = Setup()
        assertFalse(mullvadCountriesChanged(defaults, options("owned" to "off", DISGUISE_OPT to "off", PROTECT to "on")))
        for (changed in listOf(options("owned" to "on"), options(DISGUISE_OPT to "shadowsocks"))) {
            assertTrue(mullvadCountriesChanged(defaults, changed))
            assertTrue(mullvadCountriesChanged(changed, defaults))
        }
    }

    @Test fun onlyOptionsThatChangeTheCountryListFetchItAgain() {
        for (key in listOf(PROTECT, "hardcore", ROTATE_OPT, DISGUISE_OPT)) assertFalse(changesCountries("ivpn", key))
        assertFalse(changesCountries("mullvad", PROTECT))
        assertTrue(changesCountries("mullvad", "owned"))
        assertTrue(changesCountries("mullvad", DISGUISE_OPT))
    }

    /** A fetch shows as loading; a Retry while it runs starts no second one; after a failure a Retry starts again. */
    @Test fun oneFetchAtATimeAndRetryAfterFailure() {
        val loading = startFetch(emptyMap(), "nord")!!
        assertEquals(Fetch.Loading, loading["nord"])
        assertNull(startFetch(loading, "nord"))
        assertEquals(Fetch.Loading, startFetch(loading, "mullvad")!!["mullvad"]) // another provider fetches alongside
        val failed = loading + ("nord" to Fetch.Failed("No connection"))
        assertEquals(Fetch.Loading, startFetch(failed, "nord")!!["nord"])
    }
}
