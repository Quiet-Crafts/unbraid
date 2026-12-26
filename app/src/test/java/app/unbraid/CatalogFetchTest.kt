package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.PROTECT
import app.unbraid.data.ROTATE_OPT
import app.unbraid.ui.Fetch
import app.unbraid.ui.changesCountries
import app.unbraid.ui.startFetch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CatalogFetchTest {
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
