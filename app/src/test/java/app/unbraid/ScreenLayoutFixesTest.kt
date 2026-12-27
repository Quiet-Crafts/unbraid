package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.ui.routesFabEndClearance
import app.unbraid.ui.shownSites
import app.unbraid.ui.siteFollowIndex
import app.unbraid.ui.siteRouteChanged
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Small screen and widget layout fixes: Routes add button clearance, Board profile row, and Websites reorder follow. */
class ScreenLayoutFixesTest {
    @Test fun routesAddButtonClearsManageInLandscapeAtLargeText() {
        assertEquals(80, routesFabEndClearance(widthDp = 800, heightDp = 360, fontScale = 2f))
        assertEquals(80, routesFabEndClearance(widthDp = 640, heightDp = 360, fontScale = 2f))
        assertEquals(80, routesFabEndClearance(widthDp = 915, heightDp = 412, fontScale = 2f))
        assertEquals(0, routesFabEndClearance(widthDp = 800, heightDp = 360, fontScale = 1f))
        assertEquals(80, routesFabEndClearance(widthDp = 600, heightDp = 600, fontScale = 2f))
        // Portrait phones and tall tablets keep full row width and rely on bottom scroll space.
        assertEquals(0, routesFabEndClearance(widthDp = 412, heightDp = 915, fontScale = 1f))
        assertEquals(0, routesFabEndClearance(widthDp = 412, heightDp = 915, fontScale = 2f))
        assertEquals(0, routesFabEndClearance(widthDp = 800, heightDp = 1280, fontScale = 1f))
        assertEquals(0, routesFabEndClearance(widthDp = 800, heightDp = 1280, fontScale = 2f))
    }

    @Test fun websiteRouteChangeTriggersOnlyWhenTheOpenRowChangesRoute() {
        assertTrue(siteRouteChanged("example.com" to "nl", "example.com", BLOCK))
        assertFalse(siteRouteChanged(null, "example.com", "nl"))
        assertFalse(siteRouteChanged("example.com" to "nl", "example.com", "nl"))
        assertFalse(siteRouteChanged("example.com" to "nl", "other.com", BLOCK))
        assertFalse(siteRouteChanged("example.com" to "nl", null, null))
        assertFalse(siteRouteChanged("example.com" to "nl", "example.com", null))
    }

    @Test fun websiteFollowIndexScrollsOnlyWhenTheChangedRowIsOutOfView() {
        val shown = listOf("a.example", "b.example", "c.example", "d.example")
        // Moved off screen (above or below): scroll to its new index plus any header item.
        assertEquals(3, siteFollowIndex(shown, "d.example", headerItems = 0, itemOffset = null, itemSize = null, viewportStart = 0, viewportEnd = 600))
        assertEquals(4, siteFollowIndex(shown, "d.example", headerItems = 1, itemOffset = null, itemSize = null, viewportStart = 0, viewportEnd = 600))
        // Top and name scrolled above the viewport: scroll back into view.
        assertEquals(1, siteFollowIndex(shown, "b.example", headerItems = 0, itemOffset = -40, itemSize = 220, viewportStart = 0, viewportEnd = 600))
        // Bottom clipped below the viewport: scroll into view.
        assertEquals(2, siteFollowIndex(shown, "c.example", headerItems = 0, itemOffset = 480, itemSize = 220, viewportStart = 0, viewportEnd = 600))
        // Already completely visible on screen: no jump.
        assertNull(siteFollowIndex(shown, "b.example", headerItems = 0, itemOffset = 100, itemSize = 220, viewportStart = 0, viewportEnd = 600))
        // Taller than a short viewport but already at the top: no jump.
        assertNull(siteFollowIndex(shown, "a.example", headerItems = 1, itemOffset = 0, itemSize = 320, viewportStart = 0, viewportEnd = 240))
        // Removed or filtered out: nothing to scroll to.
        assertNull(siteFollowIndex(shown, "gone.example", headerItems = 0, itemOffset = null, itemSize = null, viewportStart = 0, viewportEnd = 600))
    }

    @Test fun websitesListKeepsItsRouteSortOrderAndFilters() {
        val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
        val de = Route("de", Location("nord", 81, "DE", "Germany"))
        val us = Route("us", Location("nord", 228, "US", "United States"))
        val setup = Setup(
            routes = listOf(nl, de, us),
            defaultRoute = "nl",
            sites = mapOf(
                "z.example" to "nl",
                "b.example" to BLOCK,
                "d.example" to DIRECT,
                "u.example" to "us",
                "g.example" to "de",
                "a.example" to "de",
            ),
        )
        assertEquals(
            listOf("a.example", "g.example", "u.example", "d.example", "b.example", "z.example"),
            shownSites(setup, query = "", filter = null),
        )
        assertEquals(listOf("b.example"), shownSites(setup, query = "", filter = BLOCK))
        assertEquals(listOf("g.example"), shownSites(setup, query = "g.ex", filter = null))
    }
}
