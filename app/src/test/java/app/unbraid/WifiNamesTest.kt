package app.unbraid

import app.unbraid.vpn.WifiNames
import app.unbraid.vpn.WifiTrust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The decisions of the Wi-Fi name reader for profiles: when it reads, shows, forgets and clears a name. */
class WifiNamesTest {
    private val home = mapOf("Home-5G" to "Home")
    private fun seen(network: Long, name: String?) = WifiTrust.Seen(network, name)

    @Test fun readsOnlyWhenProfilesNeedNames() {
        assertTrue(WifiNames.namesNeeded(perWifi = true, rules = home))
        assertFalse(WifiNames.namesNeeded(perWifi = false, rules = home))
        assertFalse(WifiNames.namesNeeded(perWifi = true, rules = emptyMap()))
        assertFalse(WifiNames.namesNeeded(perWifi = false, rules = emptyMap()))
        // Kept rules without the switch are no reason to ask Android for a name.
        assertFalse(WifiNames.namesNeeded(perWifi = false, rules = mapOf("Home-5G" to "Home", "Cafe" to "Work")))
    }

    @Test fun namedNeedsTheCurrentNetworkAndAccess() {
        val cache = mapOf(100L to seen(100L, "Home-5G"))
        assertEquals(seen(100L, "Home-5G"), WifiNames.named(cache, current = 100L, registered = true, canRead = true))
        assertNull(WifiNames.named(cache, current = 100L, registered = false, canRead = true))
        assertNull(WifiNames.named(cache, current = 100L, registered = true, canRead = false))
        // Another network's entry is never shown as this one's, and neither is one with no name.
        assertNull(WifiNames.named(cache, current = 200L, registered = true, canRead = true))
        assertNull(WifiNames.named(cache, current = null, registered = true, canRead = true))
        assertNull(WifiNames.named(mapOf(100L to seen(100L, null)), 100L, registered = true, canRead = true))
    }

    @Test fun aLocationChangeForgetsTheName() {
        assertTrue(WifiNames.forgotten().isEmpty())
        assertNull(WifiNames.named(WifiNames.forgotten(), current = 100L, registered = true, canRead = true))
    }

    @Test fun aStoppedReaderClearsButNeverPublishes() {
        val me: Any = Any()
        val other: Any = Any()
        // Stopping clears the name this reader published...
        assertEquals(WifiNames.Write(null, null), WifiNames.write(me, me, null))
        // ...but never one another reader published, and a stop publishes no name.
        assertNull(WifiNames.write(other, me, null))
        assertNull(WifiNames.write(null, me, null))
        // A fresh reading publishes and takes ownership.
        assertEquals(WifiNames.Write(seen(100L, "Home-5G"), me), WifiNames.write(other, me, seen(100L, "Home-5G")))
        // The ownership check and the write are one step: applied to the slot a write leaves, the next decision sees it.
        val wrote = WifiNames.write(other, me, seen(100L, "Home-5G"))!!
        assertEquals(WifiNames.Write(null, null), WifiNames.write(wrote.owner, me, null))
        // Another reader then clears nothing of mine.
        assertNull(WifiNames.write(wrote.owner, other, null))
    }

    @Test fun locationTurnedBackOnReadsAgain() {
        // Names needed but location off: the receiver stays (so the turn-on is heard), the callback does not.
        assertTrue(WifiNames.receiverNeeded(watching = true, needed = true))
        assertFalse(WifiNames.callbackNeeded(watching = true, needed = true, canRead = false))
        // Location on again: the callback is needed.
        assertTrue(WifiNames.callbackNeeded(watching = true, needed = true, canRead = true))
        // Nothing stays without names being needed or without watching.
        assertFalse(WifiNames.receiverNeeded(watching = true, needed = false))
        assertFalse(WifiNames.receiverNeeded(watching = false, needed = true))
        assertFalse(WifiNames.callbackNeeded(watching = false, needed = true, canRead = true))
    }

    @Test fun aDetachedCallbackIsUnregisteredAtOnce() {
        // The unregistration is not left to queued work: a cancelled scope must leak nothing.
        val detached = WifiNames.locationChange(old = Any(), canRead = true)
        assertTrue(detached.unregisterNow)
        // Only the fresh registration waits for later.
        assertTrue(detached.registerLater)
        // Nothing detached: nothing to unregister now, and nothing to register without access.
        assertFalse(WifiNames.locationChange(old = null, canRead = true).unregisterNow)
        assertFalse(WifiNames.locationChange(old = Any(), canRead = false).registerLater)
        assertFalse(WifiNames.locationChange(old = null, canRead = false).registerLater)
    }

    @Test fun noNameWithoutAccess() {
        val cache = mapOf(100L to seen(100L, "Home-5G"))
        // Access gone: the cached name is neither shown nor kept as readable.
        assertNull(WifiNames.named(cache, current = 100L, registered = true, canRead = false))
        assertTrue(WifiNames.rereads(WifiNames.named(cache, 100L, true, false), canRead = false).not())
        // A name arriving without access is dropped before it is cached: the cache only ever holds readable entries.
        assertEquals(emptyMap<Long, WifiTrust.Seen>(), WifiNames.forgotten())
        assertNull(WifiNames.named(WifiNames.forgotten(), current = 100L, registered = true, canRead = true))
    }

    @Test fun aStaleWatcherCantTurnReadingBackOn() {
        // A watcher from the start before last never acts on the reader now.
        assertFalse(WifiNames.stillCurrent(session = 1, current = 2))
        // A stopped reader's watcher (it stopped after the start) is stale too.
        assertFalse(WifiNames.stillCurrent(session = 3, current = 4))
        // The watcher of the current start still does.
        assertTrue(WifiNames.stillCurrent(session = 2, current = 2))
    }

    @Test fun aRoutineRefreshKeepsAGoodName() {
        val good = seen(100L, "Home-5G")
        assertFalse(WifiNames.rereads(good, canRead = true))
        // Nothing readable held (no name yet, or access gone): a refresh reads again.
        assertTrue(WifiNames.rereads(null, canRead = true))
        assertTrue(WifiNames.rereads(seen(100L, null), canRead = true))
        assertFalse(WifiNames.rereads(null, canRead = false))
    }
}
