package app.unbraid

import app.unbraid.data.Home
import app.unbraid.data.Setup
import app.unbraid.ui.nearbyAfterConnect
import app.unbraid.ui.nearbyLevel
import app.unbraid.ui.nearbyReason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NearbyTest {
    /** A first connect under Block connections without VPN asks for Nearby devices once the VPN says Block is on. */
    @Test fun askedOnceTheConnectIsUp() {
        // Still connecting: wait.
        assertNull(nearbyAfterConnect(waiting = true, on = false, needs = false, free = true))
        // Up, still needed (Block on, permission missing), nothing else on screen: ask.
        assertEquals(true, nearbyAfterConnect(waiting = true, on = true, needs = true, free = true))
        // Up but the tour or another sheet is showing: wait for it to close.
        assertNull(nearbyAfterConnect(waiting = true, on = true, needs = true, free = false))
        // Up and not needed (Block off, granted, or local network not bypassing): stop waiting, never ask.
        assertEquals(false, nearbyAfterConnect(waiting = true, on = true, needs = false, free = true))
        // Asked before the connect already, or no connect from the app: nothing.
        assertEquals(false, nearbyAfterConnect(waiting = false, on = true, needs = true, free = true))
    }

    /** Opened with the VPN already on, or with Block switched on later: asks at each level, once. */
    @Test fun askedAgainOnlyWhenBlockComesOnLater() {
        fun asks(asked: Int, lockdown: Boolean) =
            nearbyAfterConnect(waiting = asked < nearbyLevel(lockdown), on = true, needs = true, free = true)
        assertEquals(2, nearbyLevel(lockdown = true))
        assertEquals(1, nearbyLevel(lockdown = false))
        // Never asked, Always-on connected while the app was closed: asks now, with or without Block.
        assertEquals(true, asks(0, lockdown = false))
        assertEquals(true, asks(0, lockdown = true))
        // Asked without Block: Block on later asks it once more, asked at 2 nothing.
        assertEquals(false, asks(1, lockdown = false))
        assertEquals(true, asks(1, lockdown = true))
        assertEquals(false, asks(2, lockdown = true))
        assertEquals(false, asks(2, lockdown = false))
    }

    /** The question after a connect says what the setting in Local & home access says. */
    @Test fun sameReasonAsTheSetting() {
        assertEquals("Printers, casting and network drives need it while Block connections without VPN is on.", nearbyReason(Setup(), lockdown = true))
        assertEquals("Printers, casting and network drives need it while Block connections without VPN is on.", nearbyReason(Setup(home = Home(tailscale = true)), lockdown = true))
        assertEquals("Lets Tailscale reach devices on this network directly, not through a slower relay.", nearbyReason(Setup(home = Home(tailscale = true)), lockdown = false))
    }

    /** Casting and printers stop altogether under Block; a relay is milder, so Block's reason comes first. */
    @Test fun blockSaysCastingStopsAlsoWithTailscale() {
        val tailscale = Setup(home = Home(tailscale = true))
        assertEquals("Printers, casting and network drives need it while Block connections without VPN is on.", nearbyReason(tailscale, lockdown = true))
        assertEquals("Lets Tailscale reach devices on this network directly, not through a slower relay.", nearbyReason(tailscale, lockdown = false))
    }
}
