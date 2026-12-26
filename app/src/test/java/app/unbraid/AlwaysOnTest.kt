package app.unbraid

import app.unbraid.vpn.TileTap
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.offersDisconnect
import app.unbraid.vpn.tileTap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** With Android's Always-on, nothing outside the app offers to disconnect either: only Android's settings can. */
class AlwaysOnTest {
    @Test fun theTileOpensAndroidsSettingsInsteadOfStopping() {
        assertEquals(TileTap.VpnSettings, tileTap(true, true) { true })
    }

    @Test fun aPauseKeepsBothSettingsAfterTheInterfaceCloses() {
        val on = VpnState(VpnState.Phase.On).flags(true, true)
        val paused = on.copy(phase = VpnState.Phase.Paused).flags(false, false)
        assertTrue(paused.lockdown)
        assertFalse(offersDisconnect(paused.alwaysOn))
        assertEquals(VpnState(VpnState.Phase.On), on.flags(false, false))
    }

    @Test fun theNotificationOffersNoDisconnect() = assertFalse(offersDisconnect(true))

    @Test fun withoutAlwaysOnTheTileAndTheNotificationStopAsBefore() {
        assertEquals(TileTap.Stop, tileTap(true, false) { true })
        assertTrue(offersDisconnect(false))
    }

    @Test fun aTapWhileOffStillConnectsOrOpensTheApp() {
        for (alwaysOn in listOf(true, false)) {
            assertEquals(TileTap.Start, tileTap(false, alwaysOn) { true })
            assertEquals(TileTap.OpenApp, tileTap(false, alwaysOn) { false })
        }
    }
}
