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
        assertEquals(TileTap.VpnSettings, tileTap(true, true, needsLocal = false) { true })
    }

    @Test fun aPauseKeepsBothSettingsAfterTheInterfaceCloses() {
        val on = VpnState(VpnState.Phase.On).flags(true, true)
        val paused = on.copy(phase = VpnState.Phase.Paused).flags(false, false)
        assertTrue(paused.lockdown)
        assertFalse(offersDisconnect(paused.alwaysOn))
        val resuming = paused.copy(pausedUntil = 42L).connecting()
        assertEquals(VpnState(VpnState.Phase.Connecting, alwaysOn = true, lockdown = true), resuming)
        assertFalse(offersDisconnect(resuming.alwaysOn))
        assertEquals(VpnState(VpnState.Phase.On), on.flags(false, false))
    }

    @Test fun theNotificationOffersNoDisconnect() = assertFalse(offersDisconnect(true))

    @Test fun disconnectChecksAgainWhenTapped() {
        var alwaysOn = false
        assertTrue(offersDisconnect(alwaysOn))
        assertTrue(app.unbraid.vpn.acceptsStop(required = false) { alwaysOn })
        alwaysOn = true
        assertFalse(app.unbraid.vpn.acceptsStop(required = false) { alwaysOn })
        assertTrue(app.unbraid.vpn.acceptsStop(required = true) { alwaysOn })
        // Turned away after it was accepted: another start makes the service one Android brings back again.
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        assertTrue(vpn.substringAfter("if (mayStop(intent)) teardown(null) else {").substringBefore("inboundGate.wake()").contains("setAction(ACTION_FLAGS)"))
    }

    @Test fun withoutAlwaysOnTheTileAndTheNotificationStopAsBefore() {
        assertEquals(TileTap.Stop, tileTap(true, false, needsLocal = false) { true })
        assertTrue(offersDisconnect(false))
    }

    @Test fun nearbyPermissionComesBeforeVpnConsentOnlyForAStart() {
        assertEquals(TileTap.AskNearby, tileTap(false, false, needsLocal = true) { error("too early") })
        assertEquals(TileTap.Stop, tileTap(true, false, needsLocal = true) { error("stopping") })
    }

    @Test fun aTapWhileOffStillConnectsOrOpensTheApp() {
        for (alwaysOn in listOf(true, false)) {
            assertEquals(TileTap.Start, tileTap(false, alwaysOn, needsLocal = false) { true })
            assertEquals(TileTap.OpenApp, tileTap(false, alwaysOn, needsLocal = false) { false })
        }
    }
}
