package app.unbraid

import app.unbraid.vpn.EnginePolicyRecovery
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalProxyRecoveryTest {
    @Test fun undoCanRebuildAnAcceptedBridgeWhileTheRejectedEditStaysSuppressed() {
        val engine = EnginePolicyRecovery()
        // A published bridge was permanently revoked. Keep its port reserved for the old input.
        assertTrue(engine.reserveRetiredBridge(true, false))
        assertFalse(engine.reloadNeeded(restoreChanged = false, inputsChanged = true, rejected = true))
        // Undo restores the accepted inputs. Their missing listener still needs rebuilding.
        assertTrue(engine.reloadNeeded(restoreChanged = false, inputsChanged = false, rejected = false))
        engine.applied()
        assertFalse(engine.reloadNeeded(restoreChanged = false, inputsChanged = false, rejected = false))
    }

    @Test fun retiringACandidateBridgeDoesNotTriggerRecoveryOfTheAcceptedSetup() {
        val engine = EnginePolicyRecovery()
        assertTrue(engine.reserveRetiredBridge(false, true))
        assertFalse(engine.reloadNeeded(restoreChanged = false, inputsChanged = false, rejected = false))
    }
}
