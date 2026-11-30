package app.unbraid

import app.unbraid.vpn.EnginePolicyRecovery
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EnginePolicyRecoveryTest {
    @Test fun reloadDecisionPreservesRestorePriorityAndRefusal() {
        for (restored in listOf(false, true)) for (changed in listOf(false, true))
            for (reduced in listOf(false, true)) for (rejected in listOf(false, true)) {
                val recovery = EnginePolicyRecovery()
                if (reduced) recovery.reduced()
                assertEquals(restored || (changed || reduced) && !rejected, recovery.reloadNeeded(restored, changed, rejected))
            }
    }

    @Test fun successfulApplyClearsEarlierPolicyReduction() {
        val recovery = EnginePolicyRecovery()
        recovery.reduced()
        assertTrue(recovery.reloadNeeded(false, false, false))
        recovery.applied()
        assertFalse(recovery.reloadNeeded(false, false, false))
    }

    @Test fun retiredPortStaysReservedOnlyForAnEngineInputThatNamesIt() {
        val recovery = EnginePolicyRecovery()
        assertFalse(recovery.reserveRetiredBridge(false, false))
        assertTrue(recovery.reserveRetiredBridge(true, false))
        assertTrue(recovery.reserveRetiredBridge(false, true))
        assertTrue(recovery.reserveRetiredBridge(true, true))
    }
}
