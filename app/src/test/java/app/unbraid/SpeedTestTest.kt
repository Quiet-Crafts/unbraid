package app.unbraid

import app.unbraid.data.Store
import app.unbraid.stats.SpeedTest
import app.unbraid.vpn.TsNode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test

class SpeedTestTest {
    private val nodes = listOf(TsNode("nas", "100.64.0.5", true, "nStable1"), TsNode("pi", "100.64.0.6", true, "nStable2"))

    @Test fun anExitWithNoStableIdIsUnresolvedUntilItCanBeRestored() {
        val settling = TsNode("settling", "100.64.0.7", true)
        val seen = nodes + settling
        assertNull(SpeedTest.restoreTo(settling.ip, null, seen))
        assertNull(SpeedTest.restoreTo(settling.name, null, seen))
        assertEquals("", SpeedTest.restoreTo(null, null, seen))
    }

    @Test fun queuedRecoveryCannotSupersedeThePendingEngineReset() {
        val note = Store.TsTestNote.Recorded("configured\nnode-id")
        val reset = SpeedTest.RecoveryReset()
        assertEquals(SpeedTest.RecoveryReset.Action.Restart, reset.request(note, engine = 4))
        repeat(2) {
            assertTrue(reset.waitingFor(note, engine = 4))
            assertNull(reset.request(note, engine = 4))
        }
        assertFalse(reset.waitingFor(note, engine = 5))
        assertEquals(SpeedTest.RecoveryReset.Action.Hold, reset.request(note, engine = 5))
        assertNull(reset.request(note, engine = 5))
        reset.clear()
        assertEquals(SpeedTest.RecoveryReset.Action.Restart, reset.request(note, engine = 5))
    }

    @Test fun anInvalidLegacyHintIsNotAnExitNodeId() {
        assertNull(SpeedTest.restoreTo("unknown", "unknown", nodes))
        assertNull(SpeedTest.restoreTo("unknown", "unknown\n  ", nodes))
        assertNull(SpeedTest.restoreTo("unknown", "unknown\nnode-id\nsecond-id", nodes))
    }

    /** After testing another node, Tailscale goes back to the node it used, else the routed one, else to no exit at all. */
    @Test fun theExitNodeComesBackOrNoneIsUsed() {
        assertEquals("", SpeedTest.restoreTo(null, "100.64.0.5\nnStable1", nodes)) // no route on Tailscale's exit any more
        // The route's setting now, by address, ID or a unique name.
        assertEquals("nStable2", SpeedTest.restoreTo("100.64.0.6", "", nodes))
        assertEquals("nStable1", SpeedTest.restoreTo("NAS", null, nodes))
        assertEquals("nStable2", SpeedTest.restoreTo("pi.tail1234.ts.net.", "", nodes))
        // The route changed during the test: the new setting wins over the note from the start.
        assertEquals("nStable2", SpeedTest.restoreTo("100.64.0.6", "100.64.0.5\nnStable1", nodes))
        // The node isn't listed now: the note helps only for the same setting.
        assertEquals("nStable1", SpeedTest.restoreTo("nas", "nas\nnStable1", emptyList()))
        assertNull(SpeedTest.restoreTo("nas", "pi\nnStable2", emptyList()))
        // A name two nodes share is no match; not known at all: no exit node meanwhile (null), never the tested one.
        assertNull(SpeedTest.restoreTo("nas", "", nodes + TsNode("nas", "100.64.0.9", true, "nStable3")))
        assertNull(SpeedTest.restoreTo("nas", "nas\nnStable1", nodes + TsNode("nas", "100.64.0.9", true, "nStable3")))
        assertNull(SpeedTest.restoreTo("gone", "", nodes))
    }
}
