package app.unbraid

import app.unbraid.stats.Ndt7
import app.unbraid.stats.SpeedTest
import app.unbraid.stats.Stats
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.EOFException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * What a cancel does to ndt7's server lookup and ping, when a text report counts against the day's allowance, how many
 * routes one combined run takes, and whether a History of combined runs alone is called empty.
 *
 * The helpers these tests name are new in this batch, so the calls go through reflection: each test then also compiles
 * against the code before the fix, where it fails (no such method). The two
 * cancel tests need no helper: they call the ndt7 steps themselves, which exist.
 */
class StatsAuditTest {
    private fun helper(owner: String, name: String) = Class.forName(owner).methods.first { it.name == name }

    /** Cancel must reach the server lookup: the old code went on to dial through the tunnel after the run was cleared. */
    @Test fun cancelStopsTheServerLookupBeforeItDials() {
        val run = app.unbraid.stats.ndt7Run()
        run.abort()
        val e = runCatching { Ndt7.locate(run, "probe", null) }.exceptionOrNull()
        assertEquals("it dialled after Cancel", "Cancelled", e?.message)
    }

    /** A cancelled run's ping dials nothing either, not even the untimed handshake that resolves the server's name. */
    @Test fun cancelStopsThePingBeforeItDials() {
        val run = app.unbraid.stats.ndt7Run()
        run.abort()
        val server = Ndt7.Server("ndt.example", "Amsterdam", "NL", "wss://ndt.example/v7/download", "wss://ndt.example/v7/upload")
        val e = runCatching { Ndt7.ping(run, "probe", server) }.exceptionOrNull()
        assertEquals("it dialled after Cancel", "Cancelled", e?.message)
    }

    /**
     * A text report is the server's measurement, so it counts once its body is here: a connection that ends between
     * the header and the body has measured nothing and must not use up one of the day's tests.
     */
    @Test fun aTextReportCountsOnlyOnceItsBodyHasArrived() {
        val report = helper("app.unbraid.stats.Ndt7Kt", "textReport")
        val counted = mutableListOf<Long>()
        val count = { n: Long -> counted += n }
        val cut = DataInputStream(ByteArrayInputStream(ByteArray(10)))
        try {
            report.invoke(null, cut, 100L, count)
            fail("counted a report that never arrived")
        } catch (e: java.lang.reflect.InvocationTargetException) {
            assertTrue("a cut body is the end of the stream: ${e.cause}", e.cause is EOFException)
        }
        assertEquals(emptyList<Long>(), counted)
        report.invoke(null, DataInputStream(ByteArrayInputStream(ByteArray(100))), 100L, count)
        assertEquals(listOf(100L), counted)
    }

    /** Twelve routes ticked, ten run: what GO promises is what a combined run takes, and it never takes more than ten. */
    @Test fun aCombinedRunTakesTenRoutesHoweverManyArePicked() {
        val run = helper("app.unbraid.stats.SpeedTestKt", "togetherRun")
        val picked = (1..12).map { "r$it" }
        assertEquals(picked.take(SpeedTest.MAX_TOGETHER), run.invoke(null, picked) as List<*>)
        assertEquals(listOf("r1", "r2"), run.invoke(null, listOf("r1", "r2", "r1")) as List<*>)
    }

    /**
     * A combined run's own row adds its routes up; each of those routes has a row of its own with its own figure, and so
     * does a test run alone. Only a History with no row at all is empty.
     */
    @Test fun aCombinedRunAloneIsNotAnEmptyHistory() {
        val best = helper("app.unbraid.ui.StatsScreenKt", "historyBest")
        val run = 1_760_000_000_000L
        val all = Stats.Test(run, SpeedTest.ALL, "", "", "", 900_000_000, 90_000_000, 0, 0, 0, run, 2)
        val slow = Stats.Test(run + 2, "r2@bb", "WireGuard", "nl2", "5.6.7.8", 400_000_000, 40_000_000, 20, 0, 0, run, 2)
        val fast = Stats.Test(run + 1, "r1@aa", "WireGuard", "nl1", "1.2.3.4", 500_000_000, 50_000_000, 12, 0, 0, run, 2)
        assertEquals(fast, best.invoke(null, listOf(all, slow, fast)))
        assertEquals(fast, best.invoke(null, listOf(fast)))
        assertNull(best.invoke(null, emptyList<Stats.Test>()))
    }
}
