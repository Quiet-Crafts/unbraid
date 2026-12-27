package app.unbraid

import app.unbraid.stats.Collector
import org.junit.Assert.assertEquals
import org.junit.Test

class StatsReplayTest {
    @Test fun recordingIntervalsFollowTheCurrentSession() {
        val first = Collector.replayFrom(10_000, 10_400, Long.MAX_VALUE)
        assertEquals(10_000L, first)
        assertEquals(10_000L, Collector.replayFrom(10_000, 15_000, first))
        assertEquals(20_000L, Collector.replayFrom(20_000, 20_100, Long.MAX_VALUE))
    }

    @Test fun aLaterGapKeepsItsOverlapThroughRetries() {
        val gap = Collector.replayFrom(10_000, 25_000, Long.MAX_VALUE)
        assertEquals(23_000L, gap)
        assertEquals(23_000L, Collector.replayFrom(10_000, 32_000, gap))
    }
}
