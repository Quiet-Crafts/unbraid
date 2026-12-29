package app.unbraid

import app.unbraid.stats.Collector
import io.nekohasekai.libbox.Libbox
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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

    @Test fun liveTakesFreshOpeningBytesOnceAndSkipsBacklog() {
        fun live(created: Long, reset: Boolean = false, exit: String = "route") =
            Collector.liveEvent(Libbox.ConnectionEventNew, created, 10_000L, 10_500L, reset, exit)
        assertTrue(live(10_400L))
        assertFalse(live(10_400L, reset = true))
        assertFalse(live(10_400L, exit = app.unbraid.data.DIRECT))
        assertFalse(live(9_999L))
        assertFalse(Collector.liveEvent(Libbox.ConnectionEventNew, 10_400L, 10_000L, 11_401L, false, "route"))
        assertTrue(Collector.liveEvent(Libbox.ConnectionEventUpdate, 0L, 10_000L, 11_401L, false, "route"))
        assertTrue(Collector.liveEvent(Libbox.ConnectionEventClosed, 10_400L, 10_000L, 11_401L, false, "route"))
    }

    @Test fun aCloseWithoutTotalsRetiresAKnownConnection() {
        val owner = Collector::class.java
        val event = owner.declaredClasses.single { it.simpleName == "Ev" }.declaredConstructors.single { !it.isSynthetic }
        event.isAccessible = true
        val applyEvents = owner.getDeclaredMethod("apply", List::class.java, Boolean::class.javaPrimitiveType)
        applyEvents.isAccessible = true
        fun send(type: Long, total: Pair<Long, Long>?, reset: Boolean) {
            val e = event.newInstance(type, "peer", total, 0L to 0L, -1, null, false, if (total == null) 0L else 1L, null, null, null, false, null)
            applyEvents.invoke(Collector, listOf(e), reset)
        }
        fun field(name: String) = owner.getDeclaredField(name).apply { isAccessible = true }.get(null)
        val seen = field("seen") as Map<*, *>
        val done = field("done") as Set<*>
        try {
            send(Libbox.ConnectionEventNew, 100L to 200L, reset = true)
            assertTrue("peer" in seen)
            send(Libbox.ConnectionEventClosed, null, reset = false)
            assertFalse("peer" in seen)
            assertTrue("peer" in done)
            send(Libbox.ConnectionEventClosed, 110L to 230L, reset = false)
            assertFalse("peer" in seen)
        } finally { Collector.stopNow() }
    }
}
