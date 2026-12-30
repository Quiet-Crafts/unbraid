package app.unbraid

import androidx.compose.ui.graphics.Color
import app.unbraid.data.DIRECT
import app.unbraid.data.RelayProfile
import app.unbraid.data.Route
import app.unbraid.stats.SpeedTest
import app.unbraid.stats.Stats
import app.unbraid.ui.Period
import app.unbraid.ui.appLabel
import app.unbraid.ui.rowLabel
import app.unbraid.ui.range
import app.unbraid.ui.rangeLabel
import app.unbraid.ui.dataSummary
import app.unbraid.ui.flowParts
import app.unbraid.ui.heatAlpha
import app.unbraid.ui.heatSummary
import app.unbraid.ui.historySummary
import app.unbraid.ui.liveSummary
import app.unbraid.ui.meteredEstimate
import app.unbraid.ui.tunnelIds
import app.unbraid.ui.weekSummary
import app.unbraid.vpn.VpnState.Phase
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale
import app.unbraid.ui.leavesPage
import app.unbraid.ui.sharePct
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StatsFixesTest {
    @Test fun aLinkRelaySkipsOnlyThePingInSoloAndCombinedTests() {
        for (protocol in listOf("vless", "vmess", "trojan", "hysteria2", "anytls")) {
            assertFalse(SpeedTest.canPing(Route("r", relay = RelayProfile("Relay", protocol))))
        }
        assertTrue(SpeedTest.canPing(Route("r")))
        assertTrue(SpeedTest.canPing(null)) // a standalone Tailscale node
    }

    @Test fun combinedTestsStopUnapprovedMeteredTransfers() {
        @Suppress("UNCHECKED_CAST")
        val all = SpeedTest::class.java.getDeclaredField("_all").apply { isAccessible = true }.get(null) as kotlinx.coroutines.flow.MutableStateFlow<SpeedTest.All?>
        val ndt = SpeedTest::class.java.getDeclaredField("ndt").apply { isAccessible = true }
        val previous = all.value
        val saved = ndt.get(null)
        try {
            for (phase in SpeedTest.Phase.entries) for (approved in listOf(false, true)) {
                val run = app.unbraid.stats.ndt7Run()
                ndt.set(null, run)
                val before = SpeedTest.All(1L, emptyList(), approved, phase)
                all.value = before
                SpeedTest.onMetered()
                val stop = !approved && (phase == SpeedTest.Phase.Download || phase == SpeedTest.Phase.Upload)
                assertEquals(stop, run.cancelled())
                if (stop) {
                    assertEquals(SpeedTest.Phase.Failed, all.value?.phase)
                    assertTrue("metered" in all.value?.error.orEmpty())
                    assertTrue(runCatching { run.check() }.exceptionOrNull() is app.unbraid.stats.Ndt7.Cancelled)
                } else assertEquals(before, all.value)
            }
        } finally { all.value = previous; ndt.set(null, saved) }
    }

    @Test fun laterTestsKeepTheirOwnDatesAfterAClockCorrection() {
        fun solo(time: String) = Stats.Test(java.time.Instant.parse(time).toEpochMilli(), "r", "", "", "", 1, 1, 0, 0, 0)
        val january = solo("2026-01-01T00:30:00Z")
        val first = solo("2025-12-31T23:40:00Z")
        val second = solo("2025-12-31T23:55:00Z")
        assertEquals(first, Stats.placeTests(listOf(first), setOf(january.at)).single())
        assertEquals(second, Stats.placeTests(listOf(second), setOf(january.at, first.at)).single())
        assertEquals(first.copy(at = first.at + 2), Stats.placeTests(listOf(first), setOf(january.at, first.at, first.at + 1)).single())
    }

    @Test fun aCombinedTestMovesTogetherToTheFirstFreeRange() {
        val run = listOf(SpeedTest.ALL, "one", "two").mapIndexed { i, exit ->
            Stats.Test(100L + i, exit, "", "", "", 1, 1, 0, 0, 0, grp = 100L, n = 2)
        }
        val placed = Stats.placeTests(run, setOf(101L, 104L, 108L, 1000L))
        assertEquals(listOf(105L, 106L, 107L), placed.map { it.at })
        assertTrue(placed.all { it.grp == 105L })
        assertEquals(run.map { it.exit }, placed.map { it.exit })
    }

    @Test fun dailyMaintenanceFollowsLocalMidnight() {
        val zone = java.time.ZoneId.of("America/New_York")
        val spring = LocalDate.parse("2026-03-08").atStartOfDay(zone)
        val fall = LocalDate.parse("2026-11-01").atStartOfDay(zone)
        assertEquals(23 * 3_600_000L, Stats.untilMidnight(spring))
        assertEquals(25 * 3_600_000L, Stats.untilMidnight(fall))
        assertEquals(1L, Stats.untilMidnight(spring.minusNanos(1)))
    }

    @Test fun failedCloseKeepsTheEndAtDisconnectOrPause() {
        val sessions = Stats.Sessions()
        val saved = mutableListOf<Triple<Long, Long, Boolean>>()
        sessions.change(Phase.On, 0)
        sessions.change(Phase.Off, 20)
        assertTrue(runCatching { sessions.flushClosed { _, _, _ -> error("write failed") } }.isFailure)
        assertNull(sessions.open)
        sessions.change(Phase.On, 80)
        sessions.flushClosed { start, end, paused -> saved.add(Triple(start, end, paused)) }
        assertEquals(listOf(Triple(0L, 20L, false)), saved)
        assertEquals(80L to false, sessions.open)

        sessions.change(Phase.Paused, 90)
        assertTrue(runCatching { sessions.flushClosed { _, _, _ -> error("write failed") } }.isFailure)
        assertEquals(90L to true, sessions.open)
        sessions.change(Phase.Off, 100)
        sessions.flushClosed { start, end, paused -> saved.add(Triple(start, end, paused)) }
        assertEquals(listOf(Triple(0L, 20L, false), Triple(80L, 90L, false), Triple(90L, 100L, true)), saved)
    }

    @Test fun deletingHistoryDropsPendingClosesAndRestartsTheCurrentSpan() {
        val sessions = Stats.Sessions()
        sessions.change(Phase.On, 0)
        sessions.change(Phase.Paused, 20)
        sessions.reset(30)
        sessions.flushClosed { _, _, _ -> error("deleted span") }
        assertEquals(30L to true, sessions.open)
    }

    @Test fun meteredEstimateNamesThePeriodAndCountsOnlyMissingSoloTests() {
        val first = LocalDate.of(2026, 12, 1)
        val last = first.plusDays(30)
        val f = DateTimeFormatter.ofPattern("d MMM", Locale.getDefault())
        val a = Stats.Test(1L, "a", "", "", "", 20_000_000L, 20_000_000L, 0, 0, 0)
        fun estimate(vararg tests: Stats.Test?) = meteredEstimate(tests.toList(), first.toEpochDay(), last.toEpochDay())

        val none = estimate(null, null)
        assertTrue(none.startsWith("About 2.5 GB in 20 seconds on this metered connection.") && none.endsWith("Assuming 500 Mbps each way for 2 routes."))
        assertFalse("fastest" in none)
        val mixed = estimate(a, null)
        assertTrue("1.3 GB" in mixed && "solo tests" in mixed && mixed.endsWith("Assuming 500 Mbps each way for 1 route without one."))
        val both = estimate(a, a.copy(exit = "b"))
        assertTrue("0.1 GB" in both && "each route's fastest solo test" in both)
        assertFalse("Assuming" in both)
        for (text in listOf(none, mixed, both)) assertTrue("${first.format(f)}–${last.format(f)}" in text)
        assertTrue("(${first.format(f)})" in meteredEstimate(listOf(a, null), first.toEpochDay(), first.toEpochDay()))
    }

    @Test fun onlyTheHubAndLiveUseFastSamples() {
        assertTrue(app.unbraid.ui.showsLiveStats(null))
        assertTrue(app.unbraid.ui.showsLiveStats("live"))
        for (page in listOf("flows", "journal", "usage", "tunnels", "speed:x", "history")) {
            assertFalse(app.unbraid.ui.showsLiveStats(page))
        }
    }

    @Test fun aRefusedCombinedRunHasNoReadings() {
        val legs = listOf(SpeedTest.Leg("a"), SpeedTest.Leg("b"))
        assertEquals(0, app.unbraid.ui.failedRunCount(legs))
        assertEquals(1, app.unbraid.ui.failedRunCount(listOf(legs[0].copy(ran = true, down = 100L), legs[1].copy(error = "Stopped"))))
        assertEquals(1, app.unbraid.ui.failedRunCount(listOf(legs[0].copy(ping = app.unbraid.stats.Ndt7.Ping(3, 2, 4)))))
        assertEquals(1, app.unbraid.ui.failedRunCount(listOf(legs[0], legs[1].copy(ran = true, error = "Stopped")))) // a server link has no ping
    }

    @Test fun routesWithTrafficKeepTheirServerSharesAfterDisconnect() {
        val old = "r1@old"
        val usage = listOf(old, DIRECT, Stats.HOME).map { it to Stats.Bytes(0, 100_000_000) }
        assertEquals(setOf(old), tunnelIds(emptyList(), emptySet(), usage))
        assertEquals(setOf(old, "r1@new", "r2"), tunnelIds(listOf(old, "r1@new"), setOf(old, "r2"), usage))
        assertTrue(tunnelIds(emptyList(), emptySet(), emptyList()).isEmpty())
    }

    @Test fun onlyFlowsNeedsInstalledAppLabels() {
        for (page in listOf(null, "usage", "journal", "history", "tunnel:x")) assertFalse(app.unbraid.ui.needsAppNames(page))
        for (page in listOf("flows", "flows:x")) assertTrue(app.unbraid.ui.needsAppNames(page))
    }

    @Test fun historyReadsDirectionUnitsAndPingForEachRoute() {
        val t = Stats.Test(1L, "a", "", "", "", 42_500_000L, 9_000_000L, 85, 0, 0)
        assertEquals("Home. Download 42.5 Mbps, upload 9.0 Mbps, ping 85 milliseconds", historySummary("Home", t))
        assertEquals("Work. Download 100 Mbps, upload 9.0 Mbps, ping 1 millisecond", historySummary("Work", t.copy(down = 100_000_000L, idle = 1)))
        assertEquals("2 routes together. Download 142 Mbps, upload 18.0 Mbps, ping unavailable",
            historySummary("2 routes together", t.copy(exit = SpeedTest.ALL, down = 142_500_000L, up = 18_000_000L, idle = 0)))
    }

    @Test fun journalTicksFollowLocalClockChanges() {
        val zone = java.time.ZoneId.of("America/New_York")
        fun hours(date: String): List<Long> {
            val ticks = app.unbraid.ui.journalTicks(LocalDate.parse(date), zone)
            return ticks.map { (it - ticks.first()) / 3_600_000L }
        }
        assertEquals(listOf(0L, 6L, 12L, 18L, 24L), hours("2025-03-08"))
        assertEquals(listOf(0L, 5L, 11L, 17L, 23L), hours("2025-03-09"))
        assertEquals(listOf(0L, 7L, 13L, 19L, 25L), hours("2025-11-02"))
    }

    /** Turning the phone (or dark mode, or the font size) recreates the screen; only a real leave cancels a running test. */
    @Test fun aConfigurationChangeDoesNotCancelTheSpeedTest() {
        assertFalse(leavesPage(changingConfigurations = true))
        assertTrue(leavesPage(changingConfigurations = false))
    }

    /** A test that never got data says no test server can be reached; one that broke off after data keeps the old wording. */
    @Test fun anUnreachableTestServerHasItsOwnMessage() {
        assertEquals("No test server can be reached through this route.", SpeedTest.failText(flowed = false))
        assertEquals("The test couldn't finish. Check the connection and try again.", SpeedTest.failText(flowed = true))
        assertEquals("M-Lab's test server can't be reached through it. Not in the totals.", SpeedTest.legFailText("download", flowed = false))
        assertEquals("Stopped during the upload: the route stopped answering. Not in the totals.", SpeedTest.legFailText("upload", flowed = true))
    }

    @Test fun aWeekAcrossNewYearNamesBothMonths() {
        val monday = LocalDate.of(2026, 12, 28)
        val f = DateTimeFormatter.ofPattern("d MMM", Locale.getDefault())
        assertEquals("${monday.format(f)}–${monday.plusDays(6).format(f)}".uppercase(), rangeLabel(Period.Week, monday))
        assertEquals("21–${monday.minusDays(1).format(f)}".uppercase(), rangeLabel(Period.Week, monday.minusDays(1)))
    }

    @Test fun theAllowanceChecksFitWithoutCounting() {
        assertTrue(SpeedTest.fits(30, 10))
        assertFalse(SpeedTest.fits(31, 10))
        assertTrue(SpeedTest.fits(0, 1))
    }

    /** "Test with the nearest server" must not answer with the same "no test server in <country>" again. */
    @Test fun theNearestServerRetryNamesNoCountry() {
        assertEquals("Netherlands", SpeedTest.missingCountry(false, "Netherlands", "NL"))
        assertEquals("NL", SpeedTest.missingCountry(false, null, "NL"))
        assertNull(SpeedTest.missingCountry(true, "Netherlands", null))
        assertNull(SpeedTest.missingCountry(false, "", null))
    }

    /**
     * While another Tailscale node is tested, the apps on Tailscale's tunnel are counted to that node too, but only on
     * the engine the test switched: a restart (a reload, a move to new fake IPs) puts the configured node in place again.
     */
    @Test fun nodeTestTrafficIsCountedToTheTestedNode() {
        val tag = app.unbraid.vpn.Compiler.TS_TAG
        val node = SpeedTest.Run(SpeedTest.NODE + "100.64.0.5", SpeedTest.Phase.Download, engine = 3)
        assertEquals("ts:100.64.0.5", SpeedTest.nodeExit(node, tag, 3))
        assertNull(SpeedTest.nodeExit(node, tag, 4)) // the engine restarted: Tailscale is on its configured node again
        assertNull(SpeedTest.nodeExit(node, "direct", 3)) // other tunnels are not Tailscale's
        assertNull(SpeedTest.nodeExit(node.copy(phase = SpeedTest.Phase.Done), tag, 3)) // test over
        assertNull(SpeedTest.nodeExit(SpeedTest.Run("r1", SpeedTest.Phase.Download, engine = 3), tag, 3)) // a route test, not a node test
        assertNull(SpeedTest.nodeExit(null, tag, 3))
        // Not switched yet (still waiting its turn, or the switch call under way): Tailscale still sends by the configured node.
        assertNull(SpeedTest.nodeExit(node.copy(phase = SpeedTest.Phase.Preparing, engine = 0), tag, 3))
        assertNull(SpeedTest.nodeExit(node.copy(engine = 0), tag, 0))
    }

    /**
     * The app's own probe traffic of a node test is attributed by the engine its event came from, as other apps' is: one
     * queued on engine 3 and read after engine 4 started still counts to the tested node.
     */
    @Test fun ownProbeTrafficUsesTheEventsEngine() {
        val tag = app.unbraid.vpn.Compiler.TS_TAG
        @Suppress("UNCHECKED_CAST")
        val run = SpeedTest::class.java.getDeclaredField("_run").apply { isAccessible = true }.get(null) as kotlinx.coroutines.flow.MutableStateFlow<SpeedTest.Run?>
        run.value = SpeedTest.Run(SpeedTest.NODE + "100.64.0.5", SpeedTest.Phase.Download, engine = 3)
        try {
            assertEquals("ts:100.64.0.5", SpeedTest.exitOn(tag, 3))
            assertNull(SpeedTest.exitOn(tag, 4))
        } finally { run.value = null }
        val stats = java.io.File("src/main/java/app/unbraid/stats/Stats.kt").readText()
        assertTrue(stats.contains("SpeedTest.exitOn(e.tag, engineNo, e.probe) else SpeedTest.nodeExitOn(e.tag, engineNo)"))
    }

    @Test fun aCombinedTestCountsEachRouteOnTheSameNetbirdExit() {
        val tag = app.unbraid.vpn.Compiler.NB_TAG
        val tags = mapOf("a" to tag, "b" to tag)
        val transfers = listOf("a" to 100L, "b" to 200L)
        val counted = transfers.associate { (id, bytes) ->
            val user = SpeedTest.combinedUser(tag, id, tags)
            val route = SpeedTest.exitOn(tag, 3, user)
            app.unbraid.stats.Collector.exitOf(tag, "a", tags, node = route) to bytes
        }
        assertEquals(mapOf("a" to 100L, "b" to 200L), counted)
        assertEquals(tag, SpeedTest.combinedUser(tag, "a", tags - "b"))
        assertNull(SpeedTest.exitOn(tag, 3, tag))
    }

    /** 6 GB through one exit and 2 GB direct: the exit is 75% everywhere; shares round to the nearest percent. */
    @Test fun sharesDivideBySameTotalAndRound() {
        assertEquals(75, sharePct(6_000_000_000, 8_000_000_000))
        assertEquals(67, sharePct(2, 3)) // 66.7, not 66
        assertEquals(0, sharePct(0, 0))
    }

    @Test fun theRingAndBarLeaveDirectsShareEmpty() {
        val parts = flowParts(listOf(DIRECT to Stats.Bytes(0, 90), "r1" to Stats.Bytes(4, 6))) { Color.White }
        assertEquals(listOf(10f to Color.White, 90f to Color.Transparent), parts)
        assertEquals(10, sharePct(parts.first().first.toLong(), parts.sumOf { it.first.toLong() }))
    }

    @Test fun removedUidOnlyAndSharedAppsAreNamedPlainly() {
        val saved = Stats.AppName("Spotify", false)
        assertEquals("Spotify", appLabel("com.spotify.music", "Spotify", saved))
        assertEquals("Removed app (Spotify)", appLabel("com.spotify.music", null, saved))
        assertEquals("Removed app", appLabel("com.spotify.music", null, null)) // never "music"
        assertEquals("Spotify" to "Removed app", rowLabel("com.spotify.music", "Removed app (Spotify)")) // its name survives a narrow row
        assertEquals("Files (beta)" to "Removed app", rowLabel("a.b", "Removed app (Files (beta))"))
        assertEquals("Removed app" to null, rowLabel("a.b", "Removed app"))
        assertEquals("Spotify" to null, rowLabel("com.spotify.music", "Spotify"))
        assertEquals("Other system traffic", appLabel(Stats.OTHER, null, null))
        assertEquals("Unknown app", appLabel("?", null, null))
        assertEquals("Mail and others", appLabel("a.mail", "Mail", Stats.AppName("Mail", true)))
    }

    @Test fun uidOnlyTrafficFoldsIntoOneRowAndSharedUidsAreFlagged() {
        val rows = listOf(Triple("uid:10234", "r1", 5L), Triple("a.b", "r1", 9L), Triple("uid:10555", "r1", 7L), Triple("uid:10234", "r2", 1L))
        assertEquals(listOf(Triple("uid:", "r1", 12L), Triple("a.b", "r1", 9L), Triple("uid:", "r2", 1L)), Stats.foldUid(rows))
        assertEquals(Stats.AppId("uid:42", false), Stats.resolveApp(null, 42, emptyList()))
        assertEquals(Stats.AppId("a.one", true), Stats.resolveApp(null, 42, listOf("b.two", "a.one")))
        assertEquals(Stats.AppId("x.pkg", false), Stats.resolveApp("x.pkg", 42, listOf("x.pkg")))
        assertEquals(Stats.AppId("?", false), Stats.resolveApp(null, -1, null))
    }

    @Test fun previousMonthCoversDecemberAndLeapFebruaryInFull() {
        val january = LocalDate.of(2027, 1, 1)
        val december = range(Period.Month, january, previousMonth = true)
        assertEquals(LocalDate.of(2026, 12, 1) to LocalDate.of(2026, 12, 31), december)
        assertEquals(january to january.plusDays(30), range(Period.Month, january))
        val leap = range(Period.Month, LocalDate.of(2024, 3, 31), previousMonth = true)
        assertEquals(LocalDate.of(2024, 2, 1) to LocalDate.of(2024, 2, 29), leap)
        assertEquals(range(Period.Week, january), range(Period.Week, january, previousMonth = true))
        assertFalse("Now" in dataSummary("day", listOf(1L, 2L), -1) { it.toString() })
    }

    /** Every calendar level is told apart, and an empty day is drawn outlined (no alpha). */
    @Test fun calendarLevelsDiffer() {
        assertNull(heatAlpha(0f))
        val levels = listOf(0.5f, 2f, 4f, 8f).map { heatAlpha(it)!! }
        assertEquals(levels.sorted(), levels)
        assertEquals(levels.size, levels.toSet().size)
        assertTrue(levels.zipWithNext().all { (a, b) -> b - a >= 0.15f })
    }

    @Test fun liveNamesAnEarlierBurstAfterTheRouteGoesQuiet() {
        val samples = FloatArray(60)
        samples[39] = 4_000_000f
        assertEquals("Now 0 kbps · peak 4.0 Mbps 20 s ago", liveSummary(samples))
        assertEquals("Now 0 kbps · peak 0 kbps", liveSummary(FloatArray(60)))
    }

    @Test fun chartDescriptionsCarryFigures() {
        val d = DateTimeFormatter.ofPattern("EEEE d MMMM", Locale.US)
        val heat = listOf(1f, 11.5f, 3f, -1f)
        val text = heatSummary(heat, LocalDate.of(2026, 11, 2), 2, d)
        assertTrue(text, "Tuesday 3 November, 11.5 hours" in text)
        assertTrue("3.0 hours" in text)
        assertTrue("Total 3 MB" in dataSummary("day", listOf(1_000_000L, 2_000_000L), 1, { "${it / 1_000_000} MB" }))
        assertTrue("Mon 3.0 h" in weekSummary(listOf("Mon", "Tue"), listOf(3f, -1f)))
        assertTrue("Tue 0.0 h" in weekSummary(listOf("Mon", "Tue"), listOf(3f, -1f)))
    }
}
