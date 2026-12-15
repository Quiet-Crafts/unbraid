package app.unbraid

import app.unbraid.data.*
import app.unbraid.ui.tailnets.*
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
import java.io.File
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class TailnetRemovalTest {
    @get:Rule val tmp = TemporaryFolder()
    private val dir by lazy { tmp.newFolder() }
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private fun reopen() = Store(dir) { key }
    private val pair = Setup(version = VERSION, perWifi = true, routes = emptyList(),
        defaultRoute = DIRECT, home = reviewedHome())
    private fun seed() = reopen().apply {
        assertTrue(update { pair })
        registerTs(SECOND)
        openTs(Compiler.TS_TAG, 1)
        openTs(SECOND, 2)
        writeTs(Compiler.TS_TAG, 1, "original")
        writeTs(SECOND, 2, "added")
    }

    private fun Store.remove(first: Boolean, forget: Boolean = false) =
        removeTailnet(TailnetRemoval(setup.value, first, forget))

    private fun checkRoutes(setup: Setup, first: Boolean) {
        val applied = applyingSetup(null, setup, setup.home, null)
        requireGrants(applied, setup.home)
        val (dns, route) = RoutingProbe.compiled(applied, null)
        fun dial(ip: String) = RoutingProbe.dial(route, dns, "app.test", "host.example", raw = ip).first
        assertEquals("reject", dial(if (first) LEFT else RIGHT))
        assertEquals("reject", dial(SHARED))
        assertEquals(if (first) SECOND else Compiler.TS_TAG, dial(if (first) RIGHT else LEFT))
    }

    @Test fun firstSignOutRestartsWithOnlyTheSecondAccountAndSurvivesReopen() {
        val store = seed()
        val events = mutableListOf<String>()
        var running = true
        val result = protectedTailnetChange(true, stop = {
            events += "block and stop"
            running = false
            true
        }, save = {
            assertFalse(running)
            events += "save"
            store.remove(first = true)
        }, hold = { fail() }, start = {
            events += "start"
            checkRoutes(store.setup.value, true)
            running = true
        })
        assertEquals(TsChange.Done, result)
        assertEquals(listOf("block and stop", "save", "start"), events)
        assertTrue(running)
        val disk = reopen()
        checkRoutes(disk.setup.value, true)
        val home = disk.setup.value.home
        assertTrue(home.firstBlockedForTest())
        assertEquals(pair.home.tailnets.single().confirmed, home.tailnets.single().confirmed)
        assertFalse(disk.tsStored)
        assertThrows(IllegalStateException::class.java) {
            home.readAccountState(Compiler.TS_TAG, 4, disk::registerTs, disk::openTs)
        }
        disk.registerTs(SECOND)
        assertEquals("added", disk.openTs(SECOND, 3))
        assertThrows(IllegalStateException::class.java) { store.writeTs(Compiler.TS_TAG, 1, "late") }
        val flow = disk.setup.value.accountFlow(VpnState(), null, null, null)
        assertFalse(flow.unfinished)
        assertEquals(AccountState.SignedOut, flow.input.first.state)
        assertEquals(AccountState.SignedIn, flow.input.second?.state)
        assertTrue(flow.input.accountText(0).notice!!.text.contains("stay blocked"))
    }

    private fun Home.firstBlockedForTest() = !tailscale && tsDns == null && tailnets.single().firstSignedOut

    @Test fun secondSignOutPreservesTheFirstAcrossReopen() {
        val store = seed()
        assertEquals(TsChange.Done, store.remove(false))
        val disk = reopen()
        checkRoutes(disk.setup.value, false)
        assertEquals("original", disk.tsState)
        assertEquals(pair.home.tsDualList, disk.setup.value.home.tsDualList)
        assertThrows(IllegalArgumentException::class.java) { store.writeTs(SECOND, 2, "late") }
    }

    @Test fun forgetSecondRestoresTheOriginalSingleConfigAndFormat() {
        val store = seed()
        assertEquals(TsChange.Done, store.remove(false))
        assertEquals(TsChange.Done, reopen().remove(false, true))
        val disk = reopen()
        val original = pair.copy(home = pair.home.copy(tsDualList = emptyList(), tailnets = emptyList()))
        fun config(s: Setup) = Compiler.compile(Compiler.Input(s, emptyMap(), "app.example", false, "state/ts", "cache"))
        assertTrue(config(original) == config(disk.setup.value))
        assertEquals(12, disk.setup.value.stamped.version)
        assertFalse(disk.setup.value.needsTailnetFormat)
        assertEquals("original", disk.tsState)
        assertFalse(File(dir, "tailscale-more/b2").exists())
    }

    @Test fun forgetFirstPromotesOnlyTheOtherNodeAndRetiresBothOldWriters() {
        val store = seed()
        store.update { it.copy(home = it.home.copy(subnets = listOf("192.0.2.0/24"), tsSuffixAllowed = "first.example")) }
        assertEquals(TsChange.Done, store.remove(true, true))
        val disk = reopen()
        assertEquals("added", disk.tsState)
        assertEquals(Home(tailscale = true, tsControlUrl = pair.home.tailnets.single().controlUrl), disk.setup.value.home)
        assertFalse(File(dir, "tailscale-more/b2").exists())
        assertEquals(12, disk.setup.value.stamped.version)
        assertThrows(IllegalStateException::class.java) { store.writeTs(Compiler.TS_TAG, 1, "late") }
        assertThrows(IllegalArgumentException::class.java) { store.writeTs(SECOND, 2, "late") }
    }

    @Test fun unavailableSurvivorLeavesTheFirstAccountIntact() {
        val store = reopen()
        assertTrue(store.update { pair })
        store.tsState = "original"
        assertEquals(TsChange.MoveFailed, store.remove(true, true))
        assertEquals("original", reopen().tsState)
        assertEquals(pair.home, reopen().setup.value.home)
    }

    @Test fun promotionNeverGivesAnOldExitRouteToTheSurvivor() {
        val store = seed()
        assertTrue(store.update { it.copy(routes = listOf(Route("exit", tsExit = LEFT, tsName = "private device"))) })
        assertEquals(TsChange.Done, store.remove(true, true))
        val saved = reopen().setup.value
        assertFalse(saved.routes.single().firstAccountExit)
        assertEquals(TailnetProblem.DualExit, saved.tailnetExitProblem(saved.routes.single()))
        assertEquals(13, saved.stamped.version)
    }

    @Test fun interruptedMoveNeverDeletesTheSurvivingNodeOnRetry() {
        val store = seed()
        assertEquals(TsChange.Done, store.remove(true))
        store.update { s -> s.copy(home = s.home.copy(
            tailnets = listOf(s.home.tailnets.single().copy(promoting = true)))) }
        assertTrue(File(dir, "tailscale-more/b2").renameTo(File(dir, "tailscale")))
        val restarted = reopen()
        assertEquals(TsChange.Changed, restarted.remove(false, true))
        assertEquals(TsChange.Done, restarted.remove(true, true))
        assertEquals("added", reopen().tsState)
        assertFalse(reopen().setup.value.needsTailnetFormat)
    }

    @Test fun failedSaveAndDeleteHoldTrafficAndAllowRetry() {
        val store = seed()
        fun attempt(expected: TsChange) {
            var held = false
            val result = protectedTailnetChange(true, { true }, { store.remove(true, true) },
                { held = true }, { fail("unexpected restart") })
            assertEquals(expected, result)
            assertTrue(held)
            assertTrue(File(dir, "tailscale/state.bin").isFile)
            assertTrue(File(dir, "tailscale-more/b2/state.bin").isFile)
        }
        val tmp = File(dir, "setup.bin.tmp").apply { mkdir(); resolve("block").createNewFile() }
        attempt(TsChange.SaveFailed)
        assertEquals(pair.home, reopen().setup.value.home)
        assertTrue(tmp.deleteRecursively())
        val folder = File(dir, "tailscale")
        assertTrue(folder.setWritable(false))
        try {
            attempt(TsChange.DeleteFailed)
            assertTrue(reopen().setup.value.home.firstBlockedForTest())
        } finally { assertTrue(folder.setWritable(true)) }
        assertEquals(TsChange.Done, reopen().remove(true, true))
        assertEquals("added", reopen().tsState)
    }

    @Test fun failedStopNeverSavesAndOfflineRemovalNeverConnects() {
        val store = seed()
        assertEquals(TsChange.Changed, protectedTailnetChange(true, { false }, { error("saved") }, { fail() }, { fail() }))
        assertEquals(TsChange.Done, protectedTailnetChange(false, { error("stopped") }, { store.remove(false) },
            { fail() }, { fail() }))
    }

    @Test fun signedOutSurvivorKeepsReservationsUntilItsOwnForget() {
        val store = seed()
        assertEquals(TsChange.Done, store.remove(true))
        assertEquals(TsChange.Done, store.remove(false, true))
        val saved = reopen().setup.value
        assertTrue(saved.home.tailnets.single().soleBlocked)
        assertTrue("$LEFT/32" in saved.home.tailnetHosts())
        assertFalse("$RIGHT/32" in saved.home.tailnetHosts())
        assertEquals(TsChange.Done, reopen().remove(false, true))
        assertFalse(reopen().setup.value.needsTailnetFormat)
    }

    @Test fun forgettingFirstCannotReleaseTheSignedOutSecondAccount() {
        val store = seed()
        assertEquals(TsChange.Done, store.remove(false))
        assertEquals(TsChange.Done, store.remove(true, true))
        val saved = reopen().setup.value
        assertTrue(saved.home.tailnets.single().soleBlocked)
        assertFalse("$LEFT/32" in saved.home.tailnetHosts())
        assertTrue("$RIGHT/32" in saved.home.tailnetHosts())
        assertEquals(TsChange.Done, reopen().remove(false, true))
        assertFalse(reopen().setup.value.needsTailnetFormat)
    }

    @Test fun bothPagesUseTheLockedServiceRestartAndSingleKeepsItsOriginalPrompt() {
        val base = File("src/main/java/app/unbraid")
        val settings = base.resolve("ui/SettingsScreen.kt").readText()
        assertTrue("AccountRemoval(pair, 0, setup" in settings)
        assertTrue("AccountPage(pair, 1, setup" in settings)
        assertTrue("TailnetRemoval(setup, index == 0, action == AccountAction.Forget)" in settings)
        assertTrue("ui.removeTailnet(request)" in settings)
        assertTrue("Prompt(\"Sign out of Tailscale?\", \"Sign out\"" in settings)
        val ui = base.resolve("ui/Ui.kt").readText().substringAfter("fun removeTailnet(").substringBefore("fun cleanupPending")
        assertTrue("UnbraidVpn.removeTailnet(request)" in ui && "stopVpn(" !in ui)
        val service = base.resolve("vpn/UnbraidVpn.kt").readText().substringAfter("fun removeTailnet(")
            .substringBefore("private var current:")
        assertTrue("lock.withLock" in service && "protectedTailnetChange(active" in service)
        assertTrue("if (!block())" in service && "stopEngine(keepTun = true)" in service)
        assertTrue("store.removeTailnet(request)" in service)
        assertTrue("connect()" in service.substringAfter("start = {", ""))
        assertFalse("teardown(" in service)
    }

    @Test fun previewCoversSavedRoutesWifiAndDraftsWithoutPeerNamesAndRejectsStaleConfirmation() {
        val s = pair.copy(defaultRoute = "a", routes = listOf(Route("a"), Route("b", Location(country = "Music")),
            Route("c", tsName = "private device", tsExit = LEFT)),
            profiles = listOf(Profile("Weekend", "a"), Profile("Home", "b"), Profile("New", "", added = listOf("c"))),
            onWifi = mapOf("private network" to "Home"))
        val impact = s.forgetImpact()
        assertEquals(listOf("Default route", "Music", "Tailscale exit route"), impact.routes)
        assertEquals(listOf("Weekend", "Home (WiFi)", "New (draft)"), impact.profiles)
        val text = impact.forgetText("Second", "First account").paragraphs.joinToString()
        assertTrue("3 routes" in text && "3 profiles" in text && "private" !in text)
        assertTrue("may still reach" in text)
        assertTrue(signOutText("Second").paragraphs.any { "stay blocked" in it })
        val store = seed()
        val old = TailnetRemoval(store.setup.value, first = false, forget = true)
        store.update { it.copy(profiles = listOf(Profile("Extra", ""))) }
        assertEquals(TsChange.Changed, store.removeTailnet(old))
        assertTrue(File(dir, "tailscale-more/b2/state.bin").isFile)
    }
}
