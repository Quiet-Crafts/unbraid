package app.unbraid

import app.unbraid.data.*
import app.unbraid.ui.tailnets.*
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
import java.io.File
import kotlinx.coroutines.runBlocking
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

    private fun Store.removeTailnet(request: TailnetRemoval) = runBlocking {
        TailnetRestart(false, { error("blocked") }, { error("stopped") }, { error("started") })
            .remove(this@removeTailnet, request, { error("offline") }, {})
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

    @Test fun verifiedReturnAfterSigningOutFirstThenSecond() = verifiedReturn(true)
    @Test fun verifiedReturnAfterSigningOutSecondThenFirst() = verifiedReturn(false)

    private fun verifiedReturn(first: Boolean) {
        val store = seed()
        val original = pair.home
        assertTrue(store.update { it.copy(home = original.copy(subnets = listOf("192.0.2.0/24"))) })
        for (left in listOf(first, !first)) assertEquals(TsChange.Done, store.remove(left))
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = true)) })
        store.tsState = "returned"
        assertTrue(store.update { TsDns.publish(it, original.tsDns, "Running", true) })
        assertEquals(TsChange.Done, reopen().remove(false, true))
        val disk = reopen()
        val h = disk.setup.value.home
        assertTrue(h.tailscale)
        assertEquals(original.tsControlUrl, h.tsControlUrl)
        assertEquals(listOf("192.0.2.0/24"), h.subnets)
        assertEquals("returned", disk.tsState)
        assertFalse(h.tailnets.single().soleBlocked)
        assertNull(Compiler.TailnetGrants(h).owner(LEFT))
        assertEquals("Review first account ›", h.accountStatus())
        for (page in listOf("tailscale", "tsaddresses", "tssecond", "tssignin"))
            assertEquals("tsfirst", accountPage(page, h.tailnets.single()))
        assertFalse("$RIGHT/32" in h.tailnetHosts())
        val binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet())
        fun live(dns: TailnetDns?) = VpnState(phase = VpnState.Phase.On).withAccounts(mapOf(
            Compiler.TS_TAG to TsAccountStatus(binding, "Running", dnsReady = true,
                dns = dns?.let { TsDns.Live(it, null, emptyList(), emptySet()) })))
        assertFalse(live(null).canConfirmSole(h))
        assertFalse(live(original.tsDns!!.copy(user = "different")).canConfirmSole(h))
        assertTrue(live(original.tsDns).canConfirmSole(h))
        val expected = disk.setup.value
        val events = mutableListOf<String>()
        val restart = TailnetRestart(true, { events += "block"; true }, { events += "stop" }, { events += "start" })
        assertEquals(TsChange.Done, runBlocking { restart.confirmSole(disk, expected) })
        assertEquals(listOf("block", "stop", "start"), events)
        val single = reopen().setup.value.home
        assertTrue(single.tailnets.isEmpty() && single.tsDualList.isEmpty())
        assertEquals(h.subnets, single.subnets)
        assertEquals(original.tsControlUrl, single.tsControlUrl)
        assertEquals(TsChange.Changed, disk.confirmSoleAccount(expected))
    }

    @Test fun methodFollowsBrowserNodeOnPromotion() = methodFollows(true)
    @Test fun methodFollowsKeyNodeOnPromotion() = methodFollows(false)

    private fun methodFollows(browser: Boolean) {
        val store = seed()
        val account = pair.home.tailnets.single().copy(browserSignIn = browser)
        val home = pair.home.copy(tailnets = listOf(account))
        assertTrue(store.update { pair.copy(home = home) })
        val disk = reopen()
        val details = disk.setup.value.accountFlow(VpnState(), null, null, null).input.accountText(1)
        val method = if (browser) TsLogin.BROWSER else TsLogin.KEY
        assertEquals(app.unbraid.ui.tsSignedIn(method, account.controlUrl).first, details.identity.last().title)
        assertEquals(TsChange.Done, disk.remove(true, true))
        assertEquals(method, reopen().tsSignIn)
    }

    @Test fun firstSignOutRestartsWithOnlyTheSecondAccountAndSurvivesReopen() {
        val store = seed()
        val events = mutableListOf<String>()
        var running = true
        val restart = TailnetRestart(true, { events += "block"; true }, {
            events += "stop"
            running = false
        }, {
            assertFalse(running)
            events += "start"
            checkRoutes(store.setup.value, true)
            running = true
        })
        val result = runBlocking {
            restart.remove(store, TailnetRemoval(store.setup.value, true, false), { tag ->
                events += tag
                true
            }, { fail(it) })
        }
        assertEquals(TsChange.Done, result)
        assertEquals(listOf("block", Compiler.TS_TAG, "stop", "start"), events)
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
        assertTrue(saved.routes.isEmpty())
        assertRestores(saved)
    }

    private fun assertRestores(saved: Setup) {
        assertEquals(12, saved.stamped.version)
        val backup = Backup.read(Backup.export(saved, "1", 0)).setup
        assertNotNull(newSetup().restoredFrom(backup, null, 1000))
    }

    @Test fun forgettingSecondRemovesItsExitAndReferencesFromBackups() {
        val store = seed()
        assertTrue(store.update { it.copy(routes = listOf(Route("exit", tsExit = RIGHT, tsTailnet = "b2")),
            profiles = listOf(Profile("Home", DIRECT, added = listOf("exit")))) })
        assertEquals(TsChange.Done, store.remove(false, true))
        val saved = reopen().setup.value
        assertTrue(saved.routes.isEmpty())
        assertTrue(saved.profiles.single().added.isEmpty())
        assertRestores(saved)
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

    @Test fun changedWhileStoppingRestartsFromTheSavedSetup() {
        val store = seed()
        val request = TailnetRemoval(store.setup.value, false, false)
        var started = false
        val restart = TailnetRestart(true, { true }, {
            store.update { it.copy(profiles = listOf(Profile("New", DIRECT))) }
        }, {
            started = true
            assertEquals("New", reopen().setup.value.profiles.single().name)
        })
        val result = runBlocking { restart.remove(store, request, { true }, { fail(it) }) }
        assertEquals(TsChange.Changed, result)
        assertTrue(started)
        assertTrue(reopen().extraCleanupPending("b2"))
        assertTrue(store.extraCleanupPending("b2"))
        assertEquals(TsChange.Done, store.remove(false))
        assertFalse(store.extraCleanupPending("b2"))
    }

    @Test fun unreadableSettingsRestartAndAllowAnotherAttempt() = runBlocking {
        seed()
        val damaged = File(dir, "accounts.bin").apply { writeText("damaged") }
        val store = reopen()
        assertTrue(store.unreadable.value)
        val events = mutableListOf<String>()
        val restart = TailnetRestart(true, { true }, { events += "stop" }, { events += "start" })
        val result = restart.remove(store, TailnetRemoval(store.setup.value, true, false), { error("logout") }, { fail(it) })
        assertEquals(TsChange.Changed, result)
        assertEquals(listOf("stop", "start"), events)
        assertTrue(damaged.delete())
        assertTrue(store.reopen())
        assertEquals(TsChange.Done, store.remove(true))
    }

    @Test fun unreadableSecondRestartsWithoutLoggingOutTheFirst() = runBlocking {
        val store = seed()
        File(dir, "tailscale-more/b2/state.bin").writeText("damaged")
        val events = mutableListOf<String>()
        val restart = TailnetRestart(true, { true }, { events += "stop" }, { events += "start" })
        val result = restart.remove(store, TailnetRemoval(store.setup.value, true, true), { error("logout") }, { fail(it) })
        assertEquals(TsChange.MoveFailed, result)
        assertEquals(listOf("stop", "start"), events)
        assertEquals("original", reopen().tsState)
        assertEquals(pair.home, reopen().setup.value.home)
    }

    @Test fun forgetRefusesADefaultExitBeforeAnyLogout() {
        val store = seed()
        assertTrue(store.update { it.copy(routes = listOf(Route("exit", tsExit = LEFT)),
            profiles = listOf(Profile("Home", "exit"))) })
        assertEquals(TsChange.ExitDefault, store.remove(true, true))
        assertEquals("original", reopen().tsState)
        assertEquals(pair.home, reopen().setup.value.home)
    }

    @Test fun forgetNamesTheSurvivorOnlyForRulesThroughTailscale() {
        for (first in listOf(true, false)) {
            val survivor = if (first) "Second" else "First account"
            fun preview(prefs: Prefs) = pair.copy(prefs = prefs).forgetImpact(first).forgetText("Removed", survivor).paragraphs
            val rule = DnsRule("internal.example", LEFT, "ts")
            val message = "Rules that used Tailscale now use $survivor."
            assertTrue(message in preview(Prefs(dnsRules = listOf(rule))))
            assertTrue(message in preview(Prefs(filter = Filter(Filters.OWN, RIGHT, direct = true))))
            assertFalse(message in preview(Prefs(dnsRules = listOf(rule.copy(via = "wg")))))
            assertFalse(message in preview(Prefs(filter = Filter(Filters.OWN, RIGHT))))
        }
    }

    @Test fun directDefaultAloneDoesNotCountAsASavedTailnetRoute() {
        for (first in listOf(true, false)) {
            assertTrue(pair.forgetImpact(first).routes.isEmpty())
            val empty = pair.copy(home = pair.home.copy(tsDualList = emptyList(), tailnets = listOf(
                pair.home.tailnets.single().copy(confirmed = emptyList()))), profiles = listOf(Profile("Home", DIRECT)))
            assertTrue(empty.forgetImpact(first).routes.isEmpty())
            assertTrue(empty.forgetImpact(first).profiles.isEmpty())
        }
    }

    @Test fun accountChangesUseTheProtectedRestart() {
        val ui = File("src/main/java/app/unbraid/ui/Ui.kt").readText()
        val service = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        for (name in listOf("signInAgain", "cancelAccount", "switchTailscaleServer")) {
            val body = ui.substringAfter("fun $name(").substringBefore("\n    }")
            assertFalse(name, "stopVpn(" in body || "whileStopped(" in body || "UnbraidVpn.stop(" in body)
            assertTrue(name, "UnbraidVpn.$name(" in body)
            assertTrue(name, "changeTailnet(expected" in service.substringAfter("suspend fun $name(").substringBefore("\n\n"))
        }
    }

    @Test fun keyRetryCancelAndServerSwitchKeepTheTunnelUntilRestart() = runBlocking {
        val events = mutableListOf<String>()
        val restart = TailnetRestart(true, { events += "block"; true }, { events += "stop" }, { events += "start" })
        val store = seed()
        assertEquals(TsChange.Done, store.remove(false))
        val account = store.setup.value.home.tailnets.single()
        try {
            assertEquals(TsChange.Done, restart.signInAgain(store, account, java.util.UUID.randomUUID().toString()))
            assertEquals(listOf("block", "stop", "start"), events)
            assertEquals(TailnetState.Pending, reopen().setup.value.home.tailnets.single().state)
        } finally { ExtraLogin.cancel(account.id) }

        events.clear()
        val fresh = Store(tmp.newFolder()) { key }
        assertTrue(fresh.update { Setup(home = Home(tailscale = true)) })
        val pending = fresh.addTailnet("Second")!!
        assertEquals(TsChange.Done, restart.cancelAccount(fresh, pending.id))
        assertEquals(listOf("block", "stop", "start"), events)
        assertTrue(fresh.setup.value.home.tailnets.isEmpty())

        events.clear()
        assertEquals(TsChange.Done, restart.switchServer({ events += "logout" }) {
            events += "save"
            fresh.switchTs(true, null) { it.copy(home = it.home.copy(tsControlUrl = "https://new.example")) }
        })
        assertEquals(listOf("block", "logout", "stop", "save", "start"), events)
        assertEquals("https://new.example", fresh.setup.value.home.tsControlUrl)
        val refused = TailnetRestart(true, { false }, { fail() }, { fail() })
        assertEquals(TsChange.Changed, refused.switchServer({ fail() }) { error("saved without a block") })
    }

    @Test fun directDefaultCountsOnlyForItsFiltersOwnerAndEmptyDraftDoesNot() {
        val filtered = pair.copy(profiles = listOf(Profile("Home", DIRECT), Profile("Empty", "")),
            prefs = Prefs(filter = Filter(Filters.OWN, LEFT, direct = true)))
        val impact = filtered.forgetImpact(first = true)
        assertTrue(filtered.forgetImpact(first = false).routes.isEmpty())
        assertEquals(listOf("Direct (default route)"), impact.routes)
        assertEquals(listOf("Home"), impact.profiles)
        val off = pair.copy(home = pair.home.blockFirst()).forgetImpact(first = true)
        assertTrue(off.routes.isEmpty())
        assertTrue(off.forgetText("First account", "Second").paragraphs[1].contains("use First account"))
    }

    @Test fun failedSaveAndDeleteRestartFromDiskAndAllowRetry() {
        val store = seed()
        fun attempt(expected: TsChange, filename: String) {
            // A nonempty directory at the staging path fails the write even for root.
            val obstacle = File(dir, filename).apply { mkdir(); resolve("block").createNewFile() }
            val events = mutableListOf<String>()
            val restart = TailnetRestart(true, { events += "block"; true }, { events += "stop" }, {
                events += "start"
                val disk = reopen().setup.value
                if (expected == TsChange.DeleteFailed) checkRoutes(disk, true) else assertEquals(pair.home, disk.home)
            })
            val result = runBlocking {
                restart.remove(store, TailnetRemoval(store.setup.value, true, true), { events += "logout"; true }, { fail(it) })
            }
            assertEquals(expected, result)
            assertEquals(listOfNotNull("block", "logout".takeIf { expected == TsChange.DeleteFailed }, "stop", "start"), events)
            assertTrue(File(dir, "tailscale/state.bin").isFile)
            assertTrue(File(dir, "tailscale-more/b2/state.bin").isFile)
            assertTrue(obstacle.deleteRecursively())
        }
        attempt(TsChange.SaveFailed, "setup.bin.tmp")
        attempt(TsChange.DeleteFailed, "tailscale.deleting.tmp")
        assertEquals(TsChange.Done, reopen().remove(true, true))
        assertEquals("added", reopen().tsState)
    }

    @Test fun failedBlockNeverSavesAndOfflineRemovalNeverConnects() {
        val store = seed()
        val request = TailnetRemoval(store.setup.value, false, false)
        val restart = TailnetRestart(true, { false }, { fail() }, { fail() })
        assertEquals(TsChange.Changed, runBlocking { restart.remove(store, request, { error("logout") }, { fail() }) })
        assertEquals(pair.home, reopen().setup.value.home)
        assertEquals(TsChange.Done, store.removeTailnet(request))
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

    @Test fun lastForgetAlsoDropsTheOriginalExitWhenTheFirstAccountWasKeptBlocked() {
        val store = seed()
        assertTrue(store.update { it.copy(routes = listOf(Route("exit", tsExit = LEFT))) })
        assertEquals(TsChange.Done, store.remove(true))
        assertEquals(TsChange.Done, store.remove(false, true))
        assertTrue(store.setup.value.home.tailnets.single().soleBlocked)
        assertEquals(TsChange.Done, store.remove(false, true))
        assertTrue(reopen().setup.value.routes.isEmpty())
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

    @Test fun signOutAndForgetLogOutOnlyAfterTheBlockIsDurable() = runBlocking {
        for (first in listOf(false, true)) for (forget in listOf(false, true)) {
            val store = seed()
            val events = mutableListOf<String>()
            var durable = false
            val restart = TailnetRestart(true, { events += "block"; true }, { events += "stop" }, { events += "start" })
            val result = restart.remove(store, TailnetRemoval(store.setup.value, first, forget), { tag ->
                val home = reopen().setup.value.home
                durable = if (first) home.firstBlockedForTest() else home.tailnets.single().state == TailnetState.SignedOutBlocked
                events += tag
                true
            }, { events += it })
            assertEquals(TsChange.Done, result)
            assertTrue(durable)
            assertEquals(listOf("block", if (first) Compiler.TS_TAG else SECOND, "stop", "start"), events)
        }
    }

    @Test fun logoutFailureWarnsButCleanupAndRestartStillFinish() = runBlocking {
        for (forget in listOf(false, true)) {
            val store = seed()
            val events = mutableListOf<String>()
            val restart = TailnetRestart(true, { true }, { events += "stop" }, { events += "start" })
            val result = restart.remove(store, TailnetRemoval(store.setup.value, false, forget), { tag ->
                events += tag
                if (forget) error("unavailable") else false
            }, { events += it })
            assertEquals(TsChange.Done, result)
            assertEquals(SECOND, events.first())
            assertTrue(events[1].contains("admin page"))
            assertEquals(listOf("stop", "start"), events.takeLast(2))
            assertFalse(File(dir, "tailscale-more/b2").exists())
        }
    }

    @Test fun firstKeyIsRejectedIfTheSetupChangesDuringTheProtectedStop() = runBlocking {
        val store = seed()
        val expected = store.setup.value
        var restarted = false
        val restart = TailnetRestart(true, { true }, {
            store.update { it.copy(profiles = listOf(Profile("New", DIRECT))) }
        }, { restarted = true })
        assertEquals(TsChange.Changed, restart.signInFirst(store, expected, "fixture"))
        assertTrue(restarted)
        assertNull(reopen().setup.value.home.tsAuthKey)
        assertEquals("original", reopen().tsState)
    }

    @Test fun deviceNameConsentBeforeTheFirstReviewDoesNotGrantAddresses() {
        val original = pair.home.tsDns!!
        val pending = TailnetAccount("b2", "Second", original.controlUrl)
        val home = pair.home.copy(tsSuffixAllowed = "first.example", tsDualList = emptyList(), tailnets = listOf(pending))
        val signingIn = pair.copy(home = home.blockFirst().copy(tailscale = true))
        val different = TsDns.publish(signingIn, original.copy(user = "different"), "Running", true)
        assertNull(different.home.tsSuffixAllowed)
        val back = TsDns.publish(different, original, "Running", true)
        assertEquals("first.example", back.home.tsSuffixAllowed)
        assertNull(back.home.tailnets.single().homeIdentity)
        assertFalse(Compiler.TailnetGrants(back.home).firstOpen)
    }

    @Test fun deviceNameConsentReturnsOnlyForTheOriginalFirstLogin() {
        val store = seed()
        val suffix = "first.example"
        assertTrue(store.update { it.copy(home = it.home.copy(tsSuffixAllowed = suffix)) })
        assertEquals(TsChange.Done, store.remove(true))
        assertNull(reopen().setup.value.home.tsSuffixAllowed)
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = true)) })
        assertEquals(TsChange.Done, store.signInFirst(store.setup.value, "fixture"))
        val pending = reopen().setup.value
        val same = pair.home.tsDns!!
        assertNull(TsDns.publish(pending, same.copy(user = "different"), "Running", true).home.tsSuffixAllowed)
        assertNull(TsDns.publish(pending, same.copy(tailnet = "other"), "Running", true).home.tsSuffixAllowed)
        val back = TsDns.publish(pending, same, "Running", true)
        assertEquals(suffix, Compiler.trustedSuffix(suffix, back.home))
        assertNull(Compiler.trustedSuffix("other.example", back.home))
        val wrongServer = TsDns.publish(back, same.copy(controlUrl = "https://other.example"), "Running", true)
        assertNull(wrongServer.home.tsSuffixAllowed)
        assertEquals(suffix, TsDns.publish(wrongServer, same, "Running", true).home.tsSuffixAllowed)
        val changed = TsDns.publish(back, same.copy(user = "different"), "Running", true)
        assertNull(Compiler.trustedSuffix(suffix, changed.home))
        assertEquals(suffix, TsDns.publish(changed, same, "Running", true).home.tsSuffixAllowed)
        assertNull(back.home.confirmedFirst())
        val other = back.home.tailnets.single()
        val review = TailnetReview(other.id, other.homeIdentity!!, other.identity!!,
            back.home.tsDualList, other.confirmed, other.disputed)
        assertTrue(store.update { back })
        assertEquals(TsChange.Done, store.confirmTailnets(back.home, review.applyChoice(back.home)!!))
        assertEquals(TsChange.Done, store.remove(false, forget = true))
        assertEquals(suffix, Compiler.trustedSuffix(suffix, reopen().setup.value.home))
    }

    @Test fun returningFirstKeyUsesProtectedRestartAndKeepsSecond() = runBlocking {
        val store = seed()
        assertEquals(TsChange.Done, store.remove(true))
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = true)) })
        val events = mutableListOf<String>()
        val restart = TailnetRestart(true, { events += "block"; true }, { events += "stop" }, {
            events += "start"
            checkRoutes(reopen().setup.value, true)
        })
        assertEquals(TsChange.Done, restart.signInFirst(store, store.setup.value, "fixture"))
        assertEquals(listOf("block", "stop", "start"), events)
        val disk = reopen()
        assertNotNull(disk.setup.value.home.tsAuthKey)
        disk.registerTs(SECOND)
        assertEquals("added", disk.openTs(SECOND, 3))
    }

    @Test fun providerRoutesAndWifiProfilesDependOnlyOnTheirFiltersOwner() {
        val s = pair.copy(defaultRoute = "a", routes = listOf(Route("a"), Route("b", Location(country = "Music"))),
            profiles = listOf(Profile("Home", "a"), Profile("Mobile", "b"), Profile("Test", DIRECT)),
            onWifi = mapOf("example" to "Home"))
        for (first in listOf(false, true)) {
            assertTrue(s.forgetImpact(first).profiles.isEmpty())
            assertTrue(s.forgetImpact(first).routes.isEmpty())
        }
        val filtered = s.copy(prefs = Prefs(filter = Filter(Filters.OWN, RIGHT, routes = true)))
        assertTrue(filtered.forgetImpact(true).routes.isEmpty())
        assertEquals(listOf("Default route", "Music"), filtered.forgetImpact(false).routes)
        assertEquals(listOf("Home (WiFi)", "Mobile"), filtered.forgetImpact(false).profiles)
        val directApp = s.copy(profiles = s.profiles + Profile("Work", "b", mapOf("app.mail" to DIRECT)),
            prefs = Prefs(filter = Filter(Filters.OWN, LEFT, apps = mapOf("app.mail" to true))))
        assertEquals(listOf("Work"), directApp.forgetImpact(true).profiles)
        assertTrue(directApp.forgetImpact(true).routes.isEmpty())
        assertTrue(directApp.forgetImpact(false).profiles.isEmpty())
    }

    @Test fun previewCoversSavedRoutesWifiAndDraftsWithoutPeerNamesAndRejectsStaleConfirmation() {
        val s = pair.copy(defaultRoute = "a", routes = listOf(Route("a"), Route("b", Location(country = "Music")),
            Route("c", tsName = "private device", tsExit = LEFT)),
            profiles = listOf(Profile("Weekend", "a"), Profile("Home", "b"), Profile("New", "", added = listOf("c"))),
            onWifi = mapOf("private network" to "Home"))
        val impact = s.forgetImpact(first = true)
        assertEquals(listOf("Tailscale exit route"), impact.routes)
        assertEquals(listOf("New (draft)"), impact.profiles)
        val second = s.forgetImpact(first = false)
        assertTrue(second.profiles.isEmpty())
        assertTrue(second.routes.isEmpty())
        val text = impact.forgetText("First account", "Second").paragraphs.joinToString()
        assertTrue("1 route" in text && "1 profile" in text && "private" !in text)
        assertTrue("a device in Second" in text)
        assertTrue(signOutText("Second").paragraphs.any { "stay blocked" in it })
        val store = seed()
        val old = TailnetRemoval(store.setup.value, first = false, forget = true)
        store.update { it.copy(profiles = listOf(Profile("Extra", ""))) }
        assertEquals(TsChange.Changed, store.removeTailnet(old))
        assertTrue(File(dir, "tailscale-more/b2/state.bin").isFile)
    }
}
