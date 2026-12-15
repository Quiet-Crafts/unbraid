package app.unbraid.ui.tailnets

import app.unbraid.data.*
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import kotlin.io.path.createTempDirectory

class AccountFlowTest {
    private val first = TailnetDns("https://controlplane.tailscale.com", "first.example", "self1", emptyList())
    private val second = TailnetDns("https://control.example", "second.example", "self2", emptyList())
    private val extra = TailnetAccount("b", "Other", second.controlUrl)
    private val home = Home(tailscale = true, tsDns = first, tailnets = listOf(extra))
    private fun ip(n: Int) = "100.72.0.$n"
    private fun address(n: Int) = "${ip(n)}/32"
    private fun peer(vararg hosts: Int) = TsPeer("", "Device", "", "", hosts.map(::ip), false, false, false, true, 100)
    private fun status(tag: String, rules: TailnetDns, vararg hosts: Int) = TsAccountStatus(
        TsBinding(tag, 1, 1, null, null, emptySet()), backendState = "Running", self = peer(9, 10),
        groups = listOf(TsGroup("not the user", "", listOf(peer(*hosts)))),
        dns = TsDns.Live(rules, null, emptyList(), emptySet()), dnsReady = true, sequence = 1)
    private val a = status(Compiler.TS_TAG, first, 1, 2, 5, 9)
    private val b = status("ts-b", second, 3, 4, 5, 10)
    private fun vpn(left: TsAccountStatus = a, right: TsAccountStatus = b) =
        VpnState(phase = VpnState.Phase.On).withAccounts(mapOf(Compiler.TS_TAG to left, "ts-b" to right))
    private fun flow(h: Home = home, state: VpnState = vpn(), problem: TailnetProblem? = null) =
        Setup(home = h).accountFlow(state, TsLogin.BROWSER, null, problem, 200)

    @Test fun differentFirstLoginExplainsHowToReturnAndCannotBeConfirmed() {
        val saved = home.copy(tailnets = listOf(extra.copy(firstSignedOut = true,
            homeIdentity = TailnetIdentity(first.controlUrl, first.tailnet, first.user))))
        val wrong = flow(saved, vpn(left = status(Compiler.TS_TAG, first.copy(user = "different"), 1)))
        assertNull(wrong.check())
        val message = wrong.input.accountsText().notices.firstOrNull()?.text.orEmpty()
        assertTrue("Sign out" in message && "First account" in message && "Forget" in message)
        assertNull(flow(saved).input.accountsText().notices.first())
    }

    @Test fun hubAndHomeOpenTheRightAccountAndReview() {
        assertEquals(listOf("tailscale"), tailscalePath(false, false))
        assertEquals(listOf("tailscale", "tsdevices"), tailscalePath(true, false))
        assertEquals(listOf("tailscale", "tsaddresses"), tailscalePath(true, true))
        assertEquals("tsfirst", accountDestination(0, AccountAction.Open))
        assertEquals("tssecond", accountDestination(1, AccountAction.Open))
        assertEquals("tsdevices", accountDestination(0, AccountAction.Devices))
        assertEquals("tsotherdevices", accountDestination(1, AccountAction.Devices))
        assertEquals("tsadd", accountDestination(1, AccountAction.AddAccount))
        for (index in 0..1) {
            assertEquals("tsaddresses", accountDestination(index, AccountAction.Addresses))
            assertEquals("tsaddresses", accountDestination(index, AccountAction.Check))
        }
        assertNull(accountDestination(1, AccountAction.Forget))
        assertNull(accountDestination(1, AccountAction.SignOut))
    }

    @Test fun singleKeepsTheOriginalPageAndOnlyAddsOneRow() {
        val single = flow(home.copy(tailnets = emptyList())).input
        assertEquals("tailscale", accountPage("tailscale", false))
        assertEquals("Add a second account", single.accountsText().visibleRows.single().title)
        assertEquals(AccountAction.ShowExits, single.copy(exits = listOf(ExitRoute("Route", "Exit")))
            .accountsText().visibleRows.single().action)
        assertEquals("tshub", accountPage("tailscale", true))
        assertEquals(listOf("First account", "Other"), flow().input.accountsText().visibleRows.map { it.title })
    }

    @Test fun removedAccountPagesReturnToTailscale() {
        for (page in listOf("tsaddresses", "tsfirst", "tssecond", "tsotherdevices", "tssignin")) {
            assertEquals("tailscale", accountPage(page, false))
            assertEquals(page, accountPage(page, true))
        }
        assertEquals("tsdevices", accountPage("tsdevices", false))
    }

    @Test fun lateAddCannotConnectFromADisposedOrPoppedPage() {
        assertTrue(canFinishAdd("tsadd", true))
        assertFalse(canFinishAdd("tsadd", false))
        assertFalse(canFinishAdd("tailscale", true))
        assertFalse(canFinishAdd(null, true))
    }

    @Test fun reviewRecreationKeepsUntickedRowsAndNeverTicksLateArrivals() {
        val initial = flow().select(null)!!
        assertEquals(4, initial.keys.size)
        val chosen = initial.copy(keys = initial.keys - AddressKey(0, address(1)))
        val later = flow(state = vpn(left = status(Compiler.TS_TAG, first, 1, 2, 5, 6)))
        for (stored in listOf(chosen, chosen.copy(keys = emptySet()))) {
            val recreated = later.select(stored)!!
            val screen = later.input.addressText(recreated.keys)
            assertEquals(stored.keys, screen.selected.toSet())
            assertFalse(address(6) in screen.claims(0))
            assertEquals(stored.keys.isNotEmpty(), screen.enabled)
        }
        val other = flow(state = vpn(right = status("ts-b", second.copy(user = "different"), 7)))
        assertNotEquals(initial.checked, other.select(chosen)!!.checked)
        assertNull(other.use(chosen.checked, listOf(address(1)), emptyList()))
    }

    @Test fun addReenablesOnNoteRemovalWithoutAnySetupChange() = withStore { store, reopen ->
        val single = home.copy(tailnets = emptyList())
        assertTrue(store.update { Setup(home = single) })
        fun action() = flow(single, problem = TailnetProblem.SpeedTest.takeIf { store.tsTestPending.value })
            .input.accountsText().visibleRows.single().action
        val note = Store.TsTestNote.Recorded("exit\nroute")
        assertTrue(store.saveTsTestFrom(note))
        assertTrue(reopen().tsTestPending.value)
        assertNull(action())
        assertFalse(store.clearTsTestFrom(Store.TsTestNote.Recorded("different")))
        assertNull(action())
        assertTrue(store.clearTsTestFrom(note))
        assertEquals(AccountAction.AddAccount, action())
        assertEquals(single, store.setup.value.home)
    }

    @Test fun offKeepsRoutesInTheNotificationEvenWhenReviewIsPending() {
        assertNotNull(home.runningAccountStatus())
        for (state in TailnetState.entries) {
            assertNull(home.copy(tailscale = false, tailnets = listOf(extra.copy(state = state))).runningAccountStatus())
        }
    }

    @Test fun failedStartOrLoginExplainsHowToRetry() {
        assertTrue(reviewProgress(true, null).contains("enter the key again"))
        assertTrue(reviewProgress(false, "NeedsLogin").contains("enter the key again"))
    }

    @Test fun abandonTriesOnlyTheNewNodeAndSurvivesFailureOrTimeout() = runBlocking {
        val called = mutableListOf<String>()
        logoutAttempt("b") { called += it; error("offline") }
        logoutAttempt("b", timeout = 50) { called += it; delay(Long.MAX_VALUE); true }
        assertEquals(listOf("ts-b", "ts-b"), called)
    }

    @Test fun addRequiresAFreeSlotAndNoExitOrSpeedTest() {
        val single = home.copy(tailnets = emptyList())
        val ready = flow(single).input
        assertEquals(AccountAction.AddAccount, ready.accountsText().add?.action)
        assertTrue(ready.addText("Other", "", true, false).enabled)
        val stopped = flow(single, problem = TailnetProblem.SpeedTest).input
        assertNull(stopped.accountsText().add?.action)
        assertTrue(stopped.accountsText().add!!.sub!!.contains("speed test"))
        assertFalse(stopped.addText("Other", "", true, false).enabled)
        val exit = Setup(home = single, routes = listOf(Route("r", tsExit = ip(1))))
        assertEquals(AccountAction.ShowExits, exit.accountFlow(vpn(), null, null, null).input.accountsText().add?.action)
        assertNull(flow().input.accountsText().add)
    }

    @Test fun identityNeedsBothFreshSelfRecordsAndRefusesDuplicates() {
        val ready = flow()
        assertEquals("self2", ready.check()!!.second.user)
        assertNull(ready.use(null, listOf(address(1)), emptyList()))
        assertNull(ready.use(ready.check()!!.copy(id = "changed"), listOf(address(1)), emptyList()))
        for (blocked in listOf(b.copy(dns = null), b.copy(sequence = 2), b.copy(dnsReady = false),
            b.copy(backendState = "NeedsMachineAuth"), status("ts-b", second.copy(user = "unknown"), 2),
            status("ts-b", second.copy(tailnet = "FIRST.EXAMPLE."), 2))) {
            val state = flow(state = vpn(right = blocked))
            assertNull(state.check())
            assertNull(state.use(ready.check(), listOf(address(1)), emptyList()))
            assertFalse(state.input.addressText().enabled)
        }
    }

    @Test fun duplicateNetworksAreRefusedByTheWritePathAcrossServers() = withStore { store, _ ->
        for (server in listOf(first.controlUrl, second.controlUrl)) {
            val copy = second.copy(controlUrl = server, tailnet = " FIRST.EXAMPLE. ")
            val h = home.copy(tailnets = listOf(extra.copy(controlUrl = server)))
            val state = vpn(right = status("ts-b", copy, 3))
            assertNull(state.tailnetReview(h)!!.review)
            assertNull(flow(h, state).check())
            assertTrue(store.update { Setup(home = h) })
            val duplicate = flow().review!!.copy(second = TailnetIdentity(server, copy.tailnet, copy.user))
            assertEquals(TsChange.Changed, store.confirmTailnets(h, duplicate.applyChoice(h)!!))
        }
    }

    @Test fun savedDisputesAndReservationsBlockBothUseAndAddAtSaveTime() = withStore { store, reopen ->
        for (blocked in listOf(extra.copy(disputed = listOf(address(1))), extra.copy(reserved = listOf(address(1))))) {
            val h = home.copy(tailnets = listOf(blocked))
            assertTrue(store.update { Setup(home = h) })
            val shown = vpn().tailnetReview(h)!!.review!!
            assertTrue(address(1) in shown.homeDevices && address(1) !in shown.disputed)
            val request = TailnetChoice(listOf(address(1)), emptyList())
            assertEquals(TsChange.Changed, vpn().confirmReview(store, shown.copy(choice = request)))
            assertEquals(h, reopen().setup.value.home)
            assertEquals(TsChange.Done, vpn().confirmReview(store, shown.copy(choice = TailnetChoice(listOf(address(2)), emptyList()))))
            val saved = store.setup.value.home
            assertEquals(TsChange.Changed, vpn().confirmReview(store, shown.copy(choice = request.copy(add = true))))
            assertEquals(saved, reopen().setup.value.home)
        }
    }

    @Test fun hubSignInOpensASeparateKeyFormForTheSecondAccount() {
        assertEquals("tsfirst", accountDestination(0, AccountAction.SignIn))
        assertEquals("tssignin", accountDestination(1, AccountAction.SignIn))
    }

    @Test fun expiryOffersSignInWithoutLosingTheExpectedIdentity() {
        val saved = flow().review!!.applyChoice(home)!!
        val account = saved.tailnets.single()
        val bound = TsBinding("ts-b", 1, 1, null, account.identity, account.confirmed.toSet())
        val report = b.copy(binding = bound, backendState = "NeedsLogin", sequence = 2, dns = null, dnsReady = false)
        val live = vpn(right = b.copy(binding = bound)).copy(engine = 1)
        val setup = Setup(home = saved)
        val effects = live.publishStatus(report, 1, setup, null, null, null, null, false)!!
        val expired = effects.save!!(setup).home
        assertEquals(account.identity, expired.tailnets.single().identity)
        assertFalse(expired.tailnets.single().confirmedExtra())
        assertEquals(AccountAction.SignIn, flow(expired, vpn(right = report)).input.accountsText().notices.last()?.action)
    }

    @Test fun signInKeepsTheSlotBlockedUntilTheSameAccountIsReviewed() = withStore { store, reopen ->
        assertTrue(store.update { Setup(home = home) })
        val selected = flow().use(flow().check(), listOf(address(1)), listOf(address(3)))!!
        assertEquals(TsChange.Done, vpn().confirmReview(store, selected))
        val active = store.setup.value.home.tailnets.single()
        val value = java.util.UUID.randomUUID().toString()
        assertEquals(TsChange.Changed, ExtraLogin.signIn(store, active, value))
        assertEquals(TsChange.Done, store.signOutTailnet(extra.id))
        val blocked = store.setup.value.home.tailnets.single()
        val notice = flow(store.setup.value.home).input.accountsText().notices.last()!!
        assertEquals("tssignin", accountDestination(1, notice.action))
        assertEquals(TsChange.Changed, ExtraLogin.signIn(store, active, value))
        assertEquals(TsChange.Done, ExtraLogin.signIn(store, blocked, value))
        val pending = reopen().setup.value.home
        assertEquals(active.identity, pending.tailnets.single().identity)
        assertFalse(pending.reviewedPair())
        assertFalse(store.canCancelTailnetSetup(extra.id))
        val config = """{"endpoints":[{"tag":"ts-b","control_url":"${second.controlUrl}"}]}"""
        assertTrue(config.forEngineStart().contains(value))
        assertFalse(config.forEngineStart().contains(value))
        val wrong = vpn(right = status("ts-b", second.copy(user = "other"), 3))
        assertNull(flow(pending, wrong).check())
        assertEquals(TsChange.Changed, wrong.confirmReview(store, selected))
        assertEquals(TsChange.Done, vpn().confirmReview(store, selected))
        assertTrue(reopen().setup.value.home.reviewedPair())
    }

    @Test fun reviewUsesAllPeerAddressesAndExcludesThePhoneOnBothSides() {
        val ready = flow()
        val screen = ready.input.addressText()
        assertEquals(listOf(address(1), address(2)), screen.claims(0))
        assertEquals(listOf(address(3), address(4)), screen.claims(1))
        assertEquals(listOf(address(5)), ready.review!!.disputed)
        assertEquals(setOf(ip(5)), ready.input.addressBook().shared.keys)
        assertTrue(screen.groups.flatMap { it.rows }.none { it.key.cidr in listOf(address(9), address(10)) })
        assertTrue(screen.groups.first().rows.first().sub.endsWith("Offline · seen 1 minute ago · unconfirmed"))
        assertEquals("Tailnet devices are paused until you confirm", home.accountStatus())
        assertNull(ready.add(AddressKey(0, address(1))))
    }

    @Test fun oneWriteSavesOnlyTickedRowsAndAddNeverReplacesMissingOrUntickedGrants() = withStore { store, reopen ->
        assertTrue(store.update { Setup(home = home) })
        val flow = flow()
        val selected = flow.use(flow.check(), listOf(address(1)), listOf(address(3)))!!
        assertEquals(TsChange.Changed, vpn(right = status("ts-b", second, 3)).confirmReview(store, selected))
        assertEquals(TsChange.Done, vpn().confirmReview(store, selected))
        val saved = reopen().setup.value.home
        assertEquals("Two tailnets · 2 devices", saved.accountStatus())
        assertEquals(listOf(address(1)), saved.tsDualList)
        assertEquals(listOf(address(3)), saved.tailnets.single().confirmed)
        assertTrue(flow(saved).input.accountsText().addresses!!.sub!!.endsWith("2 new, tap to add"))
        val changed = vpn(left = status(Compiler.TS_TAG, first, 2, 5, 6))
        val later = flow(saved, changed)
        assertNull(later.add(AddressKey(1, address(5))))
        assertNull(later.add(AddressKey(0, address(3))))
        assertNull(later.add(AddressKey(1, address(3))))
        assertNull(later.use(flow.check(), listOf(address(2)), emptyList()))
        val add = later.add(AddressKey(0, address(6)))!!
        assertEquals(TsChange.Done, changed.confirmReview(store, add))
        assertEquals(TsChange.Changed, changed.confirmReview(store, add))
        val again = reopen().setup.value.home
        assertEquals(listOf(address(1), address(6)), again.tsDualList)
        assertEquals(saved.tailnets.single().confirmed, again.tailnets.single().confirmed)
        val next = flow(again, changed).add(AddressKey(1, address(4)))!!
        assertEquals(TsChange.Done, changed.confirmReview(store, next))
        val final = reopen().setup.value.home
        assertEquals(again.tsDualList, final.tsDualList)
        assertEquals(listOf(address(3), address(4)), final.tailnets.single().confirmed)
        assertEquals(listOf(address(5)), final.tailnets.single().disputed)
        assertEquals(TsChange.Changed, store.cancelTailnetSetup("b"))
    }

    @Test fun keyGoesOnceToTheRightServerAndAttemptCanBeAbandoned() = withStore { store, reopen ->
        val value = java.util.UUID.randomUUID().toString()
        assertTrue(store.update { Setup(home = Home(tailscale = true)) })
        for (server in listOf(null, second.controlUrl)) {
            assertTrue(ExtraLogin.begin(store, "Second", server, value))
            val account = reopen().setup.value.home.tailnets.single()
            assertNull(store.setup.value.home.tsAuthKey)
            assertFalse(ExtraLogin.begin(store, "Third", server, value))
            fun config(tag: String, control: String?) = kotlinx.serialization.json.buildJsonObject {
                put("endpoints", kotlinx.serialization.json.buildJsonArray {
                    add(kotlinx.serialization.json.buildJsonObject {
                        put("tag", kotlinx.serialization.json.JsonPrimitive(tag))
                        if (control != null) put("control_url", kotlinx.serialization.json.JsonPrimitive(control))
                    })
                })
            }.toString()
            val tag = "ts-${account.id}"
            assertFalse(config(Compiler.TS_TAG, server).forEngineStart().contains(value))
            assertFalse(config(tag, "https://other.example").forEngineStart().contains(value))
            assertTrue(config(tag, server).forEngineStart().contains(value))
            assertFalse(config(tag, server).forEngineStart().contains(value))
            assertEquals(TsChange.Changed, store.cancelTailnetSetup("wrong"))
            assertEquals(TsChange.Done, store.cancelTailnetSetup(account.id))
            assertTrue(reopen().setup.value.home.tailnets.isEmpty())
        }
    }

    private fun withStore(test: (Store, () -> Store) -> Unit) {
        val dir = createTempDirectory("accountFlow").toFile()
        try {
            val key = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            fun open() = Store(dir) { key }
            test(open(), ::open)
        } finally { dir.deleteRecursively() }
    }
}
