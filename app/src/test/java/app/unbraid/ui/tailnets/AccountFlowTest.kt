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
    @Test fun onlyDuplicateRefusalIgnoresTheControlPath() {
        val owner = TailnetIdentity("HTTPS://CONTROL.EXAMPLE.:443/team/A/", "same", "one")
        val normalized = owner.copy(server = "https://control.example/team/A")
        assertEquals(owner, normalized)
        assertEquals(owner.hashCode(), normalized.hashCode())
        val changed = normalized.copy(server = "https://control.example/team/a")
        assertTrue(owner.sameNetwork(changed))
        assertNotEquals(owner, changed)
        assertNotEquals(owner, normalized.copy(server = "https://control.example/team%2FA"))
        assertNotEquals(owner, normalized.copy(server = "https://control.example:8443/team/A"))
        assertNotEquals(owner, normalized.copy(server = "http://control.example/team/A"))
        val saved = flow().review!!.applyChoice(home)!!.blockFirst().copy(tailscale = true)
        val moved = first.copy(controlUrl = first.controlUrl + "/different")
        assertNotNull(flow(saved, vpn(left = status(Compiler.TS_TAG, moved))).input.firstLoginProblem)
    }

    @Test fun blockedFirstStopsAdvertisingLocalNames() {
        val saved = flow().review!!.applyChoice(home)!!
        assertEquals("Tailnet names blocked · 0 of yours", flow(saved.blockFirst()).input.accountsText().names?.sub)
        val blockedSecond = saved.copy(tailnets = listOf(saved.tailnets.single().copy(state = TailnetState.SignedOutBlocked)))
        assertEquals("First account's names only · 0 of yours", flow(blockedSecond).input.accountsText().names?.sub)
    }

    @Test fun returningFirstHasAShortReviewLink() {
        val saved = flow().review!!.applyChoice(home)!!.blockFirst()
        val returning = saved.copy(tailscale = true, tsDns = first)
        assertEquals("Review first account ›", returning.accountStatus())
        assertTrue(flow(returning).input.reviewCaption.contains("Addresses"))
        assertEquals("tsaddresses", accountDestination(0, flow(returning).input.accountsText().notices.first()!!.action))
    }

    @Test fun firstSignInShowsTheCustomServerPort() {
        val saved = flow().review!!.applyChoice(home)!!.blockFirst()
        val server = "https://control.example:8443/path"
        assertEquals("control.example:8443", flow(saved.copy(tsControlUrl = server, tailscale = true)).input.first.server)
        assertTrue("control.example:8443" in app.unbraid.ui.tsBrowserSub(server, false, false, true))
    }

    @Test fun startingExplainsTheWaitAndAllowsTheSameChoiceOnceReady() {
        val waiting = flow(state = vpn(right = b.copy(sequence = 2)))
        assertNull(waiting.select(null))
        assertTrue(reviewProgress(false, "Starting").contains("starting"))
        assertNotEquals(IdentityAction.Use, waiting.card().primary)
        val ready = flow(state = vpn(a.copy(sequence = 2), b.copy(sequence = 2)))
        assertEquals(IdentityAction.Use, ready.card().primary)
        val choice = ready.select(null)!!
        val restarting = flow(state = vpn(right = b.copy(backendState = "Starting")))
        assertNull(restarting.check())
        assertEquals(choice, ready.select(choice))
        assertEquals(choice.checked, ready.check())
        val changed = flow(state = vpn(right = status("ts-b", second.copy(user = "different"), 4)))
        assertNotEquals(choice.checked, changed.check())
    }

    private val first = TailnetDns("https://controlplane.tailscale.com", "first.example", "self1", emptyList())
    private val second = TailnetDns("https://control.example", "second.example", "self2", emptyList())
    private val extra = TailnetAccount("b", "Other", second.controlUrl)
    private val home = Home(tailscale = true, tsDns = first, tailnets = listOf(extra))
    private fun ip(n: Int) = "100.72.0.$n"
    private fun address(n: Int) = "${ip(n)}/32"
    private fun peer(vararg hosts: Int) = TsPeer("", "Device", "", "", hosts.map(::ip), false, false, false, true, 100)
    private fun status(tag: String, rules: TailnetDns, vararg hosts: Int) = TsAccountStatus(
        TsBinding(tag, 1, 1, null, null, emptySet()), backendState = "Running", self = peer(9, 10).copy(hostName = "unbraid"),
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
            status("ts-b", second.copy(controlUrl = first.controlUrl, tailnet = "FIRST.EXAMPLE."), 2))) {
            val state = flow(state = vpn(right = blocked))
            assertNull(state.check())
            assertNull(state.use(ready.check(), listOf(address(1)), emptyList()))
            assertFalse(state.input.addressText().enabled)
        }
    }

    @Test fun officialAliasesRefuseTheSameNetworkByName() = withStore { store, _ ->
        for (server in listOf(first.controlUrl, "https://login.tailscale.com")) {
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

    @Test fun sameHostDifferentPortsAllowTheSameNetworkAndUserInScreenAndStore() = withStore { store, reopen ->
        val left = second.copy(controlUrl = "https://control.example:8443")
        val right = second.copy(controlUrl = "https://control.example:8444")
        val h = home.copy(tsControlUrl = left.controlUrl, tsDns = left, tailnets = listOf(extra.copy(controlUrl = right.controlUrl)))
        val state = vpn(status(Compiler.TS_TAG, left, 1), status("ts-b", right, 2))
        val screen = flow(h, state)
        assertNotNull(screen.check())
        assertNotEquals(screen.review!!.first, screen.review.second)
        assertEquals("control.example:8444", screen.card().rows.single { it.title == "Network" }.sub)
        assertTrue(store.update { Setup(home = h) })
        assertEquals(TsChange.Done, state.confirmReview(store, screen.review))
        assertTrue(reopen().setup.value.home.reviewedPair())
    }

    @Test fun normalizedControlAndNetworkRefuseAnotherUserOnTheSameServer() = withStore { store, _ ->
        val left = TailnetIdentity(second.controlUrl, "same", "one")
        val right = TailnetIdentity("HTTPS://CONTROL.EXAMPLE.:443/", " SAME. ", "two")
        assertTrue(left.sameNetwork(right))
        assertEquals(left, right.copy(user = left.user, network = left.network))
        assertFalse(left.sameNetwork(right.copy(network = "other")))
        val same = second.copy(controlUrl = right.server, tailnet = right.network, user = right.user)
        val h = home.copy(tsControlUrl = left.server, tsDns = second.copy(tailnet = left.network, user = left.user))
        val screen = flow(h, vpn(status(Compiler.TS_TAG, h.tsDns!!, 1), status("ts-b", same, 2)))
        assertNull(screen.check())
        assertEquals(IdentityAction.AnotherKey, screen.card().primary)
        val duplicate = flow().review!!.copy(first = left, second = right)
        assertTrue(store.update { Setup(home = home) })
        assertEquals(TsChange.Changed, store.confirmTailnets(home, duplicate.applyChoice(home)!!))
    }

    @Test fun numericSelfIdNeverAppearsAsALoginAndNetworkIncludesThePort() {
        val rules = second.copy(user = "userid:2", controlUrl = "https://control.example:8443")
        val h = home.copy(tailnets = listOf(extra.copy(controlUrl = rules.controlUrl)))
        val input = flow(h, vpn(right = status("ts-b", rules, 3))).input
        val card = identityText(input.first, input.second!!)
        assertEquals("this account", card.rows.single { it.title == "Signed in as" }.sub)
        assertEquals("control.example:8443", card.rows.single { it.title == "Network" }.sub)
        assertFalse("userid:" in listOf(input.accountsText(), input.accountText(1), input.devicesText(1)).toString())
    }

    @Test fun onlyTheSelfProfileSuppliesTheLoginAndRenamingItDoesNotChangeOwnership() {
        val rules = second.copy(user = "userid:2")
        val other = TsGroup("other", "", listOf(peer(3)), 1)
        fun report(login: String) = status("ts-b", rules).copy(groups = listOf(other,
            TsGroup(login, "Display", emptyList(), 2)))
        val screen = flow(state = vpn(right = report("user@example.com")))
        assertEquals("user@example.com", screen.card().rows.last().sub)
        assertEquals("user@example.com", screen.input.addressText().groups[1].user)
        val saved = screen.review!!.applyChoice(home)!!
        val signedOut = saved.copy(tailnets = listOf(saved.tailnets.single().copy(state = TailnetState.SignedOutBlocked)))
        assertTrue("user@example.com" in flow(signedOut, VpnState()).input.accountsText().notices.last()!!.text)
        for (login in listOf("", "userid:2")) {
            val fresh = report(login).reportedIdentity()!!
            assertEquals("Display", fresh.loginText)
            assertEquals(saved.tailnets.single().identity, fresh)
            assertEquals(saved.tailnets.single().identity.hashCode(), fresh.hashCode())
        }
        assertEquals("this account", report("").copy(groups = listOf(other)).reportedIdentity()!!.loginText)
    }

    @Test fun firstSignOutKeepsTheHomeRow() {
        val blocked = flow().review!!.applyChoice(home)!!.blockFirst()
        assertTrue(app.unbraid.ui.homeRows(blocked).any { it.first })
        assertEquals("First account signed out", blocked.accountStatus())
        assertEquals("ts-b", Compiler.TailnetGrants(blocked).owner(ip(3)))
    }

    @Test fun returningFormHasNoSignOut() {
        val blocked = flow().review!!.applyChoice(home)!!.blockFirst()
        for (backend in listOf(null, "Starting", "NeedsLogin")) {
            val form = Setup(home = blocked.copy(tailscale = true)).accountFlow(
                vpn(left = a.copy(backendState = backend)), null, null, null)
            assertFalse(form.input.accountText(0).actions.any { it.action == AccountAction.SignOut })
        }
    }

    @Test fun returningFirstKeepsSecondRoutingAndOnlyInitialReviewSaysBothPaused() {
        val saved = flow().review!!.applyChoice(home)!!
        val returning = saved.blockFirst().copy(tailscale = true, tsDns = first)
        val screen = flow(returning)
        assertTrue(screen.unfinished)
        assertNotNull(screen.check())
        assertFalse("paused" in returning.accountStatus().orEmpty())
        assertFalse("paused" in screen.input.accountsText().toString())
        assertEquals(AccountState.Connected, screen.input.second!!.state)
        assertEquals("First account", screen.card().rows.first().sub)
        assertFalse("Nothing reaches" in screen.card().message)
        assertEquals("ts-b", Compiler.TailnetGrants(returning).owner(ip(3)))
        assertNull(Compiler.TailnetGrants(returning).owner(ip(1)))
        val other = saved.tailnets.single().copy(state = TailnetState.Pending, previouslyConfirmed = true)
        val secondBack = saved.copy(tailnets = listOf(other))
        assertEquals(Compiler.TS_TAG, Compiler.TailnetGrants(secondBack).owner(ip(1)))
        assertFalse("paused" in flow(secondBack).input.accountsText().toString())
        assertFalse("Nothing reaches" in flow(secondBack).card().message)
        val paused = returning.copy(tailnets = listOf(returning.tailnets.single().copy(confirmed = emptyList())))
        assertTrue("paused" in flow(paused).input.accountsText().caption!!)
        assertTrue("paused" in flow(paused).card().message)
        assertTrue("paused" in flow().input.accountsText().caption!!)
        assertTrue("paused" in home.accountStatus()!!)
    }

    @Test fun skippedDeviceMissingDuringSignInStaysSkippedWhenItReturns() {
        val saved = flow().review!!.copy(choice = TailnetChoice(listOf(address(1)), emptyList())).applyChoice(home)!!
        val pending = saved.blockFirst().copy(tailscale = true, tsDns = first)
        val review = flow(pending, vpn(right = status("ts-b", second, 4, 5)))
        val back = review.use(review.check(), listOf(address(1)), emptyList())!!.applyChoice(pending)!!
        assertEquals(0, flow(back).input.addressBook().newCount)
        assertEquals(0, b.newAddressCount(back))
        assertNull(Compiler.TailnetGrants(back).owner(ip(3)))
        assertNotNull(flow(back).add(AddressKey(1, address(3))))
    }

    @Test fun eitherReturnRestoresOnlyPreviouslyTickedAddresses() {
        val saved = flow().review!!.copy(choice = TailnetChoice(listOf(address(1)), emptyList())).applyChoice(home)!!
        val pending = saved.tailnets.single().copy(state = TailnetState.Pending, previouslyConfirmed = true)
        for (h in listOf(saved.copy(tailnets = listOf(pending)), saved.blockFirst().copy(tailscale = true, tsDns = first))) {
            assertEquals(setOf(AddressKey(0, address(1))), flow(h).select(null)!!.keys)
        }
    }

    @Test fun oldPhoneCopiesAreNeitherChoicesNorDisputesEvenIfPreviouslySaved() {
        val old = peer(6).copy(hostName = "unbraid")
        val reports = listOf(TsGroup("", "", listOf(old, peer(7).copy(hostName = "remote"))))
        val state = vpn(a.copy(groups = reports), b.copy(groups = listOf(TsGroup("", "", listOf(old)))))
        val h = home.copy(tsDualList = listOf(address(6)), tailnets = listOf(extra.copy(disputed = listOf(address(6)))))
        val screen = flow(h, state)
        assertTrue(screen.review!!.disputed.isEmpty())
        assertNull(screen.input.addressBook().sharedText)
        assertEquals(listOf(address(7)), screen.input.addressText().claims(0))
        assertTrue(screen.input.addressBook().entries.none { it.key.cidr == address(6) })
    }

    @Test fun sharedSelfAddressDoesNotInflateTheConfirmedHubCount() {
        val current = peer(9).copy(id = "current", hostName = "phone")
        val prior = peer(8).copy(id = "previous", hostName = "PHONE")
        val group = TsGroup("", "", listOf(current, prior, peer(1, 5)))
        val state = vpn(a.copy(self = current, groups = listOf(group)),
            b.copy(self = current, groups = listOf(group.copy(peers = listOf(current, prior, peer(3, 5))))))
        val saved = flow(home, state).review!!.applyChoice(home)!!
        val input = flow(saved, state).input
        assertEquals(setOf(ip(5)), input.addressBook().shared.keys)
        assertTrue(input.accountsText().addresses!!.sub!!.endsWith("1 in both: blocked"))
        assertEquals(0, state.tsAccounts.getValue("ts-b").newAddressCount(saved))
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
        assertTrue(screen.groups.first().rows.first().sub.endsWith("Offline · seen 1 minute ago"))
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
        assertEquals(0, flow(saved).input.addressBook().newCount)
        assertFalse("new" in flow(saved).input.accountsText().addresses!!.sub!!)
        val changed = vpn(left = status(Compiler.TS_TAG, first, 2, 5, 6))
        val later = flow(saved, changed)
        assertEquals(1, later.input.addressBook().newCount)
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

    @Test fun onlySuccessfulUseTheseRetiresBrowserAttempt() = withStore { store, _ ->
        assertTrue(store.update { Setup(home = home) })
        val selected = flow().use(flow().check(), listOf(address(1)), listOf(address(3)))!!
        val login = BrowserLogin.shared
        login.begin(extra)
        try {
            login.observe(extra, b.copy(binding = TsBinding("ts-b", 1, 1, null, null, emptySet(), extra.controlUrl)))
            assertEquals(TsChange.Changed, vpn(right = status("ts-b", second, 3)).confirmReview(store, selected))
            assertEquals(BrowserLogin.Phase.Running, login.current()!!.phase)
            assertEquals(TsChange.Done, vpn().confirmReview(store, selected))
            assertNull(login.current())
        } finally { login.cancel(extra.id) }
    }

    @Test fun cancelRetiresLinkBeforeLogoutAndFailedRemoval() = withStore { store, _ ->
        assertTrue(store.update { Setup(home = Home(tailscale = true)) })
        assertTrue(ExtraLogin.begin(store, "Second", null, null))
        val account = store.setup.value.home.tailnets.single()
        val events = mutableListOf<String>()
        try {
            runBlocking {
                assertEquals(TsChange.Changed, cancelSetup(store, "wrong", true, { error("logout") }) { error("remove") })
                assertTrue(BrowserLogin.shared.current()!!.matches(account))
                val result = cancelSetup(store, account.id, true, { tag ->
                    assertNull(BrowserLogin.shared.current())
                    events += tag
                    false
                }) {
                    assertNull(BrowserLogin.shared.current())
                    events += "remove"
                    TsChange.DeleteFailed
                }
                assertEquals(TsChange.DeleteFailed, result)
            }
            assertEquals(listOf("ts-${account.id}", "remove"), events)
            assertTrue(flow(store.setup.value.home, VpnState()).input.second!!.browser)
        } finally { ExtraLogin.cancel(account.id) }
    }

    @Test fun browserWordingSurvivesLostAttemptAndRestart() = withStore { store, reopen ->
        assertTrue(store.update { Setup(home = Home(tailscale = true)) })
        assertTrue(ExtraLogin.begin(store, "Second", second.controlUrl, null))
        val saved = store.setup.value.home
        ExtraLogin.cancel(saved.tailnets.single().id)
        for (h in listOf(saved, reopen().setup.value.home)) {
            val input = flow(h, VpnState()).input
            assertTrue(input.second!!.browser)
            assertFalse(input.accountText(1).identity.any { "key" in it.title })
            assertFalse("key" in reviewProgress(true, null, input.second.browser))
            assertTrue("browser" in reviewProgress(false, "NeedsLogin", input.second.browser))
        }
    }

    @Test fun browserAddAndAbandonUseFreshNodesWithoutStagingAKey() = withStore { store, reopen ->
        assertTrue(store.update { Setup(home = Home(tailscale = true)) })
        val ids = mutableSetOf<String>()
        repeat(2) {
            assertTrue(ExtraLogin.begin(store, "Second", second.controlUrl, null))
            val account = reopen().setup.value.home.tailnets.single()
            try {
                assertTrue(ids.add(account.id))
                assertTrue(BrowserLogin.shared.current()!!.matches(account))
                assertFalse(ExtraLogin.begin(store, "Third", null, null))
                val config = """{"endpoints":[{"tag":"ts-${account.id}","control_url":"${second.controlUrl}"}]}"""
                assertEquals(config, config.forEngineStart())
                assertTrue(account.confirmed.isEmpty())
            } finally { ExtraLogin.cancel(account.id) }
            assertNull(BrowserLogin.shared.current())
            assertEquals(TsChange.Done, store.cancelTailnetSetup(account.id))
            assertTrue(reopen().setup.value.home.tailnets.isEmpty())
        }
    }

    @Test fun browserApprovalLeadsToIdentityAndStillRequiresAddressConfirmation() {
        val login = BrowserLogin { 0L }
        login.begin(extra)
        val report = b.copy(binding = TsBinding("ts-b", 1, 1, null, null, emptySet(), extra.controlUrl))
        val approval = report.copy(backendState = "NeedsMachineAuth")
        login.observe(extra, approval)
        assertEquals(BrowserLogin.Phase.Approval, login.current()!!.phase)
        assertNull(flow(state = vpn(right = approval)).select(null))
        login.observe(extra, report)
        assertEquals(BrowserLogin.Phase.Running, login.current()!!.phase)
        val ready = flow(state = vpn(right = report))
        val card = ready.card(browser = true)
        assertEquals(IdentityAction.Use, card.primary)
        assertEquals(second.user, card.rows.last().sub)
        assertNull(ready.use(null, listOf(address(1)), emptyList()))
        assertNotNull(ready.use(ready.select(null)!!.checked, listOf(address(1)), emptyList()))
        val duplicate = flow(state = vpn(right = status("ts-b", first, 3)))
        assertNull(duplicate.check())
        assertEquals("Try another account", duplicate.card(browser = true).confirm)
        assertFalse("key" in duplicate.card(browser = true).message)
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
