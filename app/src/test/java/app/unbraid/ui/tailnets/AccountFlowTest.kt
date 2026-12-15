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

    @Test fun reportLossFirstRecoversOnlyForItsOwner() = reportLoss(true)
    @Test fun reportLossSecondRecoversOnlyForItsOwner() = reportLoss(false)

    private fun reportLoss(left: Boolean) {
        for (backend in listOf("Running", "NeedsLogin", "NeedsMachineAuth")) withStore { store, reopen ->
            val saved = flow().review!!.applyChoice(home)!!
            val account = saved.tailnets.single()
            val old = if (left) a else b
            val tag = old.binding.tag
            val devices = if (left) saved.tsDualList else account.confirmed
            val bound = TsBinding(tag, 1, 1, null, old.reportedIdentity(), devices.toSet())
            val before = old.copy(binding = bound)
            val live = vpn().withAccounts(vpn().tsAccounts + (tag to before)).copy(engine = 1)
            val report = before.copy(dns = null, backendState = backend, dnsReady = backend == "Running",
                sequence = if (backend == "Running") 1 else 2)
            val setup = Setup(home = saved)
            val changes = live.publishStatus(report, 1, setup, null, null, null, null, false)!!
            assertTrue(store.update { changes.save!!(setup) })
            val disk = reopen()
            val paused = disk.setup.value.home
            assertNull(Compiler.TailnetGrants(paused).owner(if (left) ip(1) else ip(3)))
            assertTrue(paused.tailnetHosts().containsAll(devices))
            assertTrue(paused.tailnets.single().reserved.none { it in devices })
            val wrong = if (left) vpn(left = status(tag, first.copy(user = "different"), 1, 2))
                else vpn(right = status(tag, second.copy(user = "different"), 3, 4))
            if (left) assertTrue(disk.update { TsDns.publish(it, first.copy(user = "different"), "Running", true) })
            assertNull(flow(disk.setup.value.home, wrong).check())
            if (left) assertTrue(disk.update { TsDns.publish(it, first, "Running", true) })
            val back = disk.setup.value.home
            val ready = flow(back)
            assertNull(Compiler.TailnetGrants(back).owner(if (left) ip(1) else ip(3)))
            assertEquals(4, ready.select(null)!!.keys.size)
            val use = ready.use(ready.check(), saved.tsDualList, account.confirmed)!!
            assertEquals(TsChange.Done, vpn().confirmReview(disk, use))
            val restored = Compiler.TailnetGrants(reopen().setup.value.home)
            assertEquals(Compiler.TS_TAG, restored.owner(ip(1)))
            assertEquals("ts-b", restored.owner(ip(3)))
            assertNull(restored.owner(ip(5)))
        }
    }

    @Test fun failedReadsOnBothAccountsKeepSelectionsAndRejectTransfers() = withStore { store, reopen ->
        val original = flow().review!!.copy(choice = TailnetChoice(listOf(address(1)), listOf(address(3))))
        val saved = original.applyChoice(home)!!
        assertTrue(store.update { Setup(home = saved) })
        val config = """{"endpoints":[{"type":"tailscale","tag":"ts-b","control_url":"${second.controlUrl}"}]}"""
        val state = kotlinx.coroutines.flow.MutableStateFlow(VpnState(phase = VpnState.Phase.On, engine = 1)
            .installed(saved, Compiler.TailscaleRouting(null, emptySet()), config) { 1L })
        TsStatusStream(state.value.tsAccounts).read(listOf(a, b).iterator(), { it.binding.tag },
            { row, binding -> row.copy(binding = binding, dns = null, dnsReady = false) },
            { error("read failed") }) { report ->
            val changes = state.value.publishStatus(report, 1, store.setup.value, null, null, null, null, false)!!
            state.publishTs(changes, { assertTrue(store.update(it)) }, {})
        }
        val disk = reopen()
        val h = disk.setup.value.home
        assertTrue(Compiler.TailnetGrants(h).first.isEmpty())
        assertTrue(Compiler.TailnetGrants(h).second.isEmpty())
        val ready = flow(h)
        assertEquals(setOf(AddressKey(0, address(1)), AddressKey(1, address(3))), ready.select(null)!!.keys)
        val moved = vpn(status(Compiler.TS_TAG, first, 3), status("ts-b", second, 1))
        assertTrue(flow(h, moved).input.addressText().selected.isEmpty())
        assertNull(flow(h, moved).review!!.applyChoice(h))
        assertEquals(TsChange.Done, vpn().confirmReview(disk, ready.use(ready.check(), saved.tsDualList,
            saved.tailnets.single().confirmed)!!))
        assertTrue(reopen().setup.value.home.reviewedPair())
    }

    @Test fun unconfirmedSetupCanOnlyBeCancelledAndAnOrphanExplainsForget() {
        for (browser in listOf(false, true)) {
            val adding = home.copy(tailnets = listOf(extra.copy(browserSignIn = browser)))
            for (state in listOf(vpn(), VpnState(), vpn(right = b.copy(backendState = "NeedsLogin", dns = null)))) {
                val screen = flow(adding, state).input.accountText(1)
                assertNotEquals(AccountAction.SignIn, screen.notice?.action)
                assertFalse(screen.actions.any { it.action == AccountAction.SignOut })
                assertTrue(screen.actions.any { it.action == AccountAction.Remove })
            }
        }
        val orphan = home.copy(tailnets = listOf(extra.copy(state = TailnetState.SignedOutBlocked)))
        assertEquals("tssecond", accountPage("tssignin", orphan.tailnets.single()))
        val notice = flow(orphan).input.accountsText().notices.last()!!
        assertNotEquals(AccountAction.SignIn, notice.action)
        assertTrue("Forget" in notice.text)
    }

    @Test fun firstLabelIsFixedEvenWhenSignedOut() {
        val input = flow(flow().review!!.applyChoice(home)!!.blockFirst()).input
        assertNull(input.accountText(0).identity.first().action)
        assertEquals(AccountAction.Rename, input.accountText(1).identity.first().action)
        val replaced = home.copy(tailnets = listOf(extra.copy(id = "replacement")))
        assertSame(replaced, replaced.renameSecond(extra.id, "Changed"))
        assertEquals("Changed", home.renameSecond(extra.id, " Changed ").tailnets.single().label)
    }

    @Test fun invalidReturnNeverCallsStop() = withStore { store, _ ->
        val orphan = extra.copy(state = TailnetState.SignedOutBlocked)
        assertTrue(store.update { Setup(home = home.copy(tailnets = listOf(orphan))) })
        val value = java.util.UUID.randomUUID().toString()
        assertEquals(TsChange.Changed, ExtraLogin.ifEligible(store, orphan, value) { error("stopped") })
        val active = flow().review!!.applyChoice(home)!!
        assertTrue(store.update { Setup(home = active) })
        val account = active.tailnets.single()
        assertEquals(TsChange.Changed, ExtraLogin.ifEligible(store, account, value) { error("stopped") })
        assertEquals(TsChange.Done, store.signOutTailnet(extra.id))
        val blocked = store.setup.value.home.tailnets.single()
        assertEquals(TsChange.Changed, ExtraLogin.ifEligible(store, blocked, " ") { error("stopped") })
        assertEquals(TsChange.Changed, ExtraLogin.ifEligible(store, orphan, value) { error("stopped") })
        assertEquals(TsChange.Done, ExtraLogin.ifEligible(store, blocked, value) { TsChange.Done })
    }

    @Test fun returningBrowserAccountChecksTheSavedOwnerAndKeepsTheMethod() = withStore { store, reopen ->
        val initial = home.copy(tailnets = listOf(extra.copy(browserSignIn = true)))
        assertTrue(store.update { Setup(home = initial) })
        store.registerTs("ts-b")
        store.openTs("ts-b", 1)
        store.writeTs("ts-b", 1, "node")
        assertEquals(TsChange.Done, vpn().confirmReview(store, flow(initial).review!!))
        val disk = reopen()
        disk.registerTs("ts-b")
        assertEquals(TsLogin.BROWSER, disk.tsMethod("ts-b"))
        assertEquals(TsChange.Done, disk.signOutTailnet(extra.id))
        val blocked = disk.setup.value.home
        assertTrue(flow(blocked).input.second!!.browser)
        assertEquals(TsChange.Done, ExtraLogin.signIn(disk, blocked.tailnets.single(), null))
        try {
            val pending = disk.setup.value.home.tailnets.single()
            val attempt = BrowserLogin.shared.current()!!
            assertTrue(attempt.matches(pending))
            assertFalse(attempt.matches(pending.copy(identity = pending.identity!!.copy(user = "different"))))
            val binding = TsBinding("ts-b", 1, 1, null, pending.identity, emptySet(), pending.controlUrl)
            val login = BrowserLogin { 0L }
            login.begin(pending)
            val link = TsAccountStatus(binding, "NeedsLogin", "https://control.example/start")
            assertNotNull(login.offer(login.current()!!, pending, vpn(right = link).copy(engine = 1)))
            assertFalse(attempt.accepts(b))
            assertTrue(attempt.accepts(b.copy(binding = binding)))
            val wrong = vpn(right = status("ts-b", second.copy(user = "different"), 3))
            val review = flow(disk.setup.value.home).review!!
            assertEquals(TsChange.Changed, wrong.confirmReview(disk, review))
            assertEquals(TsChange.Done, vpn().confirmReview(disk, review))
            assertNull(BrowserLogin.shared.current())
            assertTrue(flow(reopen().setup.value.home).input.second!!.browser)
        } finally { ExtraLogin.cancel(extra.id) }
    }

    @Test fun unknownMethodDoesNotClaimAKey() {
        val saved = flow().review!!.applyChoice(home)!!
        assertEquals("Signed in", flow(saved).input.accountText(1).identity.last().title)
    }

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

    @Test fun keySignInWaitsForTheServerBeforeOfferingARetry() {
        assertEquals("Signing in…", reviewProgress(false, "NeedsLogin"))
    }

    @Test fun plannedRestartWaitsWithoutRetryOrBlockedWarnings() {
        val saved = flow().review!!.applyChoice(home)!!
        for (state in listOf(VpnState(phase = VpnState.Phase.On),
            vpn(right = b.copy(backendState = "Starting", dnsReady = false)))) {
            val input = flow(saved, state.copy(tailnetReconnect = 1)).input
            val hub = input.accountsText()
            assertEquals("Reconnecting…", hub.reach?.sub)
            assertTrue(hub.notices.all { it == null })
            assertEquals("Reconnecting…", hub.addresses?.sub)
            assertEquals("Reconnecting…", input.addressText().intro)
            assertFalse(input.addressBook().canChoose)
            assertFalse(flow(saved, state).input.reconnecting)
        }
        val stopped = vpn(right = b.copy(backendState = "Stopped")).copy(tailnetReconnect = 1)
        assertEquals(AccountAction.Retry, flow(saved, stopped).input.accountsText().notices.last()?.action)
        assertNull(stopped.withAccounts(vpn().tsAccounts).tailnetReconnect)
    }

    @Test fun browserReturnPicksFastestServersBeforeTheLoginCanDeferReloads() = withStore { store, _ ->
        val saved = flow().review!!.applyChoice(home)!!
        val blocked = saved.tailnets.single().copy(state = TailnetState.SignedOutBlocked, browserSignIn = true)
        val routes = listOf(Route("default", Location()), Route("browser", Location(countryCode = "NL")))
        assertTrue(store.update { Setup(home = saved.copy(tailnets = listOf(blocked)), routes = routes,
            defaultRoute = routes.first().id, apps = mapOf("example.browser" to routes.last().id)) })
        val provider = object : Provider by Nord {
            override fun connect(loc: Location, account: String): WgLink {
                assertEquals("Fastest", loc.label)
                val host = if (loc.countryCode == null) "192.0.2.1" else "192.0.2.2"
                val server = Server("Test", "server.example", host, "", 0)
                return WgLink(server, WgPeer("Test", "", emptyList(), "", endpoint = host, allowedIps = emptyList()))
            }
        }
        var picked: LinkPicker.Result? = null
        val restart = TailnetRestart(true, { true }, {}, { start ->
            val setup = store.setup.value
            assertTrue(BrowserLogin.shared.current()!!.matches(setup.home.tailnets.single()))
            picked = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf(Nord.id to "fixture"),
                emptyMap(), offline = start.offline) { provider }
        })
        try {
            assertEquals(TsChange.Done, runBlocking { restart.signInAgain(store, blocked, null) })
            assertEquals(routes.map { it.id }.toSet(), picked!!.links.keys)
            assertTrue(picked!!.blocked.isEmpty())
        } finally { ExtraLogin.cancel(blocked.id) }
    }

    @Test fun refusedFirstReturnCannotClaimSecondDevicesBeforeIdentityCheck() = refusedFirstReturn(true)
    @Test fun refusedFirstReturnCannotClaimSecondDevicesAfterIdentityCheck() = refusedFirstReturn(false)

    private fun refusedFirstReturn(peersFirst: Boolean) = withStore { store, reopen ->
        val left = status(Compiler.TS_TAG, first, 1, 2)
        val right = status("ts-b", second.copy(controlUrl = first.controlUrl), 3, 4)
        val original = home.copy(tailnets = listOf(extra.copy(controlUrl = null)))
        val saved = flow(original, vpn(left, right)).review!!.applyChoice(original)!!
        val pending = saved.blockFirst().copy(tailscale = true)
        assertTrue(store.update { Setup(home = pending) })
        val state = kotlinx.coroutines.flow.MutableStateFlow(vpn(TsAccountStatus(left.binding), right).copy(engine = 1))
        fun publish(report: TsAccountStatus) {
            val effects = state.value.publishStatus(report, 1, store.setup.value, null, null, null, null, false)!!
            assertTrue(effects.status.saveRefusals(store) {})
            state.publishTs(effects, { assertTrue(store.update(it)) }, {})
        }
        val wrong = right.copy(binding = left.binding, dns = right.dns!!.copy(suffix = "wrong.example",
            searchDomains = listOf("search.wrong.example"), splitDomains = setOf("split.wrong.example")))
        val peers = wrong.copy(dns = null, dnsReady = false)
        publish(if (peersFirst) peers else peers.copy(groups = emptyList()))
        publish(wrong)
        val refused = flow(store.setup.value.home, state.value)
        assertNotNull(refused.input.firstLoginProblem)
        assertNull(refused.check())
        if (!peersFirst) publish(peers.copy(sequence = 2))
        val after = reopen().setup.value.home
        assertEquals(listOf(address(3), address(4)), after.tailnets.single().confirmed)
        assertEquals(pending.tailnets, after.tailnets)
        assertEquals(saved.tsDualList, after.tsDualList)
        assertTrue(Compiler.TailnetGrants(after).first.isEmpty())

        val correct = left.copy(sequence = 3, dns = left.dns!!.copy(suffix = "accepted.example"))
        publish(correct.copy(dns = null, dnsReady = false))
        publish(correct)
        val live = vpn(correct, right.copy(sequence = 3))
        val ready = flow(store.setup.value.home, live)
        assertEquals(TsChange.Done, live.confirmReview(store, ready.review!!))
        val confirmed = reopen().setup.value.home
        assertTrue("accepted.example" in confirmed.tailnets.single().firstDomains)
        assertTrue(confirmed.tailnets.single().disputed.isEmpty())
        assertEquals(Compiler.TailnetGrants(saved).second, Compiler.TailnetGrants(confirmed).second)
    }

    @Test fun refusedLoginStillHidesThisPhonesOtherNodeFromFirstDevices() {
        val left = status(Compiler.TS_TAG, first, 1, 8)
        val wrong = status("ts-b", first, 1).copy(self = peer(8).copy(hostName = "other-node"))
        val input = flow(home, vpn(left, wrong)).input
        assertTrue(input.second!!.devices.isEmpty())
        assertEquals(listOf(ip(1)), input.first.devices.map { it.address })
    }

    @Test fun refusedReturnCannotClaimFirstDevicesBeforeIdentityCheck() = refusedReturn(true)
    @Test fun refusedReturnCannotClaimFirstDevicesAfterIdentityCheck() = refusedReturn(false)

    private fun refusedReturn(peersFirst: Boolean) = withStore { store, reopen ->
        val left = status(Compiler.TS_TAG, first, 1, 2)
        val right = status("ts-b", second.copy(controlUrl = first.controlUrl), 3, 4)
        val original = home.copy(tailnets = listOf(extra.copy(controlUrl = null, browserSignIn = true)))
        val saved = flow(original, vpn(left, right)).review!!.applyChoice(original)!!
        val blocked = saved.tailnets.single().copy(state = TailnetState.SignedOutBlocked)
        assertTrue(store.update { Setup(home = saved.copy(tailnets = listOf(blocked))) })
        try {
            assertEquals(TsChange.Done, ExtraLogin.signIn(store, blocked, null))
            val pending = store.setup.value.home
            val binding = TsBinding("ts-b", 1, 1, null, blocked.identity, emptySet())
            val wrong = left.copy(binding = binding, dns = TsDns.Live(first, "wrong.example",
                listOf("search.wrong.example"), setOf("split.wrong.example")))
            val waiting = vpn(left, TsAccountStatus(binding)).copy(engine = 1)
            val state = kotlinx.coroutines.flow.MutableStateFlow(waiting)
            fun publish(report: TsAccountStatus) {
                val effects = state.value.publishStatus(report, 1, store.setup.value, null, null, null, null, false)!!
                assertTrue(effects.status.saveRefusals(store) {})
                state.publishTs(effects, { assertTrue(store.update(it)) }, {})
            }
            val peers = wrong.copy(dns = null, dnsReady = false)
            publish(if (peersFirst) peers else peers.copy(groups = emptyList()))
            publish(wrong)
            val refused = flow(store.setup.value.home, state.value)
            assertNull(refused.check())
            assertEquals(IdentityAction.AnotherKey, refused.card(true).primary)
            assertTrue(refused.input.addressBook().shared.isEmpty())
            assertTrue(refused.input.second!!.devices.isEmpty())
            if (!peersFirst) publish(peers.copy(sequence = 2))
            val after = reopen().setup.value.home
            assertEquals(saved.tsDualList, after.tsDualList)
            assertEquals(pending, after)
            assertEquals(TsChange.Done, ExtraLogin.signIn(store, after.tailnets.single(), null))
            val live = vpn(left, right)
            val ready = flow(store.setup.value.home, live)
            assertNotNull(ready.check())
            assertEquals(saved.tsDualList, ready.input.addressText().claims(0))
            assertEquals(blocked.confirmed, ready.input.addressText().claims(1))
            assertTrue(ready.input.addressBook().shared.isEmpty())
            assertEquals(TsChange.Done, live.confirmReview(store, ready.review!!))
            val confirmed = reopen().setup.value.home
            assertTrue(confirmed.tailnets.single().disputed.isEmpty())
            assertEquals(saved.tsDualList.toSet(), Compiler.TailnetGrants(confirmed).first)
        } finally { ExtraLogin.cancel(blocked.id) }
    }

    @Test fun cancellingBrowserReturnKeepsTheAccountSignedOut() = withStore { store, reopen ->
        val saved = flow().review!!.applyChoice(home)!!
        val blocked = saved.tailnets.single().copy(state = TailnetState.SignedOutBlocked, browserSignIn = true)
        assertTrue(store.update { Setup(home = saved.copy(tailnets = listOf(blocked))) })
        assertEquals(TsChange.Done, ExtraLogin.signIn(store, blocked, null))
        val waiting = vpn(right = b.copy(backendState = "NeedsLogin", dns = null, dnsReady = false))
        val close = store.setup.value.cancelBrowserReturn(BrowserLogin.shared.current())!!
        // A report may already be queued when the user cancels, even for the right identity.
        val late = status("ts-b", second, 1, 2).copy(suffix = "cancelled.example")
        assertTrue(late.saveRefusals(store) { fail("cancelled report changed the tunnel") })
        val restart = TailnetRestart(true, { true }, {}, {})
        assertEquals(TsChange.Done, runBlocking { restart.remove(store, close, { true }, { fail(it) }) })
        assertNull(BrowserLogin.shared.current())
        val after = reopen().setup.value.home
        assertEquals(AccountState.SignedOut, flow(after, waiting).input.second!!.state)
        assertEquals(blocked.identity, after.tailnets.single().identity)
        assertEquals(blocked.confirmed, after.tailnets.single().confirmed)
        assertEquals(saved.tsDualList, after.tsDualList)
        assertEquals(blocked.disputed, after.tailnets.single().disputed)
        assertEquals(blocked.suffix, after.tailnets.single().suffix)
    }

    @Test fun failedStartOrLoginExplainsHowToRetry() {
        assertTrue(reviewProgress(true, null).contains("enter the key again"))
        assertTrue(reviewProgress(false, "NeedsLogin", timedOut = true).contains("enter the key again"))
        assertFalse(reviewProgress(false, "Running", timedOut = true).contains("timed out"))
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

    @Test fun numericLoginUsesTheSelfDisplayNameOrNoName() {
        val rules = second.copy(user = "userid:2")
        fun card(login: String, display: String) = flow(state = vpn(right = status("ts-b", rules).copy(
            groups = listOf(TsGroup("other", "", listOf(peer(3)), 1), TsGroup(login, display, emptyList(), 2)))))
            .card().rows.single { it.title == "Signed in as" }.sub
        assertEquals("phone", card("2", "phone"))
        assertEquals("phone", card("phone", "2"))
        assertEquals("this account", card("2", "userid:2"))
        assertEquals("this account", TailnetIdentity(second.controlUrl, "example", "2").loginText)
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

    @Test fun retryKeepsNameAndServerButCreatesANewAccount() = withStore { store, _ ->
        assertTrue(store.update { Setup(home = Home(tailscale = true)) })
        val previous = store.addTailnet(extra.label, extra.controlUrl, browserSignIn = true)!!
        val draft = previous.retryDraft()
        assertEquals(TsChange.Done, store.cancelTailnetSetup(previous.id))
        assertEquals(AccountDraft(extra.label, extra.controlUrl!!), draft)
        assertEquals("", previous.copy(controlUrl = null).retryDraft().server)
        val fresh = store.addTailnet(draft.label, draft.server, browserSignIn = true)!!
        assertNotEquals(previous.id, fresh.id)
        assertEquals(previous.label, fresh.label)
        assertEquals(previous.controlUrl, fresh.controlUrl)
    }

    @Test fun loginLinkAndFirstAccountReportDoNotReplaceThePendingEndpoint() = withStore { store, _ ->
        assertTrue(store.update { Setup(home = Home(tailscale = true, tsDns = first)) })
        store.tsSuffix = first.tailnet
        assertTrue(ExtraLogin.begin(store, "Second", null, null))
        val saved = store.setup.value
        val account = saved.home.tailnets.single()
        val tag = "ts-${account.id}"
        try {
            val waiting = TsAccountStatus(TsBinding(tag, 1, 2, null, null, emptySet()))
            val live = VpnState(engine = 1).withAccounts(mapOf(tag to waiting, Compiler.TS_TAG to a))
            val link = waiting.copy(backendState = "NeedsLogin", loginUrl = "https://login.tailscale.com/second", sequence = 1)
            val effects = live.publishStatus(link, 2, saved, store.tsSuffix, null, null, null, false)!!
            assertFalse(effects.reload)
            assertNull(effects.save)
            val attempt = BrowserLogin.shared.current()!!
            assertTrue(attempt.holdsEndpoint(account, live))
            assertFalse(attempt.holdsEndpoint(account, live.copy(engine = 2)))
            assertFalse(attempt.holdsEndpoint(account.copy(id = "different"), live))
            val running = a.copy(suffix = first.tailnet)
            assertTrue(running.saveRefusals(store) { fail("first report replaced the tunnel after the link") })
            assertFalse(tailnetRefusal(saved, store.setup.value.home))
            assertEquals(saved, store.setup.value)
            val late = running.copy(suffix = "changed.example").reserveIn(saved)
            assertTrue(tailnetRefusal(saved, late.home))
            assertTrue(attempt.holdsEndpoint(late.home.tailnets.single(), live))
            BrowserLogin.shared.observe(account, link.copy(backendState = "Running", loginUrl = null))
            assertFalse(BrowserLogin.shared.current()!!.holdsEndpoint(account, live))
        } finally { ExtraLogin.cancel(account.id) }
    }

    @Test fun existingFirstDnsReservationsAreInstalledBeforeTheBrowserOpens() = withStore { store, _ ->
        assertTrue(store.update { Setup(home = Home(tailscale = true, tsDns = first)) })
        store.openTs(Compiler.TS_TAG, 1)
        val live = a.copy(suffix = first.tailnet, dns = TsDns.Live(first, first.tailnet, listOf("search.example"),
            setOf("split.example"), peerDomains = setOf("peer.example")))
        assertTrue(ExtraLogin.begin(store, "Second", null, null, live))
        val saved = store.setup.value
        val account = saved.home.tailnets.single()
        try {
            assertTrue(account.firstDomains.containsAll(listOf(first.tailnet, "search.example", "split.example")))
            assertTrue("peer.example" in account.firstPeerDns)
            for (report in listOf(live.copy(dns = null, dnsReady = false), live)) {
                assertSame(saved, report.reserveIn(saved))
                assertTrue(report.saveRefusals(store) { fail("unexpected tunnel replacement") })
            }
        } finally { ExtraLogin.cancel(account.id) }
    }

    @Test fun loginOffersWaitForTheRightWriterAndReopenOnlyTheLatestLink() = withStore { store, reopen ->
        val tag = "ts-b"
        store.registerTs(tag)
        store.openTs(Compiler.TS_TAG, 1)
        store.writeTs(Compiler.TS_TAG, 1, "first")
        store.openTs(tag, 2)
        val login = BrowserLogin { 0L }
        login.begin(extra)
        val attempt = login.current()!!
        val binding = TsBinding(tag, 1, 2, null, null, emptySet(), extra.controlUrl)
        fun report(path: String) = VpnState(phase = VpnState.Phase.On, engine = 1).withAccounts(mapOf(
            tag to TsAccountStatus(binding, "NeedsLogin", "${extra.controlUrl}/$path", loginStateSaved = store.tsStateSaved(tag, 2))))
        assertNull(login.offer(attempt, extra, report("first")))
        store.writeTs(tag, 2, "second")
        assertFalse(store.tsStateSaved(tag, 1))
        assertEquals("second", reopen().run { registerTs(tag); openTs(tag, 3) })
        val initial = report("first")
        assertNotNull(login.take(attempt, extra, initial, login.offer(attempt, extra, initial)!!, false))
        val shown = login.current()!!
        val stale = login.offer(shown, extra, initial, reopen = true)!!
        val latest = report("latest")
        assertNull(login.take(shown, extra, latest, stale, true))
        val current = login.offer(shown, extra, latest, reopen = true)!!
        assertEquals("${extra.controlUrl}/latest", login.take(shown, extra, latest, current, false))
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
