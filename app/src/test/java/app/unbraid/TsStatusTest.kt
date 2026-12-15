package app.unbraid

import app.unbraid.data.*
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
import kotlinx.serialization.json.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import javax.crypto.KeyGenerator
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class TsStatusTest {
    private val a = Compiler.TS_TAG
    private val b = "ts-b"
    private val routing = Compiler.TailscaleRouting(null, emptySet())
    private val first = listOf("100.64.0.1/32", "100.64.0.2/32")
    private val second = listOf("100.64.0.3/32", "100.64.0.4/32")
    private fun identity(id: String) = TailnetIdentity("https://control.example", "$id.example", id)
    private val other = TailnetAccount("b", "Other", identity("b").server, TailnetState.Confirmed, identity("b"), second, homeIdentity = identity("a"))
    private val home = Home(tailscale = true, tsControlUrl = identity("a").server, tsDualList = first, tailnets = listOf(other),
        tsDns = TailnetDns(identity("a").server, "a.example", "a", emptyList()))
    private val config = """{"endpoints":[{"type":"tailscale","tag":"$b"},{"type":"tailscale","tag":"$a"}]}"""
    private fun start(engine: Int = 1, h: Home = home) = VpnState(engine = engine, tsSuffix = "installed.example")
        .installed(h, routing, config) { 10L }
    private fun dns(tag: String, user: String? = null): String {
        val id = if (tag == a) "a" else "b"
        return """{"available":true,"controlURL":"https://control.example","tailnet":"$id.example","selfUser":"${user ?: id}",
            "magicDNSSuffix":"$id.example.","routes":[{"domain":"split.$id.example","resolvers":[]}],
            "searchDomains":["search.$id.example."]}"""
    }

    private val ips = listOf("100.64.0.3", "100.64.0.4", "fd7a:115c:a1e0::3")
    private val hidden = TsPeer("peer", "node", "", "", ips, true, false, true, true, 0)
    private val self = hidden.copy(id = "self", shareeNode = false, ips = listOf("100.64.0.5", "fd7a:115c:a1e0::5"))
    private val groups = listOf(TsGroup("", "", listOf(hidden)))

    private inner class Feed(initial: VpnState = start()) {
        val flow = MutableStateFlow(initial)
        var state: VpnState
            get() = flow.value
            set(value) { flow.value = value }
        val stream get() = TsStatusStream(state.tsAccounts)
        var writer = 10L
        var saved = if (initial.tsAccounts[a]?.binding?.grants == null) Home(tailscale = true) else home
        var recoveries = 0
        var pending = true
        val requested = mutableListOf<String>()
        fun send(vararg events: Pair<String, String>, duringDns: () -> Unit = {}) {
            stream.read(events.iterator(), { it.first }, { (tag, backend), binding ->
                TsAccountStatus(binding, backend, "login", self, groups, tag, "$tag.example")
            }, { tag -> requested += tag; duringDns(); dns(tag) }) { report ->
                val effects = state.publishStatus(report, writer, Setup(home = saved), null, null, null, null, false)
                    ?: return@read
                flow.publishTs(effects, { saved = it(Setup(home = saved)).home }, {})
                if (effects.recover) { recoveries++; pending = false }
            }
        }
    }

    @Test fun onlyDnsConfigSuppliesTheSuffixInEitherOrder() {
        for (tag in listOf(a, b)) {
            val state = start()
            val report = TsAccountStatus(state.tsAccounts.getValue(tag).binding, "Running",
                network = "control.example", suffix = "control.example", sequence = 1)
            val saved = Setup(home = home)
            val initial = state.publishStatus(report, 10, saved, null, null, null, null, false)!!.status
            assertNull(initial.suffix)
            val next = state.withAccounts(state.tsAccounts + (tag to initial))
            for (name in listOf("devices.example", "one.ts.net", null)) {
                val answer = TsDns.report(dns(tag))!!.copy(suffix = name)
                val ready = next.publishStatus(report.copy(dnsReady = true, dns = answer), 10, saved,
                    null, null, null, null, false)!!.status
                assertEquals(name, ready.suffix)
                assertEquals("control.example", ready.network)
            }
        }
    }

    @Test fun bothOrdersKeepRawPeersAndDnsSeparate() {
        for (order in listOf(listOf(b, a), listOf(a, b))) {
            val f = Feed()
            f.send(*order.map { it to "Running" }.toTypedArray())
            assertEquals(order, f.requested)
            val one = f.state.tsAccounts.getValue(a)
            val two = f.state.tsAccounts.getValue(b)
            assertEquals(ips, two.groups.single().peers.single().ips)
            assertEquals(0, two.directory!!.others)
            assertEquals(self.ips, two.self!!.ips)
            assertEquals("b.example", two.dns!!.suffix)
            assertEquals("split.b.example", two.dns.rules.routes.single().names)
            assertEquals(listOf("search.b.example"), two.dns.searchDomains)
            assertEquals("a.example", one.dns!!.suffix)
            assertTrue(two.permitsPing(ips.first(), home))
            assertFalse(two.permitsPing(ips.first(), home.copy(tailnets = listOf(other.copy(identity = identity("c"))))))
            for (backend in listOf("Stopped", "NeedsLogin", "NeedsMachineAuth", "Starting")) {
                f.send(b to backend)
                assertSame(one, f.state.tsAccounts[a])
                assertEquals("Running", f.state.tsState)
                assertEquals(backend, f.state.tsAccounts[b]?.backendState)
                assertNull(f.state.tsLoginUrl)
                assertEquals("login", f.state.tsAccounts[b]?.loginUrl)
            }
        }
    }

    @Test fun secondRunningCannotConsumeRecoveryOrSwitchExits() {
        val f = Feed()
        f.send("ts-unknown" to "Running", a to "NeedsLogin", b to "Running")
        assertTrue(f.pending)
        assertEquals(0, f.recoveries)
        assertEquals(listOf(b), f.requested)
        assertEquals("NeedsLogin", f.state.tsState)
        assertEquals("login", f.state.tsLoginUrl)
        f.send(a to "Running")
        assertFalse(f.pending)
        assertEquals(1, f.recoveries)
        f.pending = true
        f.send(b to "Stopped")
        f.send(b to "Running")
        assertTrue(f.pending)
        assertEquals(1, f.recoveries)
    }

    @Test fun homeRetriesRecoveryOnEachRunningReportEvenWithTwoAccounts() {
        val f = Feed()
        f.send(a to "Running", b to "Running")
        f.pending = true // the first switch failed
        f.send(b to "Running", a to "Running")
        assertFalse(f.pending)
        assertEquals(2, f.recoveries)
        f.send(a to "Running")
        assertEquals(3, f.recoveries)
    }

    @Test fun onlyHomeCanPublishLoginDevicesKeyDnsOrReload() {
        for (tag in listOf(b, a)) {
            val state = start()
            val saved = Setup(home = home.copy(tsAuthKey = "fixture"))
            val input = Compiler.Input(saved, emptyMap(), "app.example", false, "ts", "cache", tsLoginPending = true)
            val report = TsAccountStatus(state.tsAccounts.getValue(tag).binding, "Running", self = self,
                groups = groups, suffix = "learned.example", sequence = 1)
            val first = state.publishStatus(report, 10L, saved, null, TsLogin.NONE, TsLogin.KEY, input, true)!!
            val isHome = tag == a
            assertEquals(isHome, first.publishDevices)
            assertEquals(if (isHome) TsLogin.KEY else null, first.signIn)
            assertEquals(isHome, first.clearAttempt)
            assertEquals(if (isHome) false else null, first.loginPending)
            assertEquals(isHome, first.recover)
            assertFalse(first.reload)
            assertNull(first.save)
            val after = first.eraseKey?.invoke(saved) ?: saved
            assertEquals(isHome, after.home.tsAuthKey == null)
            if (isHome) {
                val changed = saved.copy(home = saved.home.copy(tsAuthKey = "replacement"))
                assertSame(changed, first.eraseKey!!(changed))
            } else assertNull(first.eraseKey)
            val next = state.withAccounts(state.tsAccounts + (tag to first.status))
            val ready = next.publishStatus(report.copy(dnsReady = true, dns = TsDns.report(dns(tag))),
                10L, after, null, null, null, input, false)!!
            assertFalse(ready.publishDevices)
            assertFalse(ready.recover)
            assertNull(ready.eraseKey)
            assertNull(ready.loginPending)
            assertEquals(isHome, ready.reload)
            assertEquals(isHome, ready.saveSuffix)
            val result = ready.save?.invoke(after) ?: after
            if (isHome) assertEquals(TsDns.parse(dns(a)), result.home.tsDns)
            else {
                assertNull(ready.save)
                assertSame(saved, result)
                assertSame(home.tsDns, result.home.tsDns)
            }
        }
    }

    @Test fun ranSurvivesIntermediateReportsUntilTheEngineChanges() {
        val f = Feed()
        f.send(a to "Running")
        f.send(a to "Starting")
        assertTrue(f.state.tsAccounts.getValue(a).ran)
        f.send(a to "NeedsLogin")
        assertTrue(f.state.tsAccounts.getValue(a).ran)
        assertFalse(f.saved.tsDns!!.confirmed)
        assertFalse(start(2).tsAccounts.getValue(a).ran)
    }

    @Test fun failedStopAfterHomeLogoutStillProcessesNeedsLogin() {
        for (h in listOf(home, Home(tailscale = true, tsControlUrl = home.tsControlUrl, tsDns = home.tsDns))) {
            val f = Feed(start(h = h))
            f.saved = h
            f.send(a to "Running")
            val old = f.state.tsAccounts.getValue(a).binding
            val second = f.state.tsAccounts[b]
            f.state = f.state.loggedOut(old)
            assertFalse(f.state.accepts(old, 10L, f.saved))
            assertSame(second, f.state.tsAccounts[b])
            f.state = f.state.installed(f.saved, routing, config, fresh = false) { 10L }
            f.send(a to "NeedsLogin")
            assertEquals("NeedsLogin", f.state.tsState)
            assertFalse(f.saved.tsDns!!.confirmed)
            assertEquals(h.tsDualList, f.saved.tsDualList)
            assertFalse(Compiler.TailnetGrants(f.saved).firstOpen)
        }
    }

    @Test fun writerChangeOnRebindRetiresOnlyThatAccount() {
        val live = start()
        for (tag in listOf(a, b)) for (writer in listOf(11L, 0L)) {
            val next = live.installed(home, routing, config, fresh = false) { if (it == tag) writer else 10L }
            assertFalse(tag in next.tsAccounts)
            val kept = if (tag == a) b else a
            assertSame(live.tsAccounts[kept], next.tsAccounts[kept])
        }
    }

    @Test fun pingRefusesDisputedAndReservedHostsAndUsesFullIpv6Prefix() {
        val f = Feed()
        f.send(a to "Running", b to "Running")
        for (tag in listOf(a, b)) {
            val status = f.state.tsAccounts.getValue(tag)
            val host = if (tag == a) first.first() else second.first()
            val ip = host.substringBefore('/')
            assertTrue(status.permitsPing(ip, home))
            assertFalse(status.permitsPing(ip, home.copy(tailnets = listOf(other.copy(disputed = listOf(host))))))
            assertFalse(status.permitsPing(ip, home.copy(tailnets = listOf(other.copy(reserved = listOf(host))))))
        }
        val ipv6 = ips.last()
        val h = home.copy(tailnets = listOf(other.copy(confirmed = listOf("$ipv6/128"))))
        val status = start(h = h).tsAccounts.getValue(b).copy(backendState = "Running", dns = TsDns.report(dns(b)))
        assertTrue(status.permitsPing(ipv6, h))
        assertFalse(status.permitsPing(ips.first(), h))
    }

    @Test fun firstReportNeedsLiveProofEvenWhenTheSavedAccountIsConfirmed() {
        val saved = Setup(home = home)
        val report = start().tsAccounts.getValue(a).copy(backendState = "Running", groups = groups)
        assertSame(saved, report.reserveIn(saved))
        assertSame(saved, report.copy(dns = TsDns.report(dns(b))).reserveIn(saved))
        val verified = report.copy(dns = TsDns.report(dns(a)))
        val pending = saved.copy(home = home.copy(tailnets = listOf(other.copy(firstReviewPending = true))))
        assertSame(pending, verified.reserveIn(pending))
        assertTrue(verified.reserveIn(saved).home.tailnets.single().confirmed.isEmpty())
    }

    @Test fun aClaimThatBecomesASelfAddressIsWithdrawnOnEitherAccount() {
        for ((tag, claims) in listOf(a to first, b to second)) {
            val status = start().tsAccounts.getValue(tag).copy(backendState = "Running", dns = TsDns.report(dns(tag)),
                self = self.copy(ips = self.ips + claims.first().removeSuffix("/32")))
            val saved = status.reserveIn(Setup(home = home)).home
            assertEquals(listOf(claims.first()), saved.tailnets.single().disputed)
            assertEquals(claims.drop(1), if (tag == a) saved.tsDualList else saved.tailnets.single().confirmed)
        }
    }

    @Test fun multipleExtraAccountsCannotBypassRestrictions() {
        val invalid = home.copy(tailnets = listOf(other, other.copy(id = "c", confirmed = listOf("100.64.0.5/32"))))
        val single = Home(tailscale = true)
        for ((installed, saved) in listOf(invalid to single, single to invalid, invalid to invalid, home to invalid, invalid to home)) {
            val running = Setup(home = installed)
            assertTrue(tailnetRefusal(running, saved))
            val cut = running.restrictTailnets(saved)
            assertTrue(cut.home.tsDualList.isEmpty())
            assertTrue(cut.home.tailnets.isNotEmpty())
            assertTrue(cut.home.tailnets.all { it.state == TailnetState.SignedOutBlocked && it.confirmed.isEmpty() })
            assertTrue(cut.home.tailnets.flatMap { it.reserved }.containsAll(first + second + "100.64.0.5/32"))
            assertFalse(tailnetRefusal(cut, saved))
            requireGrants(cut, saved)
            assertEquals(setOf(a), start(h = cut.home).tsAccounts.keys)
        }
        val status = start().tsAccounts.getValue(b).copy(backendState = "Running", dns = TsDns.report(dns(b)))
        assertFalse(status.permitsPing(ips.first(), invalid))
    }

    @Test fun everySavedNameChangeRestrictsImmediatelyAndOnlyOnce() {
        val before = Setup(home = home)
        val route = TsDnsRoute("split.example", emptyList())
        for (changed in listOf(other.copy(suffix = "b.example"), other.copy(searchDomains = listOf("corp.example")),
            other.copy(splitDns = listOf(route)), other.copy(controlUrl = "https://new.example"))) {
            val saved = home.copy(tailnets = listOf(changed))
            assertTrue(tailnetRefusal(before, saved))
            assertThrows(IllegalStateException::class.java) { requireGrants(before, saved) }
            val cut = verifiedSetup(before, before, saved)
            val retained = cut.home.tailnets.single()
            assertEquals(changed.suffix, retained.suffix)
            assertEquals(changed.splitDns, retained.splitDns)
            assertEquals(changed.searchDomains, retained.searchDomains)
            if (changed.controlUrl != other.controlUrl) {
                assertEquals(setOf(other.controlUrl, changed.controlUrl), retained.lastRefusals!!.controlUrls)
                assertTrue(retained.confirmed.isEmpty())
            }
            assertFalse(tailnetRefusal(cut, saved))
            requireGrants(cut, saved)
        }
    }

    @Test fun conflictingAndRemovedNamesStayRefusedAcrossReloads() {
        val old = other.copy(suffix = "old.example", splitDns = listOf(TsDnsRoute("old.split", emptyList())),
            searchDomains = listOf("old.search"))
        val next = other.copy(suffix = "new.example", splitDns = listOf(TsDnsRoute("new.split", emptyList())),
            searchDomains = listOf("new.search"))
        val running = Setup(home = home.copy(tailnets = listOf(old)))
        val saved = home.copy(tailnets = listOf(next))
        val cut = verifiedSetup(running, Setup(home = saved), saved)
        requireGrants(cut, saved)
        assertTrue(tailnetRefusal(cut, home))
        val removed = verifiedSetup(cut, Setup(home = home), home)
        requireGrants(removed, home)
        for (result in listOf(cut, removed)) {
            val account = result.home.tailnets.single()
            assertEquals(setOf("old.example", "new.example", "old.split", "new.split"),
                (account.splitDns.map { it.names } + account.suffix).toSet())
            assertEquals(setOf("old.search", "new.search"), account.searchDomains.toSet())
        }
    }

    @Test fun firstStartChecksSavedConsentAndReloadCannotExpandEitherAccount() {
        val full = Setup(home = home)
        val less = home.copy(tsDualList = first.take(1), tailnets = listOf(other.copy(confirmed = second.take(1))))
        val limited = Setup(home = less)
        for (result in listOf(verifiedSetup(null, full, less), verifiedSetup(limited, full, home),
            verifiedSetup(full, limited, home), verifiedSetup(full, full, less))) {
            assertEquals(first.take(1), result.home.tsDualList)
            assertEquals(second.take(1), result.home.tailnets.single().confirmed)
            assertTrue(result.home.tailnets.single().reserved.containsAll(listOf(first.last(), second.last())))
        }
        assertEquals(second, verifiedSetup(null, full, home).home.tailnets.single().confirmed)
        assertFalse(tailnetRefusal(null, less))
        assertTrue(tailnetRefusal(full, less))
        assertThrows(IllegalStateException::class.java) { requireGrants(full, less) }
    }

    @Test fun lateReadsCannotPublishAfterWithdrawalReplacementOrSignOut() {
        val f = Feed()
        val old = f.state.tsAccounts.getValue(b).binding
        f.send(b to "Running", a to "NeedsLogin") { f.state = f.state.withdraw(old) }
        assertFalse(b in f.state.tsAccounts)
        assertEquals("NeedsLogin", f.state.tsState)
        f.send(a to "Running") { f.state = start(2) }
        assertNull(f.state.tsState)
        assertFalse(f.pending)
        val g = Feed()
        g.send(a to "Running") { g.writer = -10L }
        assertEquals("Running", g.state.tsState)
        assertNull(g.state.tsAccounts.getValue(a).dns)
        assertFalse(g.pending)
        val h = Feed()
        h.send(b to "Running") { h.saved = home.copy(tailnets = listOf(other.copy(state = TailnetState.SignedOutBlocked))) }
        assertNull(h.state.tsAccounts[b]?.dns)
        assertSame(f.state, f.state.withdraw(old))
    }

    @Test fun oneAccountKeepsEveryLegacyFieldAndOnlyActualEndpointsBind() {
        val single = Home(tailscale = true)
        val f = Feed(start(h = single))
        f.send(b to "Running", a to "Running")
        assertEquals(setOf(a), f.state.tsAccounts.keys)
        assertEquals(VpnState(engine = 1, tsSuffix = "installed.example", tsRouting = routing, tsState = "Running",
            tsAnnounced = "a.example", tsExitNodes = TsDevices.exitNodes(groups)), f.state.copy(tsAccounts = emptyMap()))
        assertSame(routing, f.state.tsRouting)
        fun real(h: Home) = Compiler.compile(Compiler.Input(Setup(home = h, routes = emptyList(), defaultRoute = DIRECT),
            emptyMap(), "app.example", false, "ts", "cache"))
        assertEquals(setOf(a), VpnState().installed(home, routing, real(single)) { 1L }.tsAccounts.keys)
        assertEquals(setOf(a, b), VpnState().installed(home, routing, real(home)) { 1L }.tsAccounts.keys)
    }

    @Test fun failedReloadAndRotationKeepBothReductionsAndProtonOptOut() {
        val p = Proton
        val before = Json.encodeToString(KeyProvider.Account.serializer(),
            KeyProvider.Account("", emptyList(), emptyList(), 0, 0, protonCatalogue = true))
        val after = p.withCatalogue(before, false)
        val route = Route("catalog", Location(p.id, group = PROTON_CATALOGUE))
        val setup = Setup(home = home, routes = listOf(route), defaultRoute = route.id)
        val links = mapOf(route.id to WgLink(Server("listed", "", "", "", 0),
            WgPeer("", "", emptyList(), "", endpoint = "", allowedIps = emptyList())))
        val last = Compiler.Input(setup, links, "app.example", false, "ts", "cache")
        val saved = home.copy(tsDualList = first.take(1) + "100.64.0.6/32",
            tailnets = listOf(other.copy(confirmed = second.take(1), reserved = listOf("100.64.0.7/32"))))
        for (move in listOf(false, true)) for (access in listOf(true, false)) {
            val consent = saved.copy(tailscale = access)
            val restored = FakePool.restoreInput(last, null, 2, 1 to "", null, null, false, false, move,
                verify = { verifiedSetup(last.setup, it, consent) }) { emptySet() }
            val result = FakePool.blockedProton(restored, links, mapOf(p.id to before), mapOf(p.id to after))
            assertEquals(setOf(route.id), result.blocked)
            assertTrue(result.links.isEmpty())
            val h = result.setup.home
            assertSame(result.setup, result.setup.restrictTailnets(consent))
            val compiled = Json.parseToJsonElement(Compiler.compile(result)).jsonObject
            assertEquals(access, compiled.getValue("route").jsonObject.getValue("rules").jsonArray.any {
                it.jsonObject["outbound"]?.jsonPrimitive?.content == a && "ip_cidr" in it.jsonObject
            })
            assertEquals(access, compiled.getValue("dns").toString().contains("dns-tailnet"))
            assertEquals(if (access) first.take(1) else emptyList(), h.tsDualList)
            assertEquals(second.take(1), h.tailnets.single().confirmed)
            assertTrue(h.tailnets.single().reserved.containsAll(listOf(first.last(), second.last(), "100.64.0.7/32")))
            val retry = result.setup.restrictTailnets(home)
            assertEquals(h.tsDualList, retry.home.tsDualList)
            assertEquals(h.tailnets.single().confirmed, retry.home.tailnets.single().confirmed)
        }
    }

    @Test fun identityChangesDisputesAndSignOutNeverTransferGrants() {
        val setup = Setup(home = home)
        for (changed in listOf(other.copy(identity = identity("c")), other.copy(state = TailnetState.SignedOutBlocked),
            other.copy(id = "c"), other.copy(state = TailnetState.Pending))) {
            val reduced = setup.restrictTailnets(home.copy(tailnets = listOf(changed))).home
            assertEquals(first, reduced.tsDualList)
            assertTrue(reduced.tailnets.single().confirmed.isEmpty())
            assertTrue(reduced.tailnets.single().reserved.containsAll(second))
        }
        val both = setup.restrictTailnets(home.copy(tailnets = listOf(other.copy(disputed = listOf(first.last(), second.last())))))
        assertEquals(first.take(1), both.home.tsDualList)
        assertEquals(second.take(1), both.home.tailnets.single().confirmed)
        val firstGone = setup.restrictTailnets(home.copy(tsDns = null)).home
        assertTrue(firstGone.tsDualList.isEmpty())
        assertEquals(second, firstGone.tailnets.single().confirmed)
    }

    @Test fun reloadRetainsUnchangedBindingsAndRetiresOnlyTheNarrowedAccount() {
        val live = start()
        val changed = home.copy(tailnets = listOf(other.copy(confirmed = second.take(1))))
        val narrowed = live.installed(changed, routing.copy(), config, fresh = false) { 10L }
        assertSame(live.tsAccounts[a], narrowed.tsAccounts[a])
        assertSame(routing, narrowed.tsRouting)
        assertFalse(narrowed.accepts(live.tsAccounts.getValue(b).binding, 10L, changed))
        val off = changed.copy(tailnets = listOf(other.copy(state = TailnetState.SignedOutBlocked)))
        val signedOut = narrowed.installed(off, routing, config, fresh = false) { 10L }
        assertSame(live.tsAccounts[a], signedOut.tsAccounts[a])
        assertFalse(b in signedOut.tsAccounts)
        assertFalse(b in signedOut.installed(home, routing, config, fresh = false) { 10L }.tsAccounts)
    }

    @Test fun restoredHomeConsentControlsCompiledRoutesAndDnsEvenWithAnExit() {
        val exit = Route("exit", tsExit = "100.64.1.9")
        val link = TsLink(Server("exit", "", "", "", 0))
        for (h in listOf(Home(tailscale = true), home)) for (move in listOf(false, true)) {
            val setup = Setup(home = h, routes = listOf(exit), defaultRoute = exit.id)
            val last = Compiler.Input(setup, mapOf(exit.id to link), "app.example", false, "ts", "cache")
            val saved = h.copy(tailscale = false)
            val restored = FakePool.restoreInput(last, null, 2, 1 to "", null, null, false, false, move,
                verify = { verifiedSetup(last.setup, it, saved) }) { emptySet() }
            val compiled = Json.parseToJsonElement(Compiler.compile(restored)).jsonObject
            val routes = compiled.getValue("route").jsonObject.getValue("rules").jsonArray.map { it.jsonObject }
            assertFalse(routes.any { it["outbound"]?.jsonPrimitive?.content == a && "ip_cidr" in it })
            assertFalse(compiled.getValue("dns").toString().contains("dns-tailnet"))
            assertNull(Compiler.searchDomain(restored))
            val endpoints = compiled.getValue("endpoints").jsonArray.map { it.jsonObject }
            if (h.tailnets.isEmpty()) {
                val exitEndpoint = endpoints.single()
                assertEquals(a, exitEndpoint.getValue("tag").jsonPrimitive.content)
                assertEquals("100.64.1.9", exitEndpoint.getValue("exit_node").jsonPrimitive.content)
            } else {
                assertEquals(b, endpoints.single().getValue("tag").jsonPrimitive.content)
                assertTrue(endpoints.none { "exit_node" in it })
                assertTrue(exit.id in Compiler.refused(restored))
            }
            assertFalse(restored.setup.home.tailscale)
        }
    }

    @get:Rule val tmp = TemporaryFolder()
    private fun storage(): () -> Store {
        val dir = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        return { Store(dir) { key } }
    }

    @Test fun replacementCannotInheritAddressesAfterReopeningOnlyTheSavedSetup() {
        val installed = start()
        val old = installed.tsAccounts.getValue(a).binding
        val changed = home.tsDns!!.copy(user = "different", tailnet = "changed.example")
        for (report in listOf(changed, changed.copy(user = ""), null)) {
            val open = storage()
            val store = open()
            assertTrue(store.update { Setup(home = home, routes = emptyList(), defaultRoute = DIRECT) })
            assertTrue(store.update { TsDns.publish(it, report, "Running", true) })
            val saved = open().setup.value
            val replaced = report == changed
            val account = saved.home.tailnets.single()
            if (replaced) {
                assertNull(account.homeIdentity)
                assertTrue(saved.home.tsDualList.isEmpty())
                assertTrue(account.reserved.containsAll(first))
            } else {
                assertEquals(other.homeIdentity, account.homeIdentity)
                assertEquals(first, saved.home.tsDualList)
                assertTrue(account.firstReviewPending)
                assertTrue(account.reserved.isEmpty())
            }
            val fresh = verifiedSetup(null, saved, saved.home).home
            val restarted = start(h = fresh).tsAccounts.getValue(a).copy(backendState = "Running", dns = TsDns.report(dns(a)))
            assertFalse(restarted.permitsPing(first.first().substringBefore('/'), fresh))
            assertTrue(fresh.tsDualList.isEmpty())
            assertTrue(fresh.tailnetHosts().containsAll(first))
            assertEquals(second, fresh.tailnets.single().confirmed)
            assertFalse(installed.accepts(old, 10L, fresh))
            assertNull(TsDns.publish(saved, home.tsDns, "Running", true).home.confirmedFirst())
        }
    }

    @Test fun missingOrIncompleteIdentityNeverGrantsBothUnknowns() {
        for (h in listOf(home.copy(tsDns = null), home.copy(tsDns = home.tsDns!!.copy(user = "")),
            home.copy(tailnets = listOf(other.copy(homeIdentity = null))),
            home.copy(tailnets = listOf(other.copy(homeIdentity = identity("a").copy(network = "")))))) {
            val reduced = Setup(home = h).restrictTailnets(h).home
            assertTrue(reduced.tsDualList.isEmpty())
            assertTrue(reduced.tailnets.single().reserved.containsAll(first))
            assertTrue(start(h = h).tsAccounts.getValue(a).binding.grants!!.isEmpty())
        }
    }

    @Test fun switchingServerReservesOldAddressesOnDisk() {
        val open = storage()
        val store = open()
        assertTrue(store.update { Setup(home = home, routes = emptyList(), defaultRoute = DIRECT) })
        assertEquals(TsChange.Done, store.switchTs(true, null) { it.copy(home = it.home.copy(tsControlUrl = "https://new.example", tsDns = null)) })
        val saved = open().setup.value.home
        assertTrue(saved.tsDualList.isEmpty())
        assertTrue(saved.tailnets.single().reserved.containsAll(first))
        assertEquals(second, saved.tailnets.single().confirmed)
    }

    @Test fun recoveryAndOtherStatesAreVisibleWhileDnsIsSuspended() = runBlocking {
        for (order in listOf(listOf(a, b), listOf(b, a), listOf(a))) for (backend in listOf("Running", "Stopped")) {
            if (order.size == 1 && backend == "Stopped") continue
            val f = Feed(if (order.size == 1) start(h = Home(tailscale = true)) else start())
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val read = launch(Dispatchers.IO) {
                f.send(*order.map { it to if (it == a) backend else "Running" }.toTypedArray()) {
                    entered.countDown()
                    release.await(5, TimeUnit.SECONDS)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertEquals(if (backend == "Running") 1 else 0, f.recoveries)
                assertEquals(backend, f.state.tsState)
                if (b in order) assertEquals("Running", f.state.tsAccounts[b]?.backendState)
                assertTrue(f.state.tsAccounts.values.all { it.dns == null })
            } finally { release.countDown() }
            read.join()
        }
    }

    @Test fun identityChangeRetiresOldCallbackBeforeItCanSaveOrPublish() {
        for (tag in listOf(a, b)) {
            val open = storage()
            val store = open()
            assertTrue(store.update { Setup(home = home, routes = emptyList(), defaultRoute = DIRECT) })
            val flow = MutableStateFlow(start())
            val old = flow.value.tsAccounts.getValue(tag).binding
            var atSave: TsAccountStatus? = null
            fun read(answer: () -> String) {
                TsStatusStream(flow.value.tsAccounts).read(listOf(tag).iterator(), { it },
                    { _, binding -> TsAccountStatus(binding, "Running") }, { answer() }) { report ->
                    val effects = flow.value.publishStatus(report, 10L, store.setup.value, null, null, null, null, false)
                        ?: return@read
                    flow.publishTs(effects, {
                        atSave = flow.value.tsAccounts.getValue(tag)
                        store.update(it)
                    }, {})
                }
            }
            read {
                read { dns(tag, "changed-user") }
                dns(tag)
            }
            val saved = open().setup.value.home
            val status = flow.value.tsAccounts.getValue(tag)
            assertTrue(atSave!!.binding.grants!!.isEmpty())
            assertNull(atSave!!.dns)
            assertNotSame(old, status.binding)
            assertFalse(flow.value.accepts(old, 10L, saved))
            assertTrue(status.dns!!.rules.user.startsWith("changed-"))
            assertTrue(status.binding.grants!!.isEmpty())
            assertTrue(saved.tailnets.single().reserved.containsAll(if (tag == a) first else second))
            if (tag == a) {
                assertTrue(saved.tsDns!!.user.startsWith("changed-"))
                assertEquals(second, saved.tailnets.single().confirmed)
            } else {
                assertEquals(TailnetState.Pending, saved.tailnets.single().state)
                assertEquals(first, saved.tsDualList)
            }
        }
    }

    @Test fun nativeStartChecksConsentBeforeDispatchAndAgainBeforePublishing() {
        val installed = Setup(home = Home(tailscale = true))
        var saved = Home(tailscale = false)
        var starts = 0
        assertThrows(IllegalStateException::class.java) {
            startWithGrants(installed, { saved }) { starts++ }
        }
        assertEquals(0, starts)
        saved = installed.home
        assertThrows(IllegalStateException::class.java) {
            startWithGrants(installed, { saved }) { starts++; saved = Home(tailscale = false) }
        }
        assertEquals(1, starts)
    }

    @Test fun refusedPreparationHoldsTrafficForBothRestoreAndRotation() {
        val installed = Setup(home = Home(tailscale = true))
        val saved = installed.home.copy(tailscale = false)
        fun failPreparation(gone: Boolean) = FakePool.restart(gone, null, tmp.newFolder(),
            prepare = { error("preparation failed") }, note = {}, commit = {}) { _, _ -> fail() }
        val restore = FakePool.afterFailure(tailnetRefusal(installed, saved), { true }) { failPreparation(true) }
        val rotation = FakePool.move { failPreparation(it) }
        assertEquals(FakePool.Outcome.Failed, restore)
        assertEquals(FakePool.Outcome.Kept, rotation)
        assertFalse(rotation.mustHoldTraffic(installed, installed.home))
        for (result in listOf(restore, rotation, FakePool.Outcome.Ran)) {
            assertTrue(result.mustHoldTraffic(installed, saved))
        }
        assertTrue(verifiedSetup(installed.copy(home = saved), installed, installed.home).home.tailscale)
        assertFalse(installed.copy(home = saved).restrictTailnets(installed.home).home.tailscale)
    }

    @Test fun failedDirectFilterLookupRetriesUntilSuccess() = runBlocking {
        var attempts = 0
        lateinit var retry: DirectFilterRetry
        retry = DirectFilterRetry(this, 1) { retry.result(++attempts < 2) }
        retry.result(true)
        retry.result(true)
        withTimeout(2_000) { while (retry.pending) delay(1) }
        assertEquals(2, attempts)
    }

    @Test fun firstSelfCollisionStillWithdrawsAfterExtraSignsOut() {
        val down = home.copy(tailnets = listOf(other.copy(state = TailnetState.SignedOutBlocked)))
        val status = start(h = down).tsAccounts.getValue(a).copy(backendState = "Running", dns = TsDns.report(dns(a)),
            self = self.copy(ips = listOf(first.first().removeSuffix("/32"))))
        val next = status.reserveIn(Setup(home = down)).home
        assertTrue(first.first() in next.tailnets.single().disputed)
        assertFalse(first.first() in next.tsDualList)
    }

    @Test fun failedBlockingReplacementKeepsTheAuthorizedTunnel() {
        assertTrue(ensureBlockingTunnel({ false }, { false }, { true }))
        assertTrue(ensureBlockingTunnel({ error("cannot establish") }, { false }, { true }))
        assertTrue(ensureBlockingTunnel({ true }, { error("unneeded") }, { error("unneeded") }))
        assertFalse(ensureBlockingTunnel({ false }, { false }, { false }))
    }

    @Test fun staleDnsCannotOverwriteANewerStatus() {
        val f = Feed()
        f.send(a to "Running") { f.send(a to "Stopped") }
        assertEquals("Stopped", f.state.tsState)
        assertNull(f.state.tsAccounts.getValue(a).dns)
    }

    @Test fun liveSplitDomainsOutliveTheLegacyResolverCap() {
        val names = (1..65).map { "d${it.toString().padStart(2, '0')}.example" }
        fun report(domains: List<String>) = """{"available":true,"controlURL":"https://control.example","routes":[${domains.joinToString { """{"domain":"$it."}""" }}]}"""
        val all = TsDns.report(report(names))!!
        assertEquals(TsDns.parse(report(names.take(64))), all.rules)
        assertEquals(64, all.rules.routes.size)
        assertEquals(names.toSet(), all.splitDomains)
    }

    private inner class Commands : PingWorker {
        val lock = Mutex()
        var vpn = start()
        val pinger = Pinger()
        val queue = ArrayDeque<() -> Unit>()
        var opens = 0
        var closes = 0
        lateinit var reply: (PingReply) -> Unit
        val native = PingOpener { _, callback, _ ->
            opens++
            reply = callback
            PingSession { closes++ }
        }
        val commands = TsCommands(lock, { vpn.tsAccounts[it] }, PingRunner(pinger, native, this), { native }) { _, _ -> true }
        override fun execute(f: () -> Unit) { queue.addLast(f) }
        override fun schedule(ms: Long, f: () -> Unit): () -> Unit = {}
        fun drain() { while (queue.isNotEmpty()) queue.removeFirst()() }
    }

    @Test fun removalLogoutUsesOnlyItsOwnLifecycleLockAndTimesOut() = runBlocking {
        val c = Commands()
        val owner = Any()
        var sends = 0
        c.lock.withLock(owner) {
            assertFalse(c.commands.logout(this, b, 300, Any()) { error("wrong owner") })
            assertTrue(c.commands.logout(this, b, 300, owner) {
                TsCommands.LogoutCall({ sends++; c.lock.holdsLock(owner) }, {})
            })
            assertFalse(c.commands.logout(this, b, 0, owner) { error("expired") })
            assertTrue(c.lock.holdsLock(owner))
        }
        assertEquals(1, sends)
    }

    @Test fun queuedLogoutCannotReachSameTagReplacement() = runBlocking {
        val c = Commands()
        c.lock.lock()
        var sent = 0
        val result = async(start = CoroutineStart.UNDISPATCHED) {
            c.commands.logout(this, a) { TsCommands.LogoutCall({ sent++; true }, {}) }
        }
        yield()
        c.vpn = start(2)
        c.lock.unlock()
        assertFalse(result.await())
        assertEquals(0, sent)
        assertTrue(c.commands.logout(this, a) { TsCommands.LogoutCall({ c.lock.isLocked }, {}) })
    }

    @Test fun stuckLogoutDisconnectsAndReleasesLockBeforeReturning() = runBlocking {
        val c = Commands()
        val entered = CountDownLatch(1)
        val disconnected = CountDownLatch(1)
        val allowReturn = CountDownLatch(1)
        val finished = CountDownLatch(1)
        var confirmed = false
        val worker = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val result = async(start = CoroutineStart.UNDISPATCHED) {
                c.commands.logout(worker, a, 300) {
                    TsCommands.LogoutCall({
                        entered.countDown()
                        disconnected.await(5, TimeUnit.SECONDS)
                        allowReturn.await(5, TimeUnit.SECONDS) // native cleanup can lag behind disconnect
                        finished.countDown()
                        true
                    }, { disconnected.countDown() }, { confirmed = true })
                }
            }
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            assertTrue(c.lock.isLocked)
            assertFalse(withTimeout(2_000) { result.await() })
            assertTrue("stop must be able to take the lock immediately", c.lock.tryLock())
            c.lock.unlock()
            assertEquals(0L, disconnected.count)
            assertEquals(1L, finished.count)
            withTimeout(1_000) {
                c.lock.withLock { c.vpn = VpnState() }
                c.lock.withLock { c.vpn = start(2) }
            }
            assertEquals(2, c.vpn.engine)
            allowReturn.countDown()
            assertTrue(finished.await(1, TimeUnit.SECONDS))
            assertFalse(confirmed)
        } finally {
            disconnected.countDown()
            allowReturn.countDown()
            worker.cancel()
        }
    }

    @Test fun expiredLogoutIsCancelledBeforeDispatch() = runBlocking {
        val c = Commands()
        c.lock.lock()
        var sent = 0
        val result = c.commands.logout(this, a, 25) { TsCommands.LogoutCall({ sent++; true }, {}) }
        c.lock.unlock()
        yield()
        assertFalse(result)
        assertEquals(0, sent)
    }

    @Test fun unboundPingReportsFailedStartAndClosesPreviousSession() {
        val c = Commands()
        c.commands.ping("old", ips.first(), a)
        c.drain()
        c.vpn = VpnState()
        c.commands.ping("new", ips.last(), b)
        c.drain()
        c.reply(PingReply(1.0, null, null))
        assertEquals(PingState("new", ips.last(), listOf(PingReply(null, null, "the ping didn't start")),
            done = true, timedOut = false), c.pinger.state.value)
        assertEquals(1, c.opens)
        assertEquals(1, c.closes)
    }

    @Test fun queuedPingCannotReachSameTagReplacement() {
        val c = Commands()
        c.commands.ping("peer", ips.first(), b)
        c.vpn = start(2)
        c.drain()
        assertEquals(0, c.opens)
        assertTrue(c.pinger.state.value!!.done)
    }

    @Test fun latePingReplyIsIgnoredAndOnlyItsOwnWithdrawalClosesIt() {
        val c = Commands()
        c.commands.ping("peer", ips.first(), b)
        c.drain()
        c.vpn = c.vpn.withdraw(c.vpn.tsAccounts.getValue(a).binding)
        c.commands.retireMissing()
        c.drain()
        assertEquals(0, c.closes)
        c.vpn = start(2)
        c.reply(PingReply(1.0, null, null))
        assertTrue(c.pinger.state.value!!.replies.isEmpty())
        c.commands.retireMissing()
        c.drain()
        assertTrue(c.pinger.state.value!!.done)
        assertEquals(1, c.closes)
    }
}
