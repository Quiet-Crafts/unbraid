package app.unbraid.ui.tailnets

import app.unbraid.data.*
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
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
