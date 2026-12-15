package app.unbraid

import app.unbraid.data.*
import app.unbraid.data.TailnetClaims.Reason
import app.unbraid.vpn.Compiler
import app.unbraid.ui.RestoreGate
import app.unbraid.ui.clearSource
import app.unbraid.ui.draftExits
import app.unbraid.ui.hasLocalSources
import app.unbraid.ui.tailnetCompiledApplies
import app.unbraid.ui.offlineExit
import app.unbraid.ui.otherActiveExit
import app.unbraid.ui.retargetTsExits
import app.unbraid.ui.tsExitAt
import app.unbraid.ui.tsRoutes
import app.unbraid.ui.tsServerDropsRoutes
import app.unbraid.ui.withoutTsExits
import app.unbraid.vpn.TsNode
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.LinkPicker
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class TailnetModelTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val dir by lazy { tmp.newFolder() }
    private val file get() = File(dir, "setup.bin")
    private fun store() = Store(dir) { key }
    private val single = Setup(version = VERSION, perWifi = true, home = Home(tailscale = true),
        routes = listOf(Route("exit", tsExit = "100.64.1.1")), defaultRoute = "exit")

    private fun plain(): ByteArray {
        val bytes = file.readBytes()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, 12))
        return cipher.doFinal(bytes, 12, bytes.size - 12)
    }

    private fun legacyCases(): List<Setup> {
        val server = "https://control.example"
        val headscale = Home(tailscale = true, tsControlUrl = server, subnets = listOf("192.168.10.0/24"),
            tsSuffixAllowed = "home.example", tsDns = TailnetDns(server, "home.example", "user-id",
                listOf(TsDnsRoute("internal.example", emptyList()))))
        val peer = WgPeer("Home", "", listOf("10.8.0.2/24"), "", endpoint = "", allowedIps = listOf("0.0.0.0/0"))
        val exit = Route("exit", tsExit = "100.64.1.1", tsName = "Office")
        val profile = Profile("Away", "exit", mapOf("org.example.app" to BLOCK), sites = mapOf("example.org" to "exit"))
        val wifi = Setup(version = VERSION, home = headscale, routes = listOf(exit), defaultRoute = DIRECT,
            profiles = listOf(profile), perWifi = true, onWifi = mapOf("Guest" to profile.name))
        return listOf(newSetup(), Setup(version = VERSION, home = headscale),
            wifi.copy(home = headscale.copy(wg = peer, pauseOnWifi = true, trustedWifi = listOf("Home"))),
            wifi.copy(home = Home(tailscale = false)), wifi.viewAs(profile.name),
            Setup(version = VERSION, perWifi = true, routes = emptyList(), defaultRoute = DIRECT, home = Home(tailscale = true)))
    }

    private val legacyBytes get() = javaClass.getResourceAsStream("/tailnet-3.5.5-cases.jsonl")!!.bufferedReader().use { it.readLines() }

    @Test fun legacySingleAccountShapesKeepTheirBytes() {
        val cases = legacyCases()
        assertEquals(cases.size, legacyBytes.size)
        cases.forEachIndexed { index, setup ->
            assertEquals(legacyBytes[index], oldJson.encodeToString(Setup.serializer(), setup.stamped))
        }
    }

    @Test fun singleAccountBytes() {
        assertTrue(store().update { single })
        assertArrayEquals(golden, plain())
    }

    // Decrypted setup.bin from the pre-change Store and the unchanged 0d3e3724 serializer.
    private val golden get() = javaClass.getResourceAsStream("/tailnet-3.5.5.json")!!.use { it.readBytes() }

    private val extra = TailnetAccount("b2", "Second", "https://control.example", TailnetState.Confirmed,
        TailnetIdentity("control.example", "network.example", "user-id"), listOf("100.65.1.1/32"),
        disputed = listOf("100.66.1.1/32"), reserved = listOf("100.67.1.1/32"), suffix = "private.example",
        splitDns = listOf(TsDnsRoute("internal.example", emptyList())), searchDomains = listOf("search.example"))
    private val dual = single.copy(routes = emptyList(), defaultRoute = DIRECT,
        home = single.home.copy(tailnets = listOf(extra), tsDualList = listOf("100.64.1.1/32")))
    private val named = dual.copy(routes = listOf(single.routes.single().copy(tsTailnet = extra.id, tsName = "Second")),
        defaultRoute = "exit", profiles = listOf(Profile("Other", "exit")))

    // Recorded Store.readSetup, marked and seal guards in 0d3e3724 and v3.5.1. Both use VERSION 12
    // and ignore unknown keys. Only the version is needed to exercise their decision to allow a write.
    @Serializable private class OldSetup(val version: Int = 0)
    private val oldJson = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private fun oldUpdate(write: () -> Unit): Boolean {
        val local = runCatching {
            oldJson.decodeFromString(OldSetup.serializer(), plain().decodeToString()).also { s ->
                val newer = s.version > 12
                check(!newer) { "newer format" }
            }
        }
        if (local.isFailure) return false
        write()
        return true
    }

    private fun version(bytes: ByteArray) = oldJson.decodeFromString(OldSetup.serializer(), bytes.decodeToString()).version
    private fun backupVersion(bytes: ByteArray) = version(Json.parseToJsonElement(bytes.decodeToString())
        .jsonObject.getValue("setup").toString().encodeToByteArray())

    @Test fun oldReadersRefuseDualAndReadTheOriginalBytesAfterForget() {
        assertTrue(store().update { single })
        assertTrue(oldUpdate {})
        assertTrue(store().update { dual })
        assertEquals(13, version(plain()))
        val before = file.readBytes()
        assertFalse(oldUpdate { file.writeBytes(golden) })
        assertArrayEquals(before, file.readBytes())
        assertEquals(dual, store().setup.value)
        assertTrue(store().update { it.copy(home = it.home.copy(tailnets = emptyList(), tsDualList = emptyList())) })
        assertEquals(12, version(plain()))
        assertEquals(legacyBytes.last(), plain().decodeToString())
        assertTrue(oldUpdate {})
        assertTrue(store().update { single })
        assertArrayEquals(golden, plain())
    }

    @Test fun pendingAndSignedOutKeepTheirReservationsAcrossRestart() {
        val pending = TailnetAccount("b2", "Second", suffixHistory = listOf("office.example"))
        for (account in listOf(pending, extra.copy(state = TailnetState.SignedOutBlocked))) {
            val s = dual.copy(home = Home(tailnets = listOf(account)))
            assertTrue(store().update { s })
            assertEquals(13, version(plain()))
            assertEquals(s, store().setup.value)
        }
        assertEquals(13, single.copy(home = Home(tsDualList = dual.home.tsDualList)).stamped.version)
        assertEquals(13, named.copy(home = Home()).stamped.version)
        assertEquals(2, newSetup().stamped.version)
    }

    @Test fun renamingTheExtraAccountDoesNotChangeTheEngineConfig() {
        fun config(s: Setup) = Compiler.compile(Compiler.Input(s, emptyMap(), "org.example.app", false, "", ""))
        assertNotEquals(config(dual.copy(home = single.home)), config(dual))
        val renamed = dual.copy(home = dual.home.copy(tailnets = listOf(extra.copy(label = "Renamed"))))
        assertEquals(config(dual), config(renamed))
    }

    @Test fun backupsDropPhoneSettingsAndKeepOnlyTheReference() {
        for (keys in listOf(true, false)) {
            assertEquals(12, backupVersion(Backup.export(single, "1", 0, keys)))
            for (s in listOf(dual, named)) {
                val bytes = Backup.export(s, "1", 0, keys)
                assertEquals(13, backupVersion(bytes))
                val text = bytes.decodeToString()
                assertFalse(listOf("tailnets", "tsDualList", "control.example", "private.example", "user-id",
                    "internal.example", "search.example", "100.65.1.1", "100.66.1.1").any(text::contains))
                val backup = Backup.read(bytes).setup
                assertEquals(Home(), backup.home)
                assertEquals(s.routes.map { it.tsTailnet }, backup.routes.map { it.tsTailnet })
            }
        }
        val text = Backup.export(named, "1", 0).decodeToString()
        for (invalid in listOf(text.replace("\"version\":13", "\"version\":12"), text.replace("\"b2\"", "\"../b\""))) {
            assertEquals(Backup.Reason.Invalid, assertThrows(Backup.Failed::class.java) { Backup.read(invalid.encodeToByteArray()) }.reason)
        }
    }

    @Test fun missingAccountRefusesTheEntireBackupBeforeRestore() {
        val source = named.copy(routes = named.routes + Route("other"), apps = mapOf("org.example.app" to "exit"),
            sites = mapOf("example.org" to "exit"))
        val here = dual.copy(home = Home(tailnets = listOf(extra.copy(id = "different", confirmed = listOf("100.64.1.1/32")))))
        val store = store()
        assertTrue(store.update { here })
        val before = file.readBytes()
        for (keys in listOf(false, true)) for (keep in listOf(false, true)) {
            val backup = Backup.read(Backup.export(source, "1", 0, keys))
            val gate = RestoreGate().apply { open(backup) }
            val ask = gate.ask(here, keep)!!
            val review = RestoreGate.check(ask)
            gate.answer(ask, review)
            assertFalse(gate.ready(here, keep))
            assertTrue(review.notes.single().contains("second Tailscale account"))
            assertNull(here.restoredFrom(backup.setup, if (keep) "Before" else null, 1000, keys))
            assertNull(newSetup().restoredFrom(backup.setup, null, 1000, keys))
            var taken = false
            assertFalse(store.restore(store.setup.value, backup.setup) { taken = it })
            assertFalse(taken)
        }
        assertEquals(here, store.setup.value)
        assertArrayEquals(before, file.readBytes())
        assertEquals(0L, store.restoreGeneration)
        val ordinary = Backup.read(Backup.export(single, "1", 0))
        val next = here.restoredFrom(ordinary.setup, null, 1000)!!
        assertTrue(store.restore(store.setup.value, next) { assertTrue(it) })
        assertEquals("exit", store().setup.value.defaultRoute)
        assertEquals(here.home, store().setup.value.home)
    }

    @Test fun namedExitIsNeverAFirstAccountLinkOrAKeylessServer() {
        val backup = Backup.read(Backup.export(named, "1", 0))
        val restored = dual.restoredFrom(backup.setup, null, 1000)!!
        assertFalse(restored.routes.single().keyless)
        assertNull(restored.tsExit)
        assertNamedExitBlocked(restored)
    }

    private fun assertNamedExitBlocked(setup: Setup) {
        val server = Server("Test", "relay.example", "203.0.113.9", "", 0)
        val link = WgLink(server, WgPeer("Test", "", emptyList(), "", endpoint = server.ip, allowedIps = emptyList()))
        val provider = object : Provider by Nord {
            override fun connect(loc: Location, account: String) = link
        }
        fun pick(s: Setup) = LinkPicker.pick(s, emptyMap(), null, emptyMap(),
            mapOf(provider.id to "signed-in"), emptyMap()) { id -> provider.takeIf { it.id == id } }
        val exit = setup.route("exit")!!
        assertEquals(link, pick(setup.copy(routes = listOf(exit.clearSource()))).links[exit.id])
        val result = pick(setup)
        assertEquals("This build can't use an exit node from a second Tailscale account.", result.blocked[exit.id]?.message)
        assertFalse(exit.id in result.links)
    }

    @Test fun signOutAllBlocksBeforeDeletingAndKeepsReservations() {
        val store = store()
        assertTrue(store.update { dual })
        store.registerTs("ts-b2")
        store.openTs("ts-b2", 1)
        store.writeTs("ts-b2", 1, "state")
        assertEquals(TsChange.Done, store.signOutAll().cleanup)
        assertEquals(dual.home.copy(tailnets = listOf(extra.copy(state = TailnetState.SignedOutBlocked))), store().setup.value.home)
        assertFalse(File(dir, "tailscale-more/b2").exists())
    }

    @Test fun failedBulkSaveLeavesAccountsAndCredentialsAlone() {
        val store = store()
        assertTrue(store.update { dual })
        store.registerTs("ts-b2")
        store.openTs("ts-b2", 1)
        store.writeTs("ts-b2", 1, "state")
        store.tsState = "first"
        File(dir, "setup.bin.tmp").apply { mkdir(); resolve("block").createNewFile() }
        assertEquals(TsChange.SaveFailed, store.signOutAll().cleanup)
        assertEquals(dual, store.setup.value)
        assertEquals(dual, store().setup.value)
        assertEquals("state", store.openTs("ts-b2", 2))
        assertEquals("first", store().tsState)
    }

    private fun rewrite(transform: (String) -> String) {
        val original = plain().decodeToString()
        val changed = transform(original)
        assertNotEquals(original, changed)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        file.writeBytes(cipher.iv + cipher.doFinal(changed.encodeToByteArray()))
    }

    @Test fun fullTunnelOnlyReservesCompiledHomeDestinations() {
        val peer = WgPeer("Home", "", listOf("10.8.0.2/24"), "", endpoint = "", allowedIps = listOf("0.0.0.0/0"))
        assertNull(TailnetClaims.reason("100.65.1.1/32", home = peer))
        assertEquals(Reason.WireGuard, TailnetClaims.reason("100.65.1.1/32", home = peer.copy(address = listOf("100.65.1.2/24"))))
    }

    @Test fun incompleteRouteCopiesDoNotThrowButCannotBeSaved() {
        val incomplete = named.copy(routes = listOf(named.routes.single().copy(tsExit = null)))
        assertFalse(store().update { incomplete })
        assertFalse(file.exists())
    }

    @Test fun rejectsInvalidIdsIncompleteIdentityAndUnrecordedCollisions() {
        val store = store()
        assertTrue(store.update { dual })
        val before = file.readBytes()
        fun reject(home: Home) {
            assertFalse(store.update { it.copy(home = home) })
            assertEquals(dual, store.setup.value)
            assertArrayEquals(before, file.readBytes())
        }
        fun account(a: TailnetAccount) = reject(dual.home.copy(tailnets = listOf(a)))
        for (id in listOf("", "X", "a/b", "ts-b", "a".repeat(33))) account(extra.copy(id = id))
        account(extra.copy(identity = null))
        account(extra.copy(identity = extra.identity!!.copy(user = "")))
        account(extra.copy(confirmed = listOf("100.64.1.0/24")))
        reject(dual.home.copy(tsDualList = extra.confirmed))
        reject(dual.home.copy(tailnets = listOf(extra, extra)))
    }

    @Test fun extraSignOutSavesBeforeDeletingEvenAfterRestart() {
        val store = store()
        assertTrue(store.update { dual })
        store.tsState = "first"
        store.registerTs("ts-b2")
        store.openTs("ts-b2", 1)
        store.writeTs("ts-b2", 1, "state")
        val restarted = store()
        val tmp = File(dir, "setup.bin.tmp").apply { mkdir(); resolve("block").createNewFile() }
        assertEquals(TsChange.SaveFailed, restarted.signOutTailnet(extra.id))
        assertEquals(dual, restarted.setup.value)
        assertEquals(dual, store().setup.value)
        restarted.registerTs("ts-b2")
        assertEquals("state", restarted.openTs("ts-b2", 1))
        assertTrue(tmp.deleteRecursively())
        assertEquals(TsChange.Done, restarted.signOutTailnet(extra.id))
        assertEquals("first", store().tsState)
        assertEquals(dual.home.copy(tailnets = listOf(extra.copy(state = TailnetState.SignedOutBlocked))), store().setup.value.home)
        assertFalse(File(dir, "tailscale-more/b2").exists())
        assertThrows(IllegalArgumentException::class.java) { restarted.writeTs("ts-b2", 1, "late") }
    }

    @Test fun addUsesRandomIdsAndRemovesAnOrphanBeforeRegistration() {
        val uuid = java.util.UUID.randomUUID()
        val id = uuid.toString().replace("-", "")
        val old = store()
        old.registerTs("ts-$id")
        old.openTs("ts-$id", 1)
        old.writeTs("ts-$id", 1, "leftover")
        old.setTsMethod("ts-$id", "old")
        val fresh = store()
        val added = fresh.addTailnet("Second", uuid = uuid)!!
        assertEquals(id, added.id)
        assertEquals(added, store().setup.value.home.tailnets.single())
        assertEquals("", fresh.openTs("ts-$id", 1))
        assertNull(fresh.tsMethod("ts-$id"))
        assertNull(fresh.addTailnet("Third"))
        val ids = List(3) { Store(tmp.newFolder()) { key }.addTailnet("Second")!!.id }
        assertEquals(3, ids.distinct().size)
        assertTrue(ids.all { tailnetId.matches(it) && it.length == 32 })
    }

    private val first = single.routes.single().copy(id = "first")
    private val second = named.routes.single()
    private val mixed = named.copy(routes = listOf(second, first),
        apps = mapOf("org.example.one" to first.id, "org.example.two" to second.id),
        sites = mapOf("one.example" to first.id, "two.example" to second.id)).let {
            it.copy(profiles = listOf(Profile("Other", second.id, it.apps, listOf(first.id, second.id), it.sites)))
        }

    @Test fun firstAccountRemovalPreservesOtherDefaultsAndAssignmentsOnDisk() {
        assertEquals(setOf(first.id), mixed.tsRoutes)
        assertNull(mixed.refusesRemoving(mixed.tsRoutes, "Tailscale"))
        assertNotNull(mixed.copy(defaultRoute = first.id).refusesRemoving(mixed.tsRoutes, "Tailscale"))
        assertNotNull(mixed.copy(profiles = listOf(Profile("Other", first.id))).refusesRemoving(mixed.tsRoutes, "Tailscale"))
        val url = "https://new.example"
        assertFalse(tsServerDropsRoutes(url, null, named.tsRoutes))
        assertTrue(tsServerDropsRoutes(url, null, mixed.tsRoutes))
        for (switch in listOf(false, true)) {
            val store = store()
            assertTrue(store.update { mixed })
            val gone = { s: Setup -> s.tsRoutes }
            assertNull(store.reserve(gone, "Tailscale"))
            val result = if (switch) store.switchTs(true, null) { it.withoutTsExits().copy(home = it.home.copy(tsControlUrl = url)) }
                else store.signOutTs { it.withoutTsExits().copy(home = it.home.copy(tailscale = false)) }
            assertEquals(TsChange.Done, result)
            store.unreserve(gone)
            val after = store().setup.value
            assertEquals(listOf(second), after.routes)
            for (p in listOf(after.live, after.profiles.single())) {
                assertEquals(second.id, p.defaultRoute)
                assertEquals(mapOf("org.example.two" to second.id), p.apps)
                assertEquals(mapOf("two.example" to second.id), p.sites)
            }
            assertEquals(listOf(second.id), after.profiles.single().added)
        }
    }

    @Test fun sameIpDoesNotSelectCountLockOrRetargetAnExtraExit() {
        val ip = first.tsExit!!
        assertNull(named.tsExitAt(ip))
        assertEquals(first, mixed.tsExitAt(ip))
        assertEquals(1, mixed.routes.count { it.exitsThrough(ip) })
        assertNull(named.otherActiveExit("100.65.1.2"))
        assertEquals(first, mixed.otherActiveExit("100.65.1.2"))
        assertEquals(listOf(first), mixed.draftExits(mixed.profiles.single().own))
        assertTrue(named.draftExits(named.profiles.single().own).isEmpty())
        val changed = mixed.retargetTsExits("100.65.1.2", "New")
        assertEquals(second, changed.route(second.id))
        assertEquals(first.copy(tsExit = "100.65.1.2", tsName = "New"), changed.route(first.id))
        assertEquals(mixed.profiles, changed.profiles)
        val node = TsNode("Offline", ip, false)
        val server = Server("Offline", ip, "", "", 0)
        val vpn = VpnState(tsState = "Running", tsExitNodes = listOf(node), servers = mapOf(first.id to server, second.id to server))
        assertNull(offlineExit(vpn, second))
        assertEquals(node, offlineExit(vpn, first))
    }

    @Test fun removingFirstAccountDoesNotTriggerSignOutAllOrClaimTheOtherExitForDns() {
        val remaining = dual.copy(home = dual.home.copy(tailscale = false))
        assertTrue(remaining.hasLocalSources)
        assertFalse(remaining.copy(home = Home()).hasLocalSources)
        val rule = DnsRule("example.org", DnsRules.TAILNET_DNS, DnsRules.VIA_EXIT)
        val running = VpnState(phase = VpnState.Phase.On, tsState = "Running")
        assertFalse(tailnetCompiledApplies(rule, named, running))
        assertTrue(tailnetCompiledApplies(rule, single, running))
    }

    private val claims = extra.confirmed + extra.disputed + extra.reserved + dual.home.tsDualList

    private fun repaired(expected: List<String> = claims, initial: Setup = mixed, damage: (String) -> String): Setup {
        assertTrue(store().update { initial })
        rewrite(damage)
        val original = file.readBytes()
        val reopened = store()
        assertFalse(reopened.unreadable.value)
        assertTrue(reopened.tailnetReadProblem)
        assertArrayEquals(original, file.readBytes())
        val setup = reopened.setup.value
        assertEquals(setOf(first.id), setup.tsRoutes)
        assertTrue(setup.perWifi)
        assertTrue(reopened.update { it.copy(perWifi = false) })
        val saved = store()
        assertFalse(saved.tailnetReadProblem)
        assertEquals(setup.copy(perWifi = false), saved.setup.value)
        assertTrue(setup.validTailnets())
        assertFalse(setup.route(second.id)!!.keyless)
        assertNamedExitBlocked(setup)

        saved.tsState = "first"
        assertEquals(TsChange.Done, saved.signOutTs { it.withoutTsExits().copy(home = it.home.copy(tailscale = false)) })
        val signedOut = store()
        assertEquals("", signedOut.tsState)
        assertEquals(listOf(setup.route(second.id)), signedOut.setup.value.routes)
        signedOut.tsState = "first again"
        assertEquals(TsChange.Done, signedOut.signOutAll().cleanup)
        val restarted = store()
        assertEquals("", restarted.tsState)
        assertFalse(restarted.tailnetReadProblem)
        val after = restarted.setup.value
        assertNamedExitBlocked(after)
        assertEquals(setup.home.tsDualList, after.home.tsDualList)
        assertEquals(setup.home.tailnets.map { it.copy(state = TailnetState.SignedOutBlocked) }, after.home.tailnets)
        val refused = after.home.tailnets.flatMap { it.reserved + it.disputed }.toSet()
        val required = if (setup.home == mixed.home) extra.reserved + extra.disputed else expected
        assertEquals(required.toSet(), refused)
        for (address in required) assertEquals(Reason.Disputed, TailnetClaims.reason(address, disputed = refused))
        return setup
    }

    private fun repairedAccount(expected: List<String> = claims, damage: (String) -> String): TailnetAccount {
        val home = repaired(expected, damage = damage).home
        val account = home.tailnets.single()
        assertEquals(TailnetState.SignedOutBlocked, account.state)
        assertTrue(account.confirmed.isEmpty())
        assertTrue(home.tsDualList.isEmpty())
        return account
    }

    @Test fun damagedAddressesKeepOnlyValidReservationsAndAllowEditsAndSignOut() {
        for (address in claims) {
            repairedAccount(claims - address) { it.replace(address, address.replace("/32", "/24")) }
        }
        repairedAccount { it.replace("\"100.65.1.1/32\"", "\"100.65.1.1/32\",{}") }
        repairedAccount { it.replace("Confirmed", "Unknown") }
    }

    @Test fun damagedAccountIdAndLabelAllowEditsAndSignOut() {
        val setup = repaired { it.replace("b2", "../bad") }
        assertTrue(setup.missingTailnet(setup))
        assertEquals(TailnetState.SignedOutBlocked, setup.home.tailnets.single().state)
        repairedAccount { it.replace("\"label\":\"Second\"", "\"label\":\" \"") }
    }

    @Test fun incompleteIdentityAllowsEditsAndSignOut() {
        assertNull(repairedAccount { it.replace("user-id", "") }.identity)
        assertNull(repairedAccount { it.replace(",\"user\":\"user-id\"", "") }.identity)
    }

    @Test fun damagedReferencesStayUnassignedAndAllowEditsAndSignOut() {
        for (bad in listOf("{}", "\"\"", "\"../bad\"")) {
            val setup = repaired { it.replace("\"tsTailnet\":\"b2\"", "\"tsTailnet\":$bad") }
            assertTrue(setup.missingTailnet(setup))
        }
    }

    @Test fun malformedReferenceWithoutAnySavedAccountStaysBlocked() {
        val setup = repaired(emptyList(), mixed.copy(home = single.home)) {
            it.replace("\"tsTailnet\":\"b2\"", "\"tsTailnet\":{}")
        }
        assertTrue(setup.home.tailnets.isEmpty())
        assertTrue(setup.missingTailnet(setup))
    }

    @Test fun roundOneKeylessNamedExitAllowsEditsAndSignOut() {
        val setup = repaired { it.replaceFirst("\"keyless\":false", "\"keyless\":true") }
        assertEquals(second, setup.route(second.id))
    }

    @Test fun signOutPersistsTheBlockEvenIfDeletionFails() {
        val store = store()
        assertTrue(store.update { dual })
        store.registerTs("ts-b2")
        store.openTs("ts-b2", 1)
        store.writeTs("ts-b2", 1, "state")
        val folder = File(dir, "tailscale-more/b2")
        assertTrue(folder.setWritable(false))
        try {
            assertEquals(TsChange.DeleteFailed, store.signOutTailnet(extra.id))
            assertTrue(File(folder, "state.bin").exists())
            assertEquals(extra.copy(state = TailnetState.SignedOutBlocked), store().setup.value.home.tailnets.single())
        } finally { assertTrue(folder.setWritable(true)) }
        assertEquals(TsChange.Done, store().signOutTailnet(extra.id))
        assertFalse(folder.exists())
    }

    @Test fun explicitReplacementClearsTheWholeSource() {
        val peer = WgPeer("Home", "", listOf("10.8.0.2/24"), "", endpoint = "", allowedIps = listOf("0.0.0.0/0"))
        val loc = Location("nord")
        val provider = second.clearSource(loc)
        assertEquals(Route(second.id, loc), provider)
        val own = second.clearSource().copy(wg = peer, own = "server")
        val draft = second.clearSource().copy(tsExit = first.tsExit, tsName = "First")
        assertTrue(draft.firstAccountExit)
        for (route in listOf(provider, own, draft)) {
            assertNull(route.tsTailnet)
            assertTrue(store().update { named.imported(second.id, route, false) })
            assertEquals(route, store().setup.value.routes.single())
        }
    }

    @Test fun addRefusesEvenAnUnusedExitBeforeWritingAnyAccount() {
        val store = store()
        assertTrue(store.update { single.copy(defaultRoute = DIRECT) })
        val before = file.readBytes()
        assertNull(store.addTailnet("Other"))
        assertArrayEquals(before, file.readBytes())
        assertTrue(store.setup.value.home.tailnets.isEmpty())
    }

    @Test fun addReportsOverlappingHomeWireGuardBeforeCreatingAnAccount() {
        val store = store()
        val peer = WgPeer("Home", "", listOf("10.8.0.2/24"), "", endpoint = "", allowedIps = listOf("100.72.0.0/24"))
        assertTrue(store.update { Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(wg = peer)) })
        assertEquals(TailnetProblem.WireGuard, store.addTailnetProblem())
        assertNull(store.addTailnet("Other"))
        assertTrue(store.setup.value.home.tailnets.isEmpty())
        assertTrue(store.update { it.copy(home = Home(wg = peer.copy(allowedIps = listOf("0.0.0.0/0")))) })
        assertNull(store.addTailnetProblem())
    }

    @Test fun aTemporaryExitAndAddExcludeEachOtherInEitherOrder() {
        val store = store()
        val note = Store.TsTestNote.Recorded("")
        assertTrue(store.saveTsTestFrom(note))
        assertEquals(TailnetProblem.SpeedTest, store.addTailnetProblem())
        assertNull(store.addTailnet("Other"))
        assertTrue(store.clearTsTestFrom(note))
        assertNull(store.addTailnetProblem())
        assertNotNull(store.addTailnet("Other"))
        assertFalse(store.saveTsTestFrom(note))
        assertNull(store.tsTestFrom)
    }

    @Test fun rawAddressesAndClaimReasons() {
        val disputed = TailnetClaims.disputed(listOf("100.65.1.1", "100.66.1.1", "::1"),
            listOf("100.65.1.2", "100.66.1.1/32", "::1"))
        assertEquals(setOf("100.66.1.1/32"), disputed)
        val wg = WgPeer("", "", listOf("100.67.1.1/24"), "", endpoint = "", allowedIps = listOf("100.68.0.0/16"))
        fun reason(ip: String) = TailnetClaims.reason(ip, setOf("100.65.1.1"), wg, disputed)
        assertNull(reason("100.64.0.0/32"))
        assertNull(reason("100.127.255.255/32"))
        for (bad in listOf("100.64.0.1/24", "100.064.0.1", "100.64.0.256", "::1", "100.64.0.1/32 "))
            assertEquals(Reason.InvalidAddress, reason(bad))
        assertEquals(Reason.OutsideTailnet, reason("100.63.255.255"))
        assertEquals(Reason.OutsideTailnet, reason("100.128.0.0"))
        assertEquals(Reason.Resolver, reason("100.100.100.100/32"))
        assertEquals(Reason.Self, reason("100.65.1.1/32"))
        assertEquals(Reason.Disputed, reason("100.66.1.1"))
        assertNull(reason("100.67.1.2")) // Allowed private destinations supersede the interface fallback.
        assertEquals(Reason.WireGuard, reason("100.68.255.255"))
        Compiler.FAKE_RANGES.forEach { assertEquals(Reason.Fake, reason(it.substringBefore('/'))) }
        assertEquals(Reason.Tunnel, reason(Compiler.TUN_DNS))
    }

    @Test fun sealedOrphanFromAnOlderResetDoesNotAffectTheFirstAccount() {
        val oldKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val old = Store(dir) { oldKey }
        old.registerTs("ts-old")
        old.openTs("ts-old", 1)
        old.writeTs("ts-old", 1, "old state")
        val orphan = File(dir, "tailscale-more/old/state.bin")
        assertTrue(orphan.isFile)
        val fresh = Store(dir) { create -> check(create); key }
        fresh.tsState = "current state"
        assertTrue(fresh.update { single })
        val restarted = store()
        assertFalse(restarted.unreadable.value)
        assertEquals(single, restarted.setup.value)
        assertEquals("current state", restarted.tsState)
        assertThrows(IllegalArgumentException::class.java) { restarted.openTs("ts-old", 2) }
        assertTrue(orphan.isFile)
        restarted.signOutAll()
        assertFalse(orphan.exists())
    }

    @Test fun orphanDoesNotPreventFirstSave() {
        val orphan = File(dir, "tailscale-more/old/state.bin")
        orphan.parentFile!!.mkdirs()
        orphan.writeText("unreadable")
        val s = Store(dir) { create -> check(create); key }
        assertTrue(s.update { single })
        assertFalse(s.unreadable.value)
        assertThrows(IllegalArgumentException::class.java) { s.openTs("ts-old", 1) }
        s.signOutAll()
        assertFalse(orphan.exists())
    }
}
