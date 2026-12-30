package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.ExpressVpn
import app.unbraid.data.InstallState
import app.unbraid.data.Ivpn
import app.unbraid.data.KeyProvider
import app.unbraid.data.Link
import app.unbraid.data.Mullvad
import app.unbraid.data.Nord
import app.unbraid.data.OvpnLink
import app.unbraid.data.OvpnProfile
import app.unbraid.data.Pia
import app.unbraid.data.Server
import app.unbraid.data.WgLink
import app.unbraid.data.Windscribe
import app.unbraid.data.checkedApps
import app.unbraid.data.Filter
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.NordApi
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.VERSION
import app.unbraid.data.WgPeer
import app.unbraid.data.newSetup
import app.unbraid.data.UpdateState
import app.unbraid.data.Release
import app.unbraid.support.NudgeState
import app.unbraid.ui.pickExit
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class StoreTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private val installedSigner = AppIdentity("ab".repeat(32), emptySet())

    /** No note yet (a first start, or an update from a version without it) means off, as Android itself answers then. */
    @Test fun theBlockSettingIsNotedForTheNextStart() {
        val dir = tmp.newFolder()
        assertFalse(Store(dir) { key }.blockOn)
        Store(dir) { key }.blockOn = true
        assertTrue(Store(dir) { key }.blockOn)
        Store(dir) { key }.blockOn = false
        assertFalse(Store(dir) { key }.blockOn)
        File(dir, "blockon").run { assertTrue(delete()); assertTrue(mkdir()) }
        assertFalse("an unreadable note never stops a connection", Store(dir) { key }.blockOn)
    }

    @Test fun anUnreadableTailscaleTestNoteStillMeansRecoveryIsPending() {
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        val note = File(dir, "tstest")
        assertNull(store.tsTestFrom)
        assertTrue(note.mkdir())
        note.resolve("fixture").writeText("x")
        assertEquals("", store.tsTestFrom)
        assertTrue(note.isDirectory)
    }

    @Test fun anUnrecognizedTailscaleTestNoteIsNotUsedAsANodeHint() {
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        val note = File(dir, "tstest")
        for (contents in listOf("1", "", "unexpected")) {
            note.writeText(contents)
            assertEquals("", store.tsTestFrom)
        }
        note.writeText("configured-node\nstable-node")
        assertEquals("configured-node\nstable-node", store.tsTestFrom)
        assertTrue(note.delete())
        assertNull(store.tsTestFrom)
    }

    @Test fun aTailscaleTestCanVerifyOnlyItsOwnSavedNote() {
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        val record = Store.TsTestNote.Recorded("configured-node\nstable-node")
        val other = Store.TsTestNote.Recorded("other-node\nother-id")
        val staging = File(dir, "tstest.tmp")
        assertTrue(staging.mkdir())
        staging.resolve("fixture").writeText("x")
        assertFalse(store.saveTsTestFrom(record))
        assertNull(store.tsTestFrom)
        assertTrue(staging.deleteRecursively())
        assertTrue(store.saveTsTestFrom(record))
        assertEquals(record, store.tsTestNote())
        assertFalse(store.saveTsTestFrom(other))
        assertFalse(store.clearTsTestFrom(other))
        assertEquals(record, Store(dir) { key }.tsTestNote())
        assertTrue(store.clearTsTestFrom(record))
        assertNull(store.tsTestFrom)
    }

    @Test fun anUnreadableNoteCannotBeMistakenForAVerifiedWriteOrClear() {
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        val note = File(dir, "tstest")
        assertTrue(note.mkdir())
        note.resolve("fixture").writeText("x")
        assertFalse(store.saveTsTestFrom(Store.TsTestNote.Recorded("")))
        assertFalse(store.clearTsTestFrom(Store.TsTestNote.Unreadable))
        assertEquals(Store.TsTestNote.Unreadable, store.tsTestNote())
    }

    @Test fun aCorruptedRecoveryNoteStaysPendingWhenTheStoreReopens() {
        val dir = tmp.newFolder()
        val note = Store.TsTestNote.Recorded("configured-node\nstable-node")
        assertTrue(Store(dir) { key }.saveTsTestFrom(note))
        File(dir, "tstest").writeBytes(byteArrayOf(0xc3.toByte(), 0x28)) // Malformed UTF-8.

        val reopened = Store(dir) { key }
        val pending = reopened.tsTestNote()
        assertEquals(Store.TsTestNote.Unreadable, pending)
        assertEquals("", reopened.tsTestFrom)
        assertFalse(reopened.clearTsTestFrom(note))

        // After restoring the configured exit, recovery can clear the corrupt note it observed.
        assertTrue(reopened.clearTsTestFrom(pending))
        assertNull(Store(dir) { key }.tsTestFrom)
    }

    @Test fun accountReplacementIsPublishedOnlyAfterItIsSaved() = runBlocking {
        val dir = tmp.newFolder()
        val store = Store(dir) { key }
        val old = mapOf("ivpn" to "staged", "nord" to "unrelated")
        val next = old + ("ivpn" to "promoted")
        old.forEach { (id, blob) -> assertTrue(store.account(id, blob)) }
        val seen = mutableListOf<Map<String, String>>()
        val collect = launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            store.accounts.collect { seen += it }
        }
        try {
            val temp = File(dir, "accounts.bin.tmp")
            assertTrue(temp.mkdir())
            temp.resolve("block").writeText("x")
            assertFalse(store.replaceAccount("ivpn", "staged", "failed"))
            assertEquals(listOf(old), seen)
            assertEquals(old, Store(dir) { key }.accounts.value)
            assertTrue(store.unsaved.value)

            assertTrue(temp.deleteRecursively())
            assertFalse(store.replaceAccount("ivpn", "stale", "wrong"))
            assertEquals(listOf(old), seen)
            assertTrue(store.replaceAccount("ivpn", "staged", "promoted"))
            assertEquals(listOf(old, next), seen)
            assertEquals(next, Store(dir) { key }.accounts.value)
            assertFalse(store.unsaved.value)
        } finally { collect.cancelAndJoin() }
    }

    private fun legacy(dir: File, setup: Setup): Store {
        val file = File(dir, "setup.bin")
        file.writeBytes(sealed(NordApi.json.encodeToString(Setup.serializer(), setup)))
        assertTrue(file.setLastModified(100_000))
        return Store(dir) { key }
    }

    @Test fun openingAnOldLocalGrantAuthorizesNothingByItself() {
        val dir = tmp.newFolder()
        File(dir, "setup.bin").writeBytes(sealed("""{"version":2,"apps":{"local.mail":"direct"}}"""))
        val old = Store(dir) { key }
        assertFalse(File(dir, "local-app-upgrade.done").exists())
        assertEquals("direct", old.setup.value.apps["local.mail"])
        assertTrue(old.setup.value.appSigners.isEmpty())
    }

    @Test fun installedLocalGrantsKeepTheirRoutesAcrossTheUpgrade() {
        val dir = tmp.newFolder()
        val original = Setup(version = 2, apps = mapOf("local.mail" to DIRECT, "local.blocked" to BLOCK,
            "local.absent" to DIRECT, "local.unsigned" to "nl", "local.later" to "nl", "local.gone" to "missing"),
            profiles = listOf(Profile("Work", "nl", mapOf("local.mail" to "nl", "local.work" to "nl"))),
            prefs = Prefs(filter = Filter("adguard", apps = mapOf("local.mail" to false))))
        val store = legacy(dir, original)
        val looked = mutableListOf<String>()
        store.bindLocalAppChoices({ 110_000 }) { pkg ->
            looked += pkg
            when (pkg) {
                "local.absent" -> InstallState.Absent
                "local.unsigned" -> InstallState.Present(70_000, null)
                "local.later" -> InstallState.Present(105_000, installedSigner)
                else -> InstallState.Present(70_000, installedSigner)
            }
        }
        val saved = store.setup.value
        assertEquals(listOf("local.absent", "local.later", "local.mail", "local.unsigned", "local.work"), looked.sorted())
        assertEquals(mapOf("local.mail" to installedSigner.current), saved.appSigners)
        assertEquals(setOf("local.mail", "local.work"), saved.profiles.single().appSigners.keys)
        assertEquals(DIRECT, saved.checkedApps { installedSigner }.apps["local.mail"])
        assertEquals("nl", saved.profiles.single().checkedApps { installedSigner }.apps["local.work"])
        assertEquals(BLOCK, saved.checkedApps { AppIdentity("cd".repeat(32), emptySet()) }.apps["local.mail"])
        assertEquals(original.prefs.filter, saved.prefs.filter)
        val reopened = Store(dir) { key }
        reopened.bindLocalAppChoices({ error("no second opportunity") }) { error("no signer read") }
        assertEquals(saved, reopened.setup.value)
        assertEquals(BLOCK, saved.checkedApps { installedSigner }.apps["local.absent"])
    }

    @Test fun anUpgradeCannotAdoptRestoredRowsOrKnownConflicts() {
        val pkg = "local.mail"
        val other = "local.other"
        val old = Setup(version = 4, apps = mapOf(pkg to DIRECT, other to "nl"), waiting = setOf(pkg), waitingUntil = 50_000,
            profiles = listOf(Profile("Work", "nl", mapOf(other to DIRECT), appSigners = mapOf(other to "cd".repeat(32)))))
        val s = legacy(tmp.newFolder(), old)
        s.bindLocalAppChoices({ 110_000 }) { assertEquals(other, it); InstallState.Present(40_000, installedSigner) }
        assertTrue(s.setup.value.appSigners.isEmpty())
        assertEquals(old.profiles.single().appSigners, s.setup.value.profiles.single().appSigners)
        assertEquals(old.waiting, s.setup.value.waiting)
        val restored = legacy(tmp.newFolder(), old.copy(waiting = emptySet()))
        restored.bindLocalAppChoices({ 110_000 }) {
            val expected = restored.setup.value
            restored.restore(expected, expected.copy(defaultRoute = DIRECT)) { ok -> assertTrue(ok) }
            InstallState.Present(40_000, installedSigner)
        }
        assertTrue(restored.setup.value.appSigners.isEmpty())
        assertEquals(DIRECT, restored.setup.value.defaultRoute)
        val clean = Store(tmp.newFolder()) { key }
        clean.restore(clean.setup.value, old.copy(version = VERSION)) { ok -> assertTrue(ok) }
        clean.bindLocalAppChoices({ error("fresh restore has no local legacy evidence") }) { error("no signer read") }
        assertTrue(clean.setup.value.appSigners.isEmpty())
    }

    @Test fun anUpgradeInterruptedBeforeItsSaveRunsAgainAtTheNextStart() {
        val dir = tmp.newFolder()
        legacy(dir, Setup(version = 3, apps = mapOf("local.mail" to DIRECT))) // the process ends before any signer is read
        val next = Store(dir) { key }
        assertTrue(next.setup.value.appSigners.isEmpty())
        next.bindLocalAppChoices({ 110_000 }) { InstallState.Present(40_000, installedSigner) }
        assertEquals(mapOf("local.mail" to installedSigner.current), next.setup.value.appSigners)
        assertEquals(next.setup.value, Store(dir) { key }.setup.value)
    }

    @Test fun anUnwritableUpgradeGrantsNothingAndIsTriedAgain() {
        val dir = tmp.newFolder()
        val s = legacy(dir, Setup(version = 3, apps = mapOf("local.mail" to DIRECT)))
        val file = File(dir, "setup.bin")
        val backup = file.readBytes()
        s.bindLocalAppChoices({ 110_000 }) {
            assertTrue(file.delete()); assertTrue(file.mkdir())
            InstallState.Present(40_000, installedSigner)
        }
        assertTrue(s.setup.value.appSigners.isEmpty())
        assertTrue(file.delete()); file.writeBytes(backup)
        // In the same run, a user's edit in between is kept.
        s.update { it.copy(defaultRoute = DIRECT) }
        s.bindLocalAppChoices({ 110_000 }) { InstallState.Present(40_000, installedSigner) }
        assertEquals(mapOf("local.mail" to installedSigner.current), s.setup.value.appSigners)
        assertEquals(DIRECT, s.setup.value.defaultRoute)
        assertEquals(s.setup.value, Store(dir) { key }.setup.value)
    }

    @Test fun anAppAndroidDoesNotAnswerForIsAskedAgainInTheSameLook() {
        val dir = tmp.newFolder()
        val s = legacy(dir, Setup(version = 4, apps = mapOf("local.mail" to DIRECT, "local.chat" to DIRECT, "local.gone" to DIRECT)))
        val asked = mutableListOf<String>()
        s.bindLocalAppChoices({ 110_000 }) { pkg ->
            asked += pkg
            when {
                pkg == "local.gone" -> InstallState.Absent
                pkg == "local.chat" && asked.count { it == pkg } < 3 -> InstallState.Unknown
                else -> InstallState.Present(40_000, installedSigner)
            }
        }
        assertEquals(setOf("local.mail", "local.chat"), s.setup.value.appSigners.keys)
        assertEquals(1, asked.count { it == "local.gone" })
        s.bindLocalAppChoices({ error("settled") }) { error("no second look") }
        Store(dir) { key }.bindLocalAppChoices({ error("settled") }) { error("no second look") }
    }

    @Test fun aFailedSaveNeverLooksAtTheAppsTwice() {
        val dir = tmp.newFolder()
        val s = legacy(dir, Setup(version = 4, apps = mapOf("local.mail" to DIRECT, "local.later" to DIRECT)))
        val file = File(dir, "setup.bin")
        s.bindLocalAppChoices({ 110_000 }) {
            file.delete(); file.mkdir()
            if (it == "local.later") InstallState.Absent else InstallState.Present(40_000, installedSigner)
        }
        assertTrue(file.delete())
        s.bindLocalAppChoices({ error("dates are known") }) { error("no second look") }
        assertEquals(setOf("local.mail"), s.setup.value.appSigners.keys)
    }

    @Test fun aRetriedUpgradeKeepsTheFirstInstallationDateLimit() {
        val dir = tmp.newFolder()
        val s = legacy(dir, Setup(version = 4, apps = mapOf("local.mail" to DIRECT, "local.old" to DIRECT)))
        val file = File(dir, "setup.bin")
        val backup = file.readBytes()
        fun state(pkg: String) = InstallState.Present(if (pkg == "local.old") 40_000 else 95_000, installedSigner)
        s.bindLocalAppChoices({ 90_000 }) { if (file.isFile) { file.delete(); file.mkdir() }; state(it) } // the save fails, the process ends
        assertTrue(file.delete()); file.writeBytes(backup); assertTrue(file.setLastModified(200_000))
        val next = Store(dir) { key }
        next.bindLocalAppChoices({ 300_000 }, ::state) // unbraid updated again, the old file's date moved
        assertEquals(setOf("local.old"), next.setup.value.appSigners.keys)
    }

    @Test fun anUpgradeInterruptedInItsFirstLookStillKeepsThatLimit() {
        val dir = tmp.newFolder()
        val s = legacy(dir, Setup(version = 4, apps = mapOf("local.mail" to DIRECT)))
        runCatching { s.bindLocalAppChoices({ 90_000 }) { error("the process ends") } }
        val next = Store(dir) { key }
        next.bindLocalAppChoices({ 300_000 }) { InstallState.Present(95_000, installedSigner) }
        assertTrue(next.setup.value.appSigners.isEmpty())
        Store(dir) { key }.bindLocalAppChoices({ error("settled") }) { error("no signer read") }
    }

    @Test fun anAcceptedRestoreEndsTheUpgradeEvenUnsaved() {
        val dir = tmp.newFolder()
        val s = legacy(dir, Setup(version = 4, apps = mapOf("local.mail" to DIRECT)))
        val file = File(dir, "setup.bin")
        val backup = file.readBytes()
        assertTrue(file.delete()); assertTrue(file.mkdir())
        val before = s.setup.value
        assertFalse(s.restore(before, before.copy(apps = mapOf("local.mail" to BLOCK))) { assertTrue(it) })
        assertTrue(file.delete()); file.writeBytes(backup); assertTrue(file.setLastModified(100_000))
        val next = Store(dir) { key }
        next.bindLocalAppChoices({ error("over") }) { error("no signer read") }
        assertTrue(next.setup.value.appSigners.isEmpty())
    }

    @Test fun unreliableInstallAndUpdateDatesCannotAuthorizeAnUnsignedGrant() {
        val old = Setup(version = 4, apps = mapOf("local.mail" to DIRECT))
        for ((updated, first, observed) in listOf(Triple(null, 10L, 200_000L), Triple(80_000L, 85_000L, 200_000L),
            Triple(Long.MAX_VALUE, 10L, 200_000L), Triple(80_000L, 10L, 70_000L), Triple(80_000L, null, 200_000L))) {
            val s = legacy(tmp.newFolder(), old)
            s.bindLocalAppChoices({ updated }) { InstallState.Present(first, installedSigner, observed) }
            assertEquals(BLOCK, s.setup.value.checkedApps { installedSigner }.apps["local.mail"])
        }
        // Android reports milliseconds. A tie at either cutoff still identifies an installed copy for this upgrade.
        for ((updated, first) in listOf(110_000L to 100_000L, 80_000L to 80_000L)) {
            val s = legacy(tmp.newFolder(), old)
            s.bindLocalAppChoices({ updated }) { InstallState.Present(first, installedSigner, 200_000L) }
            assertEquals(DIRECT, s.setup.value.checkedApps { installedSigner }.apps["local.mail"])
        }
    }

    @Test fun onlyAnAcceptedChangedRestorePublishesANewPolicyGeneration() {
        val store = Store(tmp.newFolder()) { key }
        val (initial, epoch) = store.policySnapshot()
        assertTrue(store.update { it.copy(defaultRoute = "first") })
        val edited = store.setup.value
        assertEquals(edited to epoch, store.policySnapshot())
        val other = edited.copy(defaultRoute = "restored")
        assertFalse(store.restore(initial, other) { assertFalse(it) })
        assertTrue(store.restore(edited, edited) { assertTrue(it) })
        assertEquals(edited to epoch, store.policySnapshot())
        assertTrue(store.restore(edited, other) { assertTrue(it) })
        assertEquals(store.setup.value to epoch + 1, store.policySnapshot())
        val back = store.setup.value
        assertTrue(store.restore(back, edited) { assertTrue(it) })
        assertEquals(edited to epoch + 2, store.policySnapshot())
        assertEquals(epoch + 2, store.restores.value)
    }

    /** NetBird's last map belongs to one account: another one (another server or device key) never gets it. */
    @Test fun netbirdMapIsBoundToItsAccount() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val a = app.unbraid.data.Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "A".repeat(43) + "=")
        val b = a.copy(nbPrivateKey = "B".repeat(43) + "=")
        assertNotEquals(a.nbAccount, b.nbAccount)
        assertFalse(a.nbAccount!!.contains("AAAA"))
        assertNull(a.copy(nbPrivateKey = null).nbAccount)
        assertTrue(s.saveNbMap(a.nbAccount!!, "{\"state\":\"running\"}"))
        assertEquals("{\"state\":\"running\"}", Store(dir) { key }.nbMap(a.nbAccount))
        assertNull(s.nbMap(b.nbAccount)); assertNull(s.nbMap(null))
        s.dropNbMap(); assertNull(s.nbMap(a.nbAccount))
    }

    @Test fun unreadableLinkCacheIsEmpty() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        File(dir, "links.bin").mkdir()
        assertTrue(s.lastLinks.isEmpty())
    }

    /**
     * A sign-out's prune can fail to reach the disk, and the record it removed stays there. It holds the old account's
     * own device key, so it must not be offered to the account signed in next. Fixtures of its own, so this reads the
     * same on the code from before cached links were owned.
     */
    @Test fun aFailedPruneLeavesTheNextAccountNoLink() {
        val dir = tmp.newFolder()
        val keyA = "A".repeat(44)
        val keyB = "B".repeat(44)
        val link = app.unbraid.data.WgLink(
            app.unbraid.data.Server("se-1", "se-1.example", "198.51.100.7", "c2VydmVy", 0),
            app.unbraid.data.WgPeer("se-1", keyA, listOf("10.64.0.1/32"), "c2VydmVy", endpoint = "198.51.100.7:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        fun account(key: String) = NordApi.json.encodeToString(app.unbraid.data.Mullvad.Account.serializer(),
            app.unbraid.data.Mullvad.Account("1234567890123456", key, "10.64.0.1/32", "device"))
        File(dir, "links.bin").writeBytes(sealed("{\"mullvad|se\":${NordApi.json.encodeToJsonElement(app.unbraid.data.Link.serializer(), link)}}"))
        File(dir, "accounts.bin").writeBytes(sealed(kotlinx.serialization.json.JsonObject(
            mapOf("mullvad" to kotlinx.serialization.json.JsonPrimitive(account(keyA)))).toString()))
        // A's saved cache is usable as it stands.
        assertEquals(setOf("mullvad|se"), Store(dir) { key }.lastLinks.keys)
        // The prune can't be written: links.bin.tmp is a directory that isn't empty, so the record survives the sign-out.
        File(dir, "links.bin.tmp").apply { mkdir(); resolve("block").writeText("x") }
        val s = Store(dir) { key }
        assertTrue(s.signOut("mullvad") != null)
        assertTrue(opened(File(dir, "links.bin")).contains("mullvad|se"))
        // B signs in over that record: it is the account before it, so B is offered nothing.
        assertTrue(s.account("mullvad", account(keyB)))
        assertTrue(s.lastLinks.isEmpty())
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }

    /**
     * A failed sign-out prune leaves the previous account's record on disk. Nothing in it can be shown to have been
     * selected by the account signed in now, so it is refused rather than offered to the next connection.
     */
    @Test fun aCacheThePreviousAccountLeftIsRefusedByTheNextSignIn() {
        val dir = tmp.newFolder()
        cache(dir, mapOf("nord|NL" to cached(nordLink())), mapOf("nord" to "blob-b"))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // Where its own device key does prove the account, the record is kept across the upgrade.
        cache(dir, mapOf("mullvad|se" to cached(mullvadLink(keyA))), mapOf("mullvad" to mullvadAccount(keyA)))
        assertEquals(setOf("mullvad|se"), Store(dir) { key }.lastLinks.keys)
    }

    /** A record tagged for another account is that account's, and a tag that is malformed is no record an older version wrote. */
    @Test fun aRecordOfAnotherAccountOrWithAMalformedTagIsRefused() {
        val dir = tmp.newFolder()
        cache(dir, mapOf("nord|NL" to cached(nordLink(), "ab".repeat(32))), mapOf("nord" to "blob-b"))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // Malformed never falls back to the untagged path, even where that path would have proven the account.
        cache(dir, mapOf("mullvad|se" to cached(mullvadLink(keyA), "not-a-fingerprint")), mapOf("mullvad" to mullvadAccount(keyA)))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }

    /**
     * Older records carry no tag: one is kept only where its own device key is the account's, as Mullvad's, AirVPN's and
     * IVPN's WireGuard keys are, and refused where another key holds it, or where the account it would have to prove
     * itself against won't parse.
     */
    @Test fun anOlderCacheIsKeptOnlyWhereItsDeviceKeyProvesItsAccount() {
        val dir = tmp.newFolder()
        val records = mapOf(
            "mullvad|se" to cached(mullvadLink(keyA)),
            "airvpn|nl" to cached(airLink(keyA)),
            "ivpn|ch" to cached(ivpnLink(keyA)),
            "nord|NL" to cached(nordLink()),
        )
        cache(dir, records, mapOf("mullvad" to mullvadAccount(keyA), "airvpn" to airAccount(keyA), "ivpn" to ivpnAccount(keyA), "nord" to "blob"))
        assertEquals(setOf("mullvad|se", "airvpn|nl", "ivpn|ch"), Store(dir) { key }.lastLinks.keys)
        // The same records after signing in to another account of each provider: its device keys are another's too.
        cache(dir, records - "nord|NL", mapOf("mullvad" to mullvadAccount(keyB), "airvpn" to airAccount(keyB), "ivpn" to ivpnAccount(keyB)))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // One record that won't decode doesn't take the others with it.
        cache(dir, records + ("nord|NL" to JsonObject(mapOf("type" to JsonPrimitive("app.unbraid.data.WgLink")))),
            mapOf("mullvad" to mullvadAccount(keyA), "airvpn" to airAccount(keyA), "ivpn" to ivpnAccount(keyA), "nord" to "blob"))
        assertEquals(setOf("mullvad|se", "airvpn|nl", "ivpn|ch"), Store(dir) { key }.lastLinks.keys)
    }

    /**
     * Every provider that puts the account's own login or key in the link: NordVPN's WireGuard key and its manual service
     * login, ExpressVPN's manual login, PIA's and Windscribe's device key. Each is kept for the account that holds it,
     * and only for it: another account's blob, another login, another preshared key, or one signed in by token alone is
     * refused.
     */
    @Test fun anOlderCacheIsKeptWhereTheAccountsOwnLoginOrKeyIsInTheLink() {
        val dir = tmp.newFolder()
        val records = mapOf(
            "nord|NL" to cached(nordLink()),
            "nord|SE" to cached(ovpnLink("se-1", "nord", "svc-user", "svc-pass")),
            "expressvpn|uk" to cached(ovpnLink("uk-1", "expressvpn", "ev-user", "ev-pass")),
            "pia|nl" to cached(link("nl-1", "pia", keyA)),
            "windscribe|ca" to cached(link("ca-1", "windscribe", keyA, psk = "psk")),
        )
        val accounts = mapOf(
            "nord" to nordAccount(keyA, "svc-user", "svc-pass"), "expressvpn" to expressAccount("ev-user", "ev-pass"),
            "pia" to piaAccount(keyA), "windscribe" to windAccount(keyA, "psk"),
        )
        cache(dir, records, accounts)
        assertEquals(records.keys, Store(dir) { key }.lastLinks.keys)
        // The same records under another account of each provider: none of them is that account's.
        cache(dir, records, mapOf(
            "nord" to nordAccount(keyB, "other-user", "other-pass"), "expressvpn" to expressAccount("other-user", "other-pass"),
            "pia" to piaAccount(keyB), "windscribe" to windAccount(keyB, "other"),
        ))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // A Windscribe config's preshared key and address are as much its identity as its key.
        cache(dir, mapOf("windscribe|ca" to cached(link("ca-1", "windscribe", keyA, psk = "psk"))), mapOf("windscribe" to windAccount(keyA, "other")))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // NordVPN signed in by token alone kept no manual login, so its OpenVPN profile proves nothing.
        cache(dir, mapOf("nord|SE" to cached(ovpnLink("se-1", "nord", "svc-user", "svc-pass"))), mapOf("nord" to nordAccount(keyA)))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }

    /**
     * Proton's own check rebuilds the link from the imported config: only that exact peer, preshared key included, is
     * the account's. AirVPN's OpenVPN profile carries no login at all, so it proves nothing.
     */
    @Test fun anOlderCacheIsKeptOnlyForTheProtonConfigAndNeverForAnAirVpnProfile() {
        val dir = tmp.newFolder()
        val (priv, pub) = "A".repeat(43) + "=" to "B".repeat(43) + "="
        val account = protonAccount(priv, pub, "198.51.100.9", "NL#12", "cHNr")
        val server = Server("NL#12", "198.51.100.9", "198.51.100.9", pub, -1, country = "NL")
        val link = WgLink(server, protonPeer(priv, pub, "198.51.100.9", "NL#12", "cHNr"))
        cache(dir, mapOf("proton|NL" to cached(link)), mapOf("proton" to account))
        assertEquals(setOf("proton|NL"), Store(dir) { key }.lastLinks.keys)
        // Another preshared key is another config, even with the same key and server.
        cache(dir, mapOf("proton|NL" to cached(link.copy(peer = link.peer.copy(presharedKey = "b3RoZXI=")))), mapOf("proton" to account))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // AirVPN's OpenVPN profile is built with an empty login: nothing in it is the account's.
        cache(dir, mapOf("airvpn|nl" to cached(ovpnLink("nl-1", "airvpn", "", ""))), mapOf("airvpn" to airAccount(keyA)))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }


    @Test fun aRecordIsReadOnlyByTheAccountThatSelectedIt() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("nord", "blob-a"))
        s.rememberLinks(mapOf("nord|NL" to nordLink()), mapOf("nord" to "blob-a"))
        assertEquals(setOf("nord|NL"), s.lastLinks.keys)
        assertEquals(setOf("nord|NL"), Store(dir) { key }.lastLinks.keys)
        // The same sign-in rotated its account ([replaceAccount]): the record is the account before it.
        assertTrue(s.replaceAccount("nord", "blob-a", "blob-b"))
        assertTrue(s.lastLinks.isEmpty())
        s.rememberLinks(mapOf("nord|DE" to nordLink()), mapOf("nord" to "blob-b"))
        assertEquals(setOf("nord|DE"), s.lastLinks.keys)
        assertEquals(setOf("nord|DE"), Store(dir) { key }.lastLinks.keys)
    }

    /**
     * A pick that finishes after another account signed in is never saved as that account's, and never prunes what that
     * account had. An addition with no selecting account tags nothing instead of naming the account signed in now.
     */
    @Test fun aDelayedPickIsNeverSavedAsTheAccountSignedInNow() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("nord", "new"))
        s.rememberLinks(mapOf("nord|DE" to nordLink()), mapOf("nord" to "new"))
        s.rememberLinks(mapOf("nord|NL" to nordLink()), mapOf("nord" to "old")) // picked under the sign-in before
        assertEquals(setOf("nord|DE"), s.lastLinks.keys)
        s.rememberLinks(mapOf("nord|SE" to nordLink()))
        assertEquals(setOf("nord|DE"), s.lastLinks.keys)
        assertEquals(setOf("nord|DE"), Store(dir) { key }.lastLinks.keys)
    }

    /** A tagged record stays readable by the version before it: its own keys are untouched, one more key is added. */
    @Test fun anOlderReaderStillParsesATaggedRecord() {
        val dir = tmp.newFolder()
        val link = nordLink()
        val s = Store(dir) { key }
        assertTrue(s.account("nord", "blob-a"))
        s.rememberLinks(mapOf("nord|NL" to link), mapOf("nord" to "blob-a"))
        val text = unsealed(File(dir, "links.bin"))
        assertEquals(mapOf("nord|NL" to link),
            NordApi.json.decodeFromString(MapSerializer(String.serializer(), Link.serializer()), text))
        val record = Json.parseToJsonElement(text).jsonObject.getValue("nord|NL").jsonObject
        assertEquals(64, record.getValue("cacheOwner").jsonPrimitive.content.length)
        assertTrue(record.keys.containsAll(setOf("type", "server", "peer")))
        assertFalse(text.contains("blob-a")) // the account is never kept a second time
    }

    /**
     * IVPN saves the key its rotate() is about to register before the request that registers it. The link selected
     * under the key still in use stays this account's across a restart and an unrelated cache write, and goes once the
     * new key and its quantum-safe key are saved. A withdrawn change leaves it, and a pick that finishes from the
     * earlier sign-in is refused.
     */
    @Test fun aStagedIvpnKeyChangeKeepsTheLinkItIsReplacingUntilTheNewKeyIsSaved() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val old = "A".repeat(43) + "="
        val new = "B".repeat(43) + "="
        fun blob(privateKey: String, psk: String? = "psk", pending: app.unbraid.data.Ivpn.Pending? = null) =
            NordApi.json.encodeToString(app.unbraid.data.Ivpn.Account.serializer(),
                app.unbraid.data.Ivpn.Account("acc", "session", privateKey, "10.64.0.1/32", psk = psk, pending = pending))
        fun link(privateKey: String) = app.unbraid.data.WgLink(
            app.unbraid.data.Server("ch-1", "ch-1.example", "198.51.100.7", "c2VydmVy", 0),
            app.unbraid.data.WgPeer("ch-1", privateKey, listOf("10.64.0.1/32"), "c2VydmVy", presharedKey = "psk",
                endpoint = "198.51.100.7:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        val signedIn = blob(old)
        assertTrue(s.account("ivpn", signedIn))
        s.rememberLinks(mapOf("ivpn|ch" to link(old)), mapOf("ivpn" to signedIn))
        assertEquals(setOf("ivpn|ch"), Store(dir) { key }.lastLinks.keys)
        // rotate() keeps the key it is about to register before IVPN hears of it: the same account, and the same link.
        val staged = blob(old, pending = app.unbraid.data.Ivpn.Pending(new, "pub", "kem", "kemprivate"))
        assertTrue(s.account("ivpn", staged))
        assertEquals(setOf("ivpn|ch"), Store(dir) { key }.lastLinks.keys)
        s.rememberLinks(emptyMap()) // an unrelated prune rewrites the cache around it
        assertEquals(setOf("ivpn|ch"), s.lastLinks.keys)
        s.rememberLinks(mapOf("ivpn|de" to link(old)), mapOf("ivpn" to staged)) // another location picked meanwhile
        assertEquals(setOf("ivpn|ch", "ivpn|de"), s.lastLinks.keys)
        // IVPN refused the new key and the change is withdrawn: the link it was replacing is still the account's.
        assertTrue(s.account("ivpn", signedIn))
        assertEquals(setOf("ivpn|ch", "ivpn|de"), s.lastLinks.keys)
        // The new key and preshared key are saved: nothing selected under the old ones is this account's now.
        assertTrue(s.account("ivpn", blob(new, psk = "other")))
        assertTrue(s.lastLinks.isEmpty())
        s.rememberLinks(mapOf("ivpn|ch" to link(old)), mapOf("ivpn" to signedIn)) // a pick delayed from the old sign-in
        assertTrue(s.lastLinks.isEmpty())
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }

    /**
     * AirVPN saves the time it asked for a new key before asking, and the old key keeps working meanwhile. The link
     * selected under that key stays this account's across a restart and an unrelated cache write, even after the list
     * shows a replacement. It goes once the new device key is saved; a request that brought no new key keeps it.
     */
    @Test fun aStagedAirVpnRenewalKeepsTheLinkItIsReplacingUntilTheNewKeyIsSaved() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val old = "A".repeat(43) + "="
        val new = "B".repeat(43) + "="
        fun blob(privateKey: String, keyAt: Long = 1_000, renewing: Long = 0, renewalKeySeen: Boolean = false) =
            NordApi.json.encodeToString(app.unbraid.data.KeyProvider.Account.serializer(),
                app.unbraid.data.KeyProvider.Account(privateKey, listOf("10.64.0.1/32"), emptyList(), 51820, 1420,
                    apiKey = "api-key", device = "unbraid", deviceKey = "device-key", deviceId = "dev-1",
                    ownDevice = true, keyAt = keyAt, renewing = renewing, renewalKeySeen = renewalKeySeen))
        fun link(privateKey: String) = app.unbraid.data.WgLink(
            app.unbraid.data.Server("nl-1", "nl-1.example", "198.51.100.7", "c2VydmVy", 0),
            app.unbraid.data.WgPeer("nl-1", privateKey, listOf("10.64.0.1/32"), "c2VydmVy",
                endpoint = "198.51.100.7:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        val signedIn = blob(old)
        assertTrue(s.account("airvpn", signedIn))
        s.rememberLinks(mapOf("airvpn|nl" to link(old)), mapOf("airvpn" to signedIn))
        assertEquals(setOf("airvpn|nl"), Store(dir) { key }.lastLinks.keys)
        // rotate() notes the time it asked, before AirVPN hears of it: the same account read from disk.
        val renewing = blob(old, renewing = 2_000_000)
        assertTrue(s.account("airvpn", renewing))
        assertEquals(setOf("airvpn|nl"), Store(dir) { key }.lastLinks.keys)
        s.rememberLinks(emptyMap())
        assertEquals(setOf("airvpn|nl"), s.lastLinks.keys)
        // No new key came back within the hour, so the old one stands, and its link with it.
        assertTrue(s.account("airvpn", signedIn))
        assertEquals(setOf("airvpn|nl"), s.lastLinks.keys)
        // On another renewal the list shows a replacement, but the active credentials have not changed.
        assertTrue(s.replaceAccount("airvpn", signedIn, renewing))
        val observed = blob(old, renewing = 2_000_000, renewalKeySeen = true)
        assertTrue(s.replaceAccount("airvpn", renewing, observed))
        assertFalse(s.replaceAccount("airvpn", renewing, signedIn)) // writers still compare the exact blob
        val reopened = Store(dir) { key }
        assertEquals(observed, reopened.accounts.value["airvpn"])
        assertEquals(setOf("airvpn|nl"), reopened.lastLinks.keys)
        reopened.rememberLinks(emptyMap())
        assertEquals(setOf("airvpn|nl"), Store(dir) { key }.lastLinks.keys)
        // The new key is saved: nothing selected under the old one is this account's.
        assertTrue(reopened.replaceAccount("airvpn", observed, blob(new, keyAt = 2_000_000)))
        assertTrue(reopened.lastLinks.isEmpty())
        reopened.rememberLinks(mapOf("airvpn|nl" to link(old)), mapOf("airvpn" to signedIn))
        assertTrue(reopened.lastLinks.isEmpty())
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }

    /**
     * A legacy Surfshark record is the account's when its own key and saved preshared key are in it. Which servers
     * Surfshark's list still vouches for is asked where the record is used (LinkPicker), never of a saved list while
     * reading, so a record whose server key is in no such list is still available to be checked again when it is used.
     */
    @Test fun anOlderSurfsharkRecordIsKeptForItsKeyWhateverTheSavedListSays() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val clientKey = "A".repeat(43) + "="
        fun blob(privateKey: String, psk: String? = null, delegated: Boolean = false) =
            NordApi.json.encodeToString(app.unbraid.data.KeyProvider.Account.serializer(),
                app.unbraid.data.KeyProvider.Account(privateKey, listOf("10.14.0.2/16"), listOf("162.252.172.57"), 51820, 1280,
                    presharedKey = psk, apiKey = "api-key".takeIf { delegated }, device = "unbraid".takeIf { delegated },
                    deviceKey = "device-key".takeIf { delegated }))
        val serverKey = "c2VydmVyLW5vdC1pbi1hbnktbGlzdA=="
        fun link(privateKey: String, psk: String? = null) = app.unbraid.data.WgLink(
            app.unbraid.data.Server("nl-1", "nl-1.example", "198.51.100.7", serverKey, 0),
            app.unbraid.data.WgPeer("nl-1", privateKey, listOf("10.14.0.2/16"), serverKey, presharedKey = psk,
                endpoint = "198.51.100.7:51820", allowedIps = listOf("0.0.0.0/0")),
        )
        fun record(l: app.unbraid.data.Link) {
            File(dir, "links.bin").writeBytes(sealed(
                "{\"surfshark|nl\":" + NordApi.json.encodeToString(app.unbraid.data.Link.serializer(), l) + "}"))
        }
        // A bare key and an account whose key its own API made (a delegated one) are both the record's account.
        for (account in listOf(blob(clientKey), blob(clientKey, delegated = true))) {
            assertTrue(s.account("surfshark", account))
            record(link(clientKey))
            assertEquals(setOf("surfshark|nl"), Store(dir) { key }.lastLinks.keys)
        }
        // A preshared key it saved is part of that account: another one, or none, is another sign-in.
        assertTrue(s.account("surfshark", blob(clientKey, psk = "cHNr")))
        record(link(clientKey, psk = "cHNr"))
        assertEquals(setOf("surfshark|nl"), Store(dir) { key }.lastLinks.keys)
        record(link(clientKey, psk = "b3RoZXI="))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        record(link(clientKey))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
        // Another client key is another account, whatever the list says about the server.
        record(link("B".repeat(43) + "=", psk = "cHNr"))
        assertTrue(Store(dir) { key }.lastLinks.isEmpty())
    }

    @Test fun catalogDateRetriesAfterFailedWrite() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val target = File(dir, "catalog-dates.json").apply { mkdir(); resolve("block").writeText("x") }
        s.catalogDate("provider", 123)
        assertTrue(s.catalogDates.value.isEmpty())
        target.deleteRecursively()
        s.catalogDate("provider", 123)
        assertEquals(123L, s.catalogDates.value["provider"])
        assertEquals(123L, Store(dir) { key }.catalogDates.value["provider"])
    }

    @Test fun sealedFilesRoundTripAndNoTempFileStays() {
        val dir = tmp.newFolder()
        Store(dir) { key }.apply { assertTrue(account("nord", "blob-1")); assertTrue(update { it.copy(defaultRoute = "x") }) }
        val again = Store(dir) { key }
        assertEquals(mapOf("nord" to "blob-1"), again.accounts.value)
        assertEquals("x", again.setup.value.defaultRoute)
        assertTrue(dir.listFiles()!!.none { it.name.endsWith(".tmp") })
        assertFalse(File(dir, "accounts.bin").readText(Charsets.ISO_8859_1).contains("blob-1")) // sealed, not plain
    }

    /** A tap's edit applies at once and reaches the disk on the writer thread; the newest setup is the one saved. */
    @Test fun editsApplyAtOnceAndTheLastOneIsSaved() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        s.edit { it.copy(defaultRoute = "a") }
        assertEquals("a", s.setup.value.defaultRoute)
        repeat(50) { i -> s.edit { it.copy(defaultRoute = "r$i") } }
        s.flush()
        assertEquals("r49", Store(dir) { key }.setup.value.defaultRoute)
        assertFalse(s.unsaved.value)
        // A failed background write says so, as a failed update does, and a later one that works clears it.
        dir.setWritable(false)
        s.edit { it.copy(defaultRoute = "b") }
        s.flush()
        assertTrue(s.unsaved.value)
        dir.setWritable(true)
        s.edit { it.copy(defaultRoute = "c") }
        s.flush()
        assertFalse(s.unsaved.value)
        assertEquals("c", Store(dir) { key }.setup.value.defaultRoute)
    }

    /** A failed write keeps the change in memory (a new sign-in's device slot lives only there), says so, and retries. */
    @Test fun aFailedSaveIsKeptShownAndRetried() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("a", "one"))
        // Make the next write fail: the directory refuses new files.
        dir.setWritable(false)
        assertFalse(s.account("b", "two"))
        assertTrue(s.unsaved.value)
        assertEquals(setOf("a", "b"), s.accounts.value.keys)
        // A later setup change that saves doesn't hide the unsaved account.
        dir.setWritable(true)
        assertTrue(s.update { it.copy(defaultRoute = "y") })
        assertTrue(s.unsaved.value)
        assertTrue(s.saveAgain())
        assertFalse(s.unsaved.value)
        assertEquals(setOf("a", "b"), Store(dir) { key }.accounts.value.keys)
        // The link cache never throws.
        dir.setWritable(false); s.rememberLinks(emptyMap()); dir.setWritable(true)
    }

    /** Signing out of everything also removes the copies older versions kept of files that failed to open. */
    @Test fun signOutAllRemovesBadCopies() {
        val dir = tmp.newFolder()
        File(dir, "accounts.bin.bad").writeText("old copy")
        Store(dir) { key }.signOutAll()
        assertFalse(File(dir, "accounts.bin.bad").exists())
    }

    /**
     * Signing out of everything keeps each account as a pending release, as signing out of one does: called on its own,
     * with no sign-outs before it, nothing is dropped without the slot it used being released later.
     */
    @Test fun signOutAllKeepsEveryAccountAsAPendingRelease() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("nord", "blob-n")); assertTrue(s.account("airvpn", "blob-a"))
        s.signOutAll()
        assertTrue(s.accounts.value.isEmpty())
        val again = Store(dir) { key }
        assertEquals(mapOf("nord" to "blob-n", "airvpn" to "blob-a"), again.pendingReleases.associate { it.provider to it.blob })
        assertTrue(again.pendingReleases.none { it.done || it.tries != 0 })
        assertTrue(again.accounts.value.isEmpty()) // and the removal is on disk
    }

    /**
     * The bulk sign-out takes the store's monitor before it publishes anything. With an empty store there is nothing to
     * sign out, yet a version that writes first and locks later saves accounts.bin while it waits here. No sleep, and
     * no looking inside the store: only the thread's state and the file it would have written.
     */
    @Test fun aBulkSignOutWaitsBeforePublishing() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertFalse(File(dir, "accounts.bin").exists()) // a new store has published no accounts yet
        val started = java.util.concurrent.CountDownLatch(1)
        val failure = java.util.concurrent.atomic.AtomicReference<Throwable>()
        val signOut = Thread({ started.await(); runCatching { s.signOutAll() }.onFailure { failure.set(it) } }, "sign-out-all")
        signOut.isDaemon = true
        try {
            synchronized(s) {
                signOut.start(); started.countDown()
                // Bounded wait for the documented monitor state: a thread waiting to enter this monitor is BLOCKED.
                val deadline = System.nanoTime() + 10_000_000_000L
                while (signOut.state != Thread.State.BLOCKED && System.nanoTime() < deadline) Thread.yield()
                assertTrue("the bulk sign-out waits for the store", signOut.state == Thread.State.BLOCKED)
                assertFalse("nothing is published before it holds the monitor", File(dir, "accounts.bin").exists())
            }
        } finally {
            signOut.join(10_000)
        }
        assertFalse(signOut.isAlive)
        assertEquals(null, failure.get())
        assertTrue(File(dir, "accounts.bin").exists()) // released, it publishes the empty list
        assertTrue(s.accounts.value.isEmpty())
    }

    /**
     * Several stores share one directory, so their writes stage under the same temporary name: one must never sync,
     * rename or clean up another's half-written file. Every publish succeeds and one whole catalog is what stays.
     */
    @Test fun storesSharingADirectoryNeverPublishEachOthersStagedWrite() {
        val dir = tmp.newFolder()
        val stores = (0 until 4).map { Store(dir) { key } }
        // One catalog per store, each of another length, so a mixture of two can't read back as any of them.
        val catalogs = stores.indices.map { n -> (0..n).map { app.unbraid.data.Country(n * 10 + it, "c$n-$it", "x$n$it", serverCount = 1) } }
        val rounds = 40
        val barrier = java.util.concurrent.CyclicBarrier(stores.size)
        val results = java.util.concurrent.ConcurrentLinkedQueue<Result<Boolean>>()
        val threads = stores.mapIndexed { n, s ->
            Thread({
                repeat(rounds) { results.add(runCatching { barrier.await(30, java.util.concurrent.TimeUnit.SECONDS); s.countries("nord", catalogs[n]) }) }
            }, "store-$n").apply { isDaemon = true }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join(30_000) }
        assertTrue("every store finished", threads.none { it.isAlive })
        assertEquals(rounds * stores.size, results.size)
        val failed = results.filter { it.getOrNull() != true }
        assertTrue("all $rounds publishes of each store succeeded, failed: $failed", failed.isEmpty())
        val kept = Store(dir) { key }.countries("nord")
        assertTrue("the catalog left is one whole one, not $kept", kept in catalogs)
    }

    private fun saved(dir: File) = Store(dir) { key }.apply { assertTrue(account("nord", "blob")); assertTrue(update { it.copy(defaultRoute = "x") }) }

    /** What this test's key sealed into [file]. */
    private fun unsealed(file: File) = file.readBytes().let { b ->
        String(Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, b, 0, 12)) }.doFinal(b, 12, b.size - 12))
    }

    /** A record as a version without owner tags wrote it; [tag] puts one inside it, as this one does. */
    private fun cached(link: Link, tag: String? = null): JsonObject =
        NordApi.json.encodeToJsonElement(Link.serializer(), link).jsonObject.let { o -> if (tag == null) o else JsonObject(o + ("cacheOwner" to JsonPrimitive(tag))) }

    /** [records] and [accounts] sealed into links.bin and accounts.bin, as the app leaves them on disk. */
    private fun cache(dir: File, records: Map<String, JsonObject>, accounts: Map<String, String>) {
        File(dir, "links.bin").writeBytes(sealed(JsonObject(records).toString()))
        File(dir, "accounts.bin").writeBytes(sealed(NordApi.json.encodeToString(MapSerializer(String.serializer(), String.serializer()), accounts)))
    }

    private val keyA = "A".repeat(43)
    private val keyB = "B".repeat(43)

    private fun link(name: String, provider: String, privateKey: String, psk: String? = null) = WgLink(
        Server(name, "$provider.example", "198.51.100.7", "pub", 0),
        WgPeer(name, privateKey, listOf("10.64.0.1/32"), "pub", presharedKey = psk, endpoint = "198.51.100.7:51820", allowedIps = listOf("0.0.0.0/0")),
    )
    private fun nordLink() = link("nl-1", "nord", keyA)
    private fun mullvadLink(privateKey: String) = link("se-1", "mullvad", privateKey)
    private fun airLink(privateKey: String) = link("nl-1", "airvpn", privateKey)
    private fun ivpnLink(privateKey: String) = link("ch-1", "ivpn", privateKey, psk = "psk")
    private fun mullvadAccount(privateKey: String) =
        NordApi.json.encodeToString(Mullvad.Account.serializer(), Mullvad.Account("1234567890123456", privateKey, "10.64.0.1/32", "device"))
    private fun airAccount(privateKey: String) =
        NordApi.json.encodeToString(KeyProvider.Account.serializer(), KeyProvider.Account(privateKey, listOf("10.64.0.1/32"), emptyList(), 51820, 1420))
    private fun ivpnAccount(privateKey: String) =
        NordApi.json.encodeToString(Ivpn.Account.serializer(), Ivpn.Account("acc", "session", privateKey, "10.64.0.1/32", psk = "psk"))

    /** An OpenVPN link as the provider built it, with the manual login it passes to the profile. */
    private fun ovpnLink(name: String, provider: String, user: String, pass: String) = OvpnLink(
        Server(name, "$provider.example", "198.51.100.8", "", 0),
        OvpnProfile(name, "client\ndev tun\n", user, pass),
    )
    private fun nordAccount(key: String, user: String = "", pass: String = "") =
        NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t".repeat(32), key, user, pass))
    private fun expressAccount(user: String, pass: String) =
        NordApi.json.encodeToString(ExpressVpn.Account.serializer(), ExpressVpn.Account(user, pass))
    private fun piaAccount(privateKey: String) =
        NordApi.json.encodeToString(Pia.Account.serializer(), Pia.Account("p1234567", "pw", "token", 0, privateKey, "pub"))
    private fun windAccount(privateKey: String, psk: String) =
        NordApi.json.encodeToString(Windscribe.Account.serializer(), Windscribe.Account(privateKey, listOf("10.64.0.1/32"), psk))

    /** A Proton account from a downloaded .conf, as [KeyProvider.fromConf] saves it. */
    private fun protonAccount(privateKey: String, publicKey: String, ip: String, label: String, psk: String) =
        NordApi.json.encodeToString(KeyProvider.Account.serializer(), KeyProvider.Account(
            privateKey, listOf("10.2.0.2/32"), listOf("10.2.0.1"), 51820, 1420, presharedKey = psk, publicKey = publicKey,
            configIp = ip, configName = label,
        ))
    /** The peer Proton's own verified link builds for that account and server. */
    private fun protonPeer(privateKey: String, publicKey: String, ip: String, label: String, psk: String) = WgPeer(
        label, privateKey, listOf("10.2.0.2/32"), publicKey, presharedKey = psk,
        endpoint = "$ip:51820", allowedIps = listOf("0.0.0.0/0"), dns = listOf("10.2.0.1"), mtu = 1420,
    )
    private fun sealed(text: String) = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }.let { it.iv + it.doFinal(text.toByteArray()) }

    /** A key that fails once (a Keystore hiccup) is asked again: the data opens and nothing is marked. */
    @Test fun aKeyThatFailsOnceIsAskedAgain() {
        val dir = tmp.newFolder().also(::saved)
        var calls = 0
        val s = Store(dir) { if (calls++ == 0) error("hiccup") else key }
        assertFalse(s.unreadable.value)
        assertEquals("x", s.setup.value.defaultRoute)
        assertEquals(mapOf("nord" to "blob"), s.accounts.value)
    }

    /** Files that won't open change nothing, in memory or on disk, until they open again. */
    @Test fun unreadableFilesChangeNothingUntilReopened() {
        val dir = tmp.newFolder().also(::saved)
        val names = listOf("setup.bin", "accounts.bin")
        val bytes = names.map { File(dir, it).readBytes().toList() }
        var broken = true
        val s = Store(dir) { if (broken) error("no key") else key }
        assertTrue(s.unreadable.value)
        val before = s.setup.value
        assertFalse(s.update { it.copy(defaultRoute = "y") })
        s.edit { it.copy(defaultRoute = "z") }; s.flush()
        assertFalse(s.account("other", "b"))
        s.signOutAll()
        assertEquals(before, s.setup.value)
        assertTrue(s.accounts.value.isEmpty())
        assertFalse(s.unsaved.value)
        assertEquals(bytes, names.map { File(dir, it).readBytes().toList() })
        assertFalse(File(dir, "setup.bin.bad").exists())
        assertFalse(s.reopen()) // still no key
        broken = false
        assertTrue(s.reopen())
        assertFalse(s.unreadable.value)
        assertEquals("x", s.setup.value.defaultRoute)
        assertEquals(mapOf("nord" to "blob"), s.accounts.value)
        assertTrue(s.update { it.copy(defaultRoute = "y") })
        assertEquals("y", Store(dir) { key }.setup.value.defaultRoute)
    }

    /** One file opens, the other is cut short: the readable one loads, and still nothing changes. */
    @Test fun oneCorruptFileMarksTheStore() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "accounts.bin").writeBytes(byteArrayOf(1, 2, 3))
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        assertEquals("x", s.setup.value.defaultRoute)
        assertFalse(s.update { it.copy(defaultRoute = "y") })
        assertFalse(s.reopen())
        assertEquals(listOf<Byte>(1, 2, 3), File(dir, "accounts.bin").readBytes().toList())
        assertEquals("x", Store(dir) { key }.setup.value.defaultRoute)
    }

    /**
     * Start fresh while an engine keeps apps offline over unreadable settings: that engine's domain table stays until it
     * has stopped, which then deletes it, and the next table takes the next block of fake addresses.
     */
    @Test fun startFreshLeavesARunningEnginesTable() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        val table = File(dir, "cache.db").apply { writeText("lookups") }
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        val block = 3
        app.unbraid.vpn.LookupTable.open(true) // the engine holding apps offline runs with the table in block 3
        try {
            assertTrue(s.startFresh())
            assertTrue(table.exists())
            assertFalse(app.unbraid.vpn.LookupTable.forget(dir))
            // Leaving the hold: the engine stops first, then its table goes.
            app.unbraid.vpn.LookupTable.open(false)
            assertTrue(app.unbraid.vpn.LookupTable.forget(dir))
            assertFalse(table.exists())
            assertEquals(4, app.unbraid.vpn.Compiler.nextBlock(block, app.unbraid.vpn.LookupTable.isOpen()))
        } finally { app.unbraid.vpn.LookupTable.open(false) }
        // With no engine running, Start fresh deletes the table itself.
        val off = tmp.newFolder().also(::saved)
        File(off, "setup.bin").writeText("garbage")
        File(off, "cache.db").writeText("lookups")
        assertTrue(Store(off) { key }.startFresh())
        assertFalse(File(off, "cache.db").exists())
    }

    /** Start fresh removes settings, sign-ins and old copies; saving works again. */
    @Test fun startFreshThenSavingWorks() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        File(dir, "tailscale").mkdir(); File(dir, "tailscale/state.bin").writeText("x"); File(dir, "token.bin").writeText("x")
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        assertTrue(s.startFresh())
        assertFalse(s.unreadable.value)
        assertTrue(listOf("setup.bin", "accounts.bin", "tailscale", "token.bin").none { File(dir, it).exists() })
        assertTrue(s.accounts.value.isEmpty())
        assertTrue(s.update { it.copy(defaultRoute = "new") })
        assertTrue(s.account("nord", "b2"))
        Store(dir) { key }.apply { assertEquals("new", setup.value.defaultRoute); assertEquals(mapOf("nord" to "b2"), accounts.value) }
        // With no key ever found, the first save after it may create one.
        val gone = tmp.newFolder().also(::saved)
        val creates = mutableListOf<Boolean>()
        val t = Store(gone) { creates += it; if (it) key else error("no key") }
        assertTrue(t.unreadable.value)
        assertTrue(t.startFresh())
        assertTrue(t.update { it.copy(defaultRoute = "new") })
        assertEquals(false, creates.first())
        assertEquals(true, creates.last())
    }

    /**
     * A broken key (one the Keystore keeps but that no longer works, seen after some system updates) is deleted by Start
     * fresh and replaced, and saving works again; a phone where no new key works either is told the reset failed.
     */
    @Test fun startFreshReplacesABrokenKey() {
        val broken = javax.crypto.spec.SecretKeySpec(ByteArray(5), "AES") // a key no cipher accepts
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        var dropped = 0
        val s = Store(dir, dropKey = { dropped++ }) { if (dropped > 0) key else broken }
        assertTrue(s.unreadable.value)
        assertTrue(s.startFresh())
        assertEquals(1, dropped)
        assertTrue(s.update { it.copy(defaultRoute = "new") })
        assertEquals("new", Store(dir) { key }.setup.value.defaultRoute)

        val never = tmp.newFolder().also(::saved)
        File(never, "setup.bin").writeText("garbage")
        // The old key still opened the sign-ins at start; once deleted, no new key works.
        var drops = 0
        val t = Store(never, dropKey = { drops++ }) { if (drops == 0) key else broken }
        assertEquals(mapOf("nord" to "blob"), t.accounts.value)
        assertFalse(t.startFresh())
        assertTrue(t.unreadable.value)
        // Nothing read before the reset comes back: trying again opens a new install, never the old sign-ins.
        assertTrue(t.reopen())
        assertTrue(t.accounts.value.isEmpty())
        assertTrue(t.setup.value.pristine)
    }

    /** A reset over files that won't open takes the received files too, partial ones with them. */
    @Test fun startFreshPurgesReceivedFiles() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        File(dir, "box/Taildrop").apply { mkdirs() }.let { File(it, "a.txt").writeText("x"); File(it, "b.partial").writeText("y") }
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        assertTrue(s.startFresh())
        assertTrue(File(dir, "box/Taildrop").list().isNullOrEmpty())
    }

    /**
     * Start fresh is a new install: the setup is pristine, a release list kept aside and the sign-in times go too, and a
     * list kept aside later in the same run is tried again.
     */
    @Test fun startFreshIsANewInstall() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        val junk = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
        File(dir, "releases.bin.bad").writeBytes(junk)
        File(dir, "signins.json").writeText("""{"nord":1}""")
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        assertTrue(s.releasesUnreadable) // the one kept aside was tried this run
        assertTrue(s.startFresh())
        assertTrue(s.setup.value.pristine)
        assertTrue(listOf("releases.bin.bad", "signins.json").none { File(dir, it).exists() })
        assertFalse(s.releasesUnreadable)
        File(dir, "releases.bin.bad").writeBytes(sealed("""[{"provider":"mullvad","blob":"blob-m"}]"""))
        assertEquals(listOf("blob-m"), s.pendingReleases.map { it.blob })
    }

    /** A reset confirmed over one unreadable setup does not remove a second one that replaced it meanwhile. */
    @Test fun startFreshRefusesWhenTheUnreadableSetupChanged() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage one")
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        val confirmed = s.resetFingerprint()
        val replacement = sealed("garbage two")
        File(dir, "setup.bin").writeBytes(replacement)
        assertFalse(s.startFresh(confirmed))
        assertTrue(s.unreadable.value)
        assertTrue(replacement.contentEquals(File(dir, "setup.bin").readBytes()))
        Store(dir) { key }.apply {
            assertTrue(unreadable.value)
            assertEquals(mapOf("nord" to "blob"), accounts.value)
        }
    }

    /** A reset confirmed after the files opened again (a VPN start reopens them) deletes nothing. */
    @Test fun startFreshAfterRecoveryKeepsTheData() {
        val dir = tmp.newFolder().also(::saved)
        var broken = true
        val s = Store(dir) { if (broken) error("no key") else key }
        assertTrue(s.unreadable.value)
        broken = false
        assertTrue(s.reopen())
        assertTrue(s.startFresh())
        assertEquals("x", s.setup.value.defaultRoute)
        Store(dir) { key }.apply { assertEquals("x", setup.value.defaultRoute); assertEquals(mapOf("nord" to "blob"), accounts.value) }
    }

    /** A Tailscale folder that won't go fails the reset before anything else is deleted; the mark stays. */
    @Test fun startFreshFailsWhileTailscaleStays() {
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        val ts = File(dir, "tailscale").apply { mkdir(); resolve("state.bin").writeText("x"); setWritable(false) }
        val s = Store(dir) { key }
        try {
            assertFalse(s.startFresh())
            assertTrue(s.unreadable.value)
            assertTrue(File(dir, "setup.bin").exists() && File(dir, "accounts.bin").exists())
        } finally { ts.setWritable(true) }
        assertTrue(s.startFresh())
        assertFalse(ts.exists())
    }

    /** The key may be created only while no sealed file exists. */
    @Test fun noNewKeyBesideSealedFiles() {
        val creates = mutableListOf<Boolean>()
        Store(tmp.newFolder()) { creates += it; key }.update { it.copy(defaultRoute = "x") }
        assertEquals(listOf(true), creates)
        val dir = tmp.newFolder().also(::saved)
        creates.clear()
        Store(dir) { creates += it; key }
        assertEquals(listOf(false), creates)
        File(dir, "setup.bin").delete(); File(dir, "accounts.bin").delete()
        File(dir, "tailscale").mkdir(); File(dir, "tailscale/state.bin").writeText("x")
        creates.clear()
        Store(dir) { creates += it; key }.update { it }
        assertEquals(listOf(false), creates)
    }

    /** The preview builds' Nord files move only into a missing accounts file, never over one that won't open. */
    @Test fun oldNordFilesAreNotMigratedOverAnUnreadableAccountsFile() {
        val dir = tmp.newFolder()
        File(dir, "token.bin").writeBytes(sealed("t")); File(dir, "nlk.bin").writeBytes(sealed("k"))
        File(dir, "accounts.bin").writeText("garbage")
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        assertTrue(s.accounts.value.isEmpty())
        assertEquals("garbage", File(dir, "accounts.bin").readText())
        assertTrue(File(dir, "token.bin").exists() && File(dir, "nlk.bin").exists())
        File(dir, "accounts.bin").delete()
        assertEquals(setOf("nord"), Store(dir) { key }.accounts.value.keys)
        assertFalse(File(dir, "token.bin").exists())
    }

    /** A Tailscale node that won't open throws a clear error and isn't written over; the store itself isn't marked. */
    @Test fun unreadableTailscaleStateThrowsAndStays() {
        val dir = tmp.newFolder()
        val f = File(dir, "tailscale/state.bin").apply { parentFile!!.mkdirs(); writeText("garbage") }
        File(dir, "tailscale/tailscaled.state").writeText("{\"old\":1}")
        val s = Store(dir) { key }
        assertFalse(s.unreadable.value)
        val e = runCatching { s.tsState }.exceptionOrNull()
        assertTrue(e is IllegalStateException && e.message!!.startsWith("Couldn't open the saved Tailscale sign-in"))
        assertTrue(runCatching { s.tsState = "{\"new\":1}" }.isFailure)
        assertEquals("garbage", f.readText())
        // Signed out of Tailscale (its folder gone), a new node is saved.
        File(dir, "tailscale").deleteRecursively()
        assertEquals("", s.tsState)
        File(dir, "tailscale").mkdir() // the engine makes its folder again
        s.tsState = "{\"new\":1}"
        assertEquals("{\"new\":1}", Store(dir) { key }.tsState)
    }

    /** Old plaintext Tailscale state is sealed, then deleted; never deleted before it is sealed. */
    @Test fun tailscaleStateMigratesOnlyOnceSealed() {
        val dir = tmp.newFolder()
        val plain = File(dir, "tailscale/tailscaled.state").apply { parentFile!!.mkdirs(); writeText("{\"node\":1}") }
        val s = Store(dir) { key }
        File(dir, "tailscale").setWritable(false)
        assertEquals("{\"node\":1}", s.tsState)
        assertTrue(plain.exists())
        assertTrue(s.unsaved.value) // shown until it is sealed
        File(dir, "tailscale").setWritable(true)
        assertTrue(s.saveAgain())
        assertFalse(plain.exists())
        assertFalse(s.unsaved.value)
        assertEquals("{\"node\":1}", Store(dir) { key }.tsState)
    }

    /** The name is this phone's, kept at the store's top and not in the node's folder: a first sign-in keeps it. */
    @Test fun thePhoneNameIsKeptApartFromTheNode() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertNull(s.tsName)
        assertTrue(s.saveTsName("my-phone", s.tsNameGen))
        assertFalse(File(dir, "tailscale").exists()) // chosen before any node: none is made for it
        assertEquals("my-phone", Store(dir) { key }.tsName)
        File(dir, "tailscale").deleteRecursively() // what a first sign-in does to the node's folder
        assertEquals("my-phone", s.tsName)
        assertFalse(s.tsStored)
        assertTrue(s.saveTsName(null, s.tsNameGen))
        assertNull(s.tsName)
        assertFalse(File(dir, "tsname").exists())
    }

    @Test fun aFailedPhoneNameSaveLeavesTheOldNameInPlace() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.saveTsName("first", s.tsNameGen))
        assertTrue(File(dir, "tsname.tmp").mkdir())
        assertFalse(s.saveTsName("second", s.tsNameGen))
        assertEquals("first", Store(dir) { key }.tsName)
        assertTrue(s.saveTsName("second", s.tsNameGen))
    }

    @Test fun speedTestConsentNeedsBothTheWriteAndTheRename() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(File(dir, "mlab.tmp").mkdir())
        assertFalse(s.saveMlabConsent())
        assertFalse(s.mlabConsent)
        val target = File(dir, "mlab")
        assertTrue(target.mkdir())
        assertFalse(s.saveMlabConsent())
        assertFalse(s.mlabConsent)
        assertTrue(target.delete())
        assertTrue(s.saveMlabConsent())
        assertTrue(Store(dir) { key }.mlabConsent)
    }

    /** A sign-out or reset beats a name picked before it: the save for the identity that went writes nothing. */
    @Test fun aResetBeatsANameSavedBeforeIt() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val gen = s.tsNameGen
        assertTrue(s.forgetTsName())
        assertFalse(s.saveTsName("old", gen))
        assertNull(s.tsName)
        assertFalse(File(dir, "tsname").exists())
        assertTrue(s.saveTsName("new", s.tsNameGen))
        assertEquals("new", Store(dir) { key }.tsName)
    }

    @Test fun signingOutOfOneNetworkLeavesTheOtherEvenWithReachOff() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val both = Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", tsAuthKey = "K")
        s.update { Setup(routes = emptyList(), defaultRoute = DIRECT, home = both.withoutNetbird()) }
        assertTrue(s.hasSetup)
        s.update { app.unbraid.ui.withoutTailscale(it.copy(home = both)) }
        assertTrue(s.hasSetup)
        s.update { it.copy(home = it.home.withoutNetbird()) }
        assertFalse(s.hasSetup)
        assertTrue(s.saveTsName("my-phone", s.tsNameGen))
        assertTrue(s.hasSetup)
        s.forgetTsName()
        File(dir, "tailscale").mkdir()
        s.tsState = "{}"
        assertTrue(Store(dir) { key }.hasSetup)
    }

    /** Signing out of everything forgets the name: it named an identity this phone no longer has. */
    @Test fun signingOutOfEverythingForgetsTheName() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.saveTsName("my-phone", s.tsNameGen))
        s.signOutAll()
        assertNull(s.tsName)
        assertNull(Store(dir) { key }.tsName)
    }

    /** A name file that isn't there reads as none, never a throw. */
    @Test fun aVanishedNameReadsAsNone() {
        val dir = tmp.newFolder()
        assertNull(Store(dir) { key }.tsName)
    }

    @Test fun updateAndNudgeSettingsRoundTripAndDefaultOnCorruption() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        // Checks are on by default (3.2.2), for a new install too.
        assertEquals(UpdateState(enabled = true, asked = true, turnedOn = true), s.updates); assertEquals(NudgeState(), s.nudges)
        val updates = UpdateState(true, 123, 4, Release(5, "1.2"), asked = true, turnedOn = true)
        val nudges = NudgeState(10, listOf(1, 2), listOf(20), 30, true)
        s.updates = updates; s.nudges = nudges
        val again = Store(dir) { key }
        assertEquals(updates, again.updates); assertEquals(nudges, again.nudges)
        File(dir, "updates.json").writeText("bad"); File(dir, "nudges.json").writeText("bad")
        // A file that can't be read is off, as before: never turned on by default.
        assertEquals(UpdateState(asked = true, turnedOn = true), again.updates); assertEquals(NudgeState(), again.nudges)
    }
    @Test fun updateAndNudgeWritesTolerateIoFailure() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        File(dir, "updates.json.tmp").mkdir()
        File(dir, "nudges.json.tmp").mkdir()
        s.updates = UpdateState(enabled = false, asked = true, turnedOn = true)
        s.nudges = NudgeState(disabled = true)
        // The write failed: nothing was saved, so it reads back as a new install's default, on.
        assertTrue(s.updates.enabled)
        assertFalse(s.nudges.disabled)
    }


    private fun opened(f: File) = f.readBytes().let { b -> String(Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, b, 0, 12)) }.doFinal(b, 12, b.size - 12)) }

    /** A file as earlier versions wrote it (values equal to a default left out) loads to the same setup; saved again, every value is written. */
    @Test fun olderFormatLoadsTheSameAndSavesEveryValue() {
        val dir = tmp.newFolder()
        // Verbatim shape of a version 1 file: no "provider":"nord", no "defaultRoute":"nl", no "lan":true, no "hue":0.
        val v1 = """{"routes":[{"id":"nl","loc":{"countryId":153,"countryCode":"NL","country":"Netherlands"}},""" +
            """{"id":"us","loc":{"provider":"mullvad","countryCode":"US","country":"United States","region":"us-nyc"},"hue":1}],""" +
            """"apps":{"org.example.mail":"us"},"version":1,"profiles":[{"name":"Home","defaultRoute":"nl","apps":{"org.example.mail":"us"},"added":["us"]}],""" +
            """"added":["us"],"profile":"Home"}"""
        File(dir, "setup.bin").writeBytes(sealed(v1))
        val expected = Setup(
            routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("mullvad", countryCode = "US", country = "United States", region = "us-nyc"), hue = 1)),
            defaultRoute = "nl", apps = mapOf("org.example.mail" to "us"), version = VERSION,
            profiles = listOf(Profile("Home", "nl", mapOf("org.example.mail" to "us"), listOf("us"))), added = listOf("us"), profile = "Home",
        )
        val s = Store(dir) { key }
        assertEquals(expected, s.setup.value)
        assertTrue(s.update { it })
        val text = opened(File(dir, "setup.bin"))
        for (k in listOf("\"provider\":\"nord\"", "\"defaultRoute\":\"nl\"", "\"lan\":true", "\"threatProtection\":true", "\"hue\":0", "\"stats\":false", "\"version\":5")) // the legacy app grant stays held on downgrade
            assertTrue(k, k in text)
        assertEquals(expected, Store(dir) { key }.setup.value)

        // A fuller setup written by the earlier encoder (defaults left out) reads back whole, only its version moves on.
        val full = Setup(
            routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("w", wg = WgPeer("Home VPS", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")), own = "s1", filter = false)),
            defaultRoute = "w", apps = mapOf("a" to "nl", "b" to "direct"), home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")),
            prefs = Prefs(lan = false, stats = true, filter = Filter("adguard", routes = true)), servers = listOf(OwnServer("s1", wg = WgPeer("Home VPS", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")))),
            version = 1, opts = mapOf("nord" to mapOf("protect" to "off")),
        )
        val old = tmp.newFolder()
        File(old, "setup.bin").writeBytes(sealed(NordApi.json.encodeToString(Setup.serializer(), full)))
        assertEquals(full.copy(version = VERSION), Store(old) { key }.setup.value)
    }

    @OptIn(app.unbraid.data.SavedSites::class)
    @Test fun sharedWebsiteEndingsStampFormat18InLiveAndSavedProfiles() {
        val sites = mapOf("co.uk" to BLOCK)
        val live = Setup(version = 3, sites = sites)
        val saved = live.copy(sites = emptyMap(), profiles = listOf(Profile("Home", DIRECT, sites = sites)))
        assertEquals(18, live.stamped.version)
        assertEquals(18, saved.stamped.version)
        assertEquals(3, live.copy(sites = mapOf("example.co.uk" to BLOCK)).stamped.version)
    }

    @OptIn(app.unbraid.data.SavedSites::class)
    @Test fun olderSettingsFilesWithSharedWebsiteEndingsStillLoad() {
        val dir = tmp.newFolder()
        val sites = mapOf("co.uk" to BLOCK)
        val setup = Setup(version = 3, sites = sites, profiles = listOf(Profile("Home", DIRECT, sites = sites)))
        File(dir, "setup.bin").writeBytes(sealed(NordApi.json.encodeToString(Setup.serializer(), setup)))
        val store = Store(dir) { key }
        assertFalse(store.unreadable.value)
        assertEquals(sites, store.setup.value.sites)
        assertEquals(sites, store.setup.value.profiles.single().sites)
    }

    /** Settings saved by a newer version, profiles included, are not read: kept as they are, like settings that won't open. */
    @Test fun newerFormatIsRefusedAndKept() {
        val dir = tmp.newFolder()
        val next = """{"routes":[{"id":"nl","loc":{"provider":"nord","countryId":153,"countryCode":"NL","country":"Netherlands"}}],""" +
            """"defaultRoute":"nl","apps":{"org.example.mail":"nl"},"version":${VERSION + 1},"futureField":true,""" +
            """"profiles":[{"name":"Home","defaultRoute":"nl","apps":{"org.example.mail":"nl"}}],"profile":"Home"}"""
        File(dir, "setup.bin").writeBytes(sealed(next))
        val bytes = File(dir, "setup.bin").readBytes().toList()
        val s = Store(dir) { key }
        assertTrue(s.unreadable.value)
        assertTrue(s.newer)
        assertTrue(s.setup.value.profiles.isEmpty())
        assertFalse(s.update { it.copy(defaultRoute = "y") })
        s.edit { it.copy(defaultRoute = "z") }; s.flush()
        assertFalse(s.reopen())
        assertEquals(bytes, File(dir, "setup.bin").readBytes().toList())
        assertEquals("These settings were saved by a newer unbraid. Update unbraid, or start fresh.", unreadableText(s.newer))
        assertTrue(s.startFresh())
        assertFalse(s.newer)
        assertFalse(File(dir, "setup.bin").exists())
        // The current format still reads.
        val now = tmp.newFolder()
        File(now, "setup.bin").writeBytes(sealed(next.replace("\"version\":${VERSION + 1}", "\"version\":$VERSION")))
        Store(now) { key }.let { assertFalse(it.unreadable.value); assertFalse(it.newer); assertEquals("Home", it.setup.value.profiles.single().name) }
    }

    /** Settings that name a missing route load as they are and stay so through later edits: nothing goes to Direct or elsewhere. */
    @Test fun missingRoutesStayNamedAfterLoadAndEdits() {
        val dir = tmp.newFolder()
        val damaged = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "gone",
            apps = mapOf("mail" to "lost", "maps" to "nl"), profiles = listOf(Profile("Trip", "away", mapOf("rai" to "x"))), version = VERSION)
        File(dir, "setup.bin").writeBytes(sealed(NordApi.json.encodeToString(Setup.serializer(), damaged)))
        val s = Store(dir) { key }
        assertEquals(damaged, s.setup.value)
        assertTrue(s.update { it.copy(favorites = emptyList()) }) // an unrelated edit
        assertEquals(damaged.copy(favorites = emptyList()), s.setup.value)
        assertTrue(s.setup.value.defaultMissing)
        // Removing a route mends only what used that route.
        assertTrue(s.update { it.copy(routes = emptyList()) })
        assertEquals(mapOf("mail" to "lost"), s.setup.value.apps)
        assertEquals(Profile("Trip", "away", mapOf("rai" to "x")), s.setup.value.profiles.single())
        assertEquals("gone", Store(dir) { key }.setup.value.defaultRoute)
    }

    /** A sign-out keeps the account as a pending release until the provider lets go; a later success clears it. */
    @Test fun signOutKeepsAPendingReleaseUntilReleased() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("mullvad", "blob-m")); assertTrue(s.account("ivpn", "blob-i"))
        val out = s.signOut("mullvad", now = 1_000)!!
        assertEquals("blob-m", out.blob); assertTrue(out.kept)
        assertFalse(out.toString().contains("blob-m"))
        assertEquals(setOf("ivpn"), s.accounts.value.keys) // signed out at once
        assertEquals(null, s.signOut("mullvad")) // nothing left to sign out
        // The release failed (or the app closed): it survives a restart, sealed, and the account stays out.
        val again = Store(dir) { key }
        assertEquals(listOf(app.unbraid.data.PendingRelease("mullvad", "blob-m", since = 1_000)), again.pendingReleases)
        assertEquals(setOf("ivpn"), again.accounts.value.keys)
        assertFalse(File(dir, "releases.bin").readText(Charsets.ISO_8859_1).contains("blob-m"))
        assertFalse(again.pendingReleases.toString().contains("blob-m"))
        // Two providers' slots wait side by side.
        again.signOut("ivpn")
        assertEquals(listOf("blob-m", "blob-i"), again.pendingReleases.map { it.blob })
        again.released(again.pendingReleases.first())
        assertEquals(listOf("blob-i"), Store(dir) { key }.pendingReleases.map { it.blob })
        again.released(again.pendingReleases.single())
        assertFalse(File(dir, "releases.bin").exists())
    }

    /** A sign-out cut short after its release was kept but before the account went is finished at the next start. */
    @Test fun anInterruptedSignOutIsFinished() {
        val dir = tmp.newFolder()
        Store(dir) { key }.apply { assertTrue(account("airvpn", "blob-a")); assertTrue(account("nord", "blob-n")) }
        // As if the app closed right after the release was written: the account file still lists it.
        File(dir, "releases.bin").writeBytes(sealed("""[{"provider":"airvpn","blob":"blob-a"},{"provider":"nord","blob":"an older one"}]"""))
        val s = Store(dir) { key }
        assertEquals(setOf("nord"), s.accounts.value.keys) // nord signed in again since: its newer account stays
        assertEquals(setOf("nord"), Store(dir) { key }.accounts.value.keys)
        assertEquals(2, s.pendingReleases.size)
    }

    /** A sign-out whose release can't be written still signs out, and says so: the caller releases at once. */
    @Test fun aReleaseThatCantBeKeptIsReleasedAtOnce() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("airvpn", "blob-a"))
        File(dir, "releases.bin.tmp").mkdir() // the journal can't be written
        val out = s.signOut("airvpn")!!
        assertFalse(out.kept)
        assertEquals("blob-a", out.blob)
        assertEquals(emptyMap<String, String>(), Store(dir) { key }.accounts.value) // signed out all the same, on disk
    }

    /**
     * The bulk sign-out hands back every release it couldn't keep, with its provider and blob, and signs out all the
     * same: the caller releases those slots at once. The store's directory is gone, a file in its place, so neither the
     * journal nor the accounts can be written; the old accounts file is still what a start before a retry reads.
     */
    @Test fun aBulkSignOutReturnsTheReleasesItCouldNotKeep() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("airvpn", "blob-a")); assertTrue(s.account("nord", "blob-n"))
        val aside = File(dir.parentFile, "${dir.name}.aside")
        assertTrue(dir.renameTo(aside))
        try {
            dir.writeText("not a directory") // no staging file can be made for any of these writes
            // Compared whole: the prepatch build's Unit result still compiles here, and every pair is checked at once.
            assertEquals(listOf("airvpn" to "blob-a", "nord" to "blob-n"), s.signOutAll())
            assertTrue(s.accounts.value.isEmpty())
            assertTrue(s.unsaved.value)
        } finally {
            dir.delete()
            assertTrue(aside.renameTo(dir))
        }
        // The file the failed save couldn't replace is back, so a start before a retry still signs the accounts in.
        assertEquals(mapOf("airvpn" to "blob-a", "nord" to "blob-n"), Store(dir) { key }.accounts.value)
        assertTrue(s.saveAgain())
        assertFalse(s.unsaved.value)
        assertEquals(emptyMap<String, String>(), Store(dir) { key }.accounts.value) // the removal is on disk now
    }

    /**
     * Released while the account's removal couldn't be written, then the app closed: a record stays until the removal
     * is on disk, so the old file never brings the account back.
     */
    @Test fun aReleaseIsForgottenOnlyOnceTheSignOutIsOnDisk() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("mullvad", "blob-m"))
        File(dir, "accounts.bin.tmp").mkdir() // accounts can't be written
        val out = s.signOut("mullvad")!!
        assertTrue(out.kept)
        s.released(s.pendingReleases.single())
        assertEquals(emptyList<Any>(), s.pendingReleases) // not tried again
        assertTrue(File(dir, "releases.bin").exists()) // but its record stays
        File(dir, "accounts.bin.tmp").delete()
        val next = Store(dir) { key } // the app closed before a retry wrote the accounts
        assertEquals(emptyMap<String, String>(), next.accounts.value)
        assertEquals(emptyMap<String, String>(), Store(dir) { key }.accounts.value)
        assertFalse(File(dir, "releases.bin").exists()) // the sign-out is on disk now: nothing left to keep
    }

    /** A list of releases that won't open is kept aside unchanged, reported, and merged back once it opens. */
    @Test fun anUnreadableReleaseListIsKeptAside() {
        val dir = tmp.newFolder()
        Store(dir) { key }.apply { assertTrue(account("ivpn", "blob-i")) }
        val junk = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
        File(dir, "releases.bin").writeBytes(junk)
        val s = Store(dir) { key }
        assertTrue(s.releasesUnreadable)
        assertEquals(emptyList<Any>(), s.pendingReleases)
        assertTrue(s.signOut("ivpn")!!.kept) // a new list starts beside it
        assertTrue(junk.contentEquals(File(dir, "releases.bin.bad").readBytes())) // never written over
        assertEquals(listOf("blob-i"), Store(dir) { key }.pendingReleases.map { it.blob })
        // The one kept aside opens again (it was a passing failure): its releases join the list.
        File(dir, "releases.bin.bad").writeBytes(sealed("""[{"provider":"mullvad","blob":"blob-m"}]"""))
        val back = Store(dir) { key }
        assertEquals(setOf("blob-i", "blob-m"), back.pendingReleases.map { it.blob }.toSet())
        assertFalse(back.releasesUnreadable)
        assertFalse(File(dir, "releases.bin.bad").exists())
        // Told and dismissed: an unreadable one is deleted.
        File(dir, "releases.bin.bad").writeBytes(junk)
        val told = Store(dir) { key }
        assertTrue(told.releasesUnreadable)
        told.forgetUnreadableReleases()
        assertFalse(told.releasesUnreadable)
        assertEquals(setOf("blob-i", "blob-m"), told.pendingReleases.map { it.blob }.toSet())
    }

    /**
     * Signed out of AirVPN with the release failing, then signed in again (maybe adopting that very device by name): the
     * earlier release is dropped, so no later start removes the device the new sign-in uses.
     */
    @Test fun aNewSignInDropsTheProvidersEarlierRelease() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("airvpn", "blob-old")); assertTrue(s.account("ivpn", "blob-i"))
        s.signOut("airvpn"); s.signOut("ivpn")
        assertTrue(s.account("airvpn", "blob-adopted"))
        assertEquals(listOf("ivpn"), Store(dir) { key }.pendingReleases.map { it.provider })
    }

    /**
     * Signed out with the release pending, the list then kept aside as unreadable, signed in again: once the list opens
     * again, that earlier release doesn't come back (it could remove the new sign-in's device). Others do.
     */
    @Test fun aListKeptAsideDoesntBringBackAReleaseFromBeforeASignIn() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("airvpn", "blob-old")); assertTrue(s.account("ivpn", "blob-i"))
        s.signOut("airvpn"); s.signOut("ivpn")
        val real = File(dir, "releases.bin").readBytes()
        File(dir, "releases.bin").delete()
        File(dir, "releases.bin.bad").writeBytes(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)) // won't open now
        val later = Store(dir) { key }
        assertTrue(later.releasesUnreadable)
        assertTrue(later.account("airvpn", "blob-adopted"))
        File(dir, "releases.bin.bad").writeBytes(real) // opens again
        val back = Store(dir) { key }
        assertEquals(listOf("ivpn"), back.pendingReleases.map { it.provider })
        assertFalse(File(dir, "releases.bin.bad").exists())
        assertEquals("blob-adopted", back.accounts.value["airvpn"])
    }

    /** A failing release waits longer each time and is given up after a bounded number of tries or time: its account erased. */
    @Test fun failingReleasesBackOffAndStop() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("airvpn", "blob-a"))
        s.signOut("airvpn", now = 1_000)
        var now = 1_000L
        repeat(app.unbraid.data.RELEASE_TRIES - 1) { n ->
            val r = s.pendingReleases.single()
            assertTrue(s.due(r, now))
            assertFalse(s.failedRelease(r, now))
            val next = s.pendingReleases.single()
            assertEquals(n + 1, next.tries)
            assertEquals(now + app.unbraid.data.RELEASE_WAITS[n], next.next)
            assertFalse(s.due(next, now + 1)) // not before its time, nor at the next start
            now = next.next
        }
        assertTrue(Store(dir) { key }.pendingReleases.single().tries == app.unbraid.data.RELEASE_TRIES - 1) // kept across restarts
        assertTrue(s.failedRelease(s.pendingReleases.single(), now)) // the last try: given up
        assertFalse(File(dir, "releases.bin").exists())
        // Or two weeks after the first failure, however few tries.
        val r = app.unbraid.data.PendingRelease("ivpn", "b", since = 1_000, tries = 1)
        assertEquals(null, r.failedAt(1_000 + app.unbraid.data.RELEASE_FOR))
        assertEquals(2, r.failedAt(1_000 + 60_000)!!.tries)
    }

    @Test fun tailscaleUsesTheExitRoutesOfTheSelectedProfile() {
        val s = Store(tmp.newFolder()) { key }
        val a = Route("a", tsExit = "x", tsName = "Home")
        val b = Route("b", tsExit = "y")
        val other = Route("other", tsExit = "x")
        s.update {
            Setup(routes = listOf(b, a, other), defaultRoute = a.id, apps = mapOf("one" to other.id),
                profiles = listOf(Profile("Home", a.id), Profile("Work", b.id)), profile = "Home")
        }
        val before = s.setup.value
        assertEquals(a.id, s.pickExit(a.id, "x", "X", null, null, true, s::edit))
        assertEquals(before, s.setup.value)
        assertEquals(a.id, s.pickExit("app:two", "x", "X", null, installedSigner, true, s::edit))
        assertEquals(a.id, s.setup.value.apps["two"])
        assertEquals(a, s.setup.value.route(a.id))
        assertEquals(a.id, s.pickExit("default", "z", "Z", null, null, true, s::edit))
        assertEquals(a.id, s.setup.value.defaultRoute)
        assertEquals(listOf("z", "z"), s.setup.value.activeRoutes.map { it.tsExit })
        assertEquals(b, s.setup.value.use("Work").route(b.id))
        s.flush()
    }

    @Test fun changingASharedExitGivesTheLiveProfileItsOwnRoute() {
        val both = listOf(true, false)
        for (fromTs in both) for (toTs in both) for (shared in both) {
            val s = Store(tmp.newFolder()) { key }
            val a = if (fromTs) Route("a", tsExit = "x") else Route("a", nbExit = "x")
            val home = Setup(routes = listOf(a), defaultRoute = a.id).saveAs("Home")
            s.update { if (shared) home.add("Work", false) else home }
            val id = s.pickExit(a.id, "y", "Y", null, null, toTs, s::edit)
            val now = s.setup.value
            assertEquals(id, now.defaultRoute)
            assertEquals(shared, id != a.id)
            assertEquals(if (toTs) "y" else null, now.tsExit)
            assertEquals(if (toTs) null else "y", now.nbExit)
            if (shared) assertEquals(a, now.use("Work").activeRoutes.single())
            s.flush()
        }
    }

    @Test fun aRefusedChangeOfASharedDefaultKeepsBothNetbirdExits() {
        val s = Store(tmp.newFolder()) { key }
        val a = Route("a", nbExit = "x", nbName = "Home")
        val b = Route("b", nbExit = "x", nbName = "Work")
        s.update {
            Setup(routes = listOf(Route("r"), a, b), defaultRoute = "r", apps = mapOf("one" to "a"))
                .saveAs("Home").add("Work", true).editing("Work") { Profile("Work", "r", mapOf("two" to "b")) }
        }
        val before = s.setup.value
        assertNull(s.pickExit("r", "y", "Y", null, null, false, s::edit))
        assertEquals(before, s.setup.value)
        assertTrue(s.refusal.value.orEmpty().contains("one exit node"))
        assertEquals("r", s.pickExit("r", "x", "X", null, null, false, s::edit))
        assertEquals("x", s.setup.value.route("r")?.nbExit)
        assertEquals(a, s.setup.value.route("a"))
        s.flush()
    }

    @Test fun pickingTheCheckedExitAgainEndsAnOldConflict() {
        for (ts in listOf(false, true)) for (draft in listOf(null, "Work")) {
            fun at(id: String, node: String, name: String? = null) = if (ts) Route(id, tsExit = node, tsName = name) else Route(id, nbExit = node, nbName = name)
            // A new conflict is refused, so this one comes from an older file or a backup.
            val old = Setup(version = 13, routes = listOf(at("a", "x", "Mine"), at("b", "y")), defaultRoute = "a", apps = mapOf("one" to "b"))
            val dir = tmp.newFolder()
            File(dir, "setup.bin").writeBytes(sealed(NordApi.json.encodeToString(Setup.serializer(),
                if (draft == null) old else old.saveAs(draft).add("Home", true).editing("Home") { it.copy(defaultRoute = DIRECT) }.use("Home"))))
            val s = Store(dir) { key }
            assertEquals("a", s.pickExit("a", "x", "X", draft, null, ts, s::edit))
            val now = s.setup.value.viewAs(draft)
            assertEquals(listOf("x", "x"), now.activeRoutes.map { if (ts) it.tsExit else it.nbExit })
            assertEquals("Mine", now.route("a")?.let { if (ts) it.tsName else it.nbName })
            s.flush()
        }
    }

    @Test fun aRefusedDraftExitLeavesNoCopyOrAssignment() {
        val s = Store(tmp.newFolder()) { key }
        val a = Route("a", nbExit = "x")
        val b = Route("b", nbExit = "x")
        // Work uses b only as an entry. The picker offers a, also listed at Home.
        s.update {
            Setup(routes = listOf(Route("r"), a, b, Route("via", via = "b")), defaultRoute = DIRECT)
                .saveAs("Home").add("Work", true).editing("Work") { Profile("Work", "r", mapOf("one" to "via"), added = listOf("a")) }
        }
        val before = s.setup.value
        for (target in listOf("r", "default", "app:two")) {
            assertNull(s.pickExit(target, "y", "Y", "Work", installedSigner, false, s::edit))
            assertEquals(before, s.setup.value)
        }
        s.update { it.editing("Work") { p -> p.assigned("one", null) } }
        val id = s.pickExit("app:two", "y", "Y", "Work", installedSigner, false, s::edit)
        assertNotNull(id)
        assertEquals(id, s.setup.value.viewAs("Work").apps["two"])
        assertEquals("y", s.setup.value.route(id)?.nbExit)
        assertEquals(a, s.setup.value.route("a"))
        s.flush()
    }

    @Test fun aSpeedTestUsesANetbirdExitOnlyInTheProfileInUse() {
        val s = Store(tmp.newFolder()) { key }
        val a = Route("a", nbExit = "exit-a")
        val b = Route("b", nbExit = "exit-b")
        s.update { Setup(routes = listOf(Route("w"), a, b), defaultRoute = "w").saveAs("Home").add("Trip", true).editing("Trip") { Profile("Trip", "b") } }
        s.update { it.copy(testing = setOf("a")) }
        assertEquals(setOf("a"), s.setup.value.testing)
        assertNull(s.refusal.value)
        s.update { it.editing("Trip") { p -> p.assigned("app", "a") } }
        assertTrue(s.setup.value.viewAs("Trip").apps.isEmpty())
        s.update { it.copy(testing = setOf("a", "b")) }
        assertEquals(setOf("a"), s.setup.value.testing)
    }

    /** Two devices of one network can be held (the engine blocks the second with its reason): both networks alike. */
    @Test fun aSetupWithTwoExitDevicesCanBeRenamedCopiedAndRestoredButGetsNoThird() {
        for (ts in listOf(false, true)) {
            fun exit(id: String, node: String) = if (ts) Route(id, tsExit = node) else Route(id, nbExit = node)
            val network = if (ts) "Tailscale" else "NetBird"
            val old = Setup(version = 13, routes = listOf(exit("a", "100.64.0.1"), exit("b", "100.64.0.2"), exit("c", "100.64.0.3")),
                defaultRoute = "a", apps = mapOf("one" to "b")).saveAs("Trip").add("Home", false).use("Home")
            val dir = tmp.newFolder()
            File(dir, "setup.bin").writeBytes(sealed(NordApi.json.encodeToString(Setup.serializer(), old)))
            val s = Store(dir) { key }
            s.update { it.rename("Trip", "Away") }
            s.update { it.rename("Home", "Base") }
            assertEquals(listOf("Base", "Away").toSet(), (s.setup.value.profiles.map { it.name } + s.setup.value.profile).toSet())
            s.update { it.add("Copy", false) }
            assertTrue(s.setup.value.profiles.any { it.name == "Copy" })
            assertNull(s.refusal.value)
            val held = s.setup.value
            s.update { it.editing(null) { p -> p.assigned("two", "c") } }
            assertEquals(held, s.setup.value)
            assertTrue(s.refusal.value.orEmpty(), s.refusal.value.orEmpty().startsWith("$network uses one exit node"))

            val fresh = Store(tmp.newFolder()) { key }
            assertTrue(fresh.restore(fresh.setup.value, held) { assertTrue(it) })
            assertEquals(held.routes, fresh.setup.value.routes)
            assertNull(fresh.refusal.value)
            // A new clash is still refused, with its network named.
            fresh.update { Setup(routes = listOf(exit("a", "100.64.0.1"), exit("b", "100.64.0.2")), defaultRoute = "a") }
            fresh.update { it.copy(apps = mapOf("two" to "b")) }
            assertTrue(fresh.setup.value.apps.isEmpty())
            assertTrue(fresh.refusal.value.orEmpty().startsWith("$network uses one exit node"))
            s.flush(); fresh.flush()
        }
    }

    @Test fun aProfileUsesOnlyOneNetbirdExitAtATime() {
        val s = Store(tmp.newFolder()) { key }
        val a = Route("a", nbExit = "exit-a")
        val b = Route("b", nbExit = "exit-b")
        val same = a.copy(id = "same")
        val via = Route("via", via = "b")
        s.update { Setup(routes = listOf(a, b, same, via), defaultRoute = "a", apps = mapOf("one" to "same")).saveAs("Home").add("Trip", false) }
        val before = s.setup.value
        assertEquals("same", before.apps["one"])
        for (name in listOf(null, "Trip")) {
            s.update { it.editing(name) { p -> p.assigned("two", "b") } }
            assertEquals(before, s.setup.value)
            assertTrue(s.refusal.value.orEmpty().contains("one exit node"))
            s.update { it.site(name, "example.org", "b") }
            assertEquals(before, s.setup.value)
            s.update { it.editing(name) { p -> p.copy(defaultRoute = "b") } }
            assertEquals(before, s.setup.value)
            s.update { it.editing(name) { p -> p.assigned("two", "via") } }
            assertEquals(before, s.setup.value)
        }
        s.update { it.copy(routes = listOf(a, b.copy(via = "via"), same, Route("via")), defaultRoute = "b") }
        s.update { it.copy(routes = before.routes) }
        assertEquals("via", s.setup.value.route("b")?.via)
        s.update { before.editing("Trip") { Profile("Trip", "b") } }
        assertEquals("b", s.setup.value.viewAs("Trip").defaultRoute)
        assertEquals("a", s.setup.value.defaultRoute)
    }

    /** While a removal is under way (Tailscale's log-out), no edit can make one of its routes a default. */
    @Test fun aReservedRouteCantBecomeADefault() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        val ts = Route("t", tsExit = "100.64.0.1")
        assertTrue(s.update { Setup(routes = listOf(ts, Route("nl")), defaultRoute = "nl", apps = mapOf("app" to "t")) })
        val gone = { x: Setup -> x.routes.filter { it.tsExit != null }.map { it.id }.toSet() }
        assertEquals(null, s.reserve(gone, "Tailscale")) // only an app's route: may go
        s.update { it.copy(defaultRoute = "t") } // e.g. a tile or Make default, meanwhile
        s.update { it.add("Trip", false).editing("Trip") { p -> p.copy(defaultRoute = "t") } }
        assertEquals("nl", s.setup.value.defaultRoute)
        assertEquals(emptyList<Any>(), s.setup.value.profiles)
        s.update { it.copy(apps = it.apps + ("other" to "t")) } // anything else still applies
        assertEquals("t", s.setup.value.apps["other"])
        s.unreserve(gone)
        s.update { it.copy(defaultRoute = "t") }
        assertEquals("t", s.setup.value.defaultRoute)
        assertEquals("Tailscale", s.reserve(gone, "Tailscale")!!.name) // now a default: refused, nothing held
        s.update { it.copy(defaultRoute = "nl") }
        s.update { it.copy(defaultRoute = "t") }
        assertEquals("t", s.setup.value.defaultRoute)
    }

    /** A new install's setup is pristine until its user changes it; an older file's never is. */
    @Test fun aNewSetupIsPristineUntilChanged() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.setup.value.pristine)
        assertTrue(s.update { it.copy(prefs = it.prefs.copy(stats = true)) })
        assertTrue(Store(dir) { key }.setup.value.pristine)
        assertTrue(s.update { it.copy(home = it.home.copy(tailscale = true)) })
        assertFalse(Store(dir) { key }.setup.value.pristine)
    }

    /**
     * An AirVPN sign-out's release is pending; the user signs in again (adopting the same device by name), but dropping
     * the old release can't be written, so it stays listed. It is never due while AirVPN is signed in: it would remove
     * the device that sign-in now uses. Signed out again, a release is due once more.
     */
    @Test fun aStaleReleaseNeverRemovesALaterSignInsDevice() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.account("airvpn", "old"))
        assertTrue(s.signOut("airvpn")!!.kept)
        val old = s.pendingReleases.single()
        assertTrue(s.account("airvpn", "new"))
        // The cancellation that failed to be written: the old record is still on disk.
        File(dir, "releases.bin").writeBytes(sealed("""[{"provider":"airvpn","blob":"old"}]"""))
        val stale = s.pendingReleases.single()
        assertEquals(old.blob, stale.blob)
        assertFalse(s.due(stale))
        assertTrue(s.signOut("airvpn")!!.kept)
        assertTrue(s.pendingReleases.all { s.due(it) })
    }

    /**
     * The first import on a new install, in the order the import screen saves it (the server, then its route), makes the
     * imported route the default and drops the placeholder. After Start fresh too. A setup read from a file keeps its own.
     */
    @Test fun firstImportBecomesTheDefault() {
        val server = OwnServer("s1", WgPeer("VPS", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")))
        val route = Route("r1", wg = server.wg, own = "s1")
        fun Store.importFirst() {
            assertTrue(update { it.copy(servers = it.servers + server) })
            edit { it.imported("r1", route, alone = true) }
        }
        val fresh = Store(tmp.newFolder()) { key }.apply { importFirst() }.setup.value
        assertEquals(listOf(route), fresh.routes)
        assertEquals("r1", fresh.defaultRoute)
        assertFalse(fresh.pristine)
        // Start fresh begins like a new install.
        val dir = tmp.newFolder().also(::saved)
        File(dir, "setup.bin").writeText("garbage")
        val reset = Store(dir) { key }.apply { assertTrue(startFresh()); importFirst() }.setup.value
        assertEquals("r1", reset.defaultRoute)
        assertEquals(listOf(route), reset.routes)
        // Start fresh with the VPN running stays on Routes, where an import comes from Settings (no route of its own):
        // the first one still gets a new route, then the same saves follow.
        val again = tmp.newFolder().also(::saved)
        File(again, "setup.bin").writeText("garbage")
        val viaSettings = Store(again) { key }.apply {
            assertTrue(startFresh())
            assertEquals("", setup.value.importFor(null, alone = accounts.value.isEmpty()))
            importFirst()
            // A later import from Settings only saves its server.
            assertEquals(null, setup.value.importFor(null, alone = true))
        }.setup.value
        assertEquals("r1", viaSettings.defaultRoute)
        assertEquals(listOf(route), viaSettings.routes)
        // Signed in to a provider, or with a route asked for, nothing changes.
        assertEquals(null, newSetup().importFor(null, alone = false))
        assertEquals("app:x", newSetup().importFor("app:x", alone = true))
        // An established setup (its file has no pristine flag) keeps its routes and its default.
        val old = tmp.newFolder()
        Store(old) { key }.update { it.copy(pristine = false) }
        val kept = Store(old) { key }.apply { importFirst() }.setup.value
        assertEquals(listOf("nl", "r1"), kept.routes.map { it.id })
        assertEquals("nl", kept.defaultRoute)
    }

    private fun homePeer(publicKey: String, endpoint: String = "198.51.100.7:51820", name: String = "Home box") =
        WgPeer(name, "k", listOf("10.0.0.2/32"), publicKey, endpoint = endpoint, allowedIps = listOf("10.20.0.0/16"))

    /** A store for [dir] whose home peer is [peer] and whose pause is on for [names], as the user set it up. */
    private fun trustedStore(dir: File, peer: String = "p1", names: List<String> = listOf("Home Wi-Fi")): Store {
        val s = Store(dir) { key }
        assertTrue(s.update { it.copy(home = it.home.copy(wg = homePeer(peer))) })
        assertTrue(s.update { it.copy(home = it.home.copy(pauseOnWifi = true, trustedWifi = names)) })
        assertEquals(names, s.setup.value.home.trustedWifi)
        return s
    }

    /** A settings file from before the pause exists reads as off and without networks, keeping what it does hold. */
    @Test fun anOlderSettingsFileReadsPauseOffAndNoNames() {
        val dir = tmp.newFolder()
        File(dir, "setup.bin").writeBytes(sealed("""{"version":2,"defaultRoute":"nl"}"""))
        val saved = Store(dir) { key }.setup.value
        assertFalse(saved.home.pauseOnWifi)
        assertEquals(emptyList<String>(), saved.home.trustedWifi)
        assertEquals("nl", saved.defaultRoute)
    }

    /** An older file holding a home peer reads with the peer kept and the pause off: the fields it never wrote stay unset. */
    @Test fun anOlderFileWithAHomePeerReadsPauseOff() {
        val dir = tmp.newFolder()
        val peer = NordApi.json.encodeToString(WgPeer.serializer(), homePeer("p1"))
        File(dir, "setup.bin").writeBytes(sealed("""{"version":2,"defaultRoute":"nl","home":{"wg":$peer}}"""))
        val saved = Store(dir) { key }.setup.value
        val wg = saved.home.wg!!
        assertEquals("p1", wg.publicKey)
        assertEquals("Home box", wg.name)
        assertFalse(saved.home.pauseOnWifi)
        assertEquals(emptyList<String>(), saved.home.trustedWifi)
        assertEquals("nl", saved.defaultRoute)
    }

    /** Another home peer can't be trusted where the old one was: the switch and its networks go. */
    @Test fun replacingTheHomePeerClearsTrustedWifi() {
        val dir = tmp.newFolder()
        val s = trustedStore(dir)
        assertTrue(s.update { it.copy(home = it.home.copy(wg = homePeer("p2"))) })
        val after = s.setup.value.home
        assertEquals("p2", after.wg!!.publicKey)
        assertFalse(after.pauseOnWifi)
        assertEquals(emptyList<String>(), after.trustedWifi)
        assertEquals(after, Store(dir) { key }.setup.value.home) // and as written
    }

    /** The same peer at another endpoint, or renamed, is the one the networks were trusted for: they stay. */
    @Test fun keepingTheSameHomePeerKeepsTrustedWifi() {
        val dir = tmp.newFolder()
        val s = trustedStore(dir, names = listOf("Home Wi-Fi", "Office"))
        assertTrue(s.update { it.copy(home = it.home.copy(wg = homePeer("p1", endpoint = "203.0.113.9:51820", name = "Home renamed"))) })
        val after = s.setup.value.home
        assertEquals("Home renamed", after.wg!!.name)
        assertTrue(after.pauseOnWifi)
        assertEquals(listOf("Home Wi-Fi", "Office"), after.trustedWifi)
        assertEquals(after, Store(dir) { key }.setup.value.home)
    }

    /** Removing the home peer takes its trust with it. */
    @Test fun removingTheHomePeerClearsTrustedWifi() {
        val dir = tmp.newFolder()
        val s = trustedStore(dir)
        assertTrue(s.update { it.copy(home = it.home.copy(wg = null)) })
        val after = s.setup.value.home
        assertNull(after.wg)
        assertFalse(after.pauseOnWifi)
        assertEquals(emptyList<String>(), after.trustedWifi)
    }

    @Test fun aForgottenCatalogueStaysGoneAfterRestart() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertTrue(s.countries("mullvad", listOf(app.unbraid.data.Country(1, "Sweden", "SE"))))
        s.forgetCountries("mullvad")
        val reopened = Store(dir) { key }
        assertTrue(reopened.countries("mullvad").isEmpty())
        assertFalse(reopened.countriesFresh("mullvad"))
    }

    /** A catalogue counts as fresh for a day; one dated in the future (the clock was ahead) is refreshed. */
    @Test fun catalogueFromTheFutureIsNotFresh() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        assertFalse(s.countriesFresh("nord"))
        assertTrue(s.countries("nord", emptyList()))
        val f = File(dir, "countries-nord.json")
        val now = f.lastModified()
        assertTrue(s.countriesFresh("nord", now + 60_000))
        assertFalse(s.countriesFresh("nord", now + 86_400_000))
        assertFalse(s.countriesFresh("nord", now - 60_000)) // written a minute from now
        assertFalse(s.countriesFresh("nord", now - 86_400_000))
    }

    // ---- Taildrop: this phone's own file-sharing choice ----------------------------------------------------------

    /** A store with a kept node and Reach your tailnet on: what the choice needs before it can be turned on. */
    private fun withNode(dir: File = tmp.newFolder(), reach: Boolean = true): Pair<File, Store> {
        File(dir, "tailscale").mkdirs(); File(dir, "tailscale/state.bin").writeText("x")
        return dir to Store(dir) { key }.apply { assertTrue(update { it.copy(home = it.home.copy(tailscale = reach)) }) }
    }
    private fun marker(dir: File) = File(dir, "tailscale/taildrop-opt-in")
    private fun allowed(s: Store) = s.taildropSnapshot().allowed
    private fun reopened(dir: File) = Store(dir) { key }

    /** settings recovered with Try again forget an old choice that outlived Reach, and Reach coming back never wakes it. */
    @Test fun reopenWithReachOffForgetsAnOldChoice() {
        val (dir, _) = withNode(reach = false)
        marker(dir).writeText("1")
        var broken = true
        val s = Store(dir) { if (broken) error("no key") else key }
        assertTrue(s.unreadable.value)
        broken = false
        assertTrue(s.reopen())
        assertTrue(s.update { it.copy(home = it.home.copy(tailscale = true)) })
        assertFalse(s.taildropChoice.value.choice)
        assertFalse(allowed(s))
    }

    /** every fence also reaches the process hook (the engine gate), with no service watching. */
    @Test fun everyFenceReachesTheHook() {
        val (_, s) = withNode()
        var fences = 0
        s.onTaildropFence = { fences++ }
        s.fenceTaildrop(); assertEquals(1, fences)
        s.beginIdentityChange(); s.endIdentityChange(); assertEquals(3, fences) // two steps, in order: the marker, then the purge
        assertTrue(s.setTaildrop(true))
        assertTrue(s.update { it.copy(home = it.home.copy(tailscale = false)) }); assertEquals(4, fences)
    }

    /** a sign-out starts on the main thread; the marker's disk step waits on the gate's thread, not there. */
    @Test fun beginningAnIdentityChangeNeverWaitsForTheDisk() {
        val (dir, s) = withNode()
        assertTrue(s.setTaildrop(true))
        val disk = java.util.concurrent.CountDownLatch(1)
        s.tdDelete = { disk.await(); File(dir, "tailscale/taildrop-opt-in").delete() }
        val bg = java.util.concurrent.Executors.newSingleThreadExecutor()
        s.onTaildropFence = { p -> bg.execute(p) }
        val began = java.util.concurrent.Executors.newSingleThreadExecutor().submit { s.beginIdentityChange() }
        began.get(1, java.util.concurrent.TimeUnit.SECONDS) // throws TimeoutException while it waits for the disk
        assertFalse(allowed(s))
        disk.countDown()
        bg.shutdown(); assertTrue(bg.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
        assertFalse(marker(dir).exists()) // marker went, after all
        s.endIdentityChange()
    }

    /** an identity change's queued disk step that runs after the change ended never deletes a new On's marker. */
    @Test fun aLateIdentityMarkerStepKeepsANewOn() {
        val (dir, s) = withNode()
        assertTrue(s.setTaildrop(true))
        val queued = mutableListOf<() -> Unit>()
        s.onTaildropFence = { p -> queued += p }
        s.beginIdentityChange(); s.endIdentityChange()
        assertTrue(s.setTaildrop(true))
        queued.forEach { it() }
        assertTrue(marker(dir).exists())
        assertTrue(Store(dir) { key }.taildropChoice.value.choice)
    }

    /** Security review of fix2: the saved choice is off on disk before the log-out body runs, even if the gate's queue never does. */
    @Test fun theMarkerIsGoneBeforeTheLogOut() {
        val (dir, s) = withNode()
        assertTrue(s.setTaildrop(true))
        s.onTaildropFence = { } // a stalled gate thread: nothing queued runs
        s.beginIdentityChange()
        kotlinx.coroutines.runBlocking { s.finishIdentityChange { assertFalse(marker(dir).exists()) } }
        assertFalse(Store(dir) { key }.taildropChoice.value.choice)
    }

    @Test fun taildropDefaultsOffAndStaysLocalOnReopen() {
        val (dir, s) = withNode()
        assertFalse(allowed(s)); assertFalse(s.taildropChoice.value.choice)
        assertTrue(s.setTaildrop(true))
        assertTrue(allowed(s))
        assertEquals("1", marker(dir).readBytes().decodeToString())
        assertTrue(allowed(reopened(dir)))
        assertTrue(s.setTaildrop(false))
        assertFalse(marker(dir).exists()); assertFalse(allowed(s)); assertFalse(allowed(reopened(dir)))
        // Anything but the exact on-text reads off: missing, empty, cut short, longer, another case, a leftover staging file.
        listOf("", "0", "1x", "11", "true", " 1", "1\n").forEach { text ->
            marker(dir).writeText(text)
            assertFalse(text, allowed(reopened(dir)))
        }
        marker(dir).delete(); File(dir, "tailscale/taildrop-opt-in.tmp").writeText("1")
        assertFalse(allowed(reopened(dir)))
        marker(dir).mkdir() // unreadable as text
        assertFalse(allowed(reopened(dir)))
    }

    @Test fun taildropNeedsReachAndAKeptNodeAndAWriteThatWorks() {
        val (dir, off) = withNode(reach = false)
        assertFalse(off.setTaildrop(true)); assertFalse(marker(dir).exists())
        val bare = tmp.newFolder()
        val noNode = Store(bare) { key }.apply { update { it.copy(home = it.home.copy(tailscale = true)) } }
        assertFalse(noNode.setTaildrop(true))
        assertFalse(File(bare, "tailscale").exists()) // a marker never makes the folder that would look like a sign-in
        val (dir2, s) = withNode()
        s.tdWrite = { false }
        assertFalse(s.setTaildrop(true)); assertFalse(allowed(s)); assertTrue(s.taildropSaveFailed.value)
        assertFalse(allowed(reopened(dir2)))
        s.tdWrite = { error("disk gone") }
        assertFalse(runCatching { s.setTaildrop(true) }.getOrDefault(false)); assertFalse(allowed(s))
    }

    /** A save that failed and then worked leaves no failure behind: the engine gate refuses to open while one stands. */
    @Test fun taildropSavedOnRetryClearsTheFailure() {
        val (_, s) = withNode()
        val write = s.tdWrite
        s.tdWrite = { false }
        assertFalse(s.setTaildrop(true)); assertTrue(s.taildropSaveFailed.value)
        s.tdWrite = write
        // Whoever sees On sees the failure gone already (the engine gate checks both).
        val seen = mutableListOf<Boolean>()
        val watch = kotlinx.coroutines.CoroutineScope(Dispatchers.Unconfined).launch { s.taildropChoice.collect { if (it.choice) seen += s.taildropSaveFailed.value } }
        assertTrue(s.setTaildrop(true)); assertTrue(allowed(s)); assertFalse(s.taildropSaveFailed.value)
        watch.cancel()
        assertEquals(listOf(false), seen)
    }

    @Test fun taildropDoesNotTravelWithBackupsOrProfiles() {
        val (dir, s) = withNode()
        assertTrue(s.setTaildrop(true))
        val exit = Route("ts", Location("x", 1, "NL", "NL"), tsExit = "100.64.0.9")
        // Routes, a default and an exit change; the choice stays and no setup file or backup names it.
        assertTrue(s.update { it.copy(routes = listOf(exit), defaultRoute = "ts") })
        assertTrue(allowed(s))
        listOf("setup.bin").forEach { assertFalse(unsealed(File(dir, it)).contains("aildrop")) }
        assertFalse(String(app.unbraid.data.Backup.export(s.setup.value, "", 0, true)).contains("aildrop"))
        // A real restore of another phone's setup keeps this phone's choice (Reach is this phone's own, kept by the restore).
        val other = newSetup().copy(home = s.setup.value.home, defaultRoute = "x")
        assertTrue(s.restore(s.setup.value, other) {})
        assertTrue(allowed(s)); assertTrue(allowed(reopened(dir)))
        // A phone that never chose stays off after the same restore.
        val (_, fresh) = withNode()
        assertTrue(fresh.restore(fresh.setup.value, other) {})
        assertFalse(allowed(fresh))
        // A restore that turns Reach off takes the choice with it, whatever the target carried.
        val reachOff = other.copy(home = other.home.copy(tailscale = false))
        assertTrue(s.restore(s.setup.value, reachOff) {})
        assertFalse(allowed(s)); assertFalse(marker(dir).exists())
    }

    @Test fun taildropRevocationBeatsPendingEnable() {
        // Off arrives while the enable is writing: the enable never publishes, and nothing stays on disk.
        val (dir, s) = withNode()
        val real = s.tdWrite
        s.tdWrite = { t -> real(t).also { s.fenceTaildrop() } }
        assertFalse(s.setTaildrop(true)); assertFalse(allowed(s)); assertFalse(marker(dir).exists()); assertFalse(allowed(reopened(dir)))
        // Reach off while writing, then Reach on again: still off.
        val (dir2, s2) = withNode()
        val real2 = s2.tdWrite
        s2.tdWrite = { t -> real2(t).also { s2.update { it.copy(home = it.home.copy(tailscale = false)) } } }
        assertFalse(s2.setTaildrop(true))
        assertTrue(s2.update { it.copy(home = it.home.copy(tailscale = true)) })
        assertFalse(allowed(s2)); assertFalse(marker(dir2).exists()); assertFalse(allowed(reopened(dir2)))
        // A write stuck on a slow disk while the revocation lands from another thread: off at once, still off after.
        val (dir3, s3) = withNode()
        val real3 = s3.tdWrite
        val inWrite = java.util.concurrent.CountDownLatch(1); val release = java.util.concurrent.CountDownLatch(1)
        s3.tdWrite = { t -> inWrite.countDown(); release.await(); real3(t) }
        var result = true
        val t = Thread { result = s3.setTaildrop(true) }.also { it.start() }
        inWrite.await()
        val gen = s3.taildropSnapshot().generation
        s3.fenceTaildrop()
        assertFalse(allowed(s3)); assertEquals(gen + 1, s3.taildropSnapshot().generation)
        release.countDown(); t.join()
        assertFalse(result); assertFalse(allowed(s3)); assertFalse(marker(dir3).exists())
        assertTrue(s3.finishTaildropRevoke())
        // The snapshot's generation moves at every revocation and a captured one no longer matches.
        assertTrue(s3.setTaildrop(true))
        val before = s3.taildropSnapshot()
        assertTrue(before.allowed)
        assertTrue(s3.setTaildrop(false)); assertTrue(s3.setTaildrop(true))
        assertTrue(s3.taildropSnapshot().generation != before.generation)
    }

    @Test fun taildropRevocationFailsClosedWhenTheDiskFails() {
        // Delete fails: the file is emptied in place instead, so a restart reads off.
        val (dir, s) = withNode(); assertTrue(s.setTaildrop(true))
        s.tdDelete = { false }
        assertTrue(s.setTaildrop(false)); assertFalse(allowed(s)); assertFalse(allowed(reopened(dir)))
        // Delete and in-place emptying fail: "0" is written over it.
        val (dir2, s2) = withNode(); assertTrue(s2.setTaildrop(true))
        s2.tdDelete = { false }; s2.tdTruncate = { error("no") }
        assertTrue(s2.setTaildrop(false)); assertFalse(allowed(reopened(dir2))); assertEquals("0", marker(dir2).readBytes().decodeToString())
        // All three fail: this process stays off and says the save failed; an enable is refused until the retry works.
        // (A restart now would read the old marker: the case receive activation must treat as unresolved.)
        val (dir3, s3) = withNode(); assertTrue(s3.setTaildrop(true))
        s3.tdDelete = { false }; s3.tdTruncate = { false }; s3.tdWrite = { false }
        assertFalse(s3.setTaildrop(false)); assertFalse(allowed(s3)); assertTrue(s3.taildropSaveFailed.value)
        assertFalse(s3.setTaildrop(true)); assertFalse(allowed(s3))
        s3.tdDelete = { marker(dir3).delete() }
        assertTrue(s3.finishTaildropRevoke()); assertFalse(s3.taildropSaveFailed.value)
        assertFalse(allowed(reopened(dir3)))
        // An interrupted enable (staging file left, marker never renamed) reads off after a cold start.
        val (dir4, _) = withNode()
        File(dir4, "tailscale/taildrop-opt-in.tmp").writeText("1")
        assertFalse(allowed(reopened(dir4)))
        // Reach turned off by an older version leaves the marker on: this version takes it down at start.
        val (dir5, s5) = withNode(); assertTrue(s5.setTaildrop(true))
        File(dir5, "setup.bin").delete(); // an older version's Reach-off, as far as this version can tell: none saved
        assertTrue(Store(dir5) { key }.apply { assertFalse(setup.value.home.tailscale) }.taildropSnapshot().allowed.not())
        assertFalse(marker(dir5).exists())
    }

    @Test fun taildropIdentityResetCannotReopenWithOldConsent() {
        // While an identity change runs (logout, stop wait, deletion) no enable is accepted; afterwards one is, for the new identity.
        val (dirH, h) = withNode(); assertTrue(h.setTaildrop(true))
        h.beginIdentityChange()
        assertFalse(allowed(h)); assertFalse(h.setTaildrop(true)); assertFalse(allowed(h))
        File(dirH, "tailscale").deleteRecursively(); File(dirH, "tailscale").mkdirs(); File(dirH, "tailscale/state.bin").writeText("new")
        h.endIdentityChange()
        assertFalse(allowed(h)); assertFalse(allowed(reopened(dirH)))
        assertTrue(h.setTaildrop(true)); assertTrue(allowed(h))
        // A marker that exists but can't be read is not known to be off: the clear is not reported done.
        val (dirU, u) = withNode(); assertTrue(u.setTaildrop(true))
        u.tdDelete = { false }; u.tdTruncate = { false }; u.tdWrite = { false }
        marker(dirU).setReadable(false)
        try { assertFalse(u.setTaildrop(false)); assertTrue(u.taildropSaveFailed.value) } finally { marker(dirU).setReadable(true) }
        // Signing out of everything revokes before anything goes, and the node's folder takes the marker with it.
        val (dir, s) = withNode(); assertTrue(s.setTaildrop(true))
        val gen = s.taildropSnapshot().generation
        s.signOutAll()
        assertFalse(allowed(s)); assertTrue(s.taildropSnapshot().generation > gen)
        assertFalse(File(dir, "tailscale").exists())
        // A new identity starts off, whatever the old one chose.
        File(dir, "tailscale").mkdirs(); File(dir, "tailscale/state.bin").writeText("new")
        val again = reopened(dir)
        assertTrue(again.update { it.copy(home = it.home.copy(tailscale = true)) })
        assertFalse(allowed(again))
        // Start fresh over unreadable files: revoked first, gone with the folder; a folder that won't go keeps the revocation.
        val (dir2, s2) = withNode(); assertTrue(s2.setTaildrop(true))
        File(dir2, "setup.bin").writeText("garbage")
        val locked = File(dir2, "tailscale").apply { setWritable(false) }
        val broken = reopened(dir2)
        try {
            assertFalse(broken.startFresh())
            assertFalse(allowed(broken))
        } finally { locked.setWritable(true) }
        assertTrue(broken.startFresh())
        assertFalse(File(dir2, "tailscale").exists()); assertFalse(allowed(reopened(dir2)))
        // First launch after an older version removed the node (it knows nothing of the marker, but deletes its folder).
        val (dir3, s3) = withNode(); assertTrue(s3.setTaildrop(true))
        File(dir3, "tailscale").deleteRecursively()
        assertFalse(allowed(reopened(dir3)))
        // A marker left without a node reads off.
        File(dir3, "tailscale").mkdirs(); marker(dir3).writeText("1")
        assertFalse(allowed(reopened(dir3)))
    }

    /** A screen leaving mid sign-out cancels its scope, but the log-out and deletions go on and the hold lifts only after them. */
    @Test fun aCancelledScreenJobNeverLiftsTheIdentityHoldEarly() = runBlocking {
        val (dir, s) = withNode(); assertTrue(s.setTaildrop(true))
        val inBody = java.util.concurrent.CountDownLatch(1); val release = java.util.concurrent.CountDownLatch(1)
        s.beginIdentityChange()
        val job = launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) {
            s.finishIdentityChange { inBody.countDown(); release.await(); File(dir, "tailscale").deleteRecursively() }
        }
        assertTrue(inBody.await(5, java.util.concurrent.TimeUnit.SECONDS))
        job.cancel() // the screen's scope goes
        Thread.sleep(100)
        assertFalse(s.setTaildrop(true)) // the operation is still running: no enable yet
        release.countDown()
        job.join()
        File(dir, "tailscale").mkdirs(); File(dir, "tailscale/state.bin").writeText("new")
        assertTrue(s.setTaildrop(true)) // over: the new identity may opt in again
        // Cancelled before it even started: the body still runs and the hold still lifts.
        val (_, t) = withNode(); t.beginIdentityChange()
        var ran = false
        val early = launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) { t.finishIdentityChange { ran = true } }
        early.cancel(); early.join()
        assertTrue(ran); assertTrue(t.setTaildrop(true))
    }

    // ---- Reached from the tailnet: the same kind of choice, and this phone's addresses there ------------------------

    private val inFiles = listOf("tailscale/incoming-opt-in", "tailscale/incoming-self")
    private fun left(dir: File) = inFiles.filter { File(dir, it).exists() }
    private fun gen(s: Store) = s.inboundChoice.value.generation
    private fun seen(s: Store, node: String = "n1", user: Long = 7, ip4: String = "100.64.0.5", ip6: String? = "fd7a:115c:a1e0::5", gen: Long = gen(s)) = s.inboundSelf(node, user, ip4, ip6, gen)
    /** A store with the choice on and this phone's addresses known. */
    private fun reached(dir: File = tmp.newFolder()) = withNode(dir).also { (_, s) -> assertTrue(s.setInbound(true)); assertEquals(Store.InboundSelf.Reload, seen(s)) }
    private fun assertOff(what: String, dir: File, s: Store) {
        for (x in listOf(s, reopened(dir))) { assertFalse(what, x.inboundChoice.value.choice); assertNull(what, x.inboundSnapshot()) }
        assertEquals(what, emptyList<String>(), left(dir))
    }

    @Test fun inboundDefaultsOffAndWaitsForTheAddresses() {
        val (dir, s) = withNode()
        assertOff("default", dir, s)
        assertEquals(Store.InboundSelf.Same, seen(s)); assertOff("nothing is noted while off", dir, s)
        assertTrue(s.setInbound(true)); assertTrue(reopened(dir).inboundChoice.value.choice)
        assertNull(s.inboundSnapshot()) // on, and not seen in the tailnet yet
        assertEquals(Store.InboundSelf.Reload, seen(s)); assertEquals(Store.InboundSelf.Same, seen(s))
        for (x in listOf(s, reopened(dir))) x.inboundSnapshot()!!.let { assertEquals(listOf("100.64.0.5", "fd7a:115c:a1e0::5", "n1", 7L), listOf(it.ip4, it.ip6, it.node, it.user)); assertEquals(gen(x), it.generation) }
        assertEquals(Store.InboundSelf.Reload, seen(s, ip6 = null)); assertNull(s.inboundSnapshot()!!.ip6)
        assertEquals(Store.InboundSelf.Reload, seen(s, ip4 = "100.64.0.6")); assertEquals("100.64.0.6", reopened(dir).inboundSnapshot()!!.ip4) // a new address keeps it on
        assertEquals(Store.InboundSelf.Same, seen(s, ip4 = "10.0.0.1")); assertEquals("100.64.0.6", s.inboundSnapshot()!!.ip4) // not one of the tailnet's
        assertTrue(s.setInbound(true)); assertNotNull(s.inboundSnapshot()) // a second tap keeps it
        assertTrue(s.setInbound(false)); assertOff("off", dir, s)
        // Anything but the exact text reads off, and a file of addresses cut short or damaged is not used.
        for (text in listOf("", "0", "1x", "true", "1\n")) { File(dir, inFiles[0]).writeText(text); assertFalse(text, reopened(dir).inboundChoice.value.choice) }
        File(dir, inFiles[0]).writeText("1")
        for (text in listOf("", "n1", "n1\n7\n100.64.0.5", "n1\nx\n100.64.0.5\n", "n1\n7\n10.0.0.5\n", "n1\n7\n100.64.0.5\n\n")) { File(dir, inFiles[1]).writeText(text); assertNull(text, reopened(dir).inboundSnapshot()) }
        File(dir, inFiles[1]).writeText("n1\n7\n100.64.0.5\n"); assertNotNull(reopened(dir).inboundSnapshot())
    }

    /** A new address is for the next start: what the engine was started with keeps the old one, so the two can be told apart. */
    @Test fun aNewAddressLeavesWhatRunsAsItWas() {
        val (_, s) = withNode(); assertTrue(s.setInbound(true))
        val waiting = s.inboundSnapshot(); assertEquals(Store.InboundSelf.Reload, seen(s)); assertNull(waiting) // started without an address: nothing to open
        val runs = s.inboundSnapshot()!!
        assertEquals(Store.InboundSelf.Reload, seen(s, ip4 = "100.64.0.6"))
        val next = s.inboundSnapshot()!!
        assertEquals("100.64.0.5", runs.ip4); assertEquals("100.64.0.6", next.ip4)
        assertEquals(runs.generation, next.generation) // the choice is the same one: only the address tells them apart
    }

    /** What the choice was made for can't be told any more: no node, not even the same one, takes its place. */
    @Test fun aDamagedNodeTakesInboundBack() {
        for (text in listOf("", "n1", "n1\nx\n100.64.0.5\n", "n1\n7\n10.0.0.5\n")) for (node in listOf("n1", "n2")) {
            val (dir, _) = reached(); File(dir, inFiles[1]).writeText(text)
            val s = reopened(dir); assertTrue(s.inboundChoice.value.choice); assertNull(s.inboundSnapshot())
            assertEquals("$text $node", Store.InboundSelf.Revoked, seen(s, node = node)); assertOff("$text $node", dir, s)
            // Turned on again, also over a damaged file left behind, it is a new choice.
            File(dir, inFiles[1]).writeText(text); assertTrue(s.setInbound(true)); assertFalse(File(dir, inFiles[1]).exists())
            assertEquals(Store.InboundSelf.Reload, seen(s, node = node)); assertEquals(node, reopened(dir).inboundSnapshot()!!.node); assertTrue(s.inboundChoice.value.choice)
        }
    }

    /** Turned off while the saved node is being read: that Off counts once, and the report does nothing. */
    @Test fun anOffDuringAReportCountsOnce() {
        val (dir, s) = reached(); val file = File(dir, inFiles[1]); val at = gen(s)
        // A pipe in its place: opening it to write waits until the report reads it.
        assertTrue(file.delete()); assertEquals(0, ProcessBuilder("mkfifo", file.path).start().waitFor())
        val pool = java.util.concurrent.Executors.newCachedThreadPool { Thread(it).apply { isDaemon = true } }
        fun <T> soon(what: String, f: java.util.concurrent.Future<T>): T = try { f.get(5, java.util.concurrent.TimeUnit.SECONDS) } catch (_: java.util.concurrent.TimeoutException) { throw AssertionError(what) }
        val said = pool.submit<Store.InboundSelf> { seen(s, node = "n2", gen = at) }
        soon("the report never read the saved node", pool.submit<java.io.FileOutputStream> { java.io.FileOutputStream(file) }).use { s.inbound.fence(); it.write("n1".toByteArray()) }
        // macOS sometimes doesn't tell a reader that its pipe was closed: opened and closed again until the report ends.
        for (i in 1..250) { if (said.isDone) break; Thread.sleep(20); java.io.RandomAccessFile(file, "rw").close() }
        assertEquals(Store.InboundSelf.Same, soon("the report never ended", said))
        assertEquals(at + 1, gen(s)); assertTrue(s.inbound.settle()); assertOff("one Off", dir, s)
        // Reach already off, the choice not yet taken back by it, and a node that can't be read: nothing of its own either.
        val (dir2, s2) = reached(); val before = gen(s2); File(dir2, inFiles[1]).writeText("n1"); val then = mutableListOf<Pair<Store.InboundSelf, Long>>()
        runBlocking {
            val watch = launch(kotlinx.coroutines.Dispatchers.Unconfined) { s2.setup.collect { if (!it.home.tailscale) then += seen(s2, gen = before) to gen(s2) } }
            assertTrue(s2.update { it.copy(home = it.home.copy(tailscale = false)) }); watch.cancel()
        }
        assertEquals(listOf(Store.InboundSelf.Same to before), then); assertEquals(before + 1, gen(s2)); assertOff("Reach off", dir2, s2)
    }

    @Test fun anotherNodeOrUserTakesInboundBack() {
        for (change in listOf<(Store) -> Store.InboundSelf>({ seen(it, node = "n2") }, { seen(it, user = 8) }, { seen(it, node = "n2", ip4 = "") })) {
            val (dir, s) = reached()
            var fences = 0; s.onInboundFence = { assertFalse(s.inboundChoice.value.choice); fences++ }
            assertEquals(Store.InboundSelf.Revoked, change(s)); assertEquals(1, fences); assertOff("identity", dir, s)
            assertTrue(s.setInbound(true)); assertNull(s.inboundSnapshot()) // a new choice knows nothing of the old one
            assertEquals(Store.InboundSelf.Reload, seen(s, node = "n2"))
        }
        // What was asked before the choice was taken back and made again says nothing about the new one.
        val (_, s) = reached(); val old = gen(s)
        s.setInbound(false); s.setInbound(true)
        assertEquals(Store.InboundSelf.Same, seen(s, gen = old)); assertNull(s.inboundSnapshot())
    }

    /** Every way the node or Reach goes takes the choice, at once and on disk; the hook runs on the caller's thread. */
    @Test fun inboundGoesWithReachAndTheIdentity() {
        fun reach(s: Store, on: Boolean) = s.update { it.copy(home = it.home.copy(tailscale = on)) }
        val ways = mapOf<String, (Store) -> Unit>(
            "Reach off" to { reach(it, false) },
            "Reach off and on" to { reach(it, false); reach(it, true) },
            "a restore without Reach" to { s -> s.setup.value.let { now -> assertTrue(s.restore(now, now.copy(home = now.home.copy(tailscale = false))) {}) } },
            "sign-out, server or key" to { it.beginIdentityChange(); assertFalse(it.setInbound(true)); it.endIdentityChange() },
            "signing out of everything" to { it.signOutAll() },
        )
        for ((what, act) in ways) {
            val (dir, s) = reached()
            val threads = mutableListOf<Thread>(); s.onInboundFence = { assertFalse(what, s.inboundChoice.value.choice); threads += Thread.currentThread() }
            var first = true; s.onTaildropFence = { purge -> first = first && threads.isNotEmpty(); purge() } // the connections before the files
            act(s)
            assertTrue(what, first && threads.isNotEmpty() && threads.all { it === Thread.currentThread() }); assertOff(what, dir, s)
        }
        // On disk before the log-out starts, whatever the file gate's queue does; and a hook that fails stops nothing.
        val (dir, s) = reached(); s.onTaildropFence = { }; s.onInboundFence = { error("hook") }
        s.beginIdentityChange()
        runBlocking { s.finishIdentityChange { assertEquals(emptyList<String>(), left(dir)) } }
        assertOff("log-out", dir, s); assertTrue(s.setInbound(true))
        // Start fresh over settings that can't be read, and an older version's Reach off.
        val (dir2, _) = reached(); File(dir2, "setup.bin").writeText("garbage")
        val broken = reopened(dir2); assertNull(broken.inboundSnapshot()); assertFalse(broken.setInbound(true))
        assertTrue(broken.startFresh()); assertOff("start fresh", dir2, broken)
        val (dir3, _) = reached(); File(dir3, "setup.bin").delete(); assertOff("an older version's Reach off", dir3, reopened(dir3))
    }

    /** The first account that signs in after any of these finds the choice off: it was made for the node that went. */
    @Test fun aNewSignInFindsInboundOff() {
        for ((what, end) in mapOf<String, (Store) -> Unit>("sign-out, server or key" to { it.beginIdentityChange(); it.endIdentityChange() }, "everything" to { it.signOutAll() }, "a browser sign-in" to { assertTrue(it.setInbound(false)) },
            "start fresh" to { s -> assertTrue(s.startFresh()) })) for (wiped in listOf(true, false)) {
            val (dir, first) = reached()
            val s = if (what == "start fresh") { File(dir, "setup.bin").writeText("garbage"); reopened(dir) } else first
            end(s); if (wiped) File(dir, "tailscale").deleteRecursively() // else the store itself must have taken the choice
            File(dir, "tailscale").mkdirs(); File(dir, "tailscale/state.bin").writeText("new")
            assertTrue(s.update { it.copy(home = it.home.copy(tailscale = true)) })
            for (x in listOf(s, reopened(dir))) for (node in listOf("n1", "n2")) { assertFalse(what, x.inboundChoice.value.choice); assertEquals(what, Store.InboundSelf.Same, seen(x, node = node)); assertNull(what, x.inboundSnapshot()) }
        }
    }

    /** The hook hears of every accepted change once, on the caller's thread, before anyone else can see the new setup. */
    @Test fun anAcceptedSetupIsToldBeforeItIsPublished() {
        val (_, s) = reached()
        s.update { it.copy(profile = "A", profiles = listOf(Profile("A", s.setup.value.defaultRoute), Profile("B", DIRECT, mapOf("com.a" to BLOCK)))) }
        val seen = mutableListOf<Pair<Setup, Setup>>(); val restores = mutableListOf<Long>(); val around = mutableListOf<Pair<String, Setup>>()
        s.onSetupAccepted = { old, new -> seen += old to new; restores += s.restoreGeneration; around += Thread.currentThread().name to s.setup.value }
        fun told(what: String, act: () -> Unit) {
            val before = s.setup.value; val n = s.restoreGeneration; seen.clear(); restores.clear(); around.clear()
            Thread(act, "caller").apply { start(); join() }
            assertEquals(what, listOf(before to s.setup.value), seen); assertTrue(what, before != s.setup.value); assertEquals(what, listOf(n), restores); assertEquals(what, listOf("caller" to before), around)
        }
        told("a change") { s.update { it.copy(apps = it.apps + ("com.a" to DIRECT)) } }
        told("a tap") { s.edit { it.copy(defaultRoute = DIRECT, apps = it.apps + ("com.b" to BLOCK)) } }
        told("a profile") { s.update { it.use("B") } }
        told("a restore") { s.restore(s.setup.value, s.setup.value.copy(apps = mapOf("com.c" to BLOCK))) {} }
        assertNotNull(s.inboundSnapshot()) // it takes no choice back
        // Nothing accepted, nothing told: no difference, a setup that moved on, one that can't be read.
        seen.clear(); val stale = s.setup.value.copy(apps = emptyMap())
        s.update { it }; assertFalse(s.restore(stale, stale) {}); assertTrue(s.restore(s.setup.value, s.setup.value) {})
        assertEquals(emptyList<Pair<Setup, Setup>>(), seen.toList())
        val (dir, _) = withNode(); File(dir, "setup.bin").writeText("garbage"); val broken = reopened(dir)
        var heard = 0; broken.onSetupAccepted = { _, _ -> heard++ }; assertFalse(broken.update { it.copy(apps = mapOf("com.a" to BLOCK)) }); assertEquals(0, heard)
        s.flush()
    }

    /** A hook that fails stops no change: the setup is saved, the choice goes, and the log says so without the error's text. */
    @Test fun aFailingHookIsNotedAndStopsNothing() {
        val (dir, s) = reached(); val noted = mutableListOf<String>(); s.warn = { noted += it }
        s.onSetupAccepted = { _, _ -> error("com.secret") }
        assertTrue(s.update { it.copy(apps = mapOf("com.d" to BLOCK)) })
        assertTrue(s.restore(s.setup.value, s.setup.value.copy(apps = mapOf("com.e" to BLOCK))) {})
        assertEquals(setOf("com.e"), reopened(dir).setup.value.apps.keys); assertEquals(2, noted.size)
        s.onInboundFence = { error("com.secret") }
        assertTrue(s.setInbound(false)); assertOff("off", dir, s); assertEquals(3, noted.size)
        assertTrue("$noted", noted.all { "failed (IllegalStateException)" in it && "com." !in it })
    }

    @Test fun inboundRevocationWinsAndFailsClosed() {
        // Off while the enable is writing.
        val (dir, s) = withNode(); val real = s.inbound.write
        s.inbound.write = { t -> real(t).also { s.setInbound(false) } }
        assertFalse(s.setInbound(true)); assertOff("while writing", dir, s)
        s.inbound.write = { false }; assertFalse(s.setInbound(true)); assertTrue(s.inboundSaveFailed.value); assertFalse(s.taildropSaveFailed.value)
        s.inbound.write = real; assertTrue(s.setInbound(true)); assertFalse(s.inboundSaveFailed.value)
        // Off between the reading of the addresses and their writing: they are not noted.
        val (dir2, s2) = withNode(); assertTrue(s2.setInbound(true)); val at = gen(s2)
        s2.setInbound(false); assertFalse(s2.inbound.note(at) { error("must not run") }); assertOff("late note", dir2, s2)
        // Each disk step failing in turn: off here at once, and off after a restart as long as one of them works.
        val (dir3, s3) = reached(); s3.inbound.delete = { false }
        assertTrue(s3.setInbound(false)); assertNull(s3.inboundSnapshot()); assertFalse(reopened(dir3).inboundChoice.value.choice)
        val (dir4, s4) = reached(); s4.inbound.delete = { false }; s4.inbound.truncate = { false }
        assertTrue(s4.setInbound(false)); assertFalse(reopened(dir4).inboundChoice.value.choice)
        s4.inbound.write = { false }; File(dir4, inFiles[0]).writeText("1")
        assertFalse(s4.setInbound(false)); assertTrue(s4.inboundSaveFailed.value); assertFalse(s4.setInbound(true)); assertNull(s4.inboundSnapshot())
        assertTrue(s4.update { it.copy(prefs = it.prefs.copy(lan = !it.prefs.lan)) }); assertTrue(s4.inboundSaveFailed.value) // retried with every save
        s4.inbound.delete = { File(dir4, inFiles[0]).delete() }
        assertTrue(s4.update { it.copy(prefs = it.prefs.copy(lan = !it.prefs.lan)) }); assertOff("retried", dir4, s4)
    }

    /** An On and an Off that overlap: the one that began last holds, in memory and on disk alike. */
    @Test fun overlappingInboundChoicesAgreeWithTheDisk() {
        // Off while an On still settles an earlier Off.
        val (dir, s) = reached(); val marker = File(dir, inFiles[0]); s.inbound.fence(); var once = true
        s.inbound.delete = { if (once) { once = false; s.setInbound(false) }; marker.delete() }
        assertFalse(s.setInbound(true)); assertOff("the later Off", dir, s); assertTrue(s.setInbound(true))
        // On while an Off hasn't reached the disk yet.
        val (dir2, s2) = reached(); var on = true
        s2.onInboundFence = { if (on) { on = false; assertTrue(s2.setInbound(true)); assertEquals(Store.InboundSelf.Reload, seen(s2)) } }
        assertTrue(s2.setInbound(false)); for (x in listOf(s2, reopened(dir2))) assertNotNull(x.inboundSnapshot())
    }

    /** Holds back what a screen started, until [run]. */
    private class Later : CoroutineDispatcher() {
        private val tasks = ArrayDeque<Runnable>()
        override fun dispatch(context: kotlin.coroutines.CoroutineContext, block: Runnable) { tasks += block }
        fun run(lastFirst: Boolean = false) { while (tasks.isNotEmpty()) (if (lastFirst) tasks.removeLast() else tasks.removeFirst()).run() }
    }

    /** Off is closed at the tap, on its thread, and off on disk also when the screen ends before the file's turn, or has ended already. */
    @Test fun anOffOutlivesItsScreen() {
        for (gone in listOf(false, true)) {
            val (dir, s) = reached(); val told = mutableListOf<Thread>(); val io = Later(); val screen = CoroutineScope(Job())
            s.onInboundFence = { assertFalse(s.inboundChoice.value.choice); told += Thread.currentThread() }
            if (gone) screen.cancel()
            s.tapInbound(false, screen, io); screen.cancel()
            assertEquals(listOf(Thread.currentThread()), told); assertFalse(s.inboundChoice.value.choice); assertNull(s.inboundSnapshot())
            assertEquals(inFiles, left(dir)); io.run(); assertOff("gone $gone", dir, s); assertEquals(1, told.size)
        }
    }

    /** A disk that is busy keeps no tap waiting; one that fails leaves the choice off here and says so, and the next Off tries again. */
    @Test fun offCountsBeforeTheDisk() {
        val (dir, s) = reached(); val at = gen(s); val screen = CoroutineScope(Job())
        val held = java.util.concurrent.CountDownLatch(1); val go = java.util.concurrent.CountDownLatch(1); var saving: Job? = null
        val disk = Thread { s.inbound.note(at) { held.countDown(); go.await(); true } }.apply { isDaemon = true; start() }; held.await()
        val tap = Thread { saving = s.tapInbound(false, screen) }.apply { isDaemon = true; start(); join(5_000) }
        try { assertFalse("waits for the disk", tap.isAlive); assertFalse(s.inboundChoice.value.choice) } finally { go.countDown() }
        disk.join(); runBlocking { saving!!.join() }; assertOff("busy", dir, s)
        val (dir2, s2) = reached(); val io = Later(); s2.inbound.truncate = { false }; s2.inbound.delete = { false }; s2.inbound.write = { false }
        s2.tapInbound(false, screen, io); io.run(); assertTrue(s2.inboundSaveFailed.value); assertNull(s2.inboundSnapshot()); assertEquals(inFiles, left(dir2))
        s2.inbound.delete = { File(dir2, inFiles[0]).delete() }
        s2.tapInbound(false, screen, io); io.run(); assertFalse(s2.inboundSaveFailed.value); assertOff("the next Off", dir2, s2)
    }

    /** Taps faster than the disk, in whatever order their tasks run: the last one holds, in memory and on disk alike. */
    @Test fun theLastTapHolds() {
        val screen = CoroutineScope(Job())
        for (lastFirst in listOf(false, true)) for (taps in listOf("on off", "off", "off off", "on off off", "off on", "on off on", "off on off")) for (before in listOf(false, true)) {
            val what = "$taps, was $before, last first $lastFirst"; val (dir, s) = if (before) reached() else withNode(); val io = Later()
            taps.split(" ").forEach { s.tapInbound(it == "on", screen, io) }; io.run(lastFirst)
            val on = taps.endsWith("on"); for (x in listOf(s, reopened(dir))) assertEquals(what, on, x.inboundChoice.value.choice)
            if (!on) assertOff(what, dir, s)
        }
        // On is there, and then Off.
        val (dir, s) = withNode(); val io = Later(); s.tapInbound(true, screen, io); assertFalse(s.inboundChoice.value.choice); io.run(); assertTrue(reopened(dir).inboundChoice.value.choice)
        s.tapInbound(false, screen, io); io.run(); assertOff("on, then off", dir, s)
    }

    /** An On answers for the number of its tap: an Off since then wins, whether its file is done or not, and also one that comes while the On is at work. */
    @Test fun anOnAnswersForItsTap() {
        for (settled in listOf(false, true)) {
            val (dir, s) = reached(); val at = gen(s); s.inbound.fence(); if (settled) assertTrue(s.inbound.settle())
            assertFalse(s.inbound.turnOn(at)); assertOff("settled $settled", dir, s); assertTrue(s.inbound.turnOn(gen(s)))
        }
        // The On first finishes an earlier Off, and the next Off comes right then.
        val (dir, s) = reached(); val screen = CoroutineScope(Job()); val io = Later(); var once = true
        s.tapInbound(false, screen, Later()) // its file waits for ever
        s.inbound.truncate = { if (once) { once = false; s.tapInbound(false, screen, io) }; false }
        s.tapInbound(true, screen, io); io.run(); assertFalse(once); assertOff("the later Off", dir, s)
    }

    /** Two nodes reporting at once: the first is taken, the other takes the choice back. */
    @Test fun reportsOfTwoNodesAreTakenOneByOne() {
        val (dir, s) = withNode(); assertTrue(s.setInbound(true)); val at = gen(s)
        val held = java.util.concurrent.CountDownLatch(1); val go = java.util.concurrent.CountDownLatch(1)
        val disk = Thread { s.inbound.note(at) { held.countDown(); go.await(); true } }.apply { start() }; held.await()
        val said = java.util.Collections.synchronizedList(mutableListOf<Store.InboundSelf>())
        val both = listOf("n1", "n2").map { n -> Thread { said += seen(s, node = n, gen = at) }.apply { start() } }
        val end = System.nanoTime() + 5_000_000_000; while (both.any { it.state != Thread.State.BLOCKED } && System.nanoTime() < end) Thread.sleep(1)
        go.countDown(); (both + disk).forEach { it.join() }
        assertEquals(setOf(Store.InboundSelf.Reload, Store.InboundSelf.Revoked), said.toSet()); assertOff("two nodes", dir, s)
    }

    /** A new address that can't be saved is said so and tried again; the old one stays, which no longer matches the node's. */
    @Test fun anAddressThatIsNotSavedIsTriedAgain() {
        val (dir, s) = reached(); val folder = File(dir, "tailscale")
        assertTrue(folder.setWritable(false))
        try { assertEquals(Store.InboundSelf.Same, seen(s, ip4 = "100.64.0.6")) } finally { folder.setWritable(true) }
        assertTrue(s.inboundSaveFailed.value); assertEquals("100.64.0.5", s.inboundSnapshot()!!.ip4)
        assertEquals(Store.InboundSelf.Reload, seen(s, ip4 = "100.64.0.6")); assertFalse(s.inboundSaveFailed.value)
        // The old address again: there is nothing left to save.
        assertTrue(folder.setWritable(false))
        try { seen(s, ip4 = "100.64.0.7") } finally { folder.setWritable(true) }
        assertTrue(s.inboundSaveFailed.value); assertEquals(Store.InboundSelf.Same, seen(s, ip4 = "100.64.0.6"))
        assertFalse(s.inboundSaveFailed.value); assertEquals("100.64.0.6", s.inboundSnapshot()!!.ip4)
    }

    /** While the marker can't be cleared, the node it was made for stays known, so another one still takes it back. */
    @Test fun anUnclearedInboundChoiceKeepsItsNode() {
        val (dir, s) = reached(); s.inbound.delete = { false }; s.inbound.truncate = { false }; s.inbound.write = { false }
        assertFalse(s.setInbound(false)); assertNull(s.inboundSnapshot())
        val later = reopened(dir); assertTrue(later.inboundChoice.value.choice)
        assertEquals(Store.InboundSelf.Revoked, seen(later, node = "n2")); assertOff("the retry", dir, later)
    }

    /** Emptied and synced first, then deleted; emptying never makes a file. */
    @Test fun aChoiceIsEmptiedBeforeItIsDeleted() {
        val (dir, s) = reached(); val marker = File(dir, inFiles[0]); val steps = mutableListOf<String>(); val empty = s.inbound.truncate
        s.inbound.truncate = { steps += "empty"; empty() }; s.inbound.delete = { steps += "delete ${marker.length()}"; marker.delete() }
        assertTrue(s.setInbound(false)); assertEquals(listOf("empty", "delete 0"), steps); assertOff("both", dir, s)
        assertTrue(runCatching { empty() }.isFailure); assertFalse(marker.exists())
    }

    /** A choice without its node is cleared when the store opens. */
    @Test fun anInboundChoiceWithoutANodeIsForgotten() {
        val both = inFiles; val node = "tailscale/state.bin"
        for (kept in listOf(both, both.take(1), both.drop(1))) {
            val (dir, _) = reached(); File(dir, node).delete(); (both - kept.toSet()).forEach { File(dir, it).delete() }
            reopened(dir); assertEquals(emptyList<String>(), left(dir))
            File(dir, node).writeText("new"); assertOff("$kept", dir, reopened(dir))
        }
    }

    /** While it can't be cleared it reads off and there is no new On; the next change tries again. */
    @Test fun anInboundChoiceThatWaitsToBeClearedIsTriedAgain() {
        val (dir, _) = reached(); File(dir, "tailscale/state.bin").delete()
        val shut = listOf(File(dir, inFiles[0]), File(dir, "tailscale")); shut.forEach { assertTrue(it.setWritable(false)) }
        val s = try { reopened(dir).also { assertFalse(it.setInbound(true)); assertEquals(inFiles, left(dir)) } } finally { shut.reversed().forEach { it.setWritable(true) } }
        assertFalse(s.inboundChoice.value.choice); assertTrue(s.inboundSaveFailed.value)
        assertTrue(s.update { it.copy(prefs = it.prefs.copy(lan = !it.prefs.lan)) }); assertEquals(emptyList<String>(), left(dir))
        File(dir, "tailscale/state.bin").writeText("new"); assertOff("later", dir, s)
    }

    /** Saving a node tries again to clear a choice that waits for it; the node is saved either way. */
    @Test fun aNodeIsSavedAfterAnotherTryToClear() {
        for (works in listOf(true, false)) {
            val (dir, s) = reached(); val delete = s.inbound.delete; val truncate = s.inbound.truncate; val write = s.inbound.write
            s.inbound.delete = { false }; s.inbound.truncate = { false }; s.inbound.write = { false }
            assertFalse(s.setInbound(false)); assertEquals(inFiles, left(dir))
            if (works) { s.inbound.delete = delete; s.inbound.truncate = truncate; s.inbound.write = write }
            s.tsState = "new"; assertEquals("new", reopened(dir).tsState); assertFalse(s.inboundChoice.value.choice)
            assertEquals(!works, s.inboundSaveFailed.value)
            if (works) assertOff("saved", dir, s) else assertEquals(inFiles, left(dir))
        }
    }

    /** While the settings or the accounts can't be opened nothing is started or judged with the choice, and its files stay as they are. */
    @Test fun unreadableFilesLeaveTheInboundChoiceAlone() {
        for (bad in listOf("accounts.bin", "setup.bin")) {
            val (dir, _) = reached(); val was = inFiles.map { File(dir, it).readLines() }; File(dir, bad).writeText("garbage")
            val s = reopened(dir); assertTrue(bad, s.unreadable.value); assertNull(bad, s.inboundSnapshot())
            for (node in listOf("n1", "n2")) assertEquals(bad, Store.InboundSelf.Same, seen(s, node = node))
            assertEquals(bad, was, inFiles.map { File(dir, it).readLines() })
        }
        // A node that is there but can't be read is still a node.
        val (dir, _) = reached(); val state = File(dir, "tailscale/state.bin"); assertTrue(state.setReadable(false))
        try { assertNotNull(reopened(dir).inboundSnapshot()) } finally { state.setReadable(true) }
    }

    /** An On that couldn't be saved says so only while the choice is off: a faster On may have been saved meanwhile. */
    @Test fun aFailedOnSaysNothingOfAFasterOne() {
        val (_, s) = withNode(); val save = s.inbound.write; var first = true
        s.inbound.write = { text -> if (first) { first = false; assertTrue(s.setInbound(true)); false } else save(text) }
        assertFalse(s.setInbound(true)); assertTrue(s.inboundChoice.value.choice); assertFalse(s.inboundSaveFailed.value)
        assertTrue(s.setInbound(false)); s.inbound.write = { false }
        assertFalse(s.setInbound(true)); assertFalse(s.inboundChoice.value.choice); assertTrue(s.inboundSaveFailed.value)
    }

    /** Taildrop's own choice keeps its disk steps, their order and what they report: this test also passes on 3.7.4. */
    @Test fun taildropsDiskStepsStayAsReleased() {
        fun on(): Triple<File, Store, MutableList<String>> {
            val (dir, s) = withNode(); assertTrue(s.setTaildrop(true)); val steps = mutableListOf<String>(); val delete = s.tdDelete; val empty = s.tdTruncate; val write = s.tdWrite
            s.tdDelete = { steps += "delete"; delete() }; s.tdTruncate = { steps += "empty"; empty() }; s.tdWrite = { steps += "write $it"; write(it) }
            return Triple(dir, s, steps)
        }
        on().let { (dir, s, steps) -> assertTrue(s.setTaildrop(false)); assertEquals(listOf("delete"), steps); assertFalse(marker(dir).exists()) }
        on().let { (dir, s, steps) -> s.tdDelete = { steps += "delete"; false }; assertTrue(s.setTaildrop(false)); assertEquals(listOf("delete", "empty"), steps); assertEquals(0L, marker(dir).length()) }
        on().let { (dir, s, steps) -> s.tdDelete = { steps += "delete"; false }; s.tdTruncate = { steps += "empty"; false }
            assertTrue(s.setTaildrop(false)); assertEquals(listOf("delete", "empty", "write 0"), steps); assertEquals(listOf("0"), marker(dir).readLines()) }
        // Asked again with nothing left to do, it still looks at the file and reports what it finds.
        on().let { (dir, s, steps) -> assertTrue(s.finishTaildropRevoke()); assertEquals(listOf("delete"), steps); assertFalse(marker(dir).exists()) }
        on().let { (_, s, _) -> s.tdDelete = { false }; s.tdTruncate = { false }; s.tdWrite = { false }; assertFalse(s.finishTaildropRevoke()); assertTrue(s.taildropSaveFailed.value) }
        // A second On writes again and deletes nothing.
        on().let { (_, s, steps) -> assertTrue(s.setTaildrop(true)); assertEquals(listOf("write 1"), steps) }
        // An On that couldn't be saved says so, also over a faster one.
        withNode().let { (_, s) -> val write = s.tdWrite; var first = true
            s.tdWrite = { if (first) { first = false; assertTrue(s.setTaildrop(true)); false } else write(it) }
            assertFalse(s.setTaildrop(true)); assertTrue(s.taildropChoice.value.choice); assertTrue(s.taildropSaveFailed.value) }
    }

    /** Of two overlapping Ons the later one, which finds the choice on already, keeps what the first one's report saved. */
    @Test fun aSecondOnKeepsWhatTheFirstLearned() {
        val (dir, s) = withNode()
        assertTrue(s.inbound.turnOn { assertTrue(s.setInbound(true)); assertEquals(Store.InboundSelf.Reload, seen(s)) })
        for (x in listOf(s, reopened(dir))) assertEquals("n1", x.inboundSnapshot()!!.node)
        // An older node's file that can't be removed: no new On.
        assertTrue(s.setInbound(false)); File(dir, inFiles[1]).mkdirs(); File(dir, inFiles[1] + "/x").writeText("")
        assertFalse(s.setInbound(true)); assertFalse(s.inboundChoice.value.choice); assertFalse(File(dir, inFiles[0]).exists())
    }

    @Test fun inboundAndTaildropLeaveEachOtherAlone() {
        val (dir, s) = reached(); val at = s.inboundSnapshot()!!.generation
        assertTrue(s.setTaildrop(true)); assertTrue(s.setTaildrop(false)); assertTrue(s.setTaildrop(true))
        assertEquals(at, s.inboundSnapshot()!!.generation)
        val files = s.taildropSnapshot()
        assertTrue(s.setInbound(false)); assertTrue(s.setInbound(true)); assertTrue(s.setInbound(false))
        assertEquals(files, s.taildropSnapshot()); assertTrue(allowed(reopened(dir))); assertOff("only its own", dir, s)
        // An identity change takes Taildrop's marker first: a slow disk step of the other never keeps it.
        assertTrue(s.setInbound(true)); var gone = false
        s.inbound.delete = { gone = !marker(dir).exists(); File(dir, inFiles[0]).delete() }
        s.beginIdentityChange(); assertTrue(gone); s.endIdentityChange()
    }

    @Test fun inboundDoesNotTravelWithSetupsOrBackups() {
        val (dir, s) = reached()
        val exit = Route("ts", Location("x", 1, "NL", "NL"), tsExit = "100.64.0.9")
        assertTrue(s.update { it.copy(routes = listOf(exit), defaultRoute = "ts") })
        for (text in listOf(unsealed(File(dir, "setup.bin")), String(app.unbraid.data.Backup.export(s.setup.value, "", 0, true)))) {
            assertFalse("incoming" in text.lowercase()); assertFalse("inbound" in text.lowercase()); assertFalse("100.64.0.5" in text)
        }
        val other = newSetup().copy(home = s.setup.value.home, defaultRoute = "x")
        assertTrue(s.restore(s.setup.value, other) {}); assertNotNull(s.inboundSnapshot()); assertNotNull(reopened(dir).inboundSnapshot())
        val (dir2, fresh) = withNode(); assertTrue(fresh.restore(fresh.setup.value, other) {}); assertOff("never chose", dir2, fresh)
    }

    /** Fields a test version of November 2026 saved with the home settings mean nothing now. */
    @Test fun olderInboundFieldsTurnNothingOn() {
        fun old(text: String) = text.replace("\"home\":{", "\"home\":{\"reachable\":true,\"reachableApps\":[\"com.a\"],\"reachableUdp\":true,\"reachableNoTcp\":[\"com.b\"],").also { assertTrue(it != text) }
        val (dir, _) = withNode()
        File(dir, "setup.bin").let { it.writeBytes(sealed(old(unsealed(it)))) }
        val s = reopened(dir)
        assertFalse(s.unreadable.value); assertTrue(s.setup.value.home.tailscale); assertOff("setup", dir, s)
        val backup = app.unbraid.data.Backup.read(old(String(app.unbraid.data.Backup.export(s.setup.value, "", 0, true))).toByteArray()).setup
        assertTrue(s.restore(s.setup.value, backup.copy(home = backup.home.copy(tailscale = true))) {}); assertOff("backup", dir, s)
    }
}
