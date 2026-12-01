package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.InstallState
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test fun unreadableLinkCacheIsEmpty() {
        val dir = tmp.newFolder()
        val s = Store(dir) { key }
        File(dir, "links.bin").mkdir()
        assertTrue(s.lastLinks.isEmpty())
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
}
