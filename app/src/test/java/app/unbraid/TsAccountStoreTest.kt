package app.unbraid

import app.unbraid.data.Store
import app.unbraid.data.TS_CLEANUP_PENDING
import app.unbraid.data.TsChange
import app.unbraid.ui.canStartTsBrowser
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Redact
import app.unbraid.vpn.TsLogin
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class TsAccountStoreTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val dir by lazy { tmp.newFolder() }
    private val store by lazy { Store(dir) { key } }
    private val a = Compiler.TS_TAG
    private val b = "ts-b"
    private fun both() {
        store.registerTs(b)
        for ((tag, gen) in listOf(a to 1L, b to 2L)) {
            assertEquals("", store.openTs(tag, gen))
            store.writeTs(tag, gen, tag)
        }
    }

    @Test fun forgetOneLeavesTheFirstAndItsPendingAttemptAlone() {
        both()
        store.tsAttempt(a).value = TsLogin.BROWSER
        store.tsAttempt(b).value = TsLogin.KEY
        store.tsSignIn = TsLogin.BROWSER
        store.setTsMethod(b, TsLogin.KEY)
        assertEquals(TsLogin.KEY, store.tsMethod(b))
        assertEquals(TsLogin.BROWSER, store.tsSignIn)
        assertTrue(store.deleteTs(b))
        assertThrows(IllegalArgumentException::class.java) { store.writeTs(b, 2, "late") }
        assertFalse(File(dir, "tailscale-more/b").exists())
        assertEquals(TsLogin.BROWSER, store.tsAttempt(a).value)
        assertEquals(a, Store(dir) { key }.tsState)
        store.registerTs(b)
        assertNull(store.tsAttempt(b).value)
        assertNull(store.tsMethod(b))
    }

    @Test fun lateSessionCannotResurrectOrReplaceSignedOutAccount() {
        both()
        assertTrue(store.deleteTs(a))
        assertThrows(IllegalStateException::class.java) { store.writeTs(a, 1, "late") }
        assertFalse(File(dir, "tailscale").exists())
        assertEquals("", store.openTs(a, 3))
        store.writeTs(a, 3, "new")
        assertFalse(store.deleteTs(a, expected = 1))
        assertThrows(IllegalStateException::class.java) { store.writeTs(a, 1, "late") }
        assertThrows(IllegalStateException::class.java) { store.openTs(a, 1) }
        store.writeTs(b, 2, "still live")
        assertEquals("new", store.tsState)
        assertEquals("still live", store.openTs(b, 4))
    }

    @Test fun brokenSecondStateBlocksBothItsWritersOnly() {
        both()
        val sealed = File(dir, "tailscale-more/b/state.bin")
        sealed.writeText("damaged")
        assertThrows(IllegalStateException::class.java) { store.openTs(b, 3) }
        assertEquals(-3L, store.tsWriter(b))
        for (writer in listOf(2L, 3L)) assertThrows(IllegalStateException::class.java) { store.writeTs(b, writer, "lost") }
        assertEquals("damaged", sealed.readText())
        store.writeTs(a, 1, "live")
        assertEquals("live", store.tsState)
        assertTrue(store.deleteTs(b))
        store.registerTs(b)
        assertEquals("", store.openTs(b, 4))
    }

    @Test fun failedHomeDeletionBlocksReopenUntilRetry() = failedDeletion(a, "tailscale")
    @Test fun failedExtraDeletionBlocksReopenUntilRetry() = failedDeletion(b, "tailscale-more/b")

    @Test fun readOnlyExtraParentStillLeavesAPersistentBlock() {
        both()
        val parent = File(dir, "tailscale-more")
        assertTrue(parent.setWritable(false))
        try {
            assertFalse(store.deleteTs(b))
            val fresh = Store(dir) { key }
            fresh.registerTs(b)
            assertThrows(IllegalStateException::class.java) { fresh.openTs(b, 1) }
            assertEquals(a, fresh.tsState)
        } finally { assertTrue(parent.setWritable(true)) }
        val retry = Store(dir) { key }
        assertTrue(retry.tsCleanupPending)
        assertEquals(TsChange.Done, retry.signOutAll().cleanup)
        assertFalse(retry.tsCleanupPending)
        val clean = Store(dir) { key }
        clean.registerTs(b)
        assertEquals("", clean.openTs(b, 1))
    }

    @Test fun bulkCleanupReportsFailureAndKeepsReleases() {
        both()
        assertTrue(store.account("nord", "test-account"))
        val folder = File(dir, "tailscale-more/b")
        assertTrue(folder.setWritable(false))
        try {
            val result = store.signOutAll()
            assertEquals(TsChange.DeleteFailed, result.cleanup)
            assertTrue(result.now.isEmpty())
            assertEquals(listOf("nord"), store.pendingReleases.map { it.provider })
            assertFalse(store.tsStored)
            assertThrows(IllegalStateException::class.java) { store.openTs(b, 3) }
        } finally { assertTrue(folder.setWritable(true)) }
        val restarted = Store(dir) { key }
        restarted.registerTs(b)
        assertThrows(IllegalStateException::class.java) { restarted.openTs(b, 1) }
        assertEquals(TsChange.Done, restarted.signOutAll().cleanup)
        assertFalse(folder.exists())
        assertEquals(listOf("nord"), restarted.pendingReleases.map { it.provider })
    }

    @Test fun failedSingleSignOutKeepsRetryAvailable() {
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = true)) })
        both()
        val folder = File(dir, "tailscale")
        assertTrue(folder.setWritable(false))
        try {
            assertEquals(TsChange.DeleteFailed, store.signOutTs { it.copy(home = it.home.copy(tailscale = false)) })
            val fresh = Store(dir) { key }
            assertFalse(fresh.setup.value.tailscale)
            assertTrue(fresh.tsCleanupPending)
            assertTrue(fresh.tsStored)
            assertTrue(fresh.homeCleanupPending)
            val failure = assertThrows(IllegalStateException::class.java) { fresh.tsState }
            assertEquals(TS_CLEANUP_PENDING, Redact.message(failure, "Could not connect"))
            assertEquals(TS_CLEANUP_PENDING, assertThrows(IllegalStateException::class.java) { fresh.tsState = a }.message)
        } finally { assertTrue(folder.setWritable(true)) }
        assertEquals(TsChange.Done, store.signOutTs { it })
        assertFalse(store.tsCleanupPending)
        assertFalse(store.tsStored)
    }

    @Test fun changedSwitchSkipsTheEditAndLeavesTheNodeAlone() {
        both()
        val result = store.switchTs(!store.setup.value.tailscale, null) { error("Unexpected edit") }
        assertEquals(TsChange.Changed, result)
        assertNull(result.error)
        assertEquals(a, store.tsState)
    }

    @Test fun browserCanStartWhileTheKeyRemovalWaitsForASave() {
        assertTrue(store.update { it.copy(home = it.home.copy(tsAuthKey = "fixture")) })
        val blocked = File(dir, "setup.bin.tmp")
        assertTrue(blocked.mkdir())
        assertTrue(blocked.resolve("block").createNewFile())
        assertFalse(store.update { it.copy(home = it.home.copy(tsAuthKey = null)) })
        assertTrue(store.unsaved.value)
        assertTrue(canStartTsBrowser(store.homeCleanupPending, store.setup.value.home.tsAuthKey != null))
    }

    @Test fun ordinarySaveFailuresLeaveOnlyTheUnsavedBannerAfterSignOut() {
        assertTrue(store.account("airvpn", "blob"))
        both()
        for (name in listOf("accounts.bin.tmp", "setup.bin.tmp")) {
            val blocked = File(dir, name)
            assertTrue(blocked.mkdir())
            assertTrue(blocked.resolve("block").createNewFile())
        }
        assertEquals(TsChange.Done, store.signOutAll().cleanup)
        assertTrue(store.accounts.value.isEmpty())
        assertFalse(store.tsStored)
        assertTrue(store.unsaved.value)
    }

    @Test fun inactiveSwitchSavesBeforeDeletion() = switchFailure(false)
    @Test fun activeSwitchDeletesBeforeSaving() = switchFailure(true)

    private fun switchFailure(active: Boolean) {
        val server = "https://new.example.com"
        assertTrue(store.update { it.copy(home = it.home.copy(tailscale = active)) })
        both()
        fun switch() = store.switchTs(active, TsLogin.KEY) { it.copy(home = it.home.copy(tsControlUrl = server)) }
        val blocked = File(dir, "setup.bin.tmp")
        assertTrue(blocked.mkdir())
        val child = blocked.resolve("block")
        assertTrue(child.createNewFile())
        assertEquals(TsChange.SaveFailed, switch())
        assertNull(store.setup.value.home.tsControlUrl)
        assertNull(Store(dir) { key }.setup.value.home.tsControlUrl)
        assertNull(store.homeAttempt.value)
        assertEquals(if (active) "" else a, store.tsState)
        assertTrue(child.delete())
        assertTrue(blocked.delete())
        if (active) store.tsState = a
        val folder = File(dir, "tailscale")
        assertTrue(folder.setWritable(false))
        try {
            assertEquals(TsChange.DeleteFailed, switch())
            assertNull(store.homeAttempt.value)
            val fresh = Store(dir) { key }
            assertEquals(if (active) null else server, fresh.setup.value.home.tsControlUrl)
            assertThrows(IllegalStateException::class.java) { fresh.openTs(a, 3) }
        } finally { assertTrue(folder.setWritable(true)) }
        assertEquals(TsChange.Done, switch())
        assertEquals(server, Store(dir) { key }.setup.value.home.tsControlUrl)
        assertEquals(TsLogin.KEY, store.homeAttempt.value)
        assertEquals("", store.openTs(a, 4))
    }

    private fun failedDeletion(tag: String, path: String) {
        both()
        val folder = File(dir, path)
        store.setTsMethod(tag, TsLogin.KEY)
        assertTrue(folder.setWritable(false))
        val restarted = try {
            assertFalse(store.deleteTs(tag))
            assertTrue(folder.resolve("state.bin").exists())
            assertThrows(IllegalStateException::class.java) { store.writeTs(tag, if (tag == a) 1 else 2, "late") }
            assertThrows(IllegalStateException::class.java) { store.openTs(tag, 3) }
            Store(dir) { key }.also { fresh ->
                fresh.registerTs(b)
                assertThrows(IllegalStateException::class.java) { fresh.openTs(tag, 4) }
                assertThrows(IllegalStateException::class.java) { fresh.writeTs(tag, 4, "replacement") }
                assertNull(fresh.tsMethod(tag))
                if (tag == a) {
                    assertThrows(IllegalStateException::class.java) { fresh.tsState }
                    assertThrows(IllegalStateException::class.java) { fresh.tsState = "replacement" }
                }
                val other = if (tag == a) b else a
                assertEquals(other, fresh.openTs(other, 5))
                assertFalse(fresh.deleteTs(tag))
            }
        } finally { assertTrue(folder.setWritable(true)) }
        assertTrue(restarted.deleteTs(tag))
        assertFalse(folder.exists())
        if (tag == b) restarted.registerTs(b)
        assertEquals("", restarted.openTs(tag, 6))
        restarted.writeTs(tag, 6, "new")
        val fresh = Store(dir) { key }
        fresh.registerTs(b)
        assertEquals("new", fresh.openTs(tag, 1))
    }

    @Test fun removedTagRejectsDelayedOpen() = delayedOpen(false)
    @Test fun signedOutTagRejectsDelayedOpen() = delayedOpen(true)

    private fun delayedOpen(all: Boolean) {
        store.registerTs(b)
        store.openTs(b, 3)
        if (all) store.signOutAll() else assertTrue(store.deleteTs(b))
        store.registerTs(b)
        assertThrows(IllegalStateException::class.java) { store.openTs(b, 2) }
        assertThrows(IllegalStateException::class.java) { store.writeTs(b, 2, "late") }
        assertEquals("", store.openTs(b, 4))
        store.writeTs(b, 4, "new")
        assertEquals("new", store.openTs(b, 5))
    }

    @Test fun deniedListingCannotAuthorizeAReplacementKey() {
        store.registerTs(b)
        store.openTs(b, 1)
        store.writeTs(b, 1, "saved")
        val more = File(dir, "tailscale-more")
        val creates = mutableListOf<Boolean>()
        assertTrue(more.setReadable(false))
        try {
            assertNull(more.listFiles())
            val fresh = Store(dir) { create -> creates += create; key }
            fresh.registerTs(b)
            assertEquals("saved", fresh.openTs(b, 2))
            assertEquals(listOf(false), creates)
        } finally { assertTrue(more.setReadable(true)) }
    }

    @Test fun unknownAndMalformedTagsCannotReachOrphanFiles() {
        val s = store
        val before = dir.walk().toList()
        for (tag in listOf("", "ts-", "ts-../a", "ts-A", "ts-a/b", "ts-a\n", "ts-" + "x".repeat(33))) {
            assertThrows(IllegalArgumentException::class.java) { s.registerTs(tag) }
        }
        assertThrows(IllegalArgumentException::class.java) { s.openTs(b, 1) }
        assertThrows(IllegalArgumentException::class.java) { s.writeTs(b, 1, "unknown") }
        assertThrows(IllegalArgumentException::class.java) { s.deleteTs(b) }
        assertEquals(before, dir.walk().toList())
        val orphan = File(dir, "tailscale-more/orphan/state.bin")
        orphan.parentFile!!.mkdirs()
        orphan.writeText("damaged")
        assertThrows(IllegalArgumentException::class.java) { s.openTs("ts-orphan", 1) }
        both()
        s.signOutAll()
        assertFalse(File(dir, "tailscale-more").exists())
        assertFalse(s.tsStored)
        assertThrows(IllegalStateException::class.java) { s.writeTs(a, 1, "late") }
    }

    @Test fun resetClearsOrphansAndDoesNotReplaceMissingSealingKey() {
        val orphan = File(dir, "tailscale-more/b/state.bin")
        orphan.parentFile!!.mkdirs()
        orphan.writeText("damaged")
        val creates = mutableListOf<Boolean>()
        val s = Store(dir, {}) { create -> creates += create; key }
        s.registerTs(b)
        assertThrows(IllegalStateException::class.java) { s.openTs(b, 1) }
        assertEquals(listOf(false), creates)
        File(dir, "setup.bin").writeText("damaged")
        val damaged = Store(dir, {}) { key }
        assertTrue(damaged.unreadable.value)
        assertTrue(damaged.startFresh())
        assertFalse(File(dir, "tailscale-more").exists())
    }

    @Test fun interruptedStagingAndMissingParents() {
        both()
        val tmp = File(dir, "tailscale-more/b/state.bin.tmp")
        tmp.writeText("unfinished")
        assertEquals(b, store.openTs(b, 3))
        store.writeTs(b, 3, "saved")
        assertFalse(tmp.exists())
        tmp.mkdirs()
        assertTrue(runCatching { store.writeTs(b, 3, "failed") }.isFailure)
        assertEquals("saved", store.openTs(b, 4))
        store.deleteTs(b)
        tmp.parentFile!!.writeText("blocked")
        store.registerTs(b)
        assertTrue(runCatching { store.openTs(b, 5); store.writeTs(b, 5, "blocked") }.isFailure)
    }

    @Test fun legacyReaderOpensNewSingleAccountFile() {
        val node = """{"node":"AQ=="}"""
        val plain = File(dir, "tailscale/tailscaled.state")
        plain.parentFile!!.mkdirs()
        plain.writeText(node)
        assertEquals(node, store.openTs(a, 1))
        assertFalse(plain.exists())
        store.writeTs(a, 1, node)
        store.tsSignIn = TsLogin.BROWSER
        assertTrue(store.saveTsName("phone", store.tsNameGen))
        store.tsSuffix = "example.invalid"
        assertTrue(store.saveTsTestFrom(Store.TsTestNote.Recorded("1")))
        // The legacy Store.open path, independent of the current reader.
        val bytes = File(dir, "tailscale/state.bin").readBytes()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, 12))
        assertEquals(node, String(cipher.doFinal(bytes, 12, bytes.size - 12)))
        assertEquals(TsLogin.BROWSER, File(dir, "tailscale/signin").readText())
        assertEquals("phone", File(dir, "tsname").readText())
        assertEquals("example.invalid", File(dir, "tssuffix").readText())
        assertEquals("1", File(dir, "tstest").readText())
        assertFalse(File(dir, "tailscale-more").exists())
    }
}
