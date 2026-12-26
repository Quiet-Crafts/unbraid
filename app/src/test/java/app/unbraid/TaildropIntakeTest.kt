package app.unbraid

import org.junit.Assert.assertNotNull
import app.unbraid.vpn.TaildropNames
import app.unbraid.vpn.TsGroup
import app.unbraid.vpn.TsPeer
import app.unbraid.vpn.TsDevices
import app.unbraid.ui.TaildropShare
import app.unbraid.vpn.LateCancel
import app.unbraid.vpn.PickerRow
import app.unbraid.vpn.SendFailure
import app.unbraid.vpn.SendProgress
import app.unbraid.vpn.SendState
import app.unbraid.vpn.ShareGate
import app.unbraid.vpn.TaildropIntake
import app.unbraid.vpn.TsDevice
import app.unbraid.vpn.TsDirectory
import app.unbraid.vpn.TsOwner
import app.unbraid.vpn.VpnState.Phase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.Test

class TaildropIntakeTest {
    private val own = setOf("app.unbraid.scan")
    private fun parts(scheme: String?, authority: String?, text: String = "$scheme://$authority/x") = TaildropIntake.Parts(scheme, authority, text)
    private fun accept(vararg p: TaildropIntake.Parts) = TaildropIntake.accept("app.unbraid", own, p.toList())

    @Test fun onlyContentUrisWithAnAuthorityAreTaken() {
        assertEquals(listOf("content://docs/a"), accept(parts("content", "docs", "content://docs/a")).uris)
        assertEquals(listOf("content://docs/a"), accept(parts("CONTENT", "docs", "content://docs/a")).uris)
        for (bad in listOf(parts("file", ""), parts("http", "example.org"), parts("https", "example.org"), parts("intent", "x"),
            parts("android.resource", "app.unbraid"), parts(null, null, "relative"), parts("content", null), parts("content", ""))) {
            val r = accept(bad)
            assertTrue(bad.text, r.uris.isEmpty()); assertEquals(1, r.rejected)
        }
    }

    @Test fun ourOwnProvidersAreNeverReadForAnotherApp() {
        // The app's own FileProvider could hand back its own files to whoever names them: nothing from this package, ever.
        for (a in listOf("app.unbraid.scan", "APP.UNBRAID.SCAN", "app.unbraid.other", "app.unbraid", "app.unbraid.debug.scan")) {
            assertTrue(a, accept(parts("content", a)).uris.isEmpty())
        }
        assertTrue(accept(parts("content", "app.unbraidfoo")).uris.isNotEmpty()) // a longer name alone is not ours
    }

    @Test fun credentialsInTheAuthorityAndTraversalAreRefused() {
        assertTrue(accept(parts("content", "user@docs", "content://user@docs/a")).uris.isEmpty())
        assertTrue(accept(parts("content", "docs", "content://docs/../../a")).uris.isEmpty())
        assertTrue(accept(parts("content", "docs", "content://docs/a/%2e%2e/b")).uris.isEmpty())
        assertTrue(accept(parts("content", "docs", "content://docs/..%2f..%2fx")).uris.isEmpty())
        assertTrue(accept(parts("content", "docs", "content://docs/%2E%2E%5Cx")).uris.isEmpty())
        assertTrue(accept(parts("content", "docs", "content://docs/a%2fb")).uris.isNotEmpty()) // an encoded slash is the provider's own id, not a path step
    }

    @Test fun orderIsKeptAndRepeatsAreDroppedAndTheCountIsBounded() {
        val a = parts("content", "d", "content://d/1"); val b = parts("content", "d", "content://d/2")
        assertEquals(listOf("content://d/1", "content://d/2"), accept(a, b, a).uris)
        val many = (1..TaildropIntake.MAX_FILES + 5).map { parts("content", "d", "content://d/$it") }
        val r = accept(*many.toTypedArray())
        assertEquals(TaildropIntake.MAX_FILES, r.uris.size); assertTrue(r.tooMany)
    }

    @Test fun oneBadUriMakesTheWholeShareRefused() {
        val r = accept(parts("content", "d", "content://d/1"), parts("file", ""))
        assertEquals(1, r.rejected); assertFalse(r.clean)
        assertTrue(accept(parts("content", "d", "content://d/1")).clean)
        assertFalse(accept().clean) // nothing at all (a text share) is not a share
    }

    @Test fun typedStreamComesBeforeClipAndBothAreMerged() {
        val s = parts("content", "d", "content://d/s"); val c = parts("content", "d", "content://d/c")
        assertEquals(listOf("content://d/s", "content://d/c"), TaildropIntake.accept("app.unbraid", own, listOf(s) + listOf(s, c)).uris)
    }

    @Test fun namesAreMadeSafeOrReplaced() {
        assertEquals("a_b", TaildropIntake.name("a/b", 0))
        assertEquals("a_b", TaildropIntake.name("a\\b", 0))
        assertEquals("file 3", TaildropIntake.name(null, 2))
        assertEquals("file 1", TaildropIntake.name("..", 0))
        assertEquals("file 1", TaildropIntake.name("   ", 0))
        assertEquals("_", TaildropIntake.name("\u0000", 0))
        assertEquals(255, TaildropIntake.name("x".repeat(400), 0).length)
    }

    @Test fun sizeIsTrustedOnlyWhenItIsAPlainNumber() {
        assertEquals(10L, TaildropIntake.size(10L)); assertEquals(0L, TaildropIntake.size(0L))
        assertEquals(-1L, TaildropIntake.size(null)); assertEquals(-1L, TaildropIntake.size(-5L))
    }

    private val gate = { terms: Boolean, unreadable: Boolean, choice: Boolean, reach: Boolean, phase: Phase, stored: Boolean, ts: String? ->
        TaildropIntake.gate(terms, unreadable, choice, reach, phase, stored, ts)
    }

    @Test fun theGateNamesTheFirstThingMissing() {
        assertEquals(ShareGate.Ready, gate(true, false, true, true, Phase.On, true, "Running"))
        assertEquals(ShareGate.Unreadable, gate(true, true, true, true, Phase.On, true, "Running"))
        assertEquals(ShareGate.Terms, gate(false, false, true, true, Phase.On, true, "Running"))
        assertEquals(ShareGate.FileSharingOff, gate(true, false, false, true, Phase.On, true, "Running"))
        assertEquals(ShareGate.ReachOff, gate(true, false, true, false, Phase.On, true, "Running"))
        assertEquals(ShareGate.NotSignedIn, gate(true, false, true, true, Phase.On, false, null))
        assertEquals(ShareGate.NotSignedIn, gate(true, false, true, true, Phase.On, true, "NeedsLogin"))
        assertEquals(ShareGate.VpnOff, gate(true, false, true, true, Phase.Off, true, "Running"))
        assertEquals(ShareGate.VpnPaused, gate(true, false, true, true, Phase.Paused, true, "Running"))
        assertEquals(ShareGate.Starting, gate(true, false, true, true, Phase.Connecting, true, "Running"))
        assertEquals(ShareGate.Starting, gate(true, false, true, true, Phase.On, true, "Starting"))
        assertEquals(ShareGate.Starting, gate(true, false, true, true, Phase.On, true, null))
    }

    @Test fun onlyTheReadyGateTouchesAFile() {
        assertTrue(ShareGate.entries.filter { it.readsFiles } == listOf(ShareGate.Ready))
    }

    private fun dev(id: String, name: String, online: Boolean, can: Boolean, os: String = "linux", seen: Long = 0) =
        TsDevice(id, name, null, "100.64.0.$id", null, online, false, seen, os, canReceiveFiles = can)

    @Test fun pickerSplitsReadyFromUnavailableAndSortsAToZ() {
        val dir = TsDirectory(null, listOf(TsOwner("me", listOf(
            dev("1", "zeta", true, true), dev("2", "Alpha", true, true), dev("3", "gone", false, true, seen = 1000),
            dev("4", "tv", true, false, os = "tvOS"), dev("5", "box", true, false), dev("6", "never", false, true),
        ))), "net")
        val m = TaildropIntake.picker(dir, "", 1000 + 3 * 3600)
        assertEquals(listOf("Alpha", "zeta"), m.ready.map { it.name })
        assertEquals(listOf("Offline · seen 3 h ago", "Offline"), listOf(m.unavailable.first { it.name == "gone" }.reason, m.unavailable.first { it.name == "never" }.reason))
        assertEquals("Cannot receive files on Apple TV", m.unavailable.first { it.name == "tv" }.reason)
        assertEquals("Cannot receive files", m.unavailable.first { it.name == "box" }.reason)
        assertFalse(m.searchable) // six devices: no search
        assertEquals(listOf("Alpha"), TaildropIntake.picker(dir, "alp", 0).ready.map(PickerRow::name))
    }

    @Test fun searchAppearsOnlyBeyondSixDevices() {
        val d = (1..7).map { dev("$it", "d$it", true, true) }
        assertTrue(TaildropIntake.picker(TsDirectory(null, listOf(TsOwner("me", d)), null), "", 0).searchable)
        assertTrue(TaildropIntake.picker(null, "", 0).ready.isEmpty())
    }

    @Test fun headerSaysHowManyFiles() {
        assertEquals("SEND FILE", TaildropIntake.overline(1)); assertEquals("SEND 3 FILES", TaildropIntake.overline(3))
        assertEquals("a.txt · 2 KB", TaildropIntake.sub(listOf("a.txt"), listOf(2048L), ::kb))
        assertEquals("a.txt", TaildropIntake.sub(listOf("a.txt"), listOf(-1L), ::kb)) // an unknown size is not guessed
        assertEquals("3 files · 6 KB", TaildropIntake.sub(listOf("a", "b", "c"), listOf(2048L, 2048L, 2048L), ::kb))
        assertEquals("3 files", TaildropIntake.sub(listOf("a", "b", "c"), listOf(2048L, -1L, 2048L), ::kb))
    }
    private fun kb(n: Long) = "${n / 1024} KB"

    @Test fun aShareIsTrustedOnlyWithTheSendersGrantAndAMatchingClip() {
        val a = parts("content", "d", "content://d/a"); val b = parts("content", "d", "content://d/b")
        assertEquals(listOf(a, a), TaildropIntake.merge(true, listOf(a), listOf(a)))
        assertEquals(listOf(a, a, b), TaildropIntake.merge(true, listOf(a), listOf(a, b))?.let { listOf(it[0], it[1], it[2]) })
        assertNull(TaildropIntake.merge(false, listOf(a), listOf(a))) // no grant flag: whatever this app holds from before is not the sender's to name
        assertNull(TaildropIntake.merge(true, listOf(a, b), listOf(a))) // a stream entry the system never checked
        assertNull(TaildropIntake.merge(true, listOf(a), emptyList()))
        assertEquals(emptyList<TaildropIntake.Parts>(), TaildropIntake.merge(false, emptyList(), emptyList())) // text only: nothing to send, not a refusal
    }

    @Test fun aCancelBeforeTheTokenExistsStillEndsTheJobAndOneAfterwardsToo() {
        val got = ArrayList<Long>()
        LateCancel { got.add(it) }.apply { stop(); assertTrue(got.isEmpty()); publish(41) }
        assertEquals(listOf(41L), got) // closed during admission: the job is ended the moment its token appears
        got.clear()
        LateCancel { got.add(it) }.apply { publish(42); assertTrue(got.isEmpty()); stop() }
        assertEquals(listOf(42L), got)
        got.clear()
        LateCancel { got.add(it) }.apply { stop() } // never admitted: nothing to cancel
        assertTrue(got.isEmpty())
    }

    @Test fun duplicateNamesThatAreAlreadyAsLongAsAllowedStillBecomeDifferent() {
        val long = "x".repeat(255)
        val out = TaildropIntake.unique(listOf(long, long, long), "node1")
        assertEquals(3, out.toSet().size); assertTrue(out.all { it.length <= 241 })
        val ext = "y".repeat(250) + ".txt"
        val o2 = TaildropIntake.unique(listOf(ext, ext), "node1")
        assertEquals(2, o2.toSet().size); assertTrue(o2.all { it.length <= 241 && it.endsWith(".txt") })
    }

    @Test(timeout = 2000) fun longNamesLeaveRoomForTheNumberInBytes() {
        for ((stem, ext) in listOf("я".repeat(127) to "", "文".repeat(85) to "", "😀".repeat(62) to ".文")) {
            val name = stem + ext
            val out = TaildropIntake.unique(listOf(name, name, name), "node1")
            assertEquals(3, out.toSet().size)
            for (i in 0..2) {
                val suffix = if (i == 0) ext else " (${i + 1})$ext"
                assertTrue(out[i].endsWith(suffix))
                assertTrue(stem.startsWith(out[i].removeSuffix(suffix)))
                assertTrue(TaildropNames.ok(out[i]))
                assertTrue("${out[i]}.node1.partial".toByteArray().size <= 255)
            }
        }
    }

    @Test fun theSenderAndDuplicateSuffixBothFitOnTheReceiver() {
        val name = "я".repeat(127)
        val out = TaildropIntake.unique(listOf(name, name), "ab文")
        assertEquals(listOf("я".repeat(120), "я".repeat(118) + " (2)"), out)
        assertEquals(listOf("x".repeat(241)), TaildropIntake.unique(listOf("x".repeat(241)), "node1"))
    }

    @Test fun twoFilesWithOneNameDoNotOverwriteEachOther() {
        assertEquals(listOf("a.txt", "A (2).TXT", "a (3).txt", "B"), TaildropIntake.unique(listOf("a.txt", "A.TXT", "a.txt", "B"), "node1"))
        assertEquals(listOf("x", "x (2)"), TaildropIntake.unique(listOf("x", "x"), "node1"))
    }

    private fun p(s: SendState, files: Int = 1) = SendProgress(7, s, "f", "Pixel", files)

    @Test fun everyEndOfASendHasWordsThatNameNoRemoteText() {
        assertEquals("Sent" to "2 files sent to Pixel.", TaildropIntake.outcome(p(SendState.Done, 2), false))
        assertEquals("Sent" to "1 file sent to Pixel.", TaildropIntake.outcome(p(SendState.Done), false))
        assertEquals("Cancelled", TaildropIntake.outcome(p(SendState.Cancelled), true).first)
        assertEquals("Stopped" to "Part or all of it may already have reached Pixel.", TaildropIntake.outcome(p(SendState.MayHaveArrived), true)) // never "Cancelled" once bytes went, whoever tapped
        assertEquals("Stopped", TaildropIntake.outcome(p(SendState.Cancelled), false).first)
        assertEquals("Sending" to "Pixel · file 2 of 3 · 50%", TaildropIntake.outcome(p(SendState.Sending(1, 3, 5, 10), 3), false))
        assertEquals("Sending" to "Pixel", TaildropIntake.outcome(p(SendState.Sending(0, 1, 5, -1)), false)) // no size: no percentage
        SendFailure.entries.forEach { assertEquals("Couldn't send", TaildropIntake.outcome(p(SendState.Failed(it)), false).first) }
    }

    @Test fun theShareTargetFollowsThePermissionOnceForEachChange() {
        assertTrue(TaildropShare.wanted(allowed = true, unreadable = false))
        assertFalse(TaildropShare.wanted(allowed = true, unreadable = true))
        assertFalse(TaildropShare.wanted(allowed = false, unreadable = false))
        val seen = ArrayList<Boolean>()
        runBlocking { TaildropShare.reconcile(flowOf(false, false, true, true, true, false)) { seen.add(it) } }
        assertEquals(listOf(false, true, false), seen)
    }

    @Test(timeout = 2000) fun aHugeProviderNameIsCleanedAtOnce() {
        val n = TaildropNames.clean("a".repeat(2_000_000))!!
        assertEquals(255, n.toByteArray().size)
        assertTrue(TaildropNames.clean("é".repeat(1_000_000))!!.toByteArray().size <= 255)
        assertTrue(TaildropNames.label("x".repeat(1_000_000)).length <= 128)
    }

    @Test fun aStuckReaderBlocksNoSecondThread() {
        assertTrue(TaildropIntake.ReaderGate.tryEnter())
        try { assertFalse(TaildropIntake.ReaderGate.tryEnter()) } finally { TaildropIntake.ReaderGate.exit() }
        assertTrue(TaildropIntake.ReaderGate.tryEnter()); TaildropIntake.ReaderGate.exit()
    }

    private fun dev(id: String, name: String, dns: String, from: String? = null) = TsDevice(id, name, dns, null, null, true, false, 0, "linux", true, from)

    @Test fun pickerTellsApartDevicesWithTheSameName() {
        val dir = TsDirectory(null, listOf(TsOwner("me", listOf(dev("1", "laptop", "laptop.ts.net"))),
            TsOwner("colleague", listOf(dev("2", "laptop", "laptop-1.ts.net", from = "colleague")))), "tn")
        val rows = TaildropIntake.picker(dir, "", 0).ready.associateBy { it.id }
        assertNull(rows["1"]!!.also) // an own device looks as before
        assertEquals("laptop-1.ts.net · Shared from colleague", rows["2"]!!.also)
        // A look-alike host name from another user shows the line; the owner label is Tailscale's, not the device's.
    }

    @Test fun deviceAndOwnerNamesShowNoInvisibleCharacters() {
        assertEquals("laptop", TaildropNames.label("lap\u202Etop\u200B"))
        val me = TsPeer("1", "mine", "mine.ts.net.", "linux", listOf("100.1.1.1"), true, false, false, false, 0)
        val other = TsPeer("2", "Ro\u202Ebin", "Ro\u202Ebin.ts.net.", "linux", listOf("100.1.1.2"), true, false, false, false, 0)
        val d = TsDevices.directory("Running", me, listOf(TsGroup("me@x", "Me", listOf(me)), TsGroup("co\u200Bworker@x", "C", listOf(other))), "tn")!!
        val o = d.owners.single()
        assertEquals("coworker@x", o.label); assertEquals("coworker@x", o.devices.single().sharedFrom); assertEquals("Robin", o.devices.single().name)
        assertTrue(o.devices.single().name.none { Character.getType(it) == Character.FORMAT.toInt() })
    }

    @Test fun anOwnDeviceIsNotCalledSharedAndNoSelfMeansNoLine() {
        val me = TsPeer("1", "a", "a.ts.net.", "linux", emptyList(), true, false, false, false, 0)
        val mine = TsPeer("3", "b", "b.ts.net.", "linux", emptyList(), true, false, false, false, 0)
        assertNull(TsDevices.directory("Running", me, listOf(TsGroup("me", "", listOf(me, mine))), "t")!!.owners.single().devices.single().sharedFrom)
        assertNull(TsDevices.directory("Running", null, listOf(TsGroup("x", "", listOf(mine))), "t")!!.owners.single().devices.single().sharedFrom)
    }

    @Test fun theEngineListsThisPhoneApartSoTwoOwnersAreBothNamedAndOneIsNot() {
        val me = TsPeer("1", "a", "a.ts.net.", "linux", emptyList(), true, false, false, false, 0)
        val x = TsPeer("2", "laptop", "l.ts.net.", "linux", emptyList(), true, false, false, false, 0)
        val y = TsPeer("3", "laptop", "l1.ts.net.", "linux", emptyList(), true, false, false, false, 0)
        val two = TsDevices.directory("Running", me, listOf(TsGroup("me@x", "", listOf(x)), TsGroup("co@x", "", listOf(y))), "org.example")!!
        assertEquals(setOf("me@x", "co@x"), two.owners.flatMap { it.devices }.map { it.sharedFrom }.toSet()) // never hides an owner
        val one = TsDevices.directory("Running", me, listOf(TsGroup("me@x", "", listOf(x))), "org.example")!!
        assertNull(one.owners.single().devices.single().sharedFrom)
        // A personal tailnet is named by the account: that group is the phone's own.
        val personal = TsDevices.directory("Running", me, listOf(TsGroup("me@x", "", listOf(x)), TsGroup("co@x", "", listOf(y))), "me@x")!!
        assertEquals(listOf(null, "co@x").toSet(), personal.owners.flatMap { it.devices }.map { it.sharedFrom }.toSet())
    }

    @Test fun theAuthorityJudgedIsTheOneRead() {
        assertTrue(TaildropIntake.accept("app.unbraid", emptySet(), listOf(TaildropIntake.Parts("content", "com.other", "content://app.unbraid.scan/scan/x"))).rejected == 1)
        assertTrue(TaildropIntake.accept("app.unbraid", emptySet(), listOf(TaildropIntake.Parts("content", "com.other", "content://com.other/a/x"))).clean)
    }

    @Test fun aProgressBelongsToTheDeviceIdNotItsName() {
        val p = SendProgress(1, SendState.Sending(0, 1, 0, 1), "f", "laptop", 1, peer = "1")
        assertNotNull(TaildropIntake.progressFor(p, "1")); assertNull(TaildropIntake.progressFor(p, "2")); assertNull(TaildropIntake.progressFor(null, "1")); assertNull(TaildropIntake.progressFor(p, ""))
    }

    @Test fun aFailureAfterBytesWentOutIsNeverSaidToBeRefused() {
        val p = SendProgress(1, SendState.MayHaveArrived, "f", "Pixel", 1)
        assertTrue(TaildropIntake.outcome(p, false).second.contains("may already have reached"))
    }
}
