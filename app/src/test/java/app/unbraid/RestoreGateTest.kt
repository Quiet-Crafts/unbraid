package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.InstallState
import app.unbraid.data.BLOCK
import app.unbraid.data.Profile
import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.Location
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.VERSION
import app.unbraid.ui.RestoreGate
import app.unbraid.ui.missingConfigNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** When Restore can be tapped: only once the check is in for this very backup, this setup and this keep choice. */
class RestoreGateTest {
    private val here = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl", apps = mapOf("org.example.mail" to "nl"), version = VERSION)
    private fun open(s: Setup) = Backup.read(Backup.export(s, "3.0.2", 0))

    @Test fun restoreComparesTheRoutesAuthorizedForThisPhone() {
        val pkg = "org.example.mail"
        val pin = "ab".repeat(32)
        val otherPin = "cd".repeat(32)
        val blocked = here.copy(apps = mapOf(pkg to BLOCK))
        val direct = here.copy(apps = mapOf(pkg to DIRECT), appSigners = mapOf(pkg to pin))
        val ask = RestoreGate.Ask(blocked, open(direct), false)
        val matched = AppIdentity(pin, emptySet())
        assertTrue(RestoreGate.check(ask, identity = { matched }).notes.isNotEmpty())
        assertTrue(RestoreGate.check(ask, identity = { AppIdentity(otherPin, emptySet()) }).notes.isEmpty())
        assertTrue(RestoreGate.check(ask, identity = { null }).notes.any { it.contains("phone's own connection") })
        assertTrue(RestoreGate.check(ask).notes.any { it.contains("phone's own connection") })
        assertEquals(DIRECT, ask.backup.setup.apps[pkg])

        // A saved profile can become active later, even when the current profile has no assignment.
        val profile = Profile("Work", defaultRoute = "nl", apps = blocked.apps)
        val current = here.copy(apps = emptyMap(), profiles = listOf(profile))
        val backup = current.copy(profiles = listOf(profile.copy(apps = direct.apps, appSigners = direct.appSigners)))
        val profileAsk = RestoreGate.Ask(current, open(backup), false)
        assertTrue(RestoreGate.check(profileAsk, identity = { matched }).notes.any { it.contains("Work") })
        assertTrue(RestoreGate.check(profileAsk, identity = { null }).notes.any { it.contains("phone's own connection") })
    }

    @Test fun theRestorePreviewComparesTheDeadlineThatEachProfileActuallyUses() {
        val pkg = "org.example.mail"
        val signer = AppIdentity("ab".repeat(32), emptySet())
        val pin = mapOf(pkg to signer.current)
        val block = here.copy(apps = mapOf(pkg to BLOCK))
        val imported = here.copy(apps = emptyMap(), profiles = listOf(Profile("Work", "nl", mapOf(pkg to DIRECT), appSigners = pin)))
        val current = block.copy(profiles = listOf(Profile("Work", "nl", block.apps)))
        val ask = RestoreGate.Ask(current, open(imported), false)
        fun notes(state: InstallState, at: Long): List<String> {
            var reads = 0
            val result = RestoreGate.check(ask, installed = { reads++; state }, now = at)
            assertEquals(1, reads)
            return result.notes
        }
        assertTrue(notes(InstallState.Present(99, signer), 100).any { "Work" in it })
        assertTrue(notes(InstallState.Unknown, 100).any { "before its restore deadline" in it })
        assertEquals(DIRECT, ask.backup.setup.profiles.single().apps[pkg])

        // The old setup's expired assignment is gone before comparison. Importing it anew is a fresh grant.
        val old = here.copy(apps = mapOf(pkg to DIRECT), appSigners = pin, waiting = setOf(pkg), waitingUntil = 100)
        val retry = RestoreGate.Ask(old, open(old), false)
        assertTrue(RestoreGate.check(retry, installed = { InstallState.Present(100, signer) }, now = 200).notes.isNotEmpty())
        assertTrue(RestoreGate.check(retry, installed = { InstallState.Present(99, signer) }, now = 200).notes.isEmpty())
    }

    @Test fun restoringWaitsForFreshEvidenceAcrossTheReviewedDeadline() {
        val pkg = "org.example.mail"
        val stamp = "ab".repeat(32)
        val old = here.copy(apps = mapOf(pkg to DIRECT), appSigners = mapOf(pkg to stamp),
            waiting = setOf(pkg), waitingUntil = 100)
        val ask = RestoreGate.Ask(old, open(old), false)
        val installed = InstallState.Present(null, AppIdentity(stamp, emptySet()))
        val observations = RestoreGate.inventory(old, ask.backup.setup) { installed }
        val check = RestoreGate.check(ask, installed = observations::getValue, now = 99)
        assertTrue(check.stillApplies(99, observations))
        assertTrue(check.stillApplies(99, mapOf(pkg to installed.copy(observedAt = 99))))
        assertFalse(check.stillApplies(99, observations) { setOf(pkg, "org.example.sibling") })
        assertFalse(check.stillApplies(100, observations))
        assertFalse(check.stillApplies(98, observations))
        assertFalse(check.stillApplies(99, mapOf(pkg to InstallState.Absent)))
        assertFalse(check.stillApplies(99, mapOf(pkg to installed.copy(firstInstallTime = 98))))
    }

    @Test fun restoreWaitsForTheCheckOfThisBackupSetupAndChoice() {
        val g = RestoreGate()
        val bytes = Backup.export(here.copy(defaultRoute = DIRECT), "3.0.2", 0)
        val first = Backup.read(bytes)
        g.open(first)
        assertFalse(g.ready(here, true))
        val a = g.ask(here, true)!!
        // The same check under way is not asked again, and Restore waits for it.
        assertNull(g.ask(here, true))
        assertFalse(g.ready(here, true))
        val r = RestoreGate.check(a)
        assertEquals(listOf("The default route goes from Netherlands to Direct."), r.notes)
        assertTrue(r.keepable)
        g.answer(a, r)
        assertTrue(g.ready(here, true))
        // "Keep my current setup" turned off: not before the check for that choice is in, and an answer for the old one doesn't count.
        assertFalse(g.ready(here, false))
        val b = g.ask(here, false)!!
        assertFalse(g.ready(here, true))
        g.answer(a, r)
        assertFalse(g.ready(here, false))
        g.answer(b, RestoreGate.check(b))
        assertTrue(g.ready(here, false))
        // The setup here changed meanwhile.
        assertFalse(g.ready(here.copy(apps = emptyMap()), false))
        // A second file picked, even one with the same contents: nothing carries over, and a late answer for the first is dropped.
        val second = Backup.read(bytes)
        g.open(second)
        assertFalse(g.ready(here, false))
        g.answer(b, RestoreGate.check(b))
        assertFalse(g.ready(here, false))
        val c = g.ask(here, false)!!
        assertFalse(g.ready(here, false))
        g.answer(c, RestoreGate.check(c))
        assertTrue(g.ready(here, false))
        // Closed: nothing to restore.
        g.open(null)
        assertNull(g.ask(here, false))
        assertFalse(g.ready(here, false))
    }

    @Test fun weakServersAreAcceptedForTheBackupTheyWereAcceptedFor() {
        val ss = Manual.parseSs("ss://aes-256-cfb:secret@198.51.100.20:8388", "Old box")
        val weak = here.copy(routes = here.routes + Route("x", ss = ss, own = "sx"), servers = listOf(OwnServer("sx", ss = ss)), apps = mapOf("org.example.mail" to "x"))
        val g = RestoreGate()
        val first = open(weak)
        g.open(first)
        val a = g.ask(here, false)!!
        g.answer(a, RestoreGate.check(a))
        assertEquals(listOf("Old box: aes-256-cfb has no integrity check"), g.result!!.weak)
        assertFalse(g.ready(here, false))
        g.acceptWeak = true
        assertTrue(g.ready(here, false))
        g.acceptWeak = false
        assertFalse(g.ready(here, false))
        g.acceptWeak = true
        // Another file with the same weak server: accepted again or not at all.
        g.open(open(weak))
        assertFalse(g.acceptWeak)
        val b = g.ask(here, false)!!
        g.answer(b, RestoreGate.check(b))
        assertFalse(g.ready(here, false))
        g.acceptWeak = true
        assertTrue(g.ready(here, false))
    }

    /** What the sheet says comes from the check, worked out with the keep choice: a setup that can't be kept says so. */
    @Test fun theCheckSaysWhatTheSheetNeeds() {
        val wg = app.unbraid.data.WgConf.parse("[Interface]\nPrivateKey = ${"A".repeat(42)}E=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = ${"B".repeat(42)}E=\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\n", "Box")
        val withServer = here.copy(routes = here.routes + Route("w", wg = wg, own = "s"), servers = listOf(OwnServer("s", wg = wg)))
        val keyless = Backup.read(Backup.export(withServer, "3.0.2", 0, keys = false))
        val fresh = RestoreGate.check(RestoreGate.Ask(Setup(pristine = true), keyless, true))
        assertEquals("No server keys or passwords. Add 1 server config. Routes without a main server config stay blocked. Website, list, home and local rules still apply.",
            fresh.missing)
        // Keeping the phone’s setup gives that profile its local server. The incoming WireGuard route still needs its config.
        assertFalse(fresh.keepable)
        val same = RestoreGate.check(RestoreGate.Ask(withServer, keyless, true))
        assertTrue(same.keepable)
        assertEquals(fresh.missing, same.missing)

        val waiting = keyless.setup.servers.single()
        val mixed = open(withServer.copy(servers = withServer.servers + listOf(waiting.copy(id = "a"), waiting.copy(id = "b"))))
        val preview = RestoreGate.check(RestoreGate.Ask(Setup(pristine = true), mixed, false))
        assertEquals("Keys and passwords included where available. Add 2 server configs.", preview.missing)
        assertNull(missingConfigNote(true, withServer))
        val pair = mixed.setup.copy(routes = mixed.setup.routes.map { if (it.id == "w") it.copy(spare = "a") else it })
        val onlySpare = missingConfigNote(true, pair)!!
        assertTrue("Spares without a config" in onlySpare)
        assertFalse("blocked" in onlySpare)
        val both = pair.copy(routes = pair.routes + Route("other", own = "a", wg = waiting.wg, keyless = true))
        assertTrue(missingConfigNote(true, both)!!.let { "blocked" in it && "Spares without a config" in it })
    }
}
