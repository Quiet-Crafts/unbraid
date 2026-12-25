package app.unbraid

import app.unbraid.vpn.LINK_MS
import app.unbraid.vpn.runLetOut
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The browser let out for a sign-in is back on its route in time, whatever a reload waits for. */
class LetOutTest {
    private class Phone(val hangs: Boolean, val linkAt: Long = 3_000, val installs: Long = 0) {
        var now = 0L; var wanted = true; var direct = false; var backAt = -1L; var link: String? = "none yet"; var reloads = 0
        fun run(until: Long = 600_000, step: (Phone) -> Unit = {}) = runBlocking {
            val scope = this
            runLetOut(until, { now }, { now += it; step(this@Phone); yield(); if (!direct && !wanted && now >= installs + 1) { if (backAt < 0) backAt = now; scope.coroutineContext.job.cancelChildren() } },
                // As the service does: the engine gets the change at once, then a provider may keep the reload waiting for good.
                { reloads++; val out = wanted && now < until; val at = now + installs; var spins = 0; while (now < at && spins++ < 10_000) yield(); direct = out; if (hangs) awaitCancellation() },
                { "link".takeIf { direct && now >= linkAt } }, { wanted }, { !wanted && direct }, { link = it }, { wanted = false })
        }
    }

    private fun ended(p: Phone, f: Phone.() -> Unit) = runCatching { p.f() }.also { it.exceptionOrNull()?.let { e -> if (e !is kotlinx.coroutines.CancellationException) throw e } }

    @Test fun aProviderThatNeverAnswersDoesntKeepTheBrowserOut() {
        val p = Phone(hangs = true); ended(p) { run() }
        assertEquals("link", p.link); assertFalse(p.direct); assertFalse(p.wanted); assertTrue("back at ${p.backAt}", p.backAt in 600_000..606_000)
    }

    @Test fun signedInOrTakenBackEndsItAtOnce() {
        val p = Phone(hangs = true); ended(p) { run { if (it.now >= 60_000) it.wanted = false } }
        assertFalse(p.direct); assertTrue("back at ${p.backAt}", p.backAt in 60_000..66_000)
    }

    @Test fun withoutALinkItEndsToo() {
        val p = Phone(hangs = true, linkAt = Long.MAX_VALUE); ended(p) { run() }
        assertEquals(null, p.link); assertFalse(p.direct); assertTrue("back at ${p.backAt}", p.backAt in LINK_MS..LINK_MS + 6_000)
    }

    @Test fun takenBackWhileTheEngineRestartsNeverLeavesItOut() {
        // The engine was built with the browser let out before the user took it back, and only runs after.
        for (hangs in listOf(false, true)) for (back in listOf(250L, 1_000L, 2_750L)) {
            val p = Phone(hangs, installs = 3_000); ended(p) { run { if (it.now >= back) it.wanted = false; if (it.now > 60_000) throw kotlinx.coroutines.CancellationException("over") } }
            assertFalse("$hangs $back: still out", p.direct)
        }
    }

    @Test fun anAnsweringProviderChangesNothing() {
        val p = Phone(hangs = false); ended(p) { run() }; assertEquals("link", p.link); assertFalse(p.direct); assertEquals(2, p.reloads)
    }
}
