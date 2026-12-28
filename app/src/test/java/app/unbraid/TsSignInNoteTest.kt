package app.unbraid

import app.unbraid.ui.tsSignInExitNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The sign-in screen says why a sign-in page of another company may not load, and what to do about it. */
class TsSignInNoteTest {
    @Test fun anExitNodeRouteNotSignedInSaysWhatToDo() {
        val (line, info) = tsSignInExitNote(true, false)!!
        assertEquals("Sign-in page stuck?", line)
        val note = "${info!!.lead} ${info.points.joinToString(" ")}"
        assertTrue(note, "Google" in note && "Direct" in note && "until you are signed in" in note && "asks to let it connect directly" in note)
    }

    /** A browser that skips the VPN now is said on the page itself, not behind a button. */
    @Test fun aBrowserLetOutIsSaidInFull() =
        assertEquals("Your browser connects directly until you are signed in, for ten minutes at most." to null, tsSignInExitNote(true, false, true))

    /** What the Tailscale page's own notes said in full. */
    @Test fun thePagesNotesKeepEveryFact() {
        assertTrue(app.unbraid.ui.HEADSCALE_INFO.points.single() == "Both ways to sign in work with Tailscale and with your own server.")
        assertTrue("advertises" in app.unbraid.ui.SUBNETS_INFO.lead && "internet exit" in app.unbraid.ui.SUBNETS_INFO.points.single())
    }

    @Test fun nothingIsSaidWithoutAnExitNodeOrOnceSignedIn() {
        assertNull(tsSignInExitNote(false, false))
        assertNull(tsSignInExitNote(true, true))
    }
}
