package app.unbraid

import app.unbraid.ui.tsSignInExitNote
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The sign-in screen says why a sign-in page of another company may not load, and what to do about it. */
class TsSignInNoteTest {
    @Test fun anExitNodeRouteNotSignedInSaysWhatToDo() {
        val note = tsSignInExitNote(true, false).orEmpty()
        assertTrue(note, "Google" in note && "Direct" in note && "until you are signed in" in note)
    }

    @Test fun nothingIsSaidWithoutAnExitNodeOrOnceSignedIn() {
        assertNull(tsSignInExitNote(false, false))
        assertNull(tsSignInExitNote(true, true))
    }
}
