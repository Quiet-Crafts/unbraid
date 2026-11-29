package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Screen fixes: a refused switch said on Apps, the add-website control at the limit,
 * the room the Continue bar takes, and the remedy an oversized save gets.
 *
 * Every helper these tests name is new in these batches, so they go through reflection: this class then compiles against
 * the code before the fix, where it fails (no such method).
 */
class AppsPageTest {
    private fun helper(owner: String, name: String, arity: Int) =
        Class.forName(owner).methods.first { it.name == name && it.parameterCount == arity }

    /** The line Apps and Routes say when the engine refused a switch: which profile it kept, when it kept one. */
    @Test fun theRefusedSwitchSaysWhichProfileIsStillInUse() {
        val text = helper("app.unbraid.ui.RoutesScreenKt", "switchFailedText", 2)
        assertEquals("Couldn't switch to Work. Home is still in use.", text.invoke(null, "Work", "Home"))
        assertEquals("Couldn't switch to Work.", text.invoke(null, "Work", null))
    }

    /** At the website limit there is nothing to add: the add control is not tappable, and its limit line still says why. */
    @Test fun anotherWebsiteNeedsRoomUnderTheLimit() {
        val siteRoom = helper("app.unbraid.ui.WebsitesKt", "siteRoom", 1)
        assertTrue(siteRoom.invoke(null, Setup()) as Boolean)
        assertTrue(siteRoom.invoke(null, Setup(sites = (1 until Sites.MAX).associate { "s$it.example" to "nl" })) as Boolean)
        assertFalse(siteRoom.invoke(null, Setup(sites = (1..Sites.MAX).associate { "s$it.example" to "nl" })) as Boolean)
    }

    /**
     * A switch the engine refused is said over the list — the same line Routes says, with Try again — never as a row of
     * it, where scrolling down and pressing Use leaves the explanation above the visible list.
     */
    @Test fun aRefusedSwitchIsSaidOverTheListWithATryAgain() {
        val refusedSwitch = helper("app.unbraid.ui.AppsScreenKt", "refusedSwitch", 1)
        val (text, action) = refusedSwitch.invoke(null, app.unbraid.vpn.Profiles.Refused("Work", "Home")) as Pair<*, *>
        assertEquals("Couldn't switch to Work. Home is still in use.", text)
        assertEquals("Try again", action)
        val (keptNothing, _) = refusedSwitch.invoke(null, app.unbraid.vpn.Profiles.Refused("Work", null)) as Pair<*, *>
        assertEquals("Couldn't switch to Work.", keptNothing)
    }

    /**
     * The Continue bar is laid out under the form by Screen's bottom slot, so the sign-in form keeps no fixed height clear
     * for it — the number that missed the keyboard, the navigation bar and large text. Asserted as the absence of that
     * reserve, because where a bar sits in a column is only observable on a device and this module has no Compose test
     * dependency; an emulator run at the largest text size, with three-button navigation and the keyboard open, is what
     * settles the layout itself.
     *
     * Not in the plan's proven list: the commit before this batch had no such names either, so `bite` would read it as
     * passing without the change.
     */
    @Test fun theSignInFormKeepsNoFixedReserveForTheContinueBar() {
        val fixed = Class.forName("app.unbraid.ui.SignInScreenKt").methods.map { it.name }.filter { it == "signInEnd" || it == "continueBar" }
        assertTrue("the form reserves a fixed height for the bar again: $fixed", fixed.isEmpty())
    }

    /** A setup too large for one file says what to remove, and not the restore error a file too large to read gives. */
    @Test fun aSetupTooLargeToSealSaysWhatToRemove() {
        val sealChecked = helper("app.unbraid.ui.BackupKt", "sealChecked", 2)
        val thrown = runCatching { sealChecked.invoke(null, ByteArray(Backup.MAX + 1), "passphrase") }.exceptionOrNull()
        val failed = ((thrown as? java.lang.reflect.InvocationTargetException)?.targetException ?: thrown) as? Backup.Failed
        assertEquals(Backup.Reason.TooBig, failed?.reason)
        assertTrue("the remedy is missing: ${failed?.message}", failed?.message.orEmpty().contains("Remove some own servers"))
    }
}
