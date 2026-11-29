package app.unbraid

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The combined sheet shows `reconciled(off, ids)`, so a tap has to be counted from what is on screen and not from the
 * saved unticked set: with eleven routes and nothing saved as unticked the sheet shows r11 unticked, and unticking r1
 * must take r1 off rather than move the untick onto r11 and leave r1 ticked.
 *
 * The helper is new in this batch, so the call goes through reflection: the test then also compiles against the code
 * before the fix, where it fails.
 */
class SheetToggleTest {
    /** A helper only this batch adds: the test then fails with the reason, not a bare no-such-element. */
    private fun helper(c: String, name: String): java.lang.reflect.Method {
        val m = Class.forName(c).methods.firstOrNull { it.name.substringBefore('$') == name }
        assertTrue("$c.$name is not there: this batch's fix is missing", m != null)
        return m!!
    }

    private val toggle = helper("app.unbraid.ui.StatsScreenKt", "toggled")
    private val reconciled = helper("app.unbraid.ui.StatsScreenKt", "reconciled")

    /** What a tap on [tap] leaves stored, and what the sheet shows from a stored set. */
    private fun off(unticked: Set<*>, routes: List<String>, tap: String) = toggle.invoke(null, unticked, routes, tap) as Set<*>
    private fun shown(unticked: Set<*>, routes: List<String>) = reconciled.invoke(null, unticked, routes) as Set<*>

    /**
     * Eleven routes, nothing saved as unticked: the sheet shows r11 unticked. Unticking r1 takes r1 off and leaves r11
     * off too, ticking r1 back is allowed because only nine ran, and with ten running a tap on the hidden r11 does
     * nothing.
     */
    @Test fun anUntickTakesTheRouteTappedAndNotTheOneTheCapWasHiding() {
        val eleven = (1..11).map { "r$it" }
        // Saved as nothing unticked, eleven routes now: the sheet hides the eleventh, r11, and ticks the rest.
        assertEquals(setOf("r11"), shown(emptySet<String>(), eleven))
        val after = off(emptySet<String>(), eleven, "r1")
        assertTrue("r1 was not unticked", "r1" in after)
        assertTrue("the untick moved onto r11, which is ticked again", "r11" in after)
        assertEquals("one route came off, so nine should run", 9, eleven.count { it !in after })
        assertEquals("the sheet does not show the tap", setOf("r1", "r11"), shown(after, eleven))
        // r1 back on: nine ran before the tap, so there is room for the tenth.
        val back = off(after, eleven, "r1")
        assertEquals("r1 was not ticked back", setOf("r11"), shown(back, eleven))
        assertEquals("ten routes should run", 10, eleven.count { it !in back })
        // Ten run: the tap on the unticked r11 the cap hides changes nothing.
        assertEquals("a route the cap hides was ticked", setOf("r11"), shown(off(back, eleven, "r11"), eleven))
    }
}
