package app.unbraid

import android.app.UiModeManager
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import app.unbraid.ui.Dark
import app.unbraid.ui.Light
import app.unbraid.ui.Palette
import app.unbraid.ui.darkTheme
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeTest {
    private fun contrast(a: Color, b: Color): Float = (maxOf(a.luminance(), b.luminance()) + 0.05f) / (minOf(a.luminance(), b.luminance()) + 0.05f)

    @Test fun onlySystemFollowsThePhonesTheme() {
        assertTrue(darkTheme(UiModeManager.MODE_NIGHT_YES, false))
        assertFalse(darkTheme(UiModeManager.MODE_NIGHT_NO, true))
        assertTrue(darkTheme(UiModeManager.MODE_NIGHT_AUTO, true))
        assertFalse(darkTheme(UiModeManager.MODE_NIGHT_AUTO, false))
    }

    /** Text reads on what it stands on in both themes: 4.5 to 1, the accessibility minimum (3 to 1 for the dark theme's faintest greys). */
    @Test fun textReadsInBothThemes() {
        fun check(name: String, p: Palette, grey: Float) {
            val grounds = mapOf("ground" to p.ground, "surface" to p.surface, "surfaceHigh" to p.surfaceHigh, "home" to p.homeSurface, "hero" to p.hero)
            val texts = mapOf("text" to p.text, "dim" to p.dim, "accent" to p.accent, "good" to p.good, "bad" to p.bad) + p.routes.withIndex().associate { "route ${it.index}" to it.value }
            for ((on, g) in grounds) {
                for ((what, c) in texts) assertTrue("$name $what on $on: ${contrast(c, g)}", contrast(c, g) >= 4.5f)
                for ((what, c) in mapOf("faint" to p.faint, "direct" to p.direct)) assertTrue("$name $what on $on: ${contrast(c, g)}", contrast(c, g) >= grey)
            }
            assertTrue("$name button", contrast(p.onAccent, p.accent) >= 4.5f)
        }
        check("dark", Dark, 3f); check("light", Light, 4.5f)
    }

    /** Thin grey text stays readable on every light card, the darkest one included: some screens (e-ink) wash it out well above the minimum. */
    @Test fun greyTextIsStrongOnLightCards() {
        val p = Light
        for ((on, g) in mapOf("ground" to p.ground, "surface" to p.surface, "surfaceHigh" to p.surfaceHigh, "surfaceTop" to p.surfaceTop, "hero" to p.hero,
            "bar" to p.bar, "home" to p.homeSurface, "good" to p.goodSurface, "accent" to p.accentContainer)) {
            assertTrue("dim on $on: ${contrast(p.dim, g)}", contrast(p.dim, g) >= 7f)
            for ((what, c) in mapOf("faint" to p.faint, "direct" to p.direct)) assertTrue("$what on $on: ${contrast(c, g)}", contrast(c, g) >= 5.5f)
            assertTrue("accent on $on: ${contrast(p.accent, g)}", contrast(p.accent, g) >= 4.5f)
            // The three greys still read as three steps.
            assertTrue("steps on $on", contrast(p.text, g) > contrast(p.dim, g) * 1.3f && contrast(p.dim, g) > contrast(p.faint, g) * 1.3f)
        }
    }
}
