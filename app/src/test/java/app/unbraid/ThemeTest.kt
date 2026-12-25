package app.unbraid

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import app.unbraid.ui.Dark
import app.unbraid.ui.Light
import app.unbraid.ui.Palette
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeTest {
    private fun contrast(a: Color, b: Color): Float = (maxOf(a.luminance(), b.luminance()) + 0.05f) / (minOf(a.luminance(), b.luminance()) + 0.05f)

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
}
