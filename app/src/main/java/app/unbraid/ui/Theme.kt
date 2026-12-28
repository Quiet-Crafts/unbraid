package app.unbraid.ui

import android.app.UiModeManager
import androidx.activity.compose.LocalActivity
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.R
import app.unbraid.Unbraid

internal class Palette(
    val ground: Color, val surface: Color, val surfaceHigh: Color, val surfaceTop: Color, val hero: Color, val bar: Color,
    val line: Color, val text: Color, val dim: Color, val faint: Color, val accent: Color, val onAccent: Color,
    val accentContainer: Color, val good: Color, val goodSurface: Color, val bad: Color, val direct: Color, val homeSurface: Color,
    /** One color per route, equal lightness so none shouts. */
    val routes: List<Color>,
) {
    fun route(hue: Int) = routes[hue.mod(routes.size)]
}

internal val Dark = Palette(
    ground = Color(0xFF0F1214), surface = Color(0xFF171B1E), surfaceHigh = Color(0xFF1E2428),
    surfaceTop = Color(0xFF232A2E), hero = Color(0xFF232A2E), bar = Color(0xFF13171A), line = Color(0xFF343C42),
    text = Color(0xFFECEFF1), dim = Color(0xFF9AA5AD), faint = Color(0xFF7D8890),
    accent = Color(0xFFFFA66B), onAccent = Color(0xFF2A1A0F), accentContainer = Color(0xFF3A2A1F),
    good = Color(0xFF8EE0A8), goodSurface = Color(0xFF173024), bad = Color(0xFFFF8A80), direct = Color(0xFF7D8890),
    /** The home network row: a green-tinted surface, set apart from internet exits. */
    homeSurface = Color(0xFF13201A),
    routes = listOf(
        Color(0xFFFFA66B), Color(0xFF7CC4FF), Color(0xFFC9A7FF), Color(0xFF8EE0A8),
        Color(0xFFFFD36B), Color(0xFFFF9EBB), Color(0xFF6BE3DC),
    ),
)

internal val Light = Palette(
    ground = Color(0xFFF7F4F0), surface = Color(0xFFFFFFFF), surfaceHigh = Color(0xFFEFEAE4),
    surfaceTop = Color(0xFFE4DED6), hero = Color(0xFFF1E8DB), bar = Color(0xFFF2EEE8), line = Color(0xFFD5CEC4),
    text = Color(0xFF1A1D1F), dim = Color(0xFF3A4248), faint = Color(0xFF4C555C),
    accent = Color(0xFFA84300), onAccent = Color(0xFFFFFFFF), accentContainer = Color(0xFFF8E0CD),
    good = Color(0xFF1A6A3A), goodSurface = Color(0xFFDDF0E3), bad = Color(0xFFAF2F28), direct = Color(0xFF4C555C),
    homeSurface = Color(0xFFE6F1EA),
    routes = listOf(
        Color(0xFFA84300), Color(0xFF2467A8), Color(0xFF6F47AD), Color(0xFF216A3D),
        Color(0xFF7D5600), Color(0xFFA23E6B), Color(0xFF0F6A63),
    ),
)

private var palette by mutableStateOf(Dark)

/** Design tokens; change here, never inline. */
object Ink {
    val ground get() = palette.ground
    val surface get() = palette.surface
    val surfaceHigh get() = palette.surfaceHigh
    val surfaceTop get() = palette.surfaceTop
    /** The one large card a page opens with. */
    val hero get() = palette.hero
    val bar get() = palette.bar
    val line get() = palette.line
    val text get() = palette.text
    val dim get() = palette.dim
    val faint get() = palette.faint
    val accent get() = palette.accent
    val onAccent get() = palette.onAccent
    val accentContainer get() = palette.accentContainer
    val good get() = palette.good
    val goodSurface get() = palette.goodSurface
    val bad get() = palette.bad
    val direct get() = palette.direct
    val homeSurface get() = palette.homeSurface

    val light get() = palette === Light
    /** [color] as a tint of strength [alpha]: drawn stronger in the light theme, where the same tint is fainter. */
    fun tint(color: Color, alpha: Float) = color.copy(alpha = if (light) alpha + (1 - alpha) * 0.3f else alpha)

    fun route(hue: Int) = palette.route(hue)
}

val Display = FontFamily(Font(R.font.bigshoulders_black, FontWeight.Black))
val Sans = FontFamily(Font(R.font.onest_regular), Font(R.font.onest_medium, FontWeight.Medium), Font(R.font.onest_semibold, FontWeight.SemiBold))
val Mono = FontFamily(Font(R.font.martian_regular), Font(R.font.martian_medium, FontWeight.Medium))

object Type {
    val headline = TextStyle(fontFamily = Display, fontWeight = FontWeight.Black, fontSize = 44.sp, lineHeight = 44.sp)
    val overline = TextStyle(fontFamily = Mono, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 1.2.sp)
    val code = TextStyle(fontFamily = Mono, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp)
    val small = TextStyle(fontFamily = Mono, fontSize = 12.sp, lineHeight = 16.sp)
    val title = TextStyle(fontFamily = Sans, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp)
    val body = TextStyle(fontFamily = Sans, fontWeight = FontWeight.Medium, fontSize = 16.sp, lineHeight = 22.sp)
    val sub = TextStyle(fontFamily = Sans, fontSize = 14.sp, lineHeight = 20.sp)
    val caption = TextStyle(fontFamily = Sans, fontSize = 13.sp, lineHeight = 18.sp)
}

/** The first activity may still have the phone's theme when Android was just asked for Dark. */
internal fun darkTheme(mode: Int, systemDark: Boolean) = when (mode) {
    UiModeManager.MODE_NIGHT_YES -> true
    UiModeManager.MODE_NIGHT_NO -> false
    else -> systemDark
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun UnbraidTheme(content: @Composable () -> Unit) {
    val mode by Unbraid.themeMode.collectAsStateWithLifecycle()
    val dark = darkTheme(mode, isSystemInDarkTheme())
    palette = if (dark) Dark else Light
    // The status and navigation icons follow what is shown. Android recreates the screen only when the theme it keeps for the
    // app changes, and that one can differ from ours.
    LocalActivity.current?.let { activity ->
        SideEffect {
            WindowCompat.getInsetsController(activity.window, activity.window.decorView).run { isAppearanceLightStatusBars = !dark; isAppearanceLightNavigationBars = !dark }
        }
    }
    MaterialExpressiveTheme(
        colorScheme = (if (dark) darkColorScheme() else lightColorScheme()).copy(
            primary = Ink.accent, onPrimary = Ink.onAccent,
            primaryContainer = Ink.accentContainer, onPrimaryContainer = Ink.text,
            secondary = Ink.route(1), tertiary = Ink.route(2),
            background = Ink.ground, onBackground = Ink.text,
            surface = Ink.ground, onSurface = Ink.text,
            surfaceVariant = Ink.surfaceHigh, onSurfaceVariant = Ink.dim,
            surfaceContainerLowest = Ink.ground, surfaceContainerLow = Ink.surface,
            surfaceContainer = Ink.surface, surfaceContainerHigh = Ink.surfaceHigh, surfaceContainerHighest = Ink.surfaceTop,
            secondaryContainer = Ink.accentContainer, onSecondaryContainer = Ink.text,
            outline = Ink.line, outlineVariant = Ink.surfaceTop, error = Ink.bad,
        ),
        motionScheme = MotionScheme.expressive(),
        typography = Typography(
            bodyLarge = Type.body, bodyMedium = Type.sub, bodySmall = Type.caption,
            titleMedium = Type.title, labelLarge = Type.title.copy(fontSize = 15.sp), labelMedium = Type.caption.copy(fontWeight = FontWeight.Medium, fontSize = 12.sp),
            headlineLarge = Type.headline,
        ),
        shapes = Shapes(small = RoundedCornerShape(12.dp), medium = RoundedCornerShape(20.dp), large = RoundedCornerShape(28.dp)),
        content = { InfoHost(content) },
    )
}
