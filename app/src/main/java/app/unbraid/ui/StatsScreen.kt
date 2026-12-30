package app.unbraid.ui

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.material3.LoadingIndicator
import androidx.compose.foundation.shape.CircleShape
import androidx.graphics.shapes.Morph
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.material3.ripple
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.State
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.APP
import app.unbraid.BuildConfig
import app.unbraid.Unbraid
import app.unbraid.data.DIRECT
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.stats.SpeedTest
import app.unbraid.stats.Stats
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState.Phase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.TextStyle as DayStyle
import java.util.Locale

// The Stats tab: a hub of five tiles, each opening its section; the speed test and its history hang off
// Live and Tunnels. Everything is read from the local stats file; nothing exists while stats are off.

internal enum class Period(val label: String) { Day("Day"), Week("Week"), Month("Month") }

private val sharedHostNames by lazy { Providers.all.filter { LinkPicker.sharedHost(it.id) }.map { Providers.short(it.id) } }

/** An exit as stats show it: the route's current look if it still exists, else the label it had when used. */
internal data class Ex(val id: String, val code: String, val title: String, val via: String, val color: Color, val older: Boolean = false,
                      val sharedPin: Boolean = false, val storedOnly: Boolean = false, val place: String = title) {
    val name get() = label(title)
    // Standalone pins can share a history ID. Only a test of the same server belongs on today's pin.
    fun otherPin(t: Stats.Test) = sharedPin && t.server.isNotEmpty() && t.server != place
    // A stored exit keeps only its last label. Each test still has the server it measured.
    fun forTest(t: Stats.Test) = if (otherPin(t) || storedOnly && t.server.isNotEmpty() && t.via in sharedHostNames) copy(title = t.server) else this
    fun label(server: String) = if (older) "$server (older data)" else server
}

/** Everything the hub and the sections read for one period, loaded off the main thread. */
private class View(
    val from: Long, val to: Long, val exits: Map<String, Ex>, val byExit: List<Pair<String, Stats.Bytes>>, val total: Stats.Bytes,
    val columns: List<Map<String, Stats.Bytes>>, val labels: List<String>, val selected: Int,
    val apps: List<Triple<String, String, Long>>,
    /** What each app in [apps] is called: its current name, else the one saved when it was first seen. */
    val appNames: Map<String, String>,
    /** Each exit's fastest speed test in the period (by download). */
    val tests: Map<String, Stats.Test>,
    val week: List<Float>, val weekMs: Long, val heat: List<Float>, val heatStart: LocalDate,
)

private const val GB = 1_000_000_000.0

private fun bytes(b: Long): Pair<String, String> = when {
    b >= GB -> String.format(Locale.US, "%.1f", b / GB) to "GB"
    b >= 1_000_000 -> String.format(Locale.US, "%.0f", b / 1e6) to "MB"
    else -> String.format(Locale.US, "%.0f", b / 1e3) to "kB"
}

/**
 * Who carried an exit's data: its provider's name, "Own servers" for imported configs (only their protocol is known),
 * Tailscale, or the home network. Drawn in neutral tones: route colours mean exits only.
 */
internal fun providerOf(id: String, ex: Ex?): String = when {
    id == DIRECT -> "Direct, no VPN" // apps following a Direct default, and Direct apps under lockdown
    id == Stats.HOME -> "Home network"
    ex == null || ex.via.isEmpty() -> "Other"
    ex.via in setOf("WireGuard", "AmneziaWG", "OpenVPN", "Shadowsocks", "SOCKS5") || ex.via in app.unbraid.data.RELAY_KINDS.values -> "Own servers"
    else -> {
        val provider = ex.via.substringBefore(" · ")
        app.unbraid.data.Providers.all.firstOrNull { app.unbraid.data.Providers.short(it.id) == provider }?.name ?: ex.via
    }
}

/** An exit's speed in the period: its best speed test. Speeds seen in use are not shown. */
private fun View.fastestDown(e: String) = tests[e]?.down ?: 0

private fun View.byProvider(): List<Pair<String, Long>> =
    byExit.groupBy({ providerOf(it.first, exits[it.first]) }, { it.second.total }).mapValues { it.value.sum() }.entries.sortedByDescending { it.value }.map { it.key to it.value }

/** Apps, websites and lists with data, for the Flows tile, title and lanes. */
internal fun flowCounts(names: List<String>): List<Pair<String, String>> {
    val sites = names.count { it.startsWith(Stats.SITE) }
    val lists = names.count { it.startsWith(Stats.LIST) }
    val apps = names.size - sites - lists
    return listOfNotNull(
        ("$apps" to if (apps == 1) "app" else "apps").takeIf { apps > 0 || names.isEmpty() },
        ("$sites" to if (sites == 1) "website" else "websites").takeIf { sites > 0 },
        ("$lists" to if (lists == 1) "list" else "lists").takeIf { lists > 0 },
    )
}

internal fun laneCount(names: List<String>) = flowCounts(names).joinToString(" · ") { (n, kind) -> "$n $kind" }

internal fun flowsSub(names: List<String>, routes: Int): String {
    val parts = flowCounts(names).map { (n, kind) -> "$n $kind" }
    return listOf(parts.dropLast(1).joinToString(), parts.last()).filter { it.isNotEmpty() }.joinToString(" and ") +
        " into ${if (routes == 1) "1 route" else "$routes routes"} · Direct traffic not shown"
}

/**
 * What an app is called in Flows: its current name; after it is removed, the name saved when it was first seen
 * ("Removed app (Name)", never a piece of its package name); traffic of a uid with no app is one "Other system traffic".
 * An app that shares its uid with others is named "Name and others", since their traffic counts under it.
 * Websites stand beside the apps under their addresses, lists under their names.
 */
internal fun appLabel(pkg: String, installed: String?, saved: Stats.AppName?): String = when {
    pkg.startsWith(Stats.SITE) -> Sites.shown(pkg.removePrefix(Stats.SITE)) // a website with a route of its own, by its address
    pkg.startsWith(Stats.LIST) -> pkg.removePrefix(Stats.LIST)
    pkg == "?" -> "Unknown app"
    pkg == Stats.OTHER -> "Other system traffic"
    installed != null -> if (saved?.shared == true) "$installed and others" else installed
    saved != null -> "$REMOVED (${saved.name})"
    else -> REMOVED
}

private const val REMOVED = "Removed app"

/** An app's [label] as a row shows it: a removed app's name first, so a long one isn't cut to "Removed app (…", and what it is below. */
internal fun rowLabel(pkg: String, label: String): Pair<String, String?> =
    if (!pkg.startsWith(Stats.LIST) && label.startsWith("$REMOVED (")) label.removePrefix("$REMOVED (").removeSuffix(")") to REMOVED else label to null

/** The spoken summary of a bar chart: per [unit] ("hour", "day"), the busiest column, the selected one and the sum. */
internal fun dataSummary(unit: String, totals: List<Long>, selected: Int, format: (Long) -> String): String {
    val peak = totals.maxOrNull() ?: 0L
    val sel = totals.getOrNull(selected)
    return "Data per $unit. Total ${format(totals.sum())}. Busiest $unit ${format(peak)}." + (sel?.let { " Now ${format(it)}." } ?: "")
}

/** The spoken summary of the 13-week calendar: its busiest day and the chosen one ([heat] = hours per day, negative = not yet). */
internal fun heatSummary(heat: List<Float>, start: LocalDate, selected: Int, date: DateTimeFormatter): String {
    val best = heat.indices.maxByOrNull { heat[it] } ?: return "Hours connected per day, last 13 weeks."
    val h = { x: Float -> "${String.format(Locale.US, "%.1f", x.coerceAtLeast(0f))} hours" }
    return "Hours connected per day, last 13 weeks. Busiest day ${start.plusDays(best.toLong()).format(date)}, ${h(heat[best])}." +
        (heat.getOrNull(selected)?.let { " Chosen day ${start.plusDays(selected.toLong()).format(date)}, ${h(it)}." } ?: "")
}

/** The spoken summary of the hub's week marks: each day with its hours. */
internal fun weekSummary(days: List<String>, hours: List<Float>): String =
    "Connected this week: " + days.indices.joinToString(", ") { "${days[it]} ${String.format(Locale.US, "%.1f", hours.getOrElse(it) { 0f }.coerceAtLeast(0f))} h" }

/** [part] of [total] as a whole percent, rounded to the nearest. Every share on the Stats pages divides by the same total. */
internal fun sharePct(part: Long, total: Long): Int = ((part * 100.0 / total.coerceAtLeast(1)) + 0.5).toInt()

/** The ring and the bar leave Direct's share empty, so each route takes the share printed beside it. */
internal fun flowParts(byExit: List<Pair<String, Stats.Bytes>>, color: (String) -> Color) =
    byExit.filter { it.second.total > 0 }.sortedBy { it.first == DIRECT }.map { (id, b) ->
        b.total.toFloat() to if (id == DIRECT) Color.Transparent else color(id)
    }

private fun bytesText(b: Long) = bytes(b).let { "${it.first} ${it.second}" }
/** A live speed: kbps under 1 Mbps so small transfers don't read as zero. */
private fun rate(bps: Long): Pair<String, String> = when {
    bps >= 1_000_000 -> mbps(bps) to "Mbps"
    bps >= 100 -> String.format(Locale.US, "%.0f", bps / 1e3).let { if (it == "0") "0.1" else it } to "kbps"
    else -> "0" to "kbps"
}
private fun mbps(bps: Long) = (bps / 1e6).let { if (it < 100) String.format(Locale.US, "%.1f", it) else it.toInt().toString() }
private fun hm(ms: Long) = (ms / 60_000).let { if (it >= 60) "${it / 60} h ${it % 60} m" else "$it m" }

internal fun range(p: Period, today: LocalDate, previousMonth: Boolean = false): Pair<LocalDate, LocalDate> = when (p) {
    Period.Day -> today to today
    Period.Week -> today.with(DayOfWeek.MONDAY) to today.with(DayOfWeek.MONDAY).plusDays(6)
    Period.Month -> (if (previousMonth) today.minusMonths(1) else today).let { it.withDayOfMonth(1) to it.withDayOfMonth(it.lengthOfMonth()) }
}

/** Local midnight of this day, in epoch ms. */
private fun LocalDate.startMs() = atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli()

private fun Long.local(f: DateTimeFormatter) = Instant.ofEpochMilli(this).atZone(ZoneId.systemDefault()).format(f)

internal fun rangeLabel(p: Period, today: LocalDate): String {
    val (a, b) = range(p, today)
    val f = DateTimeFormatter.ofPattern("d MMM", Locale.getDefault())
    return when {
        p == Period.Day -> "Today · ${today.format(f)}"
        a.month != b.month -> "${a.format(f)}–${b.format(f)}"
        else -> "${a.dayOfMonth}–${b.format(f)}"
    }.uppercase()
}

internal fun needsAppNames(section: String?) = section == "flows" || section?.startsWith("flows:") == true

private fun View?.periodStart() = if (this == null) LocalDate.now() else LocalDate.ofEpochDay(from)

/** During a reload the saved and running copies of a route can have different Via entries. */
internal fun statsExits(setup: Setup, running: Setup?, stored: Map<String, Stats.Exit>): Map<String, Ex> {
    val current = buildMap<String, Route> {
        for (s in listOfNotNull(setup, running)) for (r in s.routes) put(Stats.idOf(r, s), r)
    }
    val named = current.values.mapTo(HashSet()) { it.id to it.locationChoiceName }
    return (stored.keys + current.keys + DIRECT).associateWith { id ->
        val r = current[id]; val s = stored[id]
        when {
            r != null -> Ex(id, r.code, setup.spareLabel(r) ?: setup.route(r.id)?.providerName?.takeUnless { r.imported } ?: r.choiceName, Stats.via(r), Ink.route(r.hue),
                sharedPin = !r.imported && r.via == null && r.loc.pinned != null && LinkPicker.sharedHost(r.loc.provider), place = r.locationChoiceName)
            id == DIRECT -> Ex(id, "··", "Direct", "outside the VPN", Ink.direct)
            // An earlier path under the name the route still has would read as the current one, also after Via is cleared.
            s != null -> Ex(id, s.code, s.name, if (Stats.legacy(id)) "Unknown (older data)" else s.via,
                if (s.hue < 0) Ink.text else Ink.route(s.hue), older = Stats.legacy(id) || (id.substringBefore('@') to s.name) in named, storedOnly = true)
            else -> Ex(id, "?", id, "", Ink.faint)
        }
    }
}

private fun load(p: Period, ui: Ui, flows: Boolean, previousMonth: Boolean): View {
    val today = LocalDate.now()
    val (a, b) = range(p, today, previousMonth)
    val from = a.toEpochDay(); val to = b.toEpochDay()
    val exits = statsExits(ui.setup.value, UnbraidVpn.runningForStats, Stats.exits())
    val apps = Stats.apps(from, to)
    val appNames = if (!flows) emptyMap() else {
        val saved = Stats.appNames()
        val pm = Stats.ctx.packageManager
        apps.map { it.first }.distinct().associateWith { pkg ->
            val installed = if (Stats.isPackage(pkg)) runCatching { pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString() }.getOrNull() else null
            appLabel(pkg, installed, saved[pkg])
        }
    }
    val days = Stats.perDay(from, to)
    val byExit = HashMap<String, Stats.Bytes>()
    days.values.forEach { m -> m.forEach { (e, v) -> byExit.merge(e, v) { x, y -> Stats.Bytes(x.up + y.up, x.down + y.down) } } }
    val columns: List<Map<String, Stats.Bytes>>
    val labels: List<String>
    if (p == Period.Day) {
        val hours = Stats.perHour(from)
        columns = (0 until 24).map { hours[it.toLong()].orEmpty() }
        labels = (0 until 24).map { if (it % 6 == 0) "%02d".format(it) else "" }
    } else {
        columns = (from..to).map { days[it].orEmpty() }
        labels = (from..to).map { d -> LocalDate.ofEpochDay(d).let { if (p == Period.Week) it.dayOfWeek.getDisplayName(DayStyle.NARROW, Locale.getDefault()) else if (it.dayOfMonth % 7 == 1) "${it.dayOfMonth}" else "" } }
    }
    // Solo tests only: an exit sharing the line with others in a combined run reads lower than it is.
    val tests = Stats.tests().filter { it.grp == 0L && it.at in a.startMs() until b.plusDays(1).startMs() && exits[it.exit]?.otherPin(it) != true }
        .groupBy { it.exit }.mapValues { (_, t) -> t.maxBy { it.down } }
    // Hours connected per day, the last 13 weeks ending this Sunday; this week's days for the hub.
    val heatStart = today.with(DayOfWeek.MONDAY).minusWeeks(12)
    val spans = Stats.spans(heatStart.startMs(), today.plusDays(1).startMs()).filter { !it.third }
    val heat = (0 until 91).map { i ->
        val d = heatStart.plusDays(i.toLong())
        if (d.isAfter(today)) -1f else d.startMs().let { lo -> val hi = d.plusDays(1).startMs(); spans.sumOf { (minOf(it.second, hi) - maxOf(it.first, lo)).coerceAtLeast(0) } / 3_600_000f }
    }
    val week = heat.takeLast(7)
    val weekMs = (week.filter { it > 0 }.sum() * 3_600_000).toLong()
    return View(
        from, to, exits, byExit.entries.sortedByDescending { it.value.total }.map { it.key to it.value },
        byExit.values.fold(Stats.Bytes(0, 0)) { x, y -> Stats.Bytes(x.up + y.up, x.down + y.down) }, columns, labels,
        if (b < today) -1 else if (p == Period.Day) java.time.LocalTime.now().hour else (today.toEpochDay() - from).toInt(),
        apps, appNames, tests, week, weekMs, heat, heatStart,
    )
}

internal fun showsLiveStats(section: String?) = section == null || section == "live"

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun StatsScreen(ui: Ui) {
    val setup by ui.setup.collectAsStateWithLifecycle()
    var viewSaved by rememberSaveable { mutableStateOf(false) }
    var asking by rememberSaveable { mutableStateOf(false) }
    if (asking) StatsConsent({ asking = false }) { asking = false; ui.setStats(true) }
    if (!setup.prefs.stats && !viewSaved) return StatsOff(Stats.size() > 0, turnOn = { asking = true }, view = { viewSaved = true })

    var section by rememberSaveable { mutableStateOf<String?>(null) }
    var period by rememberSaveable { mutableIntStateOf(Period.Week.ordinal) }
    var previousMonth by rememberSaveable { mutableStateOf(false) }
    var tick by remember { mutableIntStateOf(0) }
    val life = LocalLifecycleOwner.current
    LaunchedEffect(life) {
        var first = true
        life.repeatOnLifecycle(Lifecycle.State.STARTED) {
            if (!first) tick++
            first = false
            while (true) { delay(30_000); tick++ }
        }
    }
    // A rate change clears the live series. Keep it through a brief look at another section.
    val live = showsLiveStats(section)
    var fast by remember { mutableStateOf(live) }
    LaunchedEffect(live) {
        if (!live && fast) delay(3_000)
        fast = live
    }
    if (fast) LifecycleStartEffect(Unit) { Stats.watching = true; onStopOrDispose { Stats.watching = false } }
    val flows = needsAppNames(section)
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val view by produceState<View?>(null, period, tick, section, previousMonth, vpn.servers) { value = withContext(Dispatchers.IO) { Stats.read { load(Period.entries[period], ui, flows, previousMonth) } } }
    BackHandler(section != null) {
        section = when { section == "history" -> "speed"; section?.startsWith("history:") == true -> "speed:" + section!!.removePrefix("history:"); section?.startsWith("tunnel:") == true -> "tunnels"; section == "speed" -> "live"
            section?.startsWith("flows:") == true -> "tunnel:" + section!!.removePrefix("flows:")
            section?.startsWith("speed:") == true -> "tunnel:" + section!!.removePrefix("speed:"); else -> null }
    }
    OnReselect(Tab.Stats) { section = null }
    val motion = MaterialTheme.motionScheme
    AnimatedContent(section, transitionSpec = { fadeIn(motion.fastEffectsSpec()) togetherWith fadeOut(motion.fastEffectsSpec()) }, label = "stats") { s ->
        CompositionLocalProvider(LocalScreen provides this) {
            val v = view
            val p = Period.entries[period]
            val go = { to: String? ->
                section = if (to == "flows" && s?.startsWith("tunnel:") == true) "flows:" + s.removePrefix("tunnel:") else to
            }
            // Pinned under the header while the section scrolls, on the page's ground so nothing shows through.
            val periodPicker: LazyListScope.() -> Unit = {
                stickyHeader(key = "period") {
                    Box(Modifier.background(Ink.ground).padding(bottom = 4.dp)) { PeriodPicker(p) { period = it.ordinal; previousMonth = false } }
                }
                if (p == Period.Month) item(key = "month") {
                    DateStep(v.periodStart().format(DateTimeFormatter.ofPattern("LLLL yyyy", locale())), "month", !previousMonth, previousMonth) { previousMonth = it < 0 }
                }
            }
            when {
                s == null -> Hub(ui, v, p, recording = setup.prefs.stats, periodPicker, go)
                v == null -> Unit
                s == "usage" -> Usage(v, p, periodPicker, go)
                s == "live" -> Live(v, go)
                s == "flows" || s.startsWith("flows:") -> Flows(ui, v, p, periodPicker, go, s.substringAfter("flows:", "").ifEmpty { null })
                s == "journal" -> Journal(v, go)
                s == "tunnels" -> Tunnels(v, p, periodPicker, go)
                s.startsWith("tunnel:") -> Tunnel(v, p, s.removePrefix("tunnel:"), periodPicker, go)
                s == "speed" || s.startsWith("speed:") -> Speed(ui, v, go, s.substringAfter("speed:", "").ifEmpty { null })
                s == "history" || s.startsWith("history:") -> History(v, go, s.substringAfter("history:", "").ifEmpty { null })
            }
        }
    }
}

// ---- shared pieces ---------------------------------------------------------------------------------------------

/** The UI's locale, observed: day and month names follow a language change. */
@Composable
private fun locale(): Locale = androidx.compose.ui.platform.LocalConfiguration.current.locales[0]

@Composable
private fun Back(onClick: () -> Unit) = IconTap(Icons.back, "Back", onClick)

@Composable
private fun PeriodPicker(p: Period, pick: (Period) -> Unit) = Row(
    Modifier.padding(horizontal = Gutter, vertical = 4.dp).fillMaxWidth().selectableGroup(),
    horizontalArrangement = Arrangement.spacedBy(2.dp),
) {
    Period.entries.forEachIndexed { i, x ->
        val on = x == p
        val shape = when (i) { 0 -> RoundedCornerShape(24.dp, 8.dp, 8.dp, 24.dp); Period.entries.lastIndex -> RoundedCornerShape(8.dp, 24.dp, 24.dp, 8.dp); else -> RoundedCornerShape(8.dp) }
        // The same look as the segments on Rules and the profiles on Routes.
        Box(
            Modifier.weight(1f).heightIn(min = 48.dp).clip(shape).background(if (on) Ink.accentContainer else Ink.surfaceHigh).selectable(on, role = Role.RadioButton) { pick(x) },
            contentAlignment = Alignment.Center,
        ) { Text(x.label, style = Label, color = if (on) Ink.accent else Ink.text) }
    }
}

@Composable
private fun DateStep(label: String, unit: String, earlier: Boolean, later: Boolean, move: (Long) -> Unit) {
    Row(Modifier.padding(horizontal = Gutter, vertical = 12.dp).fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(24.dp)).background(Ink.surface), verticalAlignment = Alignment.CenterVertically) {
        IconTap(Icons.chevronLeft, "Previous $unit", { move(-1) }, enabled = earlier)
        Text(label, style = Type.body, color = Ink.text, modifier = Modifier.weight(1f), textAlign = TextAlign.Center)
        IconTap(Icons.chevron, "Next $unit", { move(1) }, enabled = later)
    }
}

/** A measurement: mono digits, the unit in its own case and smaller. */
@Composable
private fun Num(value: String, unit: String, size: Int = 32) = Num(listOf(value to unit), size)

/** A measurement in several parts, e.g. 3 h 20 m: each number large, each unit small. */
@Composable
private fun Num(parts: List<Pair<String, String>>, size: Int = 32) = Text(
    buildAnnotatedString {
        parts.forEachIndexed { i, (v, u) ->
            if (i > 0) append(" ")
            append(v)
            if (u.isNotEmpty()) withStyle(SpanStyle(fontSize = maxOf(12f, size * 0.42f).sp, color = Ink.dim)) { append(" $u") }
        }
    },
    style = Type.code.copy(fontSize = size.sp, lineHeight = (size + 4).sp, fontWeight = FontWeight.Medium), color = Ink.text,
)

/** A duration as measurement parts: 3 h 20 m, or 45 m under an hour. */
private fun hmParts(ms: Long): List<Pair<String, String>> = (ms / 60_000).let { if (it >= 60) listOf("${it / 60}" to "h", "${it % 60}" to "m") else listOf("$it" to "m") }

/** The first card of a section: its key number, then whatever explains it. */
@Composable
private fun Hero(
    over: String, value: String, unit: String, sub: String?, trailing: String? = null, parts: List<Pair<String, String>>? = null,
    content: @Composable ColumnScope.() -> Unit = {},
) = Column(
    Modifier.padding(horizontal = Gutter).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink.hero).padding(20.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
) {
    androidx.compose.foundation.layout.FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, itemVerticalAlignment = Alignment.CenterVertically) {
        Text(over.uppercase(), style = Type.overline, color = Ink.dim)
        trailing?.let { Text(it, style = Type.code.copy(fontSize = 14.sp), color = Ink.text) }
    }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Num(parts ?: listOf(value to unit), 48)
        sub?.let { Text(it, style = Type.sub, color = Ink.dim) }
    }
    content()
}

@Composable
private fun Chip(ex: Ex?) = Code(ex?.code ?: "?", ex?.color ?: Ink.faint)

@Composable
private fun LinkButton(icon: ImageVector, text: String, onClick: () -> Unit) = Row(
    Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(24.dp)).border(1.dp, Ink.line, RoundedCornerShape(24.dp)).clickable(role = Role.Button, onClick = onClick).padding(start = 12.dp, end = 16.dp),
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
) { Icon(icon, null, Modifier.size(20.dp), tint = Ink.text); Text(text, style = Type.sub.copy(fontWeight = FontWeight.Medium), color = Ink.text) }

/** What a page that needs the VPN running says while it isn't: paused, connecting, or off. */
internal fun offText(phase: Phase, then: String) = when (phase) {
    Phase.Paused -> "Paused. Resume unbraid to $then."
    Phase.Connecting -> "Connecting…"
    else -> "Connect to $then."
}

@Composable
private fun Empty(text: String) = Text(text, style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp))

// ---- hub -------------------------------------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun Hub(ui: Ui, v: View?, p: Period, recording: Boolean, periodPicker: LazyListScope.() -> Unit, go: (String?) -> Unit) {
    val live by Stats.live.collectAsStateWithLifecycle()
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val play = firstShow("stats")
    val list = rememberLazyListState()
    OnReselect(Tab.Stats) { list.animateScrollToItem(0) }
    Screen(
        state = list, scrollHeader = shortScreen(),
        overline = if (recording) rangeLabel(p, v.periodStart()) else "Recording off · saved statistics", title = "Stats", sub = "",
    ) {
        periodPicker()
        item(key = "usage") {
            Rise("stats", 0, play) {
                Tile("usage", "Usage", Icons.usage, hero = true, onOpen = go) {
                    val t = v?.total?.total ?: 0
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            bytes(t).let { Num(it.first, it.second, 40) }
                            Text("↓ ${bytesText(v?.total?.down ?: 0)} · ↑ ${bytesText(v?.total?.up ?: 0)}", style = Type.sub, color = Ink.dim)
                        }
                    }
                    // Who carried it, by provider: neutral meters (exits and their colours are Flows' subject).
                    v?.byProvider()?.take(3)?.forEach { (name, b) -> ProviderMeter(name, b, t) }
                }
            }
        }
        item(key = "pairs") {
            Column(Modifier.padding(top = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                TilePair({
                    HubTile("live", "Live", Icons.speed, 1, play, go) {
                        if (vpn.phase == Phase.On) {
                            Num(listOf(rate(live.downNow)), 28)
                            Text("download now", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                            val total = remember(live) { FloatArray(60) { i -> live.down.values.sumOf { it[i].toDouble() }.toFloat() } }
                            Spark(total, Ink.text, Modifier.fillMaxWidth(), "Download over the last minute, now ${rate(live.downNow).let { "${it.first} ${it.second}" }}")
                        } else Text("Not connected", style = Type.sub, color = Ink.dim)
                    }
                }, {
                    HubTile("flows", "Flows", Icons.flows, 2, play, go) {
                        // Where the data went: the share by exit as a ring, and what used the routes.
                        val exits = v?.byExit?.filter { it.first != DIRECT }.orEmpty()
                        if (v == null || exits.isEmpty()) Text("No data yet", style = Type.sub, color = Ink.dim) else {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Ring(flowParts(v.byExit) { v.exits[it]?.color ?: Ink.faint }, "Share by route: " + exits.joinToString { (id, b) -> "${v.exits[id]?.name} ${bytesText(b.total)}" }, size = 56.dp, stroke = 8.dp)
                                Column {
                                    // The first count large, each other one on a small line of its own: together they are wider than the tile.
                                    val counts = flowCounts(v.apps.filter { it.second != DIRECT }.map { it.first }.distinct())
                                    Num(counts.take(1), if (counts.first().first.length > 2) 20 else 26) // "134 apps" on one line
                                    (counts.drop(1).map { (n, kind) -> "$n $kind" } + "into ${exits.size} ${if (exits.size == 1) "route" else "routes"}").forEachIndexed { i, line ->
                                        Text(line, style = Type.caption.copy(fontSize = 12.sp), color = if (i < counts.size - 1) Ink.text else Ink.dim, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                }
                            }
                            // Of all the data, Direct included: the same total as the Usage tile's shares.
                            val twins = exits.take(2).map { v.exits[it.first]?.name }.let { it.size > it.distinct().size }
                            exits.take(2).forEach { (id, b) -> Legend(v.exits[id], sharePct(b.total, v.total.total), twins) }
                        }
                    }
                })
                TilePair({
                    HubTile("journal", "Journal", Icons.calendar, 3, play, go) {
                        Num(hmParts(v?.weekMs ?: 0), 28)
                        Text("connected this week", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                        if (v != null) WeekMarks(v.week.map { it.coerceAtLeast(0f) }, DayOfWeek.entries.map { it.getDisplayName(DayStyle.NARROW, locale()) }, LocalDate.now().dayOfWeek.ordinal,
                            weekSummary(DayOfWeek.entries.map { it.getDisplayName(DayStyle.SHORT, locale()) }, v.week))
                    }
                }, {
                    HubTile("tunnels", "Routes", Icons.tunnel, 3, play, go) {
                        // Each exit's fastest download test.
                        val fastest = v?.let { it.tests.keys.associateWith(it::fastestDown).filterValues { b -> b > 0 } }.orEmpty()
                        val best = fastest.maxByOrNull { it.value }
                        if (v == null || best == null) Text("No single-route tests this period", style = Type.sub, color = Ink.dim) else {
                            Num(mbps(best.value), "Mbps", 28)
                            Text("best test · ${v.exits[best.key]?.name}", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            // The two fastest, like Flows' legend: the hub fits one Pixel screen without scrolling.
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                fastest.entries.sortedByDescending { it.value }.take(2).forEach { (id, b) ->
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text(v.exits[id]?.code ?: "?", style = Type.code.copy(fontSize = 12.sp), color = Ink.dim, maxLines = 1, modifier = Modifier.widthIn(min = 28.dp))
                                        Meter(b.toFloat() / best.value, v.exits[id]?.color ?: Ink.faint, Modifier.weight(1f))
                                    }
                                }
                            }
                        }
                    }
                })
            }
        }
    }
}

/** A provider's share: its name, a neutral meter and the percentage. */
@Composable
private fun ProviderMeter(name: String, bytes: Long, total: Long) = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
    Text(name, style = Type.caption.copy(fontSize = 12.sp), color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(min = 110.dp, max = 160.dp))
    Meter(bytes.toFloat() / total.coerceAtLeast(1), Ink.text.copy(alpha = 0.75f), Modifier.weight(1f))
    Text("${sharePct(bytes, total)}%", style = Type.code.copy(fontSize = 12.sp), color = Ink.dim, maxLines = 1, modifier = Modifier.widthIn(min = 36.dp), textAlign = TextAlign.End)
}

@Composable
private fun Legend(ex: Ex?, pct: Int, code: Boolean) = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
    Box(Modifier.size(10.dp).clip(RoundedCornerShape(5.dp)).background(ex?.color ?: Ink.faint))
    Text("${ex?.name ?: "?"}${if (code) " ${ex?.code}" else ""} $pct%", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
}

/** Two hub tiles side by side, sharing the taller one's height; at large text one under the other, so words aren't split. */
@Composable
private fun TilePair(first: @Composable RowScope.() -> Unit, second: @Composable RowScope.() -> Unit) {
    val row = Modifier.padding(horizontal = Gutter).height(IntrinsicSize.Min)
    if (LocalDensity.current.fontScale >= 1.5f) { Row(row, content = first); Row(row, content = second) }
    else Row(row, horizontalArrangement = Arrangement.spacedBy(10.dp)) { first(); second() }
}

/** A hub tile in a row: the row's share of width and height, revealed at its own [index]. */
@Composable
private fun RowScope.HubTile(key: String, title: String, icon: ImageVector, index: Int, play: Boolean, go: (String?) -> Unit, content: @Composable ColumnScope.() -> Unit) =
    Box(Modifier.weight(1f).fillMaxHeight()) { Rise("stats", index, play) { Tile(key, title, icon, onOpen = go, content = content) } }

/** A hub tile: one card, one target, opening its section (container transform from the card). */
@Composable
private fun Tile(key: String, title: String, icon: ImageVector, hero: Boolean = false, onOpen: (String?) -> Unit, content: @Composable ColumnScope.() -> Unit) {
    // Presses like the route cards: the shared squish; the hero also tightens its corners 28 → 16 dp, as the default route does.
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val corner by animateDpAsState(if (hero && pressed) 16.dp else if (hero) 28.dp else 24.dp, MaterialTheme.motionScheme.fastSpatialSpec(), label = "corner")
    val press = squish(source)
    val shape = RoundedCornerShape(corner)
    Column(
        Modifier.then(if (hero) Modifier.padding(horizontal = Gutter) else Modifier).graphicsLayer { scaleX = press.value; scaleY = press.value }
            .fillMaxWidth().fillMaxHeight().then(sharedRoute("stats:$key", shape))
            .clip(shape).background(if (hero) Ink.hero else Ink.surface).clickable(source, ripple(), onClickLabel = "Open $title") { onOpen(key) }
            .padding(if (hero) 16.dp else 14.dp).heightIn(min = 132.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(icon, null, Modifier.size(20.dp), tint = Ink.dim)
            Text(title, style = Type.sub.copy(fontWeight = FontWeight.Medium), color = Ink.dim, modifier = Modifier.weight(1f))
            Icon(Icons.chevron, null, Modifier.size(20.dp), tint = Ink.dim)
        }
        content()
    }
}

/** A section page; the matching tile grows into it. */
@Composable
private fun Section(key: String, over: String, title: String, sub: String = "", back: () -> Unit, content: LazyListScope.() -> Unit) =
    Box(Modifier.fillMaxSize().then(sharedRoute("stats:$key", RoundedCornerShape(28.dp))).background(Ink.ground)) {
        Screen(overline = over, title = title, sub = sub, navigation = { Back(back) }, scrollHeader = shortScreen(), content = { content(); item { Gap(24.dp) } })
    }

/**
 * An app, provider or route and its figures, which stay on the right: a long name gets at most [lines] lines and ends in
 * dots. With large text there is no room for both, so the figures move below the name.
 */
@Composable
private fun StatsRow(i: Int, n: Int, title: String, sub: String?, leading: (@Composable () -> Unit)? = null, lines: Int = 2, trailing: @Composable () -> Unit) {
    val frame = Modifier.padding(horizontal = Gutter, vertical = 1.dp).fillMaxWidth().heightIn(min = 64.dp).clip(groupShape(i, n)).background(Ink.surface).padding(horizontal = 16.dp, vertical = 12.dp)
    val named = @Composable { at: Modifier ->
        Row(at.padding(end = 14.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            leading?.invoke()
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(wordmarked(title), style = Type.body, color = Ink.text, maxLines = lines, overflow = TextOverflow.Ellipsis)
                sub?.let { Text(it, style = Type.caption, color = Ink.dim) }
            }
        }
    }
    if (LocalDensity.current.fontScale <= 1.3f) return Row(frame, verticalAlignment = Alignment.CenterVertically) { named(Modifier.weight(1f)); trailing() }
    androidx.compose.foundation.layout.FlowRow(
        frame, horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterVertically),
    ) {
        named(Modifier.align(Alignment.CenterVertically))
        Box(Modifier.align(Alignment.CenterVertically)) { trailing() }
    }
}

// ---- sections --------------------------------------------------------------------------------------------------

@Composable
private fun Usage(v: View, p: Period, periodPicker: LazyListScope.() -> Unit, go: (String?) -> Unit) = Section("usage", rangeLabel(p, v.periodStart()), "Usage", back = { go(null) }) {
    periodPicker()
    item(key = "hero") {
        val max = v.columns.maxOfOrNull { c -> c.values.sumOf { it.total } } ?: 0L
        val (div, unit) = unitFor(max)
        val cap = niceCeil(max / div)
        val sel = v.columns.getOrNull(v.selected)?.values?.sumOf { it.total } ?: 0L
        bytes(v.total.total).let { (n, u) ->
            Hero("${p.label} · per ${if (p == Period.Day) "hour" else "day"}", n, u, "↓ ${bytesText(v.total.down)} down · ↑ ${bytesText(v.total.up)} up", if (v.selected < 0) null else if (p == Period.Day) "now ${bytesText(sel)}" else "today ${bytesText(sel)}") {
                // How much, when: neutral bars (which exit is Flows' subject, in the exits' colours).
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    StackedBars(
                        v.columns.map { c -> listOf((c.values.sumOf { it.total } / div).toFloat() to Ink.text.copy(alpha = 0.75f)) },
                        v.labels, cap.toFloat(), "${scaleText(cap.toFloat())} $unit", dataSummary(if (p == Period.Day) "hour" else "day", v.columns.map { c -> c.values.sumOf { it.total } }, v.selected, ::bytesText), v.selected,
                    )
                }
            }
        }
    }
    val providers = v.byProvider()
    item(key = "byLabel") { SectionLabel("By provider · share of the ${p.label.lowercase()}") }
    if (providers.isEmpty()) item { Empty("No data in this period yet.") }
    items(providers.size) { i ->
        val (name, b) = providers[i]
        StatsRow(i, providers.size, name, null, trailing = {
            Column(Modifier.width(150.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)), horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("${bytesText(b)}  ${sharePct(b, v.total.total)}%", style = Type.code.copy(fontSize = 14.sp), color = Ink.text)
                Meter(b.toFloat() / v.total.total.coerceAtLeast(1), Ink.text.copy(alpha = 0.75f), Modifier.fillMaxWidth())
            }
        })
    }
    item(key = "note") { InfoNote("Direct apps often not counted", COUNT_INFO, Modifier.padding(start = 24.dp, end = Gutter)) }
    item(key = "links") { Row(Modifier.padding(start = Gutter, top = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) { LinkButton(Icons.flows, "Flows") { go("flows") }; LinkButton(Icons.tunnel, "Routes") { go("tunnels") } } }
}

/** The next round scale value at or above [x]: 1, 2, 2.5, 5 times a power of ten. */
private fun niceCeil(x: Double): Double {
    if (x <= 0) return 1.0
    val m = Math.pow(10.0, Math.floor(Math.log10(x)))
    return listOf(1.0, 2.0, 2.5, 5.0, 10.0).first { it * m >= x * 0.999 } * m
}

/** The unit a chart of byte counts up to [max] reads best in, with its divisor. */
private fun unitFor(max: Long): Pair<Double, String> = when { max >= GB -> GB to "GB"; max >= 1_000_000 -> 1e6 to "MB"; else -> 1e3 to "kB" }

/** The last reading and the peak of the last minute, even after the route has gone quiet. */
internal fun liveSummary(samples: FloatArray): String {
    val speed = { bps: Float -> rate(bps.toLong()).let { "${it.first} ${it.second}" } }
    val peak = samples.indices.maxBy { samples[it] }
    val ago = samples.lastIndex - peak
    return "Now ${speed(samples.last())} · peak ${speed(samples[peak])}" + if (ago > 0 && samples[peak] > 0f) " $ago s ago" else ""
}

@Composable
private fun Live(v: View, go: (String?) -> Unit) {
    val live by Stats.live.collectAsStateWithLifecycle()
    val vpn by UnbraidVpn.state.collectAsStateWithLifecycle()
    // One snapshot for the lazy rows below: the state is reset to empty when the subscription restarts.
    val down = live.down
    val ids = down.keys.filter { it != DIRECT }.sortedBy { v.exits[it]?.place }
    Section("live", "Now · ${ids.size} ${if (ids.size == 1) "route" else "routes"}", "Live", back = { go(null) }) {
        if (!Unbraid.store.setup.value.prefs.stats) { item { Empty("Live speeds are measured while statistics are on.") }; return@Section }
        if (vpn.phase != Phase.On) { item { Empty(offText(vpn.phase, "see live speeds")) }; return@Section }
        item(key = "hero") {
            val maxTotal = (0 until 60).maxOfOrNull { i -> ids.sumOf { (down[it]?.get(i) ?: 0f).toDouble() } } ?: 0.0
            val cap = niceCeil(maxTotal / 1e6).coerceAtLeast(1.0).toFloat()
            Hero("Download · now", rate(live.downNow).first, rate(live.downNow).second, "↑ ${rate(live.upNow).let { "${it.first} ${it.second}" }} upload · every second") {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    LiveArea(ids.map { id -> down.getValue(id).let { a -> FloatArray(a.size) { a[it] / 1e6f } } to (v.exits[id]?.color ?: Ink.faint) }, cap, "Mbps",
                        "Download per route, last minute: " + ids.joinToString { "${v.exits[it]?.name ?: it}: ${liveSummary(down.getValue(it))}" })
                    Row(Modifier.fillMaxWidth().padding(end = 24.dp)) { listOf("−60s", "−30s", "now").forEachIndexed { i, t -> Text(t, style = Type.code.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.weight(1f), textAlign = when (i) { 0 -> TextAlign.Start; 1 -> TextAlign.Center; else -> TextAlign.End }) } }
                }
            }
        }
        item(key = "perLabel") { SectionLabel("Per route · last minute") }
        items(ids.size) { i ->
            val ex = v.exits[ids[i]]
            val samples = down.getValue(ids[i])
            Column(Modifier.padding(horizontal = Gutter, vertical = 1.dp).fillMaxWidth().clip(groupShape(i, ids.size)).background(Ink.surface).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Chip(ex)
                    Column {
                        Text(ex?.name ?: ids[i], style = Type.body, color = Ink.text)
                        ex?.let { Text(it.via, style = Type.caption, color = Ink.dim) }
                    }
                }
                Spark(samples, ex?.color ?: Ink.text, Modifier.fillMaxWidth())
                Text(liveSummary(samples), style = Type.sub, color = Ink.text)
            }
        }
        item(key = "test") {
            Row(
                Modifier.padding(Gutter).fillMaxWidth().height(48.dp).clip(RoundedCornerShape(24.dp)).background(Ink.accentContainer).clickable(role = Role.Button) { go("speed") },
                horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
            ) { Icon(Icons.speed, null, Modifier.size(20.dp), tint = Ink.accent); Text("  Test a route's speed", style = Type.body, color = Ink.text) }
        }
    }
}

@Composable
private fun Flows(ui: Ui, v: View, p: Period, periodPicker: LazyListScope.() -> Unit, go: (String?) -> Unit, from: String?) {
    if (v.apps.isNotEmpty() && v.appNames.isEmpty()) return // still loading the names for this section
    val name = { pkg: String -> if (pkg == BuildConfig.APPLICATION_ID) APP /* its own: speed tests, health checks */ else v.appNames[pkg] ?: appLabel(pkg, null, null) }
    val apps = v.apps.filter { it.second != DIRECT }
    val names = apps.map { it.first }.distinct()
    val sites = names.any { it.startsWith(Stats.SITE) }
    val lists = names.any { it.startsWith(Stats.LIST) }
    val kinds = when {
        sites && lists -> "apps, websites and lists"
        lists -> "apps and lists"
        sites -> "apps and websites"
        else -> "apps"
    }
    val exits = v.byExit.map { it.first }.filter { it != DIRECT }
    val total = v.total.total.coerceAtLeast(1) // of all the data, as in Usage
    val biggest = v.byExit.firstOrNull { it.first != DIRECT }?.second?.total?.coerceAtLeast(1) ?: 1
    var picked by rememberSaveable { mutableStateOf(from) }
    val only = picked?.takeIf { it == from || it in exits }
    var all by rememberSaveable { mutableStateOf(false) }
    Section("flows", rangeLabel(p, v.periodStart()), "Flows", flowsSub(names, exits.size), back = { go(from?.let { "tunnel:$it" }) }) {
        periodPicker()
        if (apps.isEmpty()) { item { Empty("No data in this period yet.") }; return@Section }
        item(key = "lanesLabel") { SectionLabel(if (sites || lists) "Routes · data, their $kinds" else "Routes · data and their apps") }
        // The exits' shares of all data, as one thin bar.
        item(key = "share") {
            Row(Modifier.padding(horizontal = Gutter).padding(bottom = 10.dp).fillMaxWidth().height(10.dp).clip(RoundedCornerShape(5.dp)), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                flowParts(v.byExit) { v.exits[it]?.color ?: Ink.faint }.forEach { (bytes, color) -> Box(Modifier.weight(bytes).fillMaxHeight().background(color)) }
            }
        }
        items(exits.size, key = { "lane:" + exits[it] }) { i ->
            val e = exits[i]
            Lane(i, exits.size, v.exits[e], apps.filter { it.second == e }, v.byExit.first { it.first == e }.second.total, total, biggest, name, selected = only == e) { picked = if (only == e) null else e; all = false }
        }
        // The list: every app by data, filtered by exit; long lists open on request.
        val shown = apps.filter { only == null || it.second == only }
        item(key = "listLabel") {
            SectionLabel("${kinds.replaceFirstChar(Char::uppercase)} · by data")
            LazyRow(Modifier.fillMaxWidth().selectableGroup(), contentPadding = PaddingValues(horizontal = Gutter), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                item { FilterPill(null, "All", names.size, only == null) { picked = null; all = false } }
                items(exits) { e -> FilterPill(v.exits[e], v.exits[e]?.name ?: e, apps.count { it.second == e }, only == e) { picked = e; all = false } }
            }
            if (only != null && shown.isEmpty()) Empty("No data for ${v.exits[only]?.name ?: only} in this period.")
            Gap(10.dp)
        }
        val list = if (all) shown else shown.take(LIST)
        items(list.size, key = { "app:" + list[it].first + " " + list[it].second }) { i ->
            val (pkg, exit, b) = list[i]
            val ex = v.exits[exit]
            val (title, sub) = rowLabel(pkg, name(pkg))
            StatsRow(i, list.size, title, sub, lines = 1, leading = {
                val listRule = pkg.startsWith(Stats.LIST)
                if (listRule || pkg.startsWith(Stats.SITE)) Box(Modifier.size(32.dp).clip(RoundedCornerShape(10.dp)).background(Ink.surfaceTop), contentAlignment = Alignment.Center) {
                    Icon(if (listRule) Icons.rule else Icons.link, if (listRule) "List" else "Website", Modifier.size(18.dp), tint = Ink.text)
                } else AppIcon(ui, pkg, name(pkg), 32.dp)
            }, trailing = {
                Column(Modifier.width(128.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)), horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) { Chip(ex); Text(bytesText(b), style = Type.code.copy(fontSize = 14.sp), color = Ink.text) }
                    Meter(b.toFloat() / shown.first().third.coerceAtLeast(1), ex?.color ?: Ink.faint, Modifier.fillMaxWidth())
                }
            })
        }
        if (shown.size > LIST) item(key = "more") {
            Row(Modifier.padding(start = Gutter, top = 12.dp)) { LinkButton(Icons.apps, if (all) "Show fewer" else "Show all ${shown.size}") { all = !all } }
        }
    }
}

private const val LIST = 12

/**
 * One exit as a lane: its data and share, how many apps use it, a bar as long as its data (against the biggest exit)
 * split by its five biggest apps and the rest, and one line naming them that scrolls sideways. Tap to filter the list.
 */
@Composable
private fun Lane(
    i: Int, n: Int, ex: Ex?, apps: List<Triple<String, String, Long>>, bytes: Long, total: Long, biggest: Long,
    name: (String) -> String, selected: Boolean, onClick: () -> Unit,
) {
    val color = ex?.color ?: Ink.faint
    val top = apps.take(5)
    val rest = apps.drop(5)
    val restBytes = rest.sumOf { it.third }
    val grow = remember { Animatable(0f) }
    LaunchedEffect(Unit) { grow.animateTo(1f, spring(dampingRatio = 1f, stiffness = 200f)) }
    val source = remember { MutableInteractionSource() }
    val press = squish(source)
    Column(
        Modifier.padding(horizontal = Gutter, vertical = 1.dp).graphicsLayer { scaleX = press.value; scaleY = press.value }.fillMaxWidth().clip(groupShape(i, n)).background(if (selected) Ink.surfaceHigh else Ink.surface)
            .then(if (selected) Modifier.border(1.5.dp, color, groupShape(i, n)) else Modifier)
            .selectable(selected, source, ripple(), role = Role.Button, onClick = onClick).padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(Modifier.align(Alignment.CenterVertically), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Chip(ex)
                Text(ex?.name ?: "?", style = Type.body, color = Ink.text)
            }
            Text(laneCount(apps.map { it.first }), style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.align(Alignment.CenterVertically))
            Text(bytesText(bytes), style = Type.code.copy(fontSize = 15.sp, fontWeight = FontWeight.Medium), color = Ink.text, modifier = Modifier.align(Alignment.CenterVertically))
            Text("${sharePct(bytes, total)}%", style = Type.code.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.align(Alignment.CenterVertically))
        }
        // Segments: the five biggest apps, fading, then the rest; the bar's length is the exit's data.
        Row(
            Modifier.fillMaxWidth(bytes.toFloat() / biggest * grow.value).height(14.dp).clip(RoundedCornerShape(7.dp)),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            top.forEachIndexed { j, a -> Box(Modifier.weight(a.third.coerceAtLeast(1).toFloat()).fillMaxHeight().background(color.copy(alpha = 0.95f - j * 0.12f))) }
            if (restBytes > 0) Box(Modifier.weight(restBytes.toFloat()).fillMaxHeight().background(Ink.tint(color, 0.25f)))
        }
        // One line: the five apps by name, then the rest in one figure. Scrolls sideways if it doesn't fit.
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            top.forEach { a ->
                Text(buildAnnotatedString { append(name(a.first)); withStyle(SpanStyle(color = Ink.dim)) { append(" ${bytesText(a.third)}") } }, style = Type.caption.copy(fontSize = 12.sp), color = Ink.text, maxLines = 1)
            }
            if (rest.isNotEmpty()) Text("+${laneCount(rest.map { it.first })} ${bytesText(restBytes)}", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, maxLines = 1)
        }
    }
}

/** A filter pill over the app list: the exit's code in its colour, its name and app count. */
@Composable
private fun FilterPill(ex: Ex?, text: String, count: Int, on: Boolean, onClick: () -> Unit) {
    val color = ex?.color ?: Ink.accent
    val bg by animateColorAsState(if (on) color else Ink.surfaceHigh, MaterialTheme.motionScheme.fastEffectsSpec(), label = "pill")
    // The pill looks 36 dp high (more at large text); the touch target around it is at least 48 dp.
    Box(Modifier.heightIn(min = 48.dp).selectable(on, role = Role.RadioButton, onClick = onClick), contentAlignment = Alignment.Center) {
        Row(
            Modifier.heightIn(min = 36.dp).clip(RoundedCornerShape(18.dp)).background(bg).padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            ex?.let { Text(it.code, style = Type.code.copy(fontSize = 12.sp), color = if (on) Ink.ground else it.color) }
            Text("$text $count", style = Type.sub.copy(fontWeight = FontWeight.Medium), color = if (on) Ink.ground else Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

/** Local clock labels and spans share the same two midnights, even on a 23 or 25 hour day. */
internal fun journalTicks(date: LocalDate, zone: ZoneId) = (0..24 step 6).map { hour ->
    date.atStartOfDay().plusHours(hour.toLong()).atZone(zone).toInstant().toEpochMilli()
}

@Composable
private fun Journal(v: View, go: (String?) -> Unit) {
    // The chosen day as an epoch day (the 13-week window moves); until one is chosen, the last with data.
    var picked by rememberSaveable { mutableLongStateOf(Long.MAX_VALUE) }
    val last = v.heat.indexOfLast { it >= 0 }.coerceAtLeast(0)
    val day = if (picked == Long.MAX_VALUE) last else (picked - v.heatStart.toEpochDay()).coerceIn(0, last.toLong()).toInt()
    val date = v.heatStart.plusDays(day.toLong())
    val ticks = journalTicks(date, ZoneId.systemDefault())
    val dayStart = ticks.first()
    val dayEnd = ticks.last()
    val spans by produceState(emptyList<Triple<Long, Long, Boolean>>(), day, v) { value = withContext(Dispatchers.IO) { Stats.read { Stats.spans(dayStart, dayEnd) }.orEmpty() } }
    val dayLen = (dayEnd - dayStart).toFloat()
    val on = spans.filter { !it.third }
    val pauses = spans.filter { it.third }
    val pause = if (pauses.size == 1) "pause" else "pauses"
    val goodDays = v.week.count { it >= 4f }
    Section("journal", "Last 13 weeks", "Journal", back = { go(null) }) {
        item(key = "hero") {
            Hero("This week", "", "", "$goodDays of 7 days with at least 4 h connected", parts = hmParts(v.weekMs)) {
                // A month's name over the week it starts in; the first column only if no month starts in the next two.
                val starts = (0 until 13).filter { w -> v.heatStart.plusWeeks(w.toLong()).dayOfMonth <= 7 }
                val months = (listOf(0).filter { starts.none { s -> s in 1..2 } } + starts).associateWith { w -> v.heatStart.plusWeeks(w.toLong()).plusDays(6).month.getDisplayName(DayStyle.SHORT, locale()) }
                Heatmap(v.heat, day, DayOfWeek.entries.map { it.getDisplayName(DayStyle.NARROW, locale()) }, months,
                    heatSummary(v.heat, v.heatStart, day, DateTimeFormatter.ofPattern("EEEE d MMMM", locale())))
            }
        }
        item(key = "day") {
            DateStep(date.format(DateTimeFormatter.ofPattern("EEEE d MMMM", locale())), "day", day > 0, day < last) { picked = date.toEpochDay() + it }
        }
        item(key = "timeline") {
            Column(Modifier.padding(horizontal = Gutter).clip(RoundedCornerShape(24.dp)).background(Ink.surface).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Timeline(spans.map { (a, b, p) -> Triple((a - dayStart) / dayLen, (b - dayStart) / dayLen, p) },
                        "${hm(on.sumOf { it.second - it.first })} connected, ${pauses.size} $pause")
                    Layout(content = {
                        listOf("00", "06", "12", "18", "24").forEach { Text(it, style = Type.code.copy(fontSize = 12.sp), color = Ink.dim) }
                    }) { children, constraints ->
                        val labels = children.map { it.measure(constraints) }
                        val width = constraints.maxWidth
                        layout(width, labels.maxOf { it.height }) {
                            labels.forEachIndexed { i, label ->
                                val x = width * ((ticks[i] - dayStart) / dayLen)
                                label.place((x.toInt() - label.width / 2).coerceIn(0, width - label.width), 0)
                            }
                        }
                    }
                }
                androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Legend2("Connected", false); Legend2("Paused", true); Legend2("Off", null)
                }
            }
        }
        item(key = "facts") {
            androidx.compose.foundation.layout.FlowRow(Modifier.padding(Gutter), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    hmParts(on.sumOf { it.second - it.first }) to "connected",
                    hmParts(on.maxOfOrNull { it.second - it.first } ?: 0) to "longest",
                    listOf("${pauses.size}" to "") to if (pauses.isEmpty()) pause else "$pause · ${hm(pauses.sumOf { it.second - it.first })}",
                ).forEach { (a, b) ->
                    val card = if (LocalDensity.current.fontScale >= 1.5f) Modifier.fillMaxWidth() else Modifier.weight(1f)
                    Column(card.clip(RoundedCornerShape(20.dp)).background(Ink.surface).padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Num(a, 20)
                        Text(b, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                    }
                }
            }
        }
    }
}

@Composable
private fun Legend2(t: String, paused: Boolean?) = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
    Canvas(Modifier.size(20.dp)) {
        drawRoundRect(Ink.surfaceTop, cornerRadius = CornerRadius(6.dp.toPx()))
        if (paused != null) interval(0f, size.width, paused)
    }
    Text(t, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
}

/** Keep server shares reachable after disconnect, even without a solo test. */
internal fun tunnelIds(inUse: List<String>, tested: Set<String>, byExit: List<Pair<String, Stats.Bytes>>) = buildSet<String> {
    addAll(inUse)
    addAll(tested)
    for ((id, _) in byExit) if (id != DIRECT && id != Stats.HOME) add(id)
}

@Composable
private fun Tunnels(v: View, p: Period, periodPicker: LazyListScope.() -> Unit, go: (String?) -> Unit) {
    // Fastest download test first, the rest by name.
    val fastest = v::fastestDown
    val inUse = UnbraidVpn.runningForStats?.let { r -> UnbraidVpn.tags.keys.filter { it != DIRECT }.map { Stats.idOf(it, r) } }.orEmpty()
    val ids = tunnelIds(inUse, v.tests.keys, v.byExit)
        .sortedWith(compareByDescending<String> { fastest(it) }.thenBy { v.exits[it]?.place ?: it })
    val top = ids.maxOfOrNull(fastest)?.coerceAtLeast(1) ?: 1
    val bestTest = v.tests.values.maxByOrNull { it.down }
    Section("tunnels", rangeLabel(p, v.periodStart()), "Routes", back = { go(null) }) {
        periodPicker()
        item(key = "hero") {
            when {
                bestTest != null -> Hero("Fastest speed test", mbps(bestTest.down), "Mbps", "↓ download · ↑ ${mbps(bestTest.up)} Mbps upload · ${v.exits[bestTest.exit]?.name ?: bestTest.exit}")
                else -> Empty("No single-route tests this period. Tests of all routes together are in History.")
            }
        }
        item(key = "label") { SectionLabel("Per route · Mbps") }
        items(ids.size) { i ->
            val id = ids[i]
            val t = v.tests[id]
            val ex = v.exits[id]
            // The row grows into its tunnel page (container transform), as the hub tiles do into their sections.
            Column(Modifier.then(sharedRoute("stats:tunnel:$id", groupShape(i, ids.size))).clickable(onClickLabel = "Open ${ex?.name}") { go("tunnel:$id") }) {
                StatsRow(i, ids.size, ex?.name ?: id, ex?.via, leading = { Chip(ex) }, trailing = {
                    Column(Modifier.width(168.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)), horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (t == null) Text("—", style = Type.code.copy(fontSize = 16.sp), color = Ink.dim)
                        else { SpeedPair("test", t.down, t.up, Ink.text); Meter(fastest(id).toFloat() / top, ex?.color ?: Ink.faint, Modifier.fillMaxWidth()) }
                    }
                })
            }
        }
        item(key = "note") { InfoNote("Fastest test per route", FASTEST_INFO, Modifier.padding(start = 24.dp, end = Gutter)) }
        item(key = "speed") { Row(Modifier.padding(start = Gutter, top = 12.dp)) { LinkButton(Icons.speed, "Speed test") { go("speed") } } }
    }
}

/** "test ↓1080 ↑940": a download and an upload speed side by side, in Mbps; a missing upload shows as a dash. */
@Composable
private fun SpeedPair(label: String, down: Long, up: Long, color: Color) = Text(
    buildAnnotatedString {
        withStyle(SpanStyle(color = Ink.dim, fontSize = 11.sp)) { append("$label ") }
        append("↓${mbps(down)} ↑${if (up > 0) mbps(up) else "—"}")
    },
    style = Type.code.copy(fontSize = 12.sp), color = color, maxLines = 2,
)

@Composable
private fun Tunnel(v: View, p: Period, id: String, periodPicker: LazyListScope.() -> Unit, go: (String?) -> Unit) {
    val ex = v.exits[id]
    val servers by produceState(emptyList<Pair<String, Long>>(), v) { value = withContext(Dispatchers.IO) { Stats.read { Stats.servers(id, v.from, v.to) }.orEmpty() } }
    // What the provider itself measured on the server that carried most of this route's data (AirVPN publishes it).
    // History ids carry a digest of what carried them: only today's route with that very id has a provider here.
    val provider = remember(id) {
        listOfNotNull(Unbraid.store.setup.value, UnbraidVpn.runningForStats).firstNotNullOfOrNull { s ->
            s.route(id.substringBefore('@'))?.takeIf { Stats.idOf(it, s) == id }
        }?.takeIf { !it.imported }?.loc?.provider?.let(app.unbraid.data.Providers::get)
    }
    val top = servers.maxByOrNull { it.second }?.first
    // Asked only when the user taps: it tells the provider the server's name, and Stats otherwise stays on the phone.
    var asked by rememberSaveable(id, top) { mutableStateOf(false) }
    val quality by produceState<Pair<String, app.unbraid.data.Quality?>?>(null, provider, top, asked) {
        value = if (!asked || provider == null || top == null) null else top to withContext(Dispatchers.IO) { runCatching { provider.quality(top) }.getOrNull() }
    }
    val t = v.tests[id]
    Section("tunnel:$id", "${ex?.via ?: ""} · ${rangeLabel(p, v.periodStart())}", ex?.name ?: id, back = { go("tunnels") }) {
        periodPicker()
        item(key = "hero") {
            if (t == null) Empty("No test of this route alone in this period.")
            else Hero("Fastest speed test", mbps(t.down), "Mbps", "↓ download · ↑ ${if (t.up > 0) mbps(t.up) else "—"} Mbps upload")
        }
        item(key = "label") { SectionLabel("Servers · share of this route's data") }
        val total = servers.sumOf { it.second }.coerceAtLeast(1)
        items(servers.size) { i ->
            val (name, b) = servers[i]
            StatsRow(i, servers.size, name, null, trailing = {
                Row(Modifier.width(150.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Meter(b.toFloat() / total, ex?.color ?: Ink.faint, Modifier.weight(1f)); Text("${sharePct(b, total)}%", style = Type.code.copy(fontSize = 14.sp), color = Ink.text)
                }
            })
        }
        if (provider != null && top != null && provider.reportsQuality && !asked) item(key = "quality-ask") {
            Column(Modifier.padding(start = Gutter, end = Gutter, top = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Caption("${provider.name} publishes how each of its servers did. Asking sends the name $top to ${provider.name}, from this phone's own connection.")
                LinkButton(Icons.stats, "Ask ${provider.name} about $top") { asked = true }
            }
        }
        quality?.takeIf { it.first == top }?.let { (_, found) ->
            if (found == null) item(key = "quality-none") { Caption("${provider?.name} didn't say how $top did. Try again later.") }
        }
        quality?.takeIf { it.first == top }?.second?.let { q ->
            item(key = "quality-label") { SectionLabel("$top as ${provider?.name} measured it · last ${q.days} days") }
            item(key = "quality") {
                Column(Modifier.padding(horizontal = Gutter).clip(RoundedCornerShape(24.dp)).background(Ink.surface).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Delay · ms", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                    Spark(q.delay.filter { !it.isNaN() }.toFloatArray(), ex?.color ?: Ink.accent, Modifier.fillMaxWidth(), q.line())
                    Text("Packet loss · %", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                    Spark(q.loss.filter { !it.isNaN() }.toFloatArray(), Ink.bad, Modifier.fillMaxWidth())
                    Text(q.line(), style = Type.sub, color = Ink.text)
                }
            }
        }
        item(key = "links") {
            androidx.compose.foundation.layout.FlowRow(Modifier.padding(start = Gutter, end = Gutter, top = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                LinkButton(Icons.flows, "Apps on this route") { go("flows") }
                LinkButton(Icons.speed, "Speed test") { go("speed:$id") }
            }
        }
    }
}

// ---- speed test ------------------------------------------------------------------------------------------------

internal fun Setup.spareLabel(r: Route) = route(r.id)?.takeIf { r.own != null && r.own in it.spares }
    ?.let { "${it.choiceName} on spare ${r.choiceName}" }

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
/** [from]: the history id of the exit page it was opened from, preselected, and where Back returns. */
private fun Speed(ui: Ui, v: View, go: (String?) -> Unit, from: String? = null) {
    val run by SpeedTest.run.collectAsStateWithLifecycle()
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val saved by ui.setup.collectAsStateWithLifecycle()
    val setup = remember(saved, vpn.servers) { saved.onSpares(vpn.servers) }
    // Routed exits by name, then the tailnet's other exit nodes (tested by switching Tailscale to them for the test).
    val options = remember(vpn.phase, vpn.tsRouting, vpn.tsExitNodes, vpn.servers, v.exits) {
        // Tests start by route id; the label is that of the route's current history.
        val running = UnbraidVpn.runningForStats ?: setup
        UnbraidVpn.tags.keys.filter { it != DIRECT }.map { (v.exits[Stats.idOf(it, running)] ?: Ex(it, "?", it, "", Ink.faint)).copy(id = it) }.sortedBy { it.place } +
            SpeedTest.nodes().map { Ex(SpeedTest.NODE + it.ip, "TS", it.name, "Tailscale", Ink.text) }
    }
    // Every route at once ("ALL") once there are two, with apps or without (those connect for the run); a Tailscale
    // node without a route can't join.
    // Two routes by the same name ("Fastest") are told apart by their provider.
    val routed = setup.routes.map { r ->
        val name = saved.spareLabel(r) ?: setup.choiceCaption(r, setup.routes)
        Ex(r.id, r.code, name, r.source, Ink.route(r.hue), place = r.locationChoiceName)
    }.sortedBy { it.place }
    val together by SpeedTest.all.collectAsStateWithLifecycle()
    var chosen by rememberSaveable { mutableStateOf(if (together != null) SpeedTest.ALL else null) }
    // Opened from an exit's page: that exit, once it runs; never another one in its place until one is picked.
    val pick = chosen ?: if (from != null) options.firstOrNull { Stats.idOf(it.id, UnbraidVpn.runningForStats ?: setup) == from }?.id else options.firstOrNull()?.id
    val allMode = routed.size >= 2 && (chosen == SpeedTest.ALL || together != null || options.isEmpty())
    val history = { go(from?.let { "history:$it" } ?: "history") }
    val ex = options.firstOrNull { it.id == (run?.exit ?: pick) }
    val exit = ex?.id
    val color = ex?.color ?: Ink.accent
    val node = exit?.startsWith(SpeedTest.NODE) == true
    val busy = SpeedTest.testing || together?.phase == SpeedTest.Phase.Deciding
    val motion = MaterialTheme.motionScheme
    // Leaving the page, or the app going to the background, stops a running test: it runs only while you watch it.
    // Turning the phone, dark mode or the font size recreate the screen: that is no leaving, the test carries on.
    val activity = androidx.activity.compose.LocalActivity.current
    LifecycleStartEffect(Unit) { onStopOrDispose { if (leavesPage(activity?.isChangingConfigurations == true)) SpeedTest.cancel() } }
    DisposableEffect(Unit) { onDispose { if (leavesPage(activity?.isChangingConfigurations == true)) SpeedTest.clear() } }
    val server = if (node) null else vpn.servers[exit]?.takeIf { it.spare == null }?.name
    val over = if (allMode) "All routes · together" else listOfNotNull(ex?.name, server ?: ex?.via?.takeIf { node }).distinct().joinToString(" · ")
    Section("speed", over, "Speed test", back = { go(from?.let { "tunnel:$it" } ?: "live") }) {
        if (vpn.phase != Phase.On || (options.isEmpty() && !allMode)) {
            item {
                Empty(if (vpn.phase == Phase.On) "No route is running to test." else offText(vpn.phase, "test a route's speed"))
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { LinkButton(Icons.history, "History", history) }
            }
            return@Section
        }
        item(key = "exits") {
            LazyRow(Modifier.fillMaxWidth().selectableGroup(), contentPadding = PaddingValues(horizontal = Gutter), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (routed.size >= 2) item(key = SpeedTest.ALL) {
                    // White, not an exit's colour: all of them; a stripe of their colours names them.
                    val bg by animateColorAsState(if (allMode) Ink.text else Ink.surfaceHigh, MaterialTheme.motionScheme.fastEffectsSpec(), label = "exit")
                    Box(Modifier.heightIn(min = 48.dp).selectable(allMode, enabled = !busy, role = Role.RadioButton) { chosen = SpeedTest.ALL; SpeedTest.clear() }, contentAlignment = Alignment.Center) {
                    Row(
                        Modifier.heightIn(min = 40.dp).clip(RoundedCornerShape(20.dp)).background(bg).padding(start = 12.dp, end = 16.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(Modifier.size(22.dp, 8.dp).clip(RoundedCornerShape(4.dp)), horizontalArrangement = Arrangement.spacedBy(1.dp)) { routed.forEach { Box(Modifier.weight(1f).fillMaxHeight().background(it.color)) } }
                        Text("ALL", style = Type.code.copy(fontSize = 12.sp), color = if (allMode) Ink.ground else Ink.text)
                        Text("${routed.size} routes", style = Type.sub.copy(fontWeight = FontWeight.Medium), color = if (allMode) Ink.ground else if (busy) Ink.dim else Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    }
                }
                items(options, key = { it.id }) { e ->
                    val on = e.id == exit && !allMode
                    val bg by animateColorAsState(if (on) e.color else Ink.surfaceHigh, MaterialTheme.motionScheme.fastEffectsSpec(), label = "exit")
                    Box(Modifier.heightIn(min = 48.dp).selectable(on, enabled = !busy, role = Role.RadioButton) { chosen = e.id; SpeedTest.clear() }, contentAlignment = Alignment.Center) {
                    Row(
                        Modifier.heightIn(min = 40.dp).clip(RoundedCornerShape(20.dp)).background(bg).padding(start = 12.dp, end = 16.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(e.code, style = Type.code.copy(fontSize = 12.sp), color = if (on) Ink.ground else e.color)
                        Text(e.name, style = Type.sub.copy(fontWeight = FontWeight.Medium), color = if (on) Ink.ground else if (busy) Ink.dim else Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    }
                }
            }
        }
        if (ex == null && !allMode) { item(key = "gone") { Empty("${v.exits[from]?.name ?: "This route"} isn't running now. Choose a route to test."); LinkButton(Icons.history, "History", history) }; return@Section }
        if (allMode) { item(key = "all") { SpeedAll(v, routed, options.filter { it.id.startsWith(SpeedTest.NODE) }, setup, history) }; return@Section }
        item(key = "cards") {
            // Ping, then the two speeds, as Ookla orders them; the card being measured is outlined in the exit's colour.
            SpeedCards { card ->
                listOf(
                    Triple(Icons.clock, "Ping", run?.ping?.let { "${it.median}" } to (run?.ping?.let { "ms · ${it.low}–${it.high}" } ?: "ms")), // median of five, then the range
                    Triple(Icons.down, "Download", run?.down?.let { mbps(it) } to "Mbps"),
                    Triple(Icons.up, "Upload", run?.up?.let { mbps(it) } to "Mbps"),
                ).forEach { (icon, t, value) ->
                    val active = (t == "Download" && run?.phase == SpeedTest.Phase.Download) || (t == "Upload" && run?.phase == SpeedTest.Phase.Upload)
                    SpeedCard(icon, t, value.first, value.second, active, color, card)
                }
            }
        }
        item(key = "stage") {
          // GO stays while a server is found (it morphs to a circle, as the power button does when connecting); the dial
          // takes over while measuring, swapping like a container change: it scales up from 92% and fades in.
          val measuring = { r: SpeedTest.Run? -> r?.phase == SpeedTest.Phase.Download || r?.phase == SpeedTest.Phase.Upload }
          // Keyed on the stage, but each side keeps its own run: the leaving dial isn't redrawn with the next state's data.
          AnimatedContent(run, contentKey = measuring, transitionSpec = {
              (scaleIn(motion.defaultSpatialSpec(), initialScale = 0.92f) + fadeIn(motion.defaultEffectsSpec())) togetherWith fadeOut(motion.fastEffectsSpec())
          }, label = "stage") { r ->
            Column(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                if (measuring(r) && r != null) {
                    // Readings arrive four times a second; a critically damped spring glides between them, and the
                    // number counts with the needle.
                    val speed = animateFloatAsState((r.now / 1e6).toFloat(), spring(dampingRatio = 1f, stiffness = 40f), label = "speed")
                    val upload = r.phase == SpeedTest.Phase.Upload
                    Box(contentAlignment = Alignment.BottomCenter) {
                        Dial({ speed.value }, color, "${mbps(r.now)} megabits per second, ${if (upload) "upload" else "download"}")
                        Column(Modifier.padding(bottom = 20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            Reading(speed)
                            Row(verticalAlignment = Alignment.CenterVertically) { Icon(if (upload) Icons.up else Icons.down, null, Modifier.size(16.dp), tint = color); Text(" Mbps · ${if (upload) "upload" else "download"}", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim) }
                        }
                    }
                    TestProgress(r.elapsedMs, color, if (upload) "2/2 · Upload" else "1/2 · Download")
                    TestServer(r.server, ex, server)
                } else {
                    r?.error?.let { Text(it, style = Type.sub, color = Ink.bad, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp)) }
                    r?.missing?.let { country ->
                        Column(Modifier.padding(horizontal = 24.dp, vertical = 8.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("M-Lab has no test server in $country yet, so this route can't be tested in its own country.", style = Type.sub, color = Ink.text, textAlign = TextAlign.Center)
                            LinkButton(Icons.speed, "Test with the nearest server") { exit?.let { SpeedTest.start(it, anywhere = true) } }
                        }
                    }
                    val done = r?.phase == SpeedTest.Phase.Done
                    val preparing = r?.phase == SpeedTest.Phase.Preparing
                    var asking by rememberSaveable { mutableStateOf(false) }
                    val begin = { exit?.let { SpeedTest.start(it) }; Unit }
                    // Testing another exit node moves the apps on your Tailscale route to it meanwhile: ask first.
                    var confirmNode by rememberSaveable { mutableStateOf(false) }
                    val start = { if (node && (vpn.tsRouting?.exit != null || UnbraidVpn.state.value.tsRouting?.exit != null)) confirmNode = true else begin() }
                    if (asking) MlabConsent({ asking = false }) { asking = false; start() }
                    if (confirmNode) Prompt("Test through ${ex?.name}?", "Test", { confirmNode = false; begin() }, { confirmNode = false }) {
                        Text("For about 20 seconds, apps on your Tailscale route leave through ${ex?.name} instead of their usual exit node. Test only through a node you trust with their traffic.", style = Type.sub)
                    }
                    Go(if (done) 150 else 200, color, if (done) "AGAIN" else "GO", "Start speed test through ${ex?.name}", preparing = preparing, bloom = done) {
                        if (!preparing) { if (Unbraid.store.mlabConsent) start() else asking = true }
                    }
                    if (preparing && r != null) {
                        Row(Modifier.padding(start = 24.dp, end = 24.dp, top = 16.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text(if (node && r.server == null) "Switching Tailscale" else if (r.server != null) "Measuring ping" else "Finding a test server", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.weight(1f))
                            Secondary("Cancel", { SpeedTest.cancel() }, color = Ink.text)
                        }
                        TestServer(r.server, ex, server)
                        return@Column
                    }
                    if (done) TestServer(r.server, ex, server)
                    if (!done && !node) InfoNote("Real data, about 20 seconds", TEST_INFO, Modifier.padding(horizontal = 24.dp, vertical = 4.dp), side = Alignment.CenterHorizontally)
                    else Text(
                        when {
                            done -> if (setup.prefs.stats) "Test complete · saved with your statistics" else "Test complete · not saved: statistics are off"
                            else -> "Tailscale switches to ${ex?.name} for the test, then back." + (if (vpn.tsRouting?.exit != null) " Apps on your Tailscale route use it meanwhile." else "") +
                                " Tested with M-Lab, about 20 seconds of real data."
                        },
                        style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp), textAlign = TextAlign.Center,
                    )
                    LinkButton(Icons.history, "History", history)
                }
            }
          }
        }
    }
}

/** Statistics and the speed tests: what a few words on the page stand for. */
internal val COUNT_INFO = Info("Stats", "What is counted", "Only data that passes through $APP is counted.", listOf(
    "Apps you set to Direct are left out, unless connections without VPN are blocked or they pass through for the Protection filter.",
    "Apps that follow a Direct default route are counted.",
    "See Flows for each route and app.",
))
internal val FASTEST_INFO = Info("Stats", "What this shows", "Each route's fastest speed test in this period. Download (↓) and upload (↑) are measured apart.")
internal val TEST_INFO = Info("Speed test", "How the test works", "Tested with M-Lab on a server in the route's country, or a nearby one.", listOf("Ten seconds each way, with real data."))
internal val TOGETHER_INFO = Info("Speed test", "Testing together", "GO first finds a test server for every route.", listOf(
    "Then all download together, then all upload together: ten seconds each.",
    "At most ${SpeedTest.MAX_TOGETHER} routes run together.",
    "A route not in use yet connects just for the test: the VPN then restarts for a moment before and after.",
))

/** The screen stopped or went away: a real leave cancels a running test, a recreation for a new configuration does not. */
internal fun leavesPage(changingConfigurations: Boolean) = !changingConfigurations

/** Three equal cards, one to a line when the figures would no longer fit side by side. */
@Composable
private fun SpeedCards(content: @Composable (Modifier) -> Unit) = BoxWithConstraints(Modifier.padding(horizontal = Gutter, vertical = 12.dp).fillMaxWidth()) {
    // Five mono characters at 22 sp (100.0), with room for the card's padding.
    val width = 80.dp * LocalDensity.current.fontScale + 20.dp
    if (maxWidth < width * 3 + 16.dp) Column(verticalArrangement = Arrangement.spacedBy(8.dp)) { content(Modifier.fillMaxWidth()) }
    else Row(Modifier.height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) { content(Modifier.weight(1f).fillMaxHeight()) }
}

/** One of the speed test's number cards; the one being measured is outlined in [color]. */
@Composable
private fun SpeedCard(icon: ImageVector, title: String, value: String?, unit: String, active: Boolean, color: Color, modifier: Modifier) {
    val motion = MaterialTheme.motionScheme
    val edge by animateColorAsState(if (active) color else Ink.line, motion.fastEffectsSpec(), label = "card")
    Column(modifier.clip(RoundedCornerShape(20.dp)).border(if (active) 2.dp else 1.dp, edge, RoundedCornerShape(20.dp)).padding(horizontal = 10.dp, vertical = 12.dp).semantics(mergeDescendants = true) {}) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) { Icon(icon, null, Modifier.size(16.dp), tint = Ink.dim); Text(title, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim) }
        // A new value rises into place (spatial spring), the old one fades (effects spring).
        AnimatedContent(value, transitionSpec = {
            (slideInVertically(motion.defaultSpatialSpec()) { it / 2 } + fadeIn(motion.defaultEffectsSpec())) togetherWith fadeOut(motion.fastEffectsSpec())
        }, label = "value") { text ->
            Text(text ?: "—", style = Type.code.copy(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.Medium), color = if (text != null) Ink.text else Ink.dim, modifier = Modifier.padding(top = 4.dp), maxLines = 1)
        }
        Text(unit, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
    }
}

/** Several exits added up: Gbps from 1000 Mbps on. */
private fun total(bps: Long) = if (bps >= 1_000_000_000) String.format(Locale.US, "%.2f", bps / 1e9) to "Gbps" else mbps(bps) to "Mbps"

/**
 * The exits a combined run's sheet opens with unticked: all but the first [SpeedTest.MAX_TOGETHER], so eleven routes
 * never open all ticked while only ten run.
 */
internal fun untickedFirst(exits: List<String>) = exits.drop(SpeedTest.MAX_TOGETHER).toSet()

/**
 * [off] against the routes there are [now]: the exits the person unticked that are still there stay unticked, and the
 * ones ticked by default are cut back to the [SpeedTest.MAX_TOGETHER] that run, from the end of the list (the sheet
 * keeps no record of which ids are new). A route that went away stops counting, so one that comes back takes the room
 * again.
 */
internal fun reconciled(off: Set<String>, now: List<String>): Set<String> {
    val kept = off.filter { it in now }.toSet()
    // Ticks past the ten that run, taken from the end: an untick the person made is never undone here.
    var over = now.count { it !in kept } - SpeedTest.MAX_TOGETHER
    if (over <= 0) return kept
    val out = kept.toMutableSet()
    for (i in now.indices.reversed()) { if (over == 0) break; if (now[i] !in out) { out += now[i]; over-- } }
    return out
}

/**
 * A tap on one row of the combined sheet, counted from what the sheet shows ([reconciled], not the raw [off]): a ticked
 * route is unticked, an unticked one is ticked only while fewer than [SpeedTest.MAX_TOGETHER] run, and what is left
 * unticked is the routes there are [now] minus the ones ticked — so an untick hands the room it frees to a route the
 * cap was hiding, instead of moving the untick to that route.
 */
internal fun toggled(off: Set<String>, now: List<String>, id: String): Set<String> {
    val shown = reconciled(off, now) // the routes the sheet shows unticked
    val ticked = now.filterNot { it in shown } // and the ones it shows ticked
    val next = when {
        id !in shown -> ticked - id // a ticked route is tapped: it stops running
        ticked.size < SpeedTest.MAX_TOGETHER -> ticked + id // an unticked one joins, while fewer than ten run
        else -> ticked // ten run together: the tap changes nothing
    }
    return now.toSet() - next // what is stored is the routes minus the ones that run
}

/** Finding a server alone doesn't mean the route ran. */
internal fun failedRunCount(legs: List<SpeedTest.Leg>) = legs.count { it.ping != null || it.ran }

/**
 * Every routed exit at once: tick the exits, GO finds a test server for each (no test data yet), a sheet asks about
 * an exit without one at home or a metered network, then all download together and all upload together.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun SpeedAll(v: View, exits: List<Ex>, nodes: List<Ex>, setup: app.unbraid.data.Setup, history: () -> Unit) {
    val a by SpeedTest.all.collectAsStateWithLifecycle()
    val ids = exits.map { it.id }
    var off by rememberSaveable { mutableStateOf(untickedFirst(ids)) } // exits unticked, never past ten
    // A profile switch or an exit that came back changes the routes under the sheet: what it shows is the person's own
    // unticked set reconciled with them, so the ten that run is what stays ticked.
    val chosen = reconciled(off, ids)
    val picked = exits.filter { it.id !in chosen }
    val phase = a?.phase
    val measuring = phase == SpeedTest.Phase.Download || phase == SpeedTest.Phase.Upload
    val preparing = phase == SpeedTest.Phase.Preparing
    val working = preparing || phase == SpeedTest.Phase.Deciding
    val done = phase == SpeedTest.Phase.Done
    val ex = { id: String -> exits.firstOrNull { it.id == id } }
    var asking by rememberSaveable { mutableStateOf(false) }
    var startError by rememberSaveable { mutableStateOf<String?>(null) }
    val begin = {
        startError = if (SpeedTest.startAll(picked.map { it.id }, UnbraidVpn.metered)) null
            else "The test couldn't start. Check the connection and try again."
    }
    if (asking) MlabConsent({ asking = false }) { asking = false; begin() }
    a?.takeIf { phase == SpeedTest.Phase.Deciding }?.let { BeforeTogether(it, ex, setup, v, SpeedTest.PER_DAY - Unbraid.store.testsToday) }

    Column {
        val legs = a?.legs.orEmpty()
        val ok = if (phase == SpeedTest.Phase.Failed) failedRunCount(legs) else legs.count { it.error == null }
        SpeedCards { card ->
            val d = a?.down?.let(::total); val u = a?.up?.let(::total)
            SpeedCard(Icons.down, "Download", d?.first, "${d?.second ?: "Gbps"} total", phase == SpeedTest.Phase.Download, Ink.text, card)
            SpeedCard(Icons.up, "Upload", u?.first, "${u?.second ?: "Gbps"} total", phase == SpeedTest.Phase.Upload, Ink.text, card)
            SpeedCard(Icons.routes, "Routes", "${if (a == null) picked.size else ok}", if (done || phase == SpeedTest.Phase.Failed) "of ${exits.size} ran" else "of ${exits.size}", false, Ink.text, card)
        }
        when {
            measuring -> {
                val r = a!!
                val speed = animateFloatAsState((r.now / 1e6).toFloat(), spring(dampingRatio = 1f, stiffness = 40f), label = "speed")
                val upload = phase == SpeedTest.Phase.Upload
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.BottomCenter) {
                    Dial({ speed.value }, Ink.text, "${total(r.now).let { "${it.first} ${it.second}" }} together, ${if (upload) "upload" else "download"}", Modifier.align(Alignment.Center), COMBINED_TICKS)
                    Column(Modifier.padding(bottom = 20.dp), horizontalAlignment = Alignment.CenterHorizontally) { TogetherReading(speed, upload, legs.size) }
                }
                TestProgress(r.elapsedMs, Ink.text, "${if (upload) "2/2 · Upload" else "1/2 · Download"} · $ok of ${legs.size} running")
                // Each exit's plain linear share of the total now: what it adds, on a fast line or a slow one.
                val scale = maxOf(r.now, 1L).toFloat()
                Column(Modifier.padding(horizontal = Gutter, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    legs.forEachIndexed { i, l -> LegBar(l, ex(l.exit), scale, i, legs.size) }
                }
            }
            done || phase == SpeedTest.Phase.Failed -> {
                val r = a!!
                r.error?.let { Text(it, style = Type.sub, color = Ink.bad, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp)) }
                if (done) {
                    Column(Modifier.padding(horizontal = 24.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Download share · ${r.downloadBytes.size} routes together for ${String.format(Locale.US, "%.1f", r.windowMs / 1000.0)} s", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                        Row(Modifier.fillMaxWidth().height(10.dp).clip(RoundedCornerShape(5.dp)), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                            r.downloadBytes.forEach { (id, bytes) ->
                                if (bytes > 0) Box(Modifier.weight(bytes.toFloat()).fillMaxHeight().background(ex(id)?.color ?: Ink.faint))
                            }
                        }
                    }
                }
                LegRows(legs, ex, r.downloadBytes)
                startError?.let { Caption(it, color = Ink.bad) }
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Go(150, Ink.text, "AGAIN", "Test all routes together again", bloom = done) { if (Unbraid.store.mlabConsent) begin() else asking = true }
                }
                Text(if (done) "Combined throughput on this phone. " + (if (setup.prefs.stats) "Saved: each route as a test marked \"with ${ok - 1} ${if (ok == 2) "other" else "others"}\", and one History row." else "Not saved: statistics are off.") else "",
                    style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp), textAlign = TextAlign.Center)
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { LinkButton(Icons.history, "History", history) }
            }
            else -> {
                // Pick the exits (a test server for each is found after GO), or watch them being found.
                Text(if (working) "Test servers · ${legs.count { it.server != null }} of ${legs.size}".uppercase() else "Selected ${picked.size} of ${exits.size}".uppercase(),
                    style = Type.overline, color = Ink.dim, modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = 8.dp))
                Column(Modifier.padding(horizontal = Gutter), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    val n = exits.size + nodes.size
                    exits.forEachIndexed { i, e ->
                        val l = legs.firstOrNull { it.exit == e.id }
                        val on = e.id !in chosen
                        Row(
                            Modifier.fillMaxWidth().clip(groupShape(i, n)).background(Ink.surface)
                                .then(if (working) Modifier else Modifier.toggleable(on, role = Role.Checkbox) {
                                    // Ten run together; the tap is counted from the ticks the sheet shows, so an untick
                                    // frees its room for a route the cap was hiding instead of moving the untick there.
                                    off = toggled(off, ids, e.id)
                                })
                                .padding(start = 16.dp, end = 12.dp).heightIn(min = 52.dp),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Chip(e)
                            Column(Modifier.weight(1f)) {
                                Text(e.name, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(listOfNotNull(e.via.ifEmpty { null }, UnbraidVpn.state.value.servers[e.id]?.name ?: "connects for the test".takeIf { setup.activeRoutes.none { it.id == e.id } }).joinToString(" · "),
                                    style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            when {
                                !working -> androidx.compose.material3.Checkbox(on, null, colors = androidx.compose.material3.CheckboxDefaults.colors(checkedColor = Ink.text, checkmarkColor = Ink.ground, uncheckedColor = Ink.dim))
                                l == null -> Text("Not ticked", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                                l.limited -> Text("Limited by M-Lab", style = Type.caption.copy(fontSize = 12.sp), color = Ink.accent)
                                l.error != null -> Text("Can't join", style = Type.caption.copy(fontSize = 12.sp), color = Ink.accent)
                                l.missing -> Text(l.server?.let { "Nearest: ${it.city}" } ?: "None in its country", style = Type.caption.copy(fontSize = 12.sp), color = Ink.accent)
                                l.server != null -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(l.server.city, style = Type.caption.copy(fontSize = 12.sp), color = Ink.text); Icon(Icons.checkCircle, null, Modifier.size(20.dp), tint = Ink.good)
                                }
                                else -> Text(if (UnbraidVpn.tags[e.id] == null) "Connecting…" else "Finding…", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
                            }
                        }
                    }
                    nodes.forEachIndexed { i, e ->
                        Row(Modifier.fillMaxWidth().clip(groupShape(exits.size + i, n)).border(1.dp, Ink.line, groupShape(exits.size + i, n)).padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Code(e.code, Ink.faint, filled = false)
                            Column { Text(e.name, style = Type.body, color = Ink.dim, maxLines = 1); Text("Can't join: Tailscale has one exit node at a time", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim) }
                        }
                    }
                }
                startError?.let { Caption(it, color = Ink.bad) }
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    val ready = picked.size >= 2
                    Go(150, if (ready) Ink.text else Ink.faint, "GO", if (ready) "Test ${picked.size} routes together" else "Tick at least two routes", preparing = preparing, enabled = ready && !working) {
                        if (Unbraid.store.mlabConsent) begin() else asking = true
                    }
                }
                val ready = !working && picked.size >= 2
                if (ready) InfoNote("Finds the servers first", TOGETHER_INFO, Modifier.padding(horizontal = 24.dp, vertical = 4.dp), side = Alignment.CenterHorizontally)
                listOfNotNull(
                    "No test data is sent yet. Nothing runs until every route has a server or you decide.".takeIf { working },
                    "Tick at least two routes.".takeIf { !working && !ready },
                    "${SpeedTest.MAX_TOGETHER} routes at most: untick one".takeIf { ready && picked.size == SpeedTest.MAX_TOGETHER && exits.size > SpeedTest.MAX_TOGETHER },
                    "VPN restarts for the test".takeIf { ready && picked.any { p -> setup.activeRoutes.none { it.id == p.id } } },
                ).takeIf { it.isNotEmpty() }?.let { lines -> Text(
                    lines.joinToString("\n"),
                    style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp), textAlign = TextAlign.Center,
                ) }
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    if (working) Secondary("Cancel", { SpeedTest.cancel() }, color = Ink.text)
                    else LinkButton(Icons.history, "History", history)
                }
            }
        }
    }
}

/** The combined run's number and unit; read here so only this recomposes as the reading animates. */
@Composable
private fun TogetherReading(speed: State<Float>, upload: Boolean, exits: Int) {
    val m = speed.value
    Text(if (m >= 1000) String.format(Locale.US, "%.2f", m / 1000) else m.toInt().toString(), style = Type.code.copy(fontSize = 30.sp, lineHeight = 34.sp, fontWeight = FontWeight.Medium), color = Ink.text)
    Row(verticalAlignment = Alignment.CenterVertically) { Icon(if (upload) Icons.up else Icons.down, null, Modifier.size(16.dp), tint = Ink.text); Text(" ${if (m >= 1000) "Gbps" else "Mbps"} · $exits routes together", style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim) }
}

/** One exit's live share of a combined run, its bar gliding between readings. */
@Composable
private fun LegBar(l: SpeedTest.Leg, ex: Ex?, scale: Float, i: Int, n: Int) {
    val now = animateFloatAsState(l.now.toFloat(), spring(dampingRatio = 1f, stiffness = 40f), label = "leg")
    Row(Modifier.fillMaxWidth().clip(groupShape(i, n)).background(Ink.surface).padding(horizontal = 12.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Chip(ex)
        if (l.error != null) Text("Stopped", style = Type.caption, color = Ink.bad, modifier = Modifier.weight(1f))
        else Meter(now.value / scale, ex?.color ?: Ink.faint, Modifier.weight(1f))
        Text(mbps(l.now), style = Type.code.copy(fontSize = 14.sp, fontWeight = FontWeight.Medium), color = Ink.text, maxLines = 1, modifier = Modifier.widthIn(min = 44.dp), textAlign = TextAlign.End)
    }
}

/** The bar under a test's dial (the 20 seconds run, gliding) and the line below it: the phase, and Cancel. */
@Composable
private fun TestProgress(elapsedMs: Long, color: Color, status: String) {
    val progress = animateFloatAsState((elapsedMs / (SpeedTest.MAX_SECONDS * 1000f)).coerceIn(0f, 1f), tween(300, easing = LinearEasing), label = "progress")
    LinearWavyProgressIndicator(progress = { progress.value }, modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 8.dp).fillMaxWidth(), color = color, trackColor = Ink.surfaceTop)
    Row(Modifier.padding(horizontal = 24.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(status, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim, modifier = Modifier.weight(1f))
        Secondary("Cancel", { SpeedTest.cancel() }, color = Ink.text)
    }
}

/** A finished run's exits: download, upload and ping with the M-Lab server each used; one that stopped, in red. */
@Composable
private fun LegRows(legs: List<SpeedTest.Leg>, ex: (String) -> Ex?, downloadBytes: Map<String, Long>) {
    val total = downloadBytes.values.sum()
    HistoryRow(Modifier.padding(horizontal = Gutter + 16.dp).padding(top = 12.dp, bottom = 8.dp), label = {
        Text("EACH EXIT", style = Type.overline, color = Ink.dim, modifier = Modifier.weight(1f))
    }) {
        HistoryCols({ Icon(Icons.down, null, Modifier.size(14.dp), tint = Ink.dim) }, { Icon(Icons.up, null, Modifier.size(14.dp), tint = Ink.dim) }, { Text("ms", style = Type.small, color = Ink.dim) })
    }
    Column(Modifier.padding(horizontal = Gutter), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        legs.forEachIndexed { i, l ->
            val shape = groupShape(i, legs.size)
            HistoryRow(Modifier.fillMaxWidth().clip(shape).then(if (l.error != null) Modifier.border(1.dp, Ink.tint(Ink.bad, 0.4f), shape) else Modifier.background(Ink.surface)).padding(horizontal = 16.dp, vertical = 10.dp).semantics(mergeDescendants = true) {}, label = {
                Chip(ex(l.exit))
                Column(Modifier.weight(1f)) {
                    Text(ex(l.exit)?.name ?: l.exit, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    downloadBytes[l.exit]?.let { Text("${sharePct(it, total)}% of shared download", style = Type.caption.copy(fontSize = 12.sp), color = Ink.text) }
                    Text(l.error ?: "M-Lab ${l.server?.city.orEmpty()}${if (l.missing) " (nearest)" else ""}", style = Type.caption.copy(fontSize = 12.sp), color = if (l.error != null) Ink.bad else Ink.dim)
                }
            }) {
                if (l.error == null) HistoryCols(
                    { Text(l.down?.let(::mbps) ?: "—", style = Type.code.copy(fontSize = 15.sp, fontWeight = FontWeight.Medium), color = Ink.text) },
                    { Text(l.up?.let(::mbps) ?: "—", style = Type.code.copy(fontSize = 13.sp), color = Ink.text) },
                    { Text(l.ping?.median?.toString() ?: "—", style = Type.code.copy(fontSize = 13.sp), color = Ink.dim) })
            }
        }
    }
}

/** One solo result per route in the run, null where the selected period has none. Ten seconds each way. */
internal fun meteredEstimate(tests: List<Stats.Test?>, from: Long, to: Long): String {
    var missing = 0
    val bps = tests.sumOf { if (it == null) { missing++; 1_000_000_000L } else it.down + it.up }
    val gb = String.format(Locale.US, "%.1f", bps * 10 / 8 / GB)
    val date = DateTimeFormatter.ofPattern("d MMM", Locale.getDefault())
    val dates = LocalDate.ofEpochDay(from).format(date) + if (from == to) "" else "–${LocalDate.ofEpochDay(to).format(date)}"
    val assumed = "Assuming 500 Mbps each way for $missing ${if (missing == 1) "route" else "routes"}"
    val basis = when (missing) {
        0 -> "Based on each route's fastest solo test ($dates)"
        tests.size -> "No solo tests ($dates). $assumed"
        else -> "Based on the fastest solo tests ($dates). $assumed without one"
    }
    return "About $gb GB in 20 seconds on this metered connection. $basis."
}

/**
 * Before a combined run, only when something needs a decision: an exit without an M-Lab server in its country (via
 * the nearest one, together with the others, or left out), one M-Lab is limiting or can't reach (left out), and the
 * data it may use on a metered network. Nothing has been sent yet.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BeforeTogether(a: SpeedTest.All, ex: (String) -> Ex?, setup: app.unbraid.data.Setup, v: View, left: Int) {
    var leaveOut by rememberSaveable { mutableStateOf(setOf<String>()) }
    val nearest = a.legs.filter { it.missing && it.usable && it.exit !in leaveOut }.map { it.exit }.toSet()
    val going = a.legs.filter { it.usable && (!it.missing || it.exit in nearest) }.map { it.exit }
    val country = { id: String -> setup.route(id)?.loc?.country ?: ex(id)?.name ?: "its country" }
    ModalBottomSheet({ SpeedTest.cancel() }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            a.legs.filter { it.missing || !it.usable }.forEach { l ->
                val name = ex(l.exit)?.name ?: l.exit
                Row(Modifier.padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Chip(ex(l.exit))
                    Text(when { l.limited -> "M-Lab is limiting this route"; l.error != null -> "$name can't join"; else -> "No test server in ${country(l.exit)}" },
                        style = Type.title.copy(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.Medium))
                }
                Text(
                    when {
                        l.limited -> "M-Lab allows a set number of tests from each internet address. $name leaves through a server whose address other people share, and they have used up its tests for now. It's left out: try again later, or pick another server for this route in Routes."
                        l.error != null -> "${l.error} It's left out of this run."
                        l.server == null -> "M-Lab has no server in ${country(l.exit)}, and none nearby answered. $name is left out."
                        else -> "M-Lab has no server in ${country(l.exit)}. The nearest is in ${listOf(l.server.city, java.util.Locale("", l.server.country).displayCountry).filter(String::isNotEmpty).joinToString(", ")}, so $name's numbers would include the trip there."
                    },
                    style = Type.sub, color = Ink.text, modifier = Modifier.padding(horizontal = 8.dp),
                )
                if (l.missing && l.usable) Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    listOf(true to "Test $name via ${l.server?.city}" to "Runs with the others, at the same time", false to "Leave $name out" to "The others run together").forEachIndexed { i, (pair, sub) ->
                        val (via, title) = pair
                        val on = (l.exit !in leaveOut) == via
                        Row(Modifier.fillMaxWidth().clip(groupShape(i, 2)).background(Ink.surfaceHigh).selectable(on, role = Role.RadioButton) { leaveOut = if (via) leaveOut - l.exit else leaveOut + l.exit }.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            androidx.compose.material3.RadioButton(on, null, colors = androidx.compose.material3.RadioButtonDefaults.colors(selectedColor = Ink.text, unselectedColor = Ink.dim))
                            Column { Text(title, style = Type.body, color = Ink.text); Text(sub, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim) }
                        }
                    }
                }
            }
            val estimate = if (a.metered && going.isNotEmpty()) {
                val running = UnbraidVpn.runningForStats ?: setup
                meteredEstimate(going.map { v.tests[Stats.idOf(it, running)] }, v.from, v.to) + " "
            } else ""
            Text(
                estimate + "Uses ${going.size} of about $left tests left today, as counted on this phone. Leaving the page stops the test.",
                style = Type.caption.copy(fontSize = 13.sp, lineHeight = 18.sp), color = Ink.dim, modifier = Modifier.padding(horizontal = 8.dp),
            )
            SheetButtons("Cancel", { SpeedTest.cancel() }, if (going.size < 2) "Needs two routes" else if (going.size > left) "Not enough tests left" else "Start ${going.size} together", { SpeedTest.go(nearest) },
                enabled = going.size >= 2 && going.size <= left)
        }
    }
}

/** A bottom sheet's two buttons: the outlined way out, and the accent action (greyed while [enabled] is false). */
@Composable
private fun SheetButtons(no: String, onNo: () -> Unit, yes: String, onYes: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) = Row(modifier, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
    Box(Modifier.weight(1f).height(52.dp).clip(RoundedCornerShape(26.dp)).border(1.dp, Ink.line, RoundedCornerShape(26.dp)).clickable(role = Role.Button, onClick = onNo), Alignment.Center) { Text(no, style = Type.body) }
    Box(Modifier.weight(1f).height(52.dp).clip(RoundedCornerShape(26.dp)).background(if (enabled) Ink.accent else Ink.surfaceTop).clickable(enabled = enabled, role = Role.Button, onClick = onYes), Alignment.Center) {
        Text(yes, style = Type.body, color = if (enabled) Ink.onAccent else Ink.dim)
    }
}

/** Where the test runs, as Ookla shows it: the provider and its server's place, and the VPN server it goes through. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun TestServer(s: app.unbraid.stats.Ndt7.Server?, ex: Ex?, vpnServer: String?) =
    // "Finding one…" gives way to the server it found with the effects crossfade.
    androidx.compose.animation.Crossfade(s, animationSpec = MaterialTheme.motionScheme.defaultEffectsSpec(), label = "server") { found -> TestServerCard(found, ex, vpnServer) }

@Composable
private fun TestServerCard(s: app.unbraid.stats.Ndt7.Server?, ex: Ex?, vpnServer: String?) = Row(
    Modifier.padding(horizontal = Gutter, vertical = 12.dp).fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(Ink.surface).padding(horizontal = 16.dp, vertical = 12.dp)
        .semantics(mergeDescendants = true) {},
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
) {
    Icon(Icons.speed, null, Modifier.size(24.dp), tint = Ink.dim)
    Column(Modifier.weight(1f)) {
        Text("TEST SERVER · M-LAB", style = Type.overline, color = Ink.dim)
        Text(s?.let { listOf(it.city, java.util.Locale("", it.country).displayCountry).filter(String::isNotEmpty).joinToString(", ") } ?: "Finding one in ${ex?.name ?: "the route's country"}…",
            style = Type.body, color = Ink.text)
        Text(listOfNotNull(s?.machine?.substringBefore('.'), listOfNotNull(ex?.via?.takeIf(String::isNotEmpty)?.substringBefore(" · "), vpnServer).joinToString(" ").takeIf(String::isNotEmpty)?.let { "via $it" }, ex?.via?.substringAfter(" · ", "")?.ifEmpty { null }).joinToString(" · "),
            style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim)
    }
}

/** M-Lab's terms, agreed once before the first test (measurementlab.net/aup: informed consent, published results). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MlabConsent(dismiss: () -> Unit, accept: () -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    ModalBottomSheet(dismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.padding(start = 24.dp, end = 24.dp, bottom = 24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text("Speed tests use M-Lab", style = Type.title.copy(fontSize = 24.sp, lineHeight = 32.sp, fontWeight = FontWeight.Medium))
            listOf(
                Icons.speed to "Measurement Lab (M-Lab) is an open platform run by researchers. A test asks for one of its servers in the route's country; for your own servers and Tailscale or NetBird nodes M-Lab picks a nearby one. Ten seconds each way.",
                Icons.history to "M-Lab publishes every test's results openly and keeps them, with the public IP address it sees for each route. This can differ from the server or node address saved on your phone.",
                Icons.block to "Also sent: the time, the app's name and version, and the route's country when it's known. When routes are tested together, each test server is told how many. Nothing about your phone or accounts. Up to ${SpeedTest.PER_DAY} tests a day.",
            ).forEach { (i, t) -> Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) { Icon(i, null, Modifier.size(24.dp), tint = Ink.dim); Text(t, style = Type.sub, color = Ink.text) } }
            LinkButton(Icons.external, "M-Lab privacy policy") { context.openUrl("https://www.measurementlab.net/privacy/") }
            SheetButtons("Not now", dismiss, "Agree and test", {
                if (Unbraid.store.saveMlabConsent()) accept()
                else Toast.makeText(context, "Couldn't save your choice. Try again.", Toast.LENGTH_LONG).show()
            }, Modifier.padding(top = 8.dp))
        }
    }
}

/** The live number in the dial's opening; only this recomposes as the reading animates. */
@Composable
private fun Reading(speed: State<Float>) {
    val m = speed.value
    Text(if (m < 100) String.format(Locale.US, "%.1f", m) else m.toInt().toString(), style = Type.code.copy(fontSize = 30.sp, lineHeight = 34.sp, fontWeight = FontWeight.Medium), color = Ink.text)
}

/** The GO button: an M3E cookie in the exit's colour. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun Go(size: Int, color: Color, text: String, label: String, preparing: Boolean = false, bloom: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    // The power button's motion, same specs: press 0.96 (fastSpatial), cookie ↔ circle while working (defaultSpatial)
    // with a loader, and one bloom in the exit's colour when a test succeeds (slowEffects, 1 → 1.22, fading out).
    val motion = MaterialTheme.motionScheme
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.96f else 1f, motion.fastSpatialSpec(), label = "press")
    val round by animateFloatAsState(if (preparing) 1f else 0f, motion.defaultSpatialSpec(), label = "morph")
    val morph = remember { Morph(MaterialShapes.Cookie9Sided, MaterialShapes.Circle) }
    val side by animateDpAsState(size.dp, motion.defaultSpatialSpec(), label = "go") // GO → AGAIN springs smaller
    val ring = remember { Animatable(1f) }
    LaunchedEffect(bloom) { if (bloom) { ring.snapTo(0f); ring.animateTo(1f, motion.slowEffectsSpec()) } else ring.snapTo(1f) }
    Box(Modifier.padding(top = 16.dp).size(side), contentAlignment = Alignment.Center) {
        if (ring.value < 1f) Box(Modifier.fillMaxSize().graphicsLayer { val b = ring.value; scaleX = 1f + 0.22f * b; scaleY = scaleX; alpha = 0.7f * (1f - b) }.background(color, CircleShape))
        Box(
            Modifier.fillMaxSize().graphicsLayer { scaleX = scale; scaleY = scale }.clip(MorphShape(morph, round)).background(color)
                .clickable(source, ripple(), enabled = enabled && !preparing, onClickLabel = label, role = Role.Button, onClick = onClick).semantics { contentDescription = label },
            contentAlignment = Alignment.Center,
        ) {
            if (preparing) LoadingIndicator(Modifier.size(side * 0.4f), color = Ink.ground)
            else Text(text, style = Type.headline.copy(fontSize = (size * if (text.length > 2) 0.2f else 0.3f).sp, lineHeight = (size * 0.3f).sp), color = Ink.ground)
        }
    }
}

@Composable
/** [from]: the exit page the speed test was opened from, where Back goes on to. */
private fun History(v: View, go: (String?) -> Unit, from: String? = null) {
    val tests by produceState(emptyList<Stats.Test>()) { value = withContext(Dispatchers.IO) { Stats.read { Stats.tests() }.orEmpty() } }
    val f = DateTimeFormatter.ofPattern("d MMM · HH:mm", locale())
    val count = tests.count { it.exit != SpeedTest.ALL }
    Section("history", if (count == 1) "1 test" else "$count tests", "History", back = { go(from?.let { "speed:$it" } ?: "speed") }) {
        // A combined run is one row with its exits listed under it; their own rows aren't repeated.
        val shown = tests.filter { it.grp == 0L || it.exit == SpeedTest.ALL }
        val best = historyBest(tests)
        item(key = "hero") {
            if (best != null) Hero("Best download", mbps(best.down), "Mbps", "${v.exits[best.exit]?.forTest(best)?.name ?: best.exit} · ${best.at.local(f)} · download")
            else if (tests.isEmpty()) Empty("No speed tests yet.")
        }
        if (tests.isNotEmpty()) item(key = "label") {
            // Headings use the same space as the readings.
            HistoryRow(Modifier.padding(horizontal = Gutter + 16.dp).padding(top = 20.dp, bottom = 8.dp).clearAndSetSemantics { contentDescription = "All tests" }, label = {
                Text("ALL TESTS", style = Type.overline, color = Ink.dim, modifier = Modifier.weight(1f))
            }) {
                HistoryCols({ Row(verticalAlignment = Alignment.CenterVertically) { Icon(Icons.down, null, Modifier.size(14.dp), tint = Ink.dim); Text("Mbps", style = Type.small, color = Ink.dim) } },
                    { Row(verticalAlignment = Alignment.CenterVertically) { Icon(Icons.up, null, Modifier.size(14.dp), tint = Ink.dim); Text("Mbps", style = Type.small, color = Ink.dim) } },
                    { Text("ping", style = Type.small, color = Ink.dim) })
            }
        }
        items(shown.size) { i ->
            val t = shown[i]
            val ex = v.exits[t.exit]?.forTest(t)
            val together = if (t.exit == SpeedTest.ALL) tests.filter { it.grp == t.grp && it.exit != SpeedTest.ALL } else emptyList()
            val date = t.at.local(f)
            val detail = if (t.exit == SpeedTest.ALL) "${t.n} routes together"
                else t.server.ifEmpty { ex?.title ?: t.exit }.let { server -> listOf(t.via, ex?.label(server) ?: server) }.filter(String::isNotEmpty).joinToString(" · ")
            // Keep the whole VPN server name across the row.
            Column(
                Modifier.padding(horizontal = Gutter, vertical = 1.dp).fillMaxWidth().clip(groupShape(i, shown.size)).background(Ink.surface)
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                HistoryRow(Modifier.clearAndSetSemantics {
                    val route = ex?.title?.takeIf { t.server.isNotEmpty() && it != t.server }
                    contentDescription = historySummary(listOfNotNull(date, route, detail).joinToString(", "), t)
                }, label = {
                    if (t.exit == SpeedTest.ALL) Code("ALL", Ink.text) else Chip(ex)
                    Text(date, style = Type.body, color = Ink.text, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }) {
                    HistoryCols({ Text(mbps(t.down), style = Type.code.copy(fontSize = 16.sp, fontWeight = FontWeight.Medium), color = Ink.text) },
                        { Text(mbps(t.up), style = Type.code.copy(fontSize = 14.sp), color = Ink.text) },
                        { Text(if (t.idle > 0) "${t.idle}" else "—", style = Type.code.copy(fontSize = 14.sp), color = Ink.dim) })
                }
                Text(detail, style = Type.caption.copy(fontSize = 13.sp, lineHeight = 18.sp), color = Ink.dim, modifier = Modifier.clearAndSetSemantics {})
                together.forEach { m ->
                    val route = v.exits[m.exit]?.forTest(m)
                    val name = route?.name ?: m.exit
                    HistoryRow(Modifier.clearAndSetSemantics { contentDescription = historySummary(name, m) }, label = {
                        Chip(route)
                        Text(name, style = Type.caption.copy(fontSize = 13.sp), color = Ink.dim, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }) {
                        HistoryCols({ Text(mbps(m.down), style = Type.code.copy(fontSize = 13.sp), color = Ink.text) }, { Text(mbps(m.up), style = Type.code.copy(fontSize = 13.sp), color = Ink.text) },
                            { Text(if (m.idle > 0) "${m.idle}" else "—", style = Type.code.copy(fontSize = 13.sp), color = Ink.dim) })
                    }
                }
            }
        }
    }
}

/**
 * History's best download: every row that carries one route's own figure, a combined run's exits included. The run's own
 * row adds its routes up, and a History holding only combined runs is not empty.
 */
internal fun historyBest(tests: List<Stats.Test>): Stats.Test? = tests.filter { it.exit != SpeedTest.ALL }.maxByOrNull { it.down }

internal fun historySummary(label: String, test: Stats.Test): String {
    val ping = when {
        test.idle <= 0 -> "unavailable"
        test.idle == 1 -> "1 millisecond"
        else -> "${test.idle} milliseconds"
    }
    return "$label. Download ${mbps(test.down)} Mbps, upload ${mbps(test.up)} Mbps, ping $ping"
}

/** Keep the three readings together under the label at large font sizes or in a narrow pane. */
@Composable
private fun HistoryRow(modifier: Modifier = Modifier, label: @Composable RowScope.() -> Unit, readings: @Composable () -> Unit) =
    BoxWithConstraints(modifier.fillMaxWidth()) {
        val scale = LocalDensity.current.fontScale
        if (scale > 1f || maxWidth < 280.dp) {
            Column {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp), content = label)
                readings()
            }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp), content = label)
                Box(Modifier.widthIn(max = 168.dp)) { readings() }
            }
        }
    }

/** History's three number columns, right-aligned so heads and values line up. */
@Composable
private fun HistoryCols(down: @Composable () -> Unit, up: @Composable () -> Unit, ms: @Composable () -> Unit) = Row(verticalAlignment = Alignment.CenterVertically) {
    listOf(39f to down, 35f to up, 26f to ms).forEach { (w, c) -> Box(Modifier.weight(w), Alignment.CenterEnd) { c() } }
}

// ---- off, paused, consent --------------------------------------------------------------------------------------

@Composable
private fun StatsOff(hasData: Boolean, turnOn: () -> Unit, view: () -> Unit) = Screen(
    overline = if (hasData) "Recording off" else "Not set up", title = "Stats", sub = "",
) {
    item {
        Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Box(Modifier.size(64.dp).clip(RoundedCornerShape(22.dp)).background(Ink.surfaceTop), Alignment.Center) { Icon(Icons.stats, null, Modifier.size(32.dp), tint = Ink.text) }
            Text(if (hasData) "Stats are paused" else "See where your traffic goes", style = Type.title.copy(fontSize = 28.sp, lineHeight = 36.sp, fontWeight = FontWeight.Medium), color = Ink.text,
                modifier = tourAnchor(TourStop.StatsIntro))
            Text(
                if (hasData) "Nothing new is recorded. Statistics kept so far are still on this phone; delete them in Settings."
                else "Data per app and per route, time connected and speeds. Statistics aren't uploaded. Where you browse isn't recorded, except how much data goes to the websites you gave a route of their own.",
                style = Type.body.copy(fontWeight = FontWeight.Normal, lineHeight = 24.sp), color = Ink.dim,
            )
            listOf(Icons.phone to "Kept only on this phone", Icons.block to "No browsing history", Icons.deleteForever to "Delete it any time in Settings").forEach { (i, t) ->
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) { Icon(i, null, Modifier.size(20.dp), tint = Ink.dim); Text(t, style = Type.sub, color = Ink.text) }
            }
            Row(
                Modifier.height(48.dp).clip(RoundedCornerShape(24.dp)).background(Ink.accent).clickable(role = Role.Button, onClick = turnOn).padding(start = 18.dp, end = 24.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) { Icon(Icons.stats, null, Modifier.size(20.dp), tint = Ink.onAccent); Text(if (hasData) "Turn back on" else "Turn on stats", style = Type.body, color = Ink.onAccent) }
            if (hasData) LinkButton(Icons.history, "View saved statistics", view)
        }
    }
}

/** What turning stats on means, before anything is recorded. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StatsConsent(dismiss: () -> Unit, accept: () -> Unit) = ModalBottomSheet(dismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
    Column(Modifier.padding(start = 24.dp, end = 24.dp, bottom = 24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Keep statistics?", style = Type.title.copy(fontSize = 24.sp, lineHeight = 32.sp, fontWeight = FontWeight.Medium))
        listOf(
            Icons.phone to "Statistics stay on this phone. They are never uploaded.",
            Icons.clock to "Kept as hourly sums for today and the 8 days before, and as daily sums and time connected for 400 days (about 13 months). Your last 100 speed tests are kept, none older than 400 days. Apps are kept by their package name, with the name they show.",
            Icons.block to "We keep apps, websites you gave a route of their own, routes, bytes, times and speeds. Speed tests also save the server or node address when available. M-Lab sees the public IP address.",
            Icons.deleteForever to "Turn off or delete everything in Settings at any time.",
        ).forEach { (i, t) -> Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) { Icon(i, null, Modifier.size(24.dp), tint = Ink.dim); Text(t, style = Type.sub, color = Ink.text) } }
        SheetButtons("Not now", dismiss, "Turn on", accept, Modifier.padding(top = 8.dp))
    }
}
