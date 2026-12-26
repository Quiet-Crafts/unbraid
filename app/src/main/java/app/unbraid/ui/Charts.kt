package app.unbraid.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.cos
import kotlin.math.sin

// Small Canvas charts for Stats. Route colours encode exits and nothing else;
// every chart carries a spoken summary, and draws in once with a spatial spring (snapped when animations are off).

/**
 * 0 → 1 once, on first composition: the draw-in for a chart. Taken with `by` and read only while drawing, so each frame
 * of it redraws the chart without composing it again.
 */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun drawIn(): State<Float> {
    val a = remember { Animatable(0f) }
    val spec = MaterialTheme.motionScheme.defaultSpatialSpec<Float>()
    LaunchedEffect(Unit) { a.animateTo(1f, spec) }
    return remember { derivedStateOf { a.value.coerceIn(0f, 1.05f) } }
}

/** Share by exit as a segmented ring with round ends and gaps. */
@Composable
fun Ring(parts: List<Pair<Float, Color>>, summary: String, size: Dp = 120.dp, stroke: Dp = 14.dp) {
    val p by drawIn()
    Canvas(Modifier.size(size).semantics { contentDescription = summary }) {
        val total = parts.sumOf { it.first.toDouble() }.toFloat().takeIf { it > 0 } ?: return@Canvas
        val w = stroke.toPx()
        val gap = if (parts.count { it.first > 0 } > 1) 14f else 0f
        var start = -90f
        parts.filter { it.first > 0 }.forEach { (v, c) ->
            val sweep = 360f * v / total
            drawArc(c, start + gap / 2, ((sweep - gap) * p).coerceAtLeast(0.1f), false, Offset(w / 2, w / 2), Size(this.size.width - w, this.size.height - w), style = Stroke(w, cap = StrokeCap.Round))
            start += sweep
        }
    }
}

/** A thin horizontal bar: [frac] of the track filled in [color]. */
@Composable
fun Meter(frac: Float, color: Color, modifier: Modifier = Modifier, height: Dp = 6.dp) {
    val p by drawIn()
    Canvas(modifier.height(height)) {
        val r = CornerRadius(size.height / 2)
        drawRoundRect(Ink.surfaceTop, cornerRadius = r)
        if (frac > 0) drawRoundRect(color, size = Size((size.width * frac.coerceIn(0f, 1f) * p).coerceAtLeast(size.height), size.height), cornerRadius = r)
    }
}

/** Columns of stacked parts (bottom first) with a 0…[max] scale in a 48 dp gutter; [selected] is drawn at full strength. */
@Composable
fun StackedBars(columns: List<List<Pair<Float, Color>>>, labels: List<String>, max: Float, scale: String, summary: String, selected: Int = -1, height: Dp = 120.dp) {
    val p by drawIn()
    val tm = rememberTextMeasurer()
    Column(Modifier.semantics { contentDescription = summary }) {
        Canvas(Modifier.fillMaxWidth().height(height)) {
            val gutter = 48.dp.toPx()
            val plotW = size.width - gutter
            val slot = plotW / columns.size
            val bw = minOf(24.dp.toPx(), slot * 0.6f)
            drawLine(Ink.line, Offset(0f, size.height), Offset(plotW, size.height), 1.dp.toPx())
            columns.forEachIndexed { i, parts ->
                var y = size.height
                val x = slot * i + (slot - bw) / 2
                val alpha = if (selected < 0 || i == selected) 1f else 0.55f
                val drawn = parts.filter { it.first > 0 }
                drawn.forEachIndexed { j, (v, c) ->
                    val h = size.height * v / max * p
                    val top = j == drawn.lastIndex
                    val path = Path().apply {
                        val r = 6.dp.toPx().coerceAtMost(h / 2)
                        val t = CornerRadius(if (top) r else 0f); val b = CornerRadius(if (j == 0) r else 0f)
                        addRoundRect(androidx.compose.ui.geometry.RoundRect(x, y - h, x + bw, y, topLeftCornerRadius = t, topRightCornerRadius = t, bottomRightCornerRadius = b, bottomLeftCornerRadius = b))
                    }
                    drawPath(path, c.copy(alpha = alpha))
                    y -= h
                }
            }
            label(tm, scale, Offset(size.width, 0f), end = true)
            label(tm, "0", Offset(size.width, size.height), end = true, above = true)
        }
        Row(Modifier.fillMaxWidth().padding(end = 48.dp, top = 6.dp)) {
            labels.forEachIndexed { i, l ->
                // Never onto a second line (a two-digit day in a month's narrow slot): the chart keeps one height for every period.
                Text(l, style = Type.code.copy(fontSize = 12.sp), color = if (i == selected) Ink.text else Ink.dim, modifier = Modifier.weight(1f), textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    maxLines = 1, softWrap = false, overflow = androidx.compose.ui.text.style.TextOverflow.Visible)
            }
        }
    }
}

/** Draws [text] with its top at [at]; [above]: with its bottom at [at], so large text never runs into what is under it. */
private fun DrawScope.label(tm: TextMeasurer, text: String, at: Offset, end: Boolean = false, color: Color = Ink.dim, size: Float = 12f, above: Boolean = false) {
    val l = tm.measure(text, TextStyle(fontFamily = Mono, fontSize = size.sp, color = color))
    drawText(l, topLeft = Offset(if (end) at.x - l.size.width else at.x - l.size.width / 2f, if (above) at.y - l.size.height else at.y))
}

/** Stacked areas of the last samples per exit (oldest left, now right) with an outline of the total and a 0…[cap] scale. */
@Composable
fun LiveArea(series: List<Pair<FloatArray, Color>>, cap: Float, unit: String, summary: String, height: Dp = 120.dp) {
    val tm = rememberTextMeasurer()
    val reveal by drawIn() // sweeps in from the left once, like every chart; new samples then update in place
    Canvas(Modifier.fillMaxWidth().height(height).semantics { contentDescription = summary }.drawWithContent { if (reveal >= 1f) drawContent() else clipRect(right = size.width * reveal) { this@drawWithContent.drawContent() } }.graphicsLayer {}) {
        val scale = "${scaleText(cap)} $unit"
        val top = tm.measure(scale, TextStyle(fontFamily = Mono, fontSize = 12.sp)).size.height + 4.dp.toPx()
        val w = size.width - 24.dp.toPx()
        val n = series.firstOrNull()?.first?.size ?: return@Canvas
        val acc = FloatArray(n)
        val x = { i: Int -> w * i / (n - 1) }
        val y = { v: Float -> size.height - (size.height - top) * (v / cap).coerceIn(0f, 1f) }
        series.forEach { (s, c) ->
            val path = Path().apply {
                moveTo(x(0), y(acc[0] + s[0]))
                for (i in 1 until n) lineTo(x(i), y(acc[i] + s[i]))
                for (i in n - 1 downTo 0) lineTo(x(i), y(acc[i]))
                close()
            }
            drawPath(path, c.copy(alpha = 0.85f))
            drawPath(path, Ink.hero, style = Stroke(1.dp.toPx()))
            for (i in 0 until n) acc[i] += s[i]
        }
        val outline = Path().apply { moveTo(x(0), y(acc[0])); for (i in 1 until n) lineTo(x(i), y(acc[i])) }
        drawPath(outline, Ink.text, style = Stroke(1.5.dp.toPx()))
        drawCircle(Ink.text, 4.dp.toPx(), Offset(w, y(acc[n - 1])))
        drawLine(Ink.line, Offset(0f, size.height), Offset(w, size.height), 1.dp.toPx())
        // Unit on the top label, as on the bar charts; a bare 0 at the bottom keeps clear of the now-dot.
        label(tm, scale, Offset(size.width, 0f), end = true)
        label(tm, "0", Offset(size.width, size.height), end = true, above = true)
    }
}

/** A scale value as a label: whole numbers plain, others with one decimal (2.5, 0.1). */
fun scaleText(v: Float): String = if (v == v.toInt().toFloat()) v.toInt().toString() else String.format(java.util.Locale.US, "%.1f", v)

/** A small line of recent values ending in a dot at "now". */
@Composable
fun Spark(values: FloatArray, color: Color, modifier: Modifier = Modifier, summary: String? = null) {
    val reveal by drawIn()
    Canvas(modifier.height(36.dp).then(if (summary != null) Modifier.semantics { contentDescription = summary } else Modifier).drawWithContent { if (reveal >= 1f) drawContent() else clipRect(right = size.width * reveal) { this@drawWithContent.drawContent() } }.graphicsLayer {}) {
        if (values.isEmpty()) return@Canvas
        val max = (values.maxOrNull() ?: 0f).coerceAtLeast(1f) * 1.15f
        val x = { i: Int -> size.width * i / (values.size - 1).coerceAtLeast(1) }
        val y = { v: Float -> size.height - size.height * v / max }
        val line = Path().apply { moveTo(x(0), y(values[0])); for (i in 1 until values.size) lineTo(x(i), y(values[i])) }
        val area = Path().apply { addPath(line); lineTo(size.width, size.height); lineTo(0f, size.height); close() }
        drawPath(area, color.copy(alpha = if (Ink.light) 0.2f else 0.10f))
        drawPath(line, color, style = Stroke(2.dp.toPx()))
        drawCircle(color, 3.5.dp.toPx(), Offset(size.width, y(values.last())))
    }
}

/**
 * How strongly a day with [hours] connected is drawn, in steps so neighbouring levels are told apart; null for a day
 * with (almost) none, which is drawn as an outlined empty cell instead.
 */
internal fun heatAlpha(hours: Float): Float? = when {
    hours < 0.05f -> null
    hours < 1f -> 0.35f
    hours < 3f -> 0.55f
    hours < 6f -> 0.75f
    else -> 1f
}

/**
 * One cell per day, oldest first, weeks as columns (Monday on top); negative = not yet (not drawn). [selected] is
 * outlined. Weekday letters on the left, month names above the week they start in.
 */
@Composable
fun Heatmap(hours: List<Float>, selected: Int, weekdays: List<String>, months: Map<Int, String>, summary: String, modifier: Modifier = Modifier) {
    val tm = rememberTextMeasurer()
    Canvas(modifier.fillMaxWidth().height(176.dp).semantics { contentDescription = summary }) {
        val weeks = (hours.size + 6) / 7
        // The labels' room follows their measured size, so large text pushes the cells aside instead of overlapping them.
        val text = TextStyle(fontFamily = Mono, fontSize = 12.sp)
        val textH = tm.measure("Jan", text).size.height
        val gap = 4.dp.toPx(); val left = maxOf(20.dp.toPx(), tm.measure("W", text).size.width + 10.dp.toPx()); val head = maxOf(18.dp.toPx(), textH + 2.dp.toPx())
        val cell = minOf((size.width - left - gap * (weeks - 1)) / weeks, (size.height - head - gap * 6) / 7)
        listOf(0, 2, 4, 6).forEach { r -> label(tm, weekdays[r], Offset(6.dp.toPx(), head + r * (cell + gap) + (cell - textH) / 2)) }
        months.forEach { (w, m) -> label(tm, m, Offset(left + w * (cell + gap) + tm.measure(m, TextStyle(fontFamily = Mono, fontSize = 12.sp)).size.width / 2f, 0f)) }
        hours.forEachIndexed { i, h ->
            if (h < 0) return@forEachIndexed
            val x = left + (i / 7) * (cell + gap); val y = head + (i % 7) * (cell + gap)
            val a = heatAlpha(h)
            if (a == null) {
                // No time connected: an outlined cell, not a faint fill that a few minutes could be mistaken for.
                drawRoundRect(Ink.line, Offset(x, y), Size(cell, cell), CornerRadius(cell * 0.28f), style = Stroke(1.5.dp.toPx()))
            } else drawRoundRect(Ink.tint(Ink.good, a), Offset(x, y), Size(cell, cell), CornerRadius(cell * 0.28f))
            if (i == selected) drawRoundRect(Ink.text, Offset(x, y), Size(cell, cell), CornerRadius(cell * 0.28f), style = Stroke(2.dp.toPx()))
        }
    }
}

/** Connected along the top, pauses on a thinner track below it, here and in the key. */
internal fun DrawScope.interval(x: Float, width: Float, paused: Boolean) {
    val h = size.height * if (paused) 0.3f else 0.6f
    drawRoundRect(if (paused) Ink.accent else Ink.good, Offset(x, if (paused) size.height - h else 0f), Size(width, h), CornerRadius(h / 2))
}

/** A day as a 24 h track; fractions of the day. */
@Composable
fun Timeline(spans: List<Triple<Float, Float, Boolean>>, summary: String) {
    val p by drawIn()
    Canvas(Modifier.fillMaxWidth().height(20.dp).semantics { contentDescription = summary }) {
        val r = CornerRadius(6.dp.toPx())
        drawRoundRect(Ink.surfaceTop, cornerRadius = r)
        spans.forEach { (a, b, paused) ->
            interval(size.width * a, (size.width * (b - a) * p).coerceAtLeast(2.dp.toPx()), paused)
        }
    }
}

private val TICKS = floatArrayOf(0f, 5f, 10f, 50f, 100f, 250f, 500f, 750f, 1000f)
/** The dial for several exits added up: the same spacing, reaching 5 Gbps. */
val COMBINED_TICKS = floatArrayOf(0f, 10f, 50f, 100f, 250f, 500f, 1000f, 2500f, 5000f)

/** Ookla-style non-linear position (0…1) of [mbps]: ticks evenly spaced, values interpolated between them. */
fun dialFraction(mbps: Float, ticks: FloatArray = TICKS): Float {
    for (i in 0 until ticks.size - 1) if (mbps <= ticks[i + 1]) return (i + (mbps - ticks[i]) / (ticks[i + 1] - ticks[i])) / (ticks.size - 1)
    return 1f
}

/**
 * The speed-test dial: a 270° arc filled in the exit's colour up to the reading, ticks and a needle. [mbps] is read
 * only while drawing, so a value animating every frame redraws the dial without recomposing anything.
 */
@Composable
fun Dial(mbps: () -> Float, color: Color, label: String, modifier: Modifier = Modifier, ticks: FloatArray = TICKS) {
    val tm = rememberTextMeasurer()
    val labels = remember(tm, ticks) { ticks.map { tm.measure(if (it >= 1000f) "${(it / 1000).toString().removeSuffix(".0")}k" else it.toInt().toString(), TextStyle(fontFamily = Mono, fontSize = 13.sp)) } }
    val reveal by drawIn() // the track sweeps in once, like every chart
    Canvas(modifier.size(300.dp).semantics { contentDescription = label }) {
        val m = mbps(); val f = dialFraction(m, ticks) * reveal.coerceAtMost(1f)
        val sw = 22.dp.toPx()
        val r = size.minDimension / 2 - sw / 2
        val c = center
        val box = Size(r * 2, r * 2); val tl = Offset(c.x - r, c.y - r)
        drawArc(Ink.surfaceTop, 135f, 270f * reveal.coerceAtMost(1f), false, tl, box, style = Stroke(sw, cap = StrokeCap.Round))
        if (f > 0.002f) drawArc(color, 135f, 270f * f, false, tl, box, style = Stroke(sw, cap = StrokeCap.Round))
        val angle = { frac: Float -> Math.toRadians((135.0 + 270.0 * frac)) }
        ticks.forEachIndexed { i, t ->
            val a = angle(dialFraction(t, ticks)); val rr = r - 40.dp.toPx(); val l = labels[i]
            drawText(l, if (t <= m) Ink.text else Ink.dim, alpha = reveal.coerceIn(0f, 1f), topLeft = Offset(c.x + rr * cos(a).toFloat() - l.size.width / 2f, c.y + rr * sin(a).toFloat() - l.size.height / 2f))
        }
        val a = angle(f.coerceIn(0f, 1f))
        val from = 18.dp.toPx(); val to = r - 62.dp.toPx()
        drawLine(Ink.text, Offset(c.x + from * cos(a).toFloat(), c.y + from * sin(a).toFloat()), Offset(c.x + to * cos(a).toFloat(), c.y + to * sin(a).toFloat()), 8.dp.toPx(), StrokeCap.Round)
        drawCircle(Ink.text, 9.dp.toPx(), c)
    }
}

/** Seven small columns of hours protected (0–12 h), today strongest; for the hub's Journal tile. */
@Composable
fun WeekMarks(hours: List<Float>, labels: List<String>, today: Int, summary: String) {
    val reveal by drawIn()
    // One spoken description with every day's hours, instead of seven bare letters.
    Row(Modifier.clearAndSetSemantics { contentDescription = summary }, horizontalArrangement = Arrangement.spacedBy(1.dp)) {
        hours.forEachIndexed { i, h ->
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Canvas(Modifier.width(12.dp).height(36.dp)) {
                    val r = CornerRadius(size.width / 2)
                    drawRoundRect(Ink.surfaceTop, cornerRadius = r)
                    val v = size.height * (h / 12f).coerceIn(0f, 1f) * reveal.coerceAtMost(1f)
                    if (v > 0) drawRoundRect(if (i == today) Ink.good else Ink.text.copy(alpha = 0.7f), Offset(0f, size.height - v), Size(size.width, v), r)
                }
                Text(labels[i], style = Type.code.copy(fontSize = 12.sp), color = if (i == today) Ink.text else Ink.dim)
            }
        }
    }
}

