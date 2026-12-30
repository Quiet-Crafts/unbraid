package app.unbraid.vpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.RemoteViews
import app.unbraid.APP
import app.unbraid.MainActivity
import app.unbraid.R
import app.unbraid.Unbraid
import app.unbraid.data.DIRECT
import app.unbraid.data.Setup
import app.unbraid.vpn.VpnState.Phase

/**
 * One route as a widget shows it. [live] false = saved but carrying nothing now (off, paused, connecting). A live VPN
 * route is [failing], [working] (on evidence only), or neither: not checked.
 */
data class WidgetRoute(val code: String, val name: String, val hue: Int, val apps: Int, val direct: Boolean, val live: Boolean, val failing: Boolean,
    /** Websites with this route as their own: a count only, never an address. */
    val sites: Int = 0, val working: Boolean = false,
    /** Failing because it has no tunnel at all: nothing could be checked. */
    val missing: Boolean = false,
    /** Listed in the live profile but not in use, even when the VPN is on. */
    val savedOnly: Boolean = false,
    /** Lists a rule sends here: a count only, never a name. */
    val lists: Int = 0) {
    internal fun uses(short: Boolean = false) = if (savedOnly) "" else usesLabel(apps, sites, short, lists)

    /** What the dot alone says on the board, for a live VPN route with no failure. */
    internal val check get() = if (working) "Working" else "Not checked"
}

/**
 * What the home-screen widgets show, worked out from the connection and the setup alone: nothing is measured for them.
 * Only what a bystander may see: no addresses, server names or app names.
 */
data class Glance(
    val phase: Phase = Phase.Off,
    /** False when every app goes Direct: running then connects, it doesn't protect. */
    val protects: Boolean = true,
    /** VPN routes in use known to work, of [total] known either way; Direct counts in neither. */
    val ok: Int = 0,
    val total: Int = 0,
    val profile: String? = null,
    val ts: Ts = Ts.None,
    /** While paused: when it resumes (epoch ms), 0 = by hand. */
    val until: Long = 0,
    val default: WidgetRoute? = null,
    /** Tailscale runs against the user's own control server (Headscale or another), not Tailscale's: the tag says HS. */
    val hs: Boolean = false,
    /** Other active and saved routes: failing ones first, then exits A to Z, Direct last. */
    val others: List<WidgetRoute> = emptyList(),
    /** VPN routes in use not known to work or fail: not checked yet on this network, or never (their check is off). */
    val unchecked: Int = 0,
    /** Connected on settings that won't open: every app is offline until the app opens them. */
    val held: Boolean = false,
    /** Of the failing routes, those with no tunnel at all ([WidgetRoute.missing]). */
    val missing: Int = 0,
    /** The tag is NetBird's: Tailscale isn't set up, or only NetBird is down. */
    val nb: Boolean = false,
    val pausedAbout: Boolean = false,
) {
    internal fun resumeTime(time: String, short: Boolean) = when {
        pausedAbout -> if (short) "About $time" else "Back on about $time"
        else -> if (short) "To $time" else "Back on at $time"
    }

    /** Tailscale (or NetBird, [nb]) as the tag shows it; [None] = not set up, no tag. */
    enum class Ts { None, Up, Down, Idle }
    val down get() = total - ok
    /** Every VPN route in use, known or not: what a count is out of, so an unchecked route never hides behind it. */
    val all get() = total + unchecked

    /** The count as a widget writes it: [short] where it shares a line; null = no count (nothing known yet, or no VPN route). */
    fun count(short: Boolean) = when {
        total == 0 -> null
        short -> "$ok/$all OK"
        unchecked > 0 -> "$ok/$all OK, $unchecked unchecked"
        else -> "$ok/$all routes OK"
    }

    /** The count as TalkBack says it: only checks that happened are claimed. */
    val spoken get() = when {
        total == 0 && unchecked > 0 -> ", routes not checked"
        total == 0 -> ""
        else -> ", $ok of $all routes working" + listOf(down - missing to "not answering", missing to "not connected", unchecked to "not checked")
            .filter { it.first > 0 }.joinToString("") { ", ${it.first} ${it.second}" }
    }

    /** Green only when every route in use is known to work; red when one fails; grey while some aren't checked. */
    val counted get() = when { down > 0 -> Count.Bad; unchecked > 0 -> Count.Unknown; else -> Count.Good }
    enum class Count { Good, Bad, Unknown }
}

/** What a route carries, in a widget's words: its apps, its websites and its lists, those it has. */
fun usesLabel(apps: Int, sites: Int, short: Boolean = false, lists: Int = 0) = listOfNotNull(
    (if (apps == 1) "1 app" else "$apps apps").takeIf { apps > 0 || sites + lists == 0 },
    // A tile is narrow: with apps beside them, websites are "sites" there.
    (if (short && apps > 0) (if (sites == 1) "1 site" else "$sites sites") else if (sites == 1) "1 website" else "$sites websites").takeIf { sites > 0 },
    (if (lists == 1) "1 list" else "$lists lists").takeIf { lists > 0 },
).joinToString(if (short) ", " else " · ")

/**
 * [vpn] and [setup] as the widgets show them, on network [net] ([AutoSwitch.Net.id]); [held]: the settings won't open.
 * A route works only on evidence: a check answered on this network and engine ([VpnState.passed]), or for a Tailscale
 * or NetBird exit, its client saying it runs.
 */
fun glance(vpn: VpnState, setup: Setup, net: Long? = null, held: Boolean = false, homePaused: Boolean = false): Glance {
    // What the store holds then are defaults, not the user's setup: none of it shows.
    if (held) return Glance(vpn.phase, until = if (vpn.phase == Phase.Paused) vpn.pausedUntil else 0, held = vpn.phase == Phase.On, pausedAbout = vpn.pausedAbout)
    val on = vpn.phase == Phase.On
    val tsDown = vpn.tsState in app.unbraid.ui.TS_DOWN
    // Evidence holds only for the engine running now, on the network the phone is on now (none: nothing works).
    val passed = vpn.passed?.takeIf { net != null && net != 0L && it.engine == vpn.engine && it.net == net }
    // A Tailscale exit as Tailscale reports it: true when its device is the exit in use and online, false when it is
    // offline, null while it says nothing of it: the engine still runs another exit for this route than the one saved (an
    // edit not applied yet, or refused), or Tailscale uses another device (a speed test, or not switched yet).
    fun exit(r: app.unbraid.data.Route) = vpn.servers[r.id]?.host?.takeIf { it == r.tsExit }
        ?.let { ip -> vpn.tsExitNodes.firstOrNull { it.ip == ip } }?.takeIf { vpn.tsState == "Running" }?.let { if (!it.online) false else if (it.inUse) true else null }
    // A NetBird exit as NetBird reports it, for the exit the engine runs for this route: true when it is the one installed
    // and a peer serving it is connected; null otherwise. Not connected isn't offline: with lazy connections an exit's
    // peer stays idle until traffic needs it.
    fun nbExit(r: app.unbraid.data.Route) = vpn.servers[r.id]?.host?.takeIf { it == r.nbExit }
        ?.let { id -> vpn.nb?.takeIf { it.running }?.exitNodes?.firstOrNull { it.id == id } }?.takeIf { it.selected && it.online }?.let { true }
    // Answered as saved now: a route saved since with another server or with its check off is not known to work.
    fun working(r: app.unbraid.data.Route) = on && when {
        r.tsExit != null -> net != null && exit(r) == true
        r.nbExit != null -> net != null && nbExit(r) == true
        else -> passed?.let { Health.answered(it, r) } == true
    }
    // No tunnel (its provider gave no server, or its own server has no keys).
    fun missing(id: String) = on && id !in vpn.servers
    // No tunnel, a failed check, a Tailscale exit without Tailscale or whose device is offline, or a NetBird exit that carries nothing.
    fun failing(id: String) = on && (missing(id) || id in vpn.stalled || id in vpn.notAnswering || id in vpn.dropping ||
        setup.route(id)?.takeIf { it.tsExit != null }?.let { tsDown || exit(it) == false || app.unbraid.ui.exitGone(vpn, it) != null } == true ||
        setup.route(id)?.takeIf { it.nbExit != null }?.let { app.unbraid.ui.exitDown(vpn, it) } == true)
    // Only websites whose rule applies count, as in the engine.
    val applied = app.unbraid.data.Sites.applied(setup, reported = vpn.tsSuffix)
    val active = setup.activeRoutes.map { it.id }.toSet()
    val ruled = setup.rules.filter { it.on }.map { it.to }
    fun row(id: String): WidgetRoute? {
        val apps = setup.apps.count { it.value == id }
        val sites = applied.count { it.value == id }
        val lists = ruled.count { it == id }
        val r = setup.route(id) ?: return if (id == DIRECT) WidgetRoute("", "Direct", 0, apps, direct = true, live = on, failing = false, sites = sites, lists = lists) else null
        // The name of an own server or a Tailscale device is the user's own: only its kind shows on a home screen.
        val name = if (r.imported) r.source else r.originalName
        if (id !in active) return WidgetRoute(r.code, name, r.hue, apps, direct = false, live = false, failing = false, savedOnly = true)
        val f = failing(id)
        val actual = if (on) setup.runningRoute(r, vpn.servers) else r
        return WidgetRoute(actual.code, if (actual === r) name else "Spare · ${actual.source}", r.hue, apps, direct = false,
            live = on, failing = f, sites = sites, working = !f && working(r), missing = missing(id), lists = lists)
    }
    val default = row(setup.defaultRoute)
    // A route is in use through its apps, through saved websites alone (applied or not), as another route's Via entry or
    // for a speed test: [Setup.activeRoutes] is all of them, and its tunnel is open either way. Direct is no route of it,
    // but its apps, websites and lists still get their row. Only the per-row website count is of applied ones.
    // Routes offers every saved route until there are profiles, then only the live profile's own.
    @OptIn(app.unbraid.data.SavedSites::class) val others = (active + setup.apps.values + setup.sites.values + ruled + setup.offered(null).map { it.id } - setup.defaultRoute)
        .mapNotNull(::row).sortedWith(compareBy({ !it.failing }, { it.direct }, { it.name.lowercase() }))
    val tunnels = (listOfNotNull(default) + others).filter { !it.direct && !it.savedOnly }
    val known = tunnels.filter { it.failing || it.working }
    val ts = when {
        !setup.tailscale -> Glance.Ts.None
        !on -> Glance.Ts.Idle
        vpn.tsState == "Running" -> Glance.Ts.Up
        tsDown -> Glance.Ts.Down
        else -> Glance.Ts.Idle
    }
    val nbTs = when {
        !setup.netbird -> Glance.Ts.None
        !on -> Glance.Ts.Idle
        vpn.nb?.running == true -> Glance.Ts.Up
        vpn.nb?.state == "failed" || vpn.nb?.retrying == true -> Glance.Ts.Down
        else -> Glance.Ts.Idle
    }
    val nb = nbTs != Glance.Ts.None && (ts == Glance.Ts.None || nbTs == Glance.Ts.Down && ts != Glance.Ts.Down)
    return Glance(
        vpn.phase, !setup.directOnly(tsDown, homePaused), known.count { it.working }, known.size, setup.profile,
        if (nb) nbTs else ts,
        if (vpn.phase == Phase.Paused) vpn.pausedUntil else 0, default, setup.home.tsControlUrl != null, others, if (on) tunnels.size - known.size else 0,
        missing = known.count { it.missing }, nb = nb, pausedAbout = vpn.pausedAbout,
    )
}

/** Allow 80 dp for "Pause 15 min" at 13 sp, beside the icon and the button's padding. */
internal fun shortWidgetAction(width: Int, fontScale: Float, health: Boolean): Boolean {
    // Health has a whole row. Routes and Board share theirs with the cookie and two gaps.
    val row = width - if (health) 28 else 24 + 42 + 10 + 8
    return row - 28 - 18 - 6 < 80 * fontScale
}

/** Whether the Status widget is too low for its badge, top line and network tag as well as the headline. */
internal fun compactStatus(height: Int) = height in 1..149

/** Layout of the Board widget profile row: whether the Profile prefix fits, and dp caps when scaled text would crowd the row. */
internal data class BoardProfileLayout(val showLabel: Boolean, val nameDp: Float? = null, val switchDp: Float? = null)

internal fun boardProfileLayout(width: Int, fontScale: Float): BoardProfileLayout {
    // Board card padding (24 dp) and profileRow horizontal padding (18 dp).
    val row = (width - 42).toFloat()
    val scale = fontScale.coerceAtLeast(1f)
    val labelWidth = 48f * scale + 8f
    val switchWidth = 40f * scale + 24f
    val minName = 60f * scale
    if (row >= labelWidth + minName + switchWidth) return BoardProfileLayout(showLabel = true)
    if (row >= minName + switchWidth) return BoardProfileLayout(showLabel = false)
    return BoardProfileLayout(showLabel = false, nameDp = minOf(13f * scale, 16f), switchDp = minOf(11f * scale, 14f))
}

/** Draws every home-screen widget from one [Glance]. The cards open the app; only Connect, Resume and Pause act from the home screen. */
object Widgets {
    // Ink tokens.
    private const val ACCENT = 0xFFFFA66B.toInt()
    private const val ON_ACCENT = 0xFF2A1A0F.toInt()
    private const val TINT = 0xFF3A2A1F.toInt()
    private const val GOOD = 0xFF8EE0A8.toInt()
    private const val BAD = 0xFFFF8A80.toInt()
    private const val BAD_TINT = 0xFF3A2222.toInt()
    private const val TOP = 0xFF2C3439.toInt()
    private const val SURFACE = 0xFF171B1E.toInt()
    private const val TEXT = 0xFFECEFF1.toInt()
    private const val DIM = 0xFF9AA5AD.toInt()
    private const val GROUND = 0xFF0F1214.toInt()
    private val HUES = intArrayOf(0xFFFFA66B.toInt(), 0xFF7CC4FF.toInt(), 0xFFC9A7FF.toInt(), 0xFF8EE0A8.toInt(), 0xFFFFD36B.toInt(), 0xFFFF9EBB.toInt(), 0xFF6BE3DC.toInt())

    /** A two-cell-tall widget's height in dp where the launcher doesn't say: for the previews. */
    private const val TYPICAL = 190

    /** Minutes the Pause button pauses for. */
    const val PAUSE = 15

    private val all = listOf(StatusWidget::class.java to ::small, HealthWidget::class.java to ::health, RoutesWidget::class.java to ::routes, BoardWidget::class.java to ::board)

    fun now() = glance(UnbraidVpn.state.value, Unbraid.store.setup.value, AutoSwitch.net.value?.id, Unbraid.store.unreadable.value, UnbraidVpn.wifiStatus.value.paused)

    /** Redraws every placed widget. */
    fun update(ctx: Context) {
        val m = AppWidgetManager.getInstance(ctx)
        val g = now()
        // Each placed widget gets the space its launcher gives it.
        for ((cls, draw) in all) for (id in m.getAppWidgetIds(ComponentName(ctx, cls)))
            m.updateAppWidget(id, draw(ctx, g, m.getAppWidgetOptions(id)))
    }

    /** What the widget picker shows for each widget: a typical setup, not the user's (Android 15 and later; earlier ones show the plain layout). */
    fun previews(ctx: Context) {
        if (Build.VERSION.SDK_INT < 35) return
        val m = AppWidgetManager.getInstance(ctx)
        fun r(code: String, name: String, hue: Int, apps: Int) = WidgetRoute(code, name, hue, apps, direct = false, live = true, failing = false, working = true)
        val g = Glance(Phase.On, true, 3, 3, "Home", default = r("NL", "Netherlands", 0, 0), others = listOf(r("IT", "Italy", 2, 2), r("US", "United States", 1, 3)))
        // Android limits how often previews may be set; a refusal only keeps the plain layout.
        for ((cls, draw) in all) runCatching { m.setWidgetPreview(ComponentName(ctx, cls), android.appwidget.AppWidgetProviderInfo.WIDGET_CATEGORY_HOME_SCREEN, draw(ctx, g, Bundle.EMPTY)) }
    }

    private val GHOSTS = intArrayOf(R.drawable.widget_chip_ghost_0, R.drawable.widget_chip_ghost_1, R.drawable.widget_chip_ghost_2, R.drawable.widget_chip_ghost_3, R.drawable.widget_chip_ghost_4, R.drawable.widget_chip_ghost_5, R.drawable.widget_chip_ghost_6)

    // A null colour clears the tint: a launcher reuses the views, so one set earlier would stay.
    private fun RemoteViews.bg(id: Int, color: Int?) = setColorStateList(id, "setBackgroundTintList", color?.let(ColorStateList::valueOf))
    private fun RemoteViews.tint(id: Int, color: Int?) = setColorStateList(id, "setImageTintList", color?.let(ColorStateList::valueOf))
    /** A status dot: filled in [color], or hollow (the ring carries its own grey). */
    private fun RemoteViews.dot(id: Int, color: Int?) { setImageViewResource(id, when (color) { null -> R.drawable.widget_ring; BAD -> R.drawable.widget_cross; else -> R.drawable.widget_dot }); tint(id, color) }
    private fun RemoteViews.show(id: Int, on: Boolean) = setViewVisibility(id, if (on) View.VISIBLE else View.GONE)

    private fun open(ctx: Context) = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
    private fun routesIntent(ctx: Context) = Intent(ctx, MainActivity::class.java).setAction(app.unbraid.WIDGET_ROUTES)

    /** The button: what it says ([short] in tight spaces), its icon and colours, and what it does (null = it opens the app). */
    private class Act(val label: String, val short: String, val icon: Int, val fill: Int, val ink: Int, val does: String?)

    private fun act(g: Glance) = when {
        g.held -> Act("Open $APP", "Open", R.drawable.ic_w_error, BAD_TINT, BAD, null)
        g.phase == Phase.On && g.down > 0 -> Act("View route", "View", R.drawable.ic_w_error, BAD_TINT, BAD, "routes")
        g.phase == Phase.On -> Act("Pause $PAUSE min", "Pause", R.drawable.ic_w_pause, TOP, TEXT, "pause")
        g.phase == Phase.Connecting -> Act("Connecting", "Starting", R.drawable.ic_w_power, TOP, DIM, null)
        g.phase == Phase.Paused -> Act("Resume", "Resume", R.drawable.ic_w_power, ACCENT, ON_ACCENT, "connect")
        else -> Act("Connect", "Connect", R.drawable.ic_w_power, ACCENT, ON_ACCENT, "connect")
    }

    private fun ink(g: Glance) = when (g.counted) { Glance.Count.Good -> GOOD; Glance.Count.Bad -> BAD; Glance.Count.Unknown -> DIM }

    internal fun headline(g: Glance) = when (g.phase) {
        Phase.On -> if (g.held) "Apps offline" else if (g.default?.direct == true || !g.protects) "Connected" else "Protected"
        Phase.Connecting -> "Connecting"
        Phase.Paused -> "Paused"
        Phase.Off -> if (g.protects) "Not protected" else "Off"
    }

    /** The line above the headline and its colour; [short] where the profile, Tailscale or NetBird share the line. */
    private fun status(ctx: Context, g: Glance, short: Boolean): Pair<String, Int> = when (g.phase) {
        Phase.On -> when {
            g.held -> "Settings won't open" to BAD
            g.all == 0 && g.others.any { it.savedOnly } -> ctx.getString(R.string.widget_none_active) to DIM
            g.all == 0 -> "No VPN routes" to DIM
            // Nothing known yet: no count, rather than one that calls unchecked routes OK.
            else -> (g.count(short) ?: if (short) "Not checked" else "Routes not checked") to ink(g)
        }
        Phase.Connecting -> (if (short) "Starting" else "Starting routes") to DIM
        Phase.Paused -> (if (g.until == 0L) "Until resumed" else g.resumeTime(android.text.format.DateFormat.getTimeFormat(ctx).format(java.util.Date(g.until)), short)) to ACCENT
        Phase.Off -> (if (short) "Off" else "VPN is off") to BAD
    }

    /** What every widget shares: the card's tap, the cookie, Tailscale and the button (its text is each layout's own). */
    private fun RemoteViews.common(ctx: Context, g: Glance, a: Act, spelled: Boolean = false) {
        val (color, icon) = when (g.phase) {
            Phase.On -> GOOD to R.drawable.ic_tile
            Phase.Connecting -> TOP to R.drawable.ic_tile
            Phase.Paused -> ACCENT to R.drawable.ic_w_pause
            Phase.Off -> BAD to R.drawable.ic_w_off
        }
        tint(R.id.cookie, color)
        setImageViewResource(R.id.cookieIcon, icon)
        tint(R.id.cookieIcon, if (color == TOP) TEXT else GROUND)
        show(R.id.ts, g.ts != Glance.Ts.None)
        dot(R.id.tsDot, when (g.ts) { Glance.Ts.Up -> GOOD; Glance.Ts.Down -> BAD; else -> null })
        setTextColor(R.id.tsText, when (g.ts) { Glance.Ts.Up -> TEXT; Glance.Ts.Down -> BAD; else -> DIM })
        val net = if (g.nb) "NetBird" else if (g.hs) "Headscale" else "Tailscale"
        // Spelled out where the tag has a line of its own; short where it shares one with the profile and the count.
        setTextViewText(R.id.tsText, if (spelled) net else if (g.nb) "NB" else if (g.hs) "HS" else "TS")
        val ts = when (g.ts) { Glance.Ts.Up -> ", $net connected"; Glance.Ts.Down -> ", $net not connected"; else -> "" }
        val routes = if (g.phase != Phase.On || g.held) "" else g.spoken
        val resume = if (g.phase == Phase.Paused && g.until != 0L) ". ${status(ctx, g, short = false).first}" else ""
        setContentDescription(android.R.id.background, "$APP: ${headline(g).lowercase()}$routes${g.profile?.let { ", profile $it" }.orEmpty()}$ts$resume. Open $APP")
        val open = open(ctx)
        setOnClickPendingIntent(android.R.id.background, open)
        val d = a.does
        setOnClickPendingIntent(R.id.actionArea, when {
            d == "routes" -> PendingIntent.getActivity(ctx, 4, routesIntent(ctx), PendingIntent.FLAG_IMMUTABLE)
            // A pause drops every connection: asked first, in a window of its own.
            d == "pause" -> PendingIntent.getActivity(ctx, 2, Intent(ctx, app.unbraid.ui.PauseActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            d == "connect" -> PendingIntent.getActivity(ctx, 3, Intent(ctx, app.unbraid.ui.ConnectActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            else -> open
        })
    }

    /** The header of the larger widgets: the state line, the headline, the profile tag and the labelled button. */
    private fun RemoteViews.head(ctx: Context, g: Glance, a: Act, options: Bundle, short: Boolean, tag: Boolean, health: Boolean = false) {
        common(ctx, g, a, spelled = health)
        val (line, color) = status(ctx, g, short)
        setTextViewText(R.id.over, line)
        setTextColor(R.id.over, color)
        setTextViewText(R.id.head, headline(g))
        show(R.id.profile, tag && g.profile != null)
        setTextViewText(R.id.profile, g.profile.orEmpty())
        // Off: the profile Connect will use, not one that is running.
        bg(R.id.profile, if (g.phase == Phase.Off) TOP else TINT)
        setTextColor(R.id.profile, if (g.phase == Phase.Off) DIM else ACCENT)
        bg(R.id.actionArea, a.fill)
        setImageViewResource(R.id.actionIcon, a.icon)
        tint(R.id.actionIcon, a.ink)
        val compact = shortWidgetAction(options.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, Int.MAX_VALUE), ctx.resources.configuration.fontScale, health)
        // Bound the button beside the cookie so even the short label can size itself to fit.
        if (!health) {
            if (compact) setViewLayoutWidth(R.id.actionArea, 96f, TypedValue.COMPLEX_UNIT_DIP)
            else setViewLayoutWidth(R.id.actionArea, ViewGroup.LayoutParams.WRAP_CONTENT.toFloat(), TypedValue.COMPLEX_UNIT_PX)
        }
        setTextViewText(R.id.action, if (compact) a.short else a.label)
        setContentDescription(R.id.actionArea, a.label)
        setTextColor(R.id.action, a.ink)
    }

    /** A route's chip: solid in its colour when live, red when failing, an outline when only saved, a dashed globe for Direct. */
    private fun RemoteViews.chip(r: WidgetRoute) {
        show(R.id.chipIcon, r.direct)
        show(R.id.chipSlash, !r.direct)
        show(R.id.chipCode, !r.direct)
        val hue = r.hue.mod(HUES.size)
        val color = if (r.failing) BAD else HUES[hue]
        setInt(R.id.chip, "setBackgroundResource", if (r.direct) R.drawable.widget_chip_direct else if (r.live) R.drawable.widget_chip else GHOSTS[hue])
        bg(R.id.chip, color.takeIf { r.live && !r.direct })
        if (r.direct) return
        setTextViewText(R.id.chipCode, r.code)
        for (id in intArrayOf(R.id.chipSlash, R.id.chipCode)) setTextColor(id, if (r.live) GROUND else color)
    }

    /** A route's name, chip and whether it works, into the views every route layout names alike. [word] spells the working state out. */
    private fun RemoteViews.route(ctx: Context, g: Glance, r: WidgetRoute, word: Boolean) {
        chip(r)
        setTextViewText(R.id.name, r.name)
        val (text, color) = when {
            r.savedOnly -> ctx.getString(R.string.widget_saved) to DIM
            r.missing -> "Not connected" to BAD
            r.failing -> "Not answering" to BAD
            !r.live -> (when (g.phase) { Phase.Paused -> "Paused"; Phase.Connecting -> "Starting"; else -> "Off" }) to DIM
            r.direct -> "No VPN" to DIM
            else -> (if (word) r.check else "") to DIM
        }
        if (!word) setContentDescription(R.id.name, if (text.isEmpty()) "${r.name}, ${r.check}" else r.name)
        setTextViewText(R.id.health, text)
        setTextColor(R.id.health, color)
        // Green only on evidence: a route not checked keeps the hollow ring.
        show(R.id.dot, !r.savedOnly)
        dot(R.id.dot, when { r.failing -> BAD; r.working -> GOOD; else -> null })
    }

    private fun small(ctx: Context, g: Glance, @Suppress("UNUSED_PARAMETER") options: Bundle) = RemoteViews(ctx.packageName, R.layout.widget_status).apply {
        val a = act(g)
        common(ctx, g, a)
        show(R.id.profile, g.profile != null)
        setTextViewText(R.id.profile, g.profile.orEmpty())
        setTextColor(R.id.profile, if (g.phase == Phase.Off) DIM else ACCENT)
        // How many routes work, out of all in use, as a bare count: green only when all do. Only while connected.
        show(R.id.count, g.phase == Phase.On && g.total > 0)
        setTextViewText(R.id.count, "${g.ok}/${g.all}")
        setTextColor(R.id.count, ink(g))
        bg(R.id.action, a.fill)
        setTextViewText(R.id.action, a.short)
        setTextColor(R.id.action, a.ink)
    }

    private fun health(ctx: Context, g: Glance, options: Bundle) = RemoteViews(ctx.packageName, R.layout.widget_health).apply {
        head(ctx, g, act(g), options, short = g.phase == Phase.Paused, tag = true, health = true)
        // A launcher's smallest two rows: without this the headline gets no height at all.
        val low = compactStatus(options.getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT, TYPICAL))
        show(R.id.badge, !low)
        show(R.id.over, !low)
        show(R.id.ts, !low && g.ts != Glance.Ts.None)
    }

    /** Every route as a tile, three to a line: the default first, the rest reached by scrolling. A tile is as tall as the widget leaves. */
    private fun routes(ctx: Context, g: Glance, options: Bundle) = RemoteViews(ctx.packageName, R.layout.widget_routes).apply {
        head(ctx, g, act(g), options, short = true, tag = true)
        val all = listOfNotNull(g.default) + g.others
        // The card's padding, the header and the gap under it; never less than a tile needs.
        val height = options.getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT, TYPICAL)
        val tile = (height - 24 - 44 - 10).coerceAtLeast(84)
        val items = RemoteViews.RemoteCollectionItems.Builder().setHasStableIds(true).setViewTypeCount(1)
        all.forEachIndexed { i, r ->
            items.addItem(i.toLong(), RemoteViews(ctx.packageName, R.layout.widget_tile).apply {
                route(ctx, g, r, word = true)
                val default = i == 0 && g.default != null
                setTextViewText(R.id.label, if (default) "Default" else r.uses(short = true))
                setInt(R.id.tile, "setBackgroundResource", when { default -> R.drawable.widget_seg_hero; i % 3 == 0 -> R.drawable.widget_seg_l; i % 3 == 2 || i == all.lastIndex -> R.drawable.widget_seg_r; else -> R.drawable.widget_seg_m })
                setViewLayoutHeight(R.id.tile, tile.toFloat(), android.util.TypedValue.COMPLEX_UNIT_DIP)
                setOnClickFillInIntent(R.id.cell, Intent())
            })
        }
        setRemoteAdapter(R.id.tiles, items.build())
        setPendingIntentTemplate(R.id.tiles, PendingIntent.getActivity(ctx, 2, routesIntent(ctx), PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
    }

    private fun board(ctx: Context, g: Glance, options: Bundle) = RemoteViews(ctx.packageName, R.layout.widget_board).apply {
        head(ctx, g, act(g), options, short = g.ts != Glance.Ts.None, tag = false)
        route(ctx, g, g.default ?: WidgetRoute("", "Not set", 0, 0, direct = true, live = false, failing = false), word = false)
        val items = RemoteViews.RemoteCollectionItems.Builder().setHasStableIds(true).setViewTypeCount(1)
        g.others.forEachIndexed { i, r ->
            items.addItem(i.toLong(), RemoteViews(ctx.packageName, R.layout.widget_row).apply {
                route(ctx, g, r, word = false)
                setTextViewText(R.id.label, r.uses())
                setOnClickFillInIntent(R.id.row, Intent())
            })
        }
        setRemoteAdapter(R.id.list, items.build())
        setPendingIntentTemplate(R.id.list, PendingIntent.getActivity(ctx, 1, routesIntent(ctx), PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        val profile = g.profile ?: "None"
        setTextViewText(R.id.profileName, profile)
        val profileLayout = boardProfileLayout(options.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, Int.MAX_VALUE), ctx.resources.configuration.fontScale)
        show(R.id.profileLabel, profileLayout.showLabel)
        setTextViewTextSize(R.id.profileName, if (profileLayout.nameDp != null) TypedValue.COMPLEX_UNIT_DIP else TypedValue.COMPLEX_UNIT_SP, profileLayout.nameDp ?: 13f)
        setTextViewTextSize(R.id.profileSwitch, if (profileLayout.switchDp != null) TypedValue.COMPLEX_UNIT_DIP else TypedValue.COMPLEX_UNIT_SP, profileLayout.switchDp ?: 11f)
        setContentDescription(R.id.profileRow, "${ctx.getString(R.string.widget_profile)} $profile, ${ctx.getString(R.string.widget_switch)}")
        setOnClickPendingIntent(R.id.defaultRow, PendingIntent.getActivity(ctx, 4, routesIntent(ctx), PendingIntent.FLAG_IMMUTABLE))
        setOnClickPendingIntent(R.id.profileRow, PendingIntent.getActivity(ctx, 3, routesIntent(ctx), PendingIntent.FLAG_IMMUTABLE))
        val off = g.phase == Phase.Off || g.profile == null
        bg(R.id.profileRow, if (off) SURFACE else TINT)
        setTextColor(R.id.profileName, if (off) TEXT else ACCENT)
    }
}

/**
 * Whether [intent] is a widget update Android itself sent: one of its own actions, and for an update the ids of widgets
 * placed for this provider ([placed]). The receivers stay exported, as Android needs, so another app can reach them: a
 * broadcast of its own would otherwise redraw every placed widget ([Widgets.update]).
 */
internal fun systemWidgetUpdate(action: String?, ids: IntArray?, placed: Set<Int>) = when (action) {
    AppWidgetManager.ACTION_APPWIDGET_UPDATE, ENABLE_AND_UPDATE -> ids != null && ids.any { it in placed }
    // Android's other widget actions: options-changed (a resize or move) and restored redraw; deleted, enabled and disabled do not.
    AppWidgetManager.ACTION_APPWIDGET_OPTIONS_CHANGED, AppWidgetManager.ACTION_APPWIDGET_DELETED,
    AppWidgetManager.ACTION_APPWIDGET_ENABLED, AppWidgetManager.ACTION_APPWIDGET_DISABLED,
    AppWidgetManager.ACTION_APPWIDGET_RESTORED -> true
    else -> false
}

/** The extra update some versions send for a first placement, instead of [AppWidgetManager.ACTION_APPWIDGET_UPDATE]. */
private const val ENABLE_AND_UPDATE = "android.appwidget.action.APPWIDGET_ENABLE_AND_UPDATE"

/** A home-screen widget that mirrors the connection: drawn by [draw] from the current [Glance]. */
abstract class GlanceWidget : AppWidgetProvider() {
    override fun onUpdate(ctx: Context, m: AppWidgetManager, ids: IntArray) = Widgets.update(ctx)
    // Resized or moved: drawn again for its new height.
    override fun onAppWidgetOptionsChanged(ctx: Context, m: AppWidgetManager, id: Int, options: android.os.Bundle) = Widgets.update(ctx)
    /** Another app's broadcast to this exported receiver does nothing: only Android's own widget updates redraw. */
    override fun onReceive(ctx: Context, intent: Intent) {
        val placed = runCatching { AppWidgetManager.getInstance(ctx).getAppWidgetIds(ComponentName(ctx, javaClass))?.toSet().orEmpty() }.getOrDefault(emptySet())
        if (systemWidgetUpdate(intent.action, intent.getIntArrayExtra(AppWidgetManager.EXTRA_APPWIDGET_IDS), placed)) super.onReceive(ctx, intent)
    }
}

/** 1x1: the status badge, the profile in use, and one action. */
class StatusWidget : GlanceWidget()

/** 2x2: how many routes work, with the profile in use and Tailscale. */
class HealthWidget : GlanceWidget()

/** 4x2: every route as a tile with whether it works, three to a line, the rest by scrolling. */
class RoutesWidget : GlanceWidget()

/** 4x3: every route in a scrolling list, and the profile in use. */
class BoardWidget : GlanceWidget()
