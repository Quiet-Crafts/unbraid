@file:OptIn(app.unbraid.data.SavedSites::class) // removing a route takes its saved websites with it

package app.unbraid.ui

import androidx.compose.runtime.retain.retain
import app.unbraid.APP

import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import android.os.SystemClock
import android.provider.Settings
import android.content.Intent
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawOutline
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.border
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.material3.CircularWavyProgressIndicator
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.ripple
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.unit.Density
import androidx.graphics.shapes.Morph
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FloatingActionButtonMenu
import androidx.compose.material3.FloatingActionButtonMenuItem
import androidx.compose.material3.ToggleFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.MotionDurationScale
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.hideFromAccessibility
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.activity.compose.BackHandler
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import app.unbraid.BuildConfig
import app.unbraid.Unbraid
import app.unbraid.data.Updates
import app.unbraid.data.disguise
import app.unbraid.data.takeGraphemes
import app.unbraid.stats.SpeedTest
import app.unbraid.support.Nudges
import app.unbraid.data.AirVpn
import app.unbraid.data.AutoProtocol
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.MAX_PROFILES
import app.unbraid.data.Home
import app.unbraid.data.Ivpn
import app.unbraid.data.Mullvad
import app.unbraid.data.Nord
import app.unbraid.data.Profile
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Server
import app.unbraid.data.Sites
import app.unbraid.data.UDP443
import app.unbraid.data.WgPeer
import app.unbraid.data.builtIn
import app.unbraid.vpn.ExitReport
import app.unbraid.vpn.Health
import app.unbraid.vpn.NetMonitor
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.VpnState.Phase
import app.unbraid.vpn.usesLabel
import app.unbraid.vpn.vpnOn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch

private fun count(n: Int) = if (n == 1) "1 app" else "$n apps"

/** The apps the default card counts and shows: those on the default, less hidden system parts that follow it. */
internal fun defaultApps(apps: List<AppInfo>, setup: app.unbraid.data.Setup) =
    apps.filter { setup.routeOf(it.pkg) == setup.defaultRoute && (!it.system || it.pkg in setup.apps) }.map { it.pkg }

/**
 * The default route's app label: how many apps use the default route ([total], null before the app list may be read) and
 * how many of them chose it ([chosen]); the rest follow the default and move with it.
 */
internal fun defaultLabel(total: Int?, chosen: Int) = when {
    total == null -> "All other apps"
    chosen == 0 -> "All other apps · $total"
    else -> "${count(total)} · $chosen chosen"
}

/** The routes [through] what is being removed, which are blocked after it. */
internal fun throughText(through: List<String>, entry: String) =
    "${through.joinToString()} ${if (through.size == 1) "goes" else "go"} through $entry and will be blocked until you change Via.".takeIf { through.isNotEmpty() }

/** Asked before route removal: [chose] apps chose it (in use), and it also goes from the saved profiles [others]. */
internal fun removeText(chose: Int, others: List<String>, sites: Int = 0, through: List<String> = emptyList(), lists: Int = 0) = listOfNotNull(
    throughText(through, "this route"),
    if (chose == 0) "No app chose it." else "${if (chose == 1) "1 app chose it and follows" else "$chose apps chose it and follow"} the default route from now on.",
    sitesLose(sites),
    listsLose(lists),
    "It also goes from ${others.joinToString()}.".takeIf { others.isNotEmpty() },
    "You can add the route again, but not those choices.".takeIf { chose > 0 || sites > 0 || lists > 0 || others.isNotEmpty() },
).joinToString(" ")

/** Asked before route removal from profile [draft], not in use, where [chose] apps chose it; [elsewhere]: another profile or the setup in use lists it. */
internal fun dropText(draft: String, chose: Int, elsewhere: Boolean = true, removes: Boolean = false, sites: Int = 0, lists: Int = 0) = listOfNotNull(
    if (chose == 0) "No app in $draft chose it." else "In $draft, ${if (chose == 1) "1 app that chose it follows" else "$chose apps that chose it follow"} $draft's default route from now on.",
    sitesLose(sites),
    listsLose(lists),
    when { removes -> "No other profile lists this route, so it is removed."; elsewhere -> "The route stays for other profiles."; else -> "No other profile uses it." },
).joinToString(" ")

/** The sheet action that takes a route out of profile [draft]: the route itself goes when no other profile lists it ([removes]). */
internal fun dropLabel(draft: String, removes: Boolean) = if (removes) "Remove route" else "Remove from $draft"

/** What a switch the engine refused says, on Routes and on Apps: which profile it kept, when it kept one. */
internal fun switchFailedText(to: String, kept: String?) = "Couldn't switch to $to.${kept?.let { " $it is still in use." }.orEmpty()}"

/** Management may already have accepted a replacement key while the first map (and its DNS rules) still waits. */
internal fun Home.nbLoginRefused(nb: app.unbraid.vpn.NbStatus?) =
    nb?.needsLogin == true || nbRefused && !(nb?.state == "starting" && nb.registered)

/**
 * The warning on the card of a NetBird exit route this phone can't use until it signs in: signed out, or its server takes
 * it no longer ([nb]: the running client). Known without connecting; null otherwise.
 */
internal fun nbSignInWarning(home: Home, r: Route?, nb: app.unbraid.vpn.NbStatus? = null) = when {
    r?.nbExit == null -> null
    !home.netbirdReady -> "This phone isn't signed in to NetBird. This route is offline. Sign in under Settings › NetBird."
    home.nbLoginRefused(nb) -> "NetBird's server refused this phone. This route is offline. Sign in again under Settings › NetBird."
    else -> null
}

internal enum class RouteAlternative { Disguise, OpenVpnTcp }

/** What the sheet can offer on this route, even before the service stops trying other servers. */
internal fun Setup.routeAlternative(route: Route?, draft: Boolean, signedIn: Set<String>, airOpenVpn: Boolean): RouteAlternative? {
    if (draft || route == null || route.imported || route.via != null || route.loc.provider !in signedIn) return null
    return when (val p = route.loc.provider) {
        // Disguise doesn't work at either end of a Via.
        Mullvad.id, Ivpn.id -> RouteAlternative.Disguise.takeIf { disguise(p) == null &&
            activeRoutes.none { r -> r.via != null && listOf(r, route(r.via)).any { it?.imported == false && it.loc.provider == p } } }
        Nord.id, AirVpn.id -> RouteAlternative.OpenVpnTcp.takeIf { AutoProtocol.of(route) != "openvpn_tcp" && (p == Nord.id || airOpenVpn) }
        else -> null
    }
}

/**
 * The warning on a route's card: its Tailscale exit device is offline ([offline], the device's name), a provider route
 * the service stopped moving because no server works on this network ([stalled]), or an own server whose internet check
 * fails ([notAnswering]); null when none.
 */
internal fun routeWarning(stalled: Boolean, notAnswering: Boolean, offline: String? = null, proxy: Boolean = false, nbFailed: Boolean = false, tsDown: Boolean = false, gone: String? = null, alternative: Boolean = false) = when {
    offline != null -> "$offline is offline. Tap to choose another exit for this route."
    tsDown -> "Tailscale isn't connected. This route is offline. Check Tailscale in Settings."
    gone != null -> "$gone doesn't offer this exit node. This route is offline. Tap to choose another exit."
    nbFailed -> "NetBird couldn't connect. This route is offline. Check NetBird in Settings."
    stalled && alternative -> "Doesn't work on this network. Tap for another way to connect."
    stalled -> "Doesn't work on this network"
    notAnswering && proxy -> "Not answering. Check that its proxy app is running."
    notAnswering -> "Not answering. Check this server or choose Change location."
    else -> null
}

/** An unfinished saved key change may still be using a working tunnel. Only the account flag reaches the cards. */
internal fun ivpnKeyPending(account: String?) =
    account != null && runCatching { Ivpn.account(account).pending != null }.getOrDefault(false)

internal fun ivpnKeyNote(route: Route?, active: Boolean, pending: Boolean, vpn: VpnState): String? {
    if (!pending || !active || vpn.phase != Phase.On || route == null || route.imported || route.loc.provider != Ivpn.id) return null
    // A refusal applies to the account. A temporary failure on a different IVPN route needn't hide this one's note.
    val refused = vpn.stuck[Ivpn.id]
    if (refused == true || (refused == false && route.id !in vpn.servers) ||
        route.id in vpn.stalled || route.id in vpn.notAnswering) return null
    return "IVPN key change pending. $APP will retry if needed."
}

/**
 * The Mullvad routes whose tunnel the checks say stopped answering on network [net] ([app.unbraid.vpn.Health]): they are
 * excluded from exit checks. The result applies to the installed engine and network running Mullvad Disguise.
 */
internal fun mullvadFailures(vpn: VpnState, running: Setup?, net: Long?): Set<String> {
    if (running == null || running.disguise(Mullvad.id) != "shadowsocks" || vpn.phase != Phase.On) return emptySet()
    val checked = vpn.passed?.takeIf { it.engine == vpn.engine && it.net == net && it.net != 0L } ?: return emptySet()
    return running.activeRoutes.filter { route ->
        route.id in vpn.servers && !route.imported && route.loc.provider == Mullvad.id && Health.failed(checked, route)
    }.mapTo(HashSet()) { it.id }
}

/** A missed check alone can mean the phone lost service. Wait for the service to confirm the failure. */
internal fun ownFailures(vpn: VpnState, running: Setup?, net: Long?): Set<String> {
    if (running == null || vpn.phase != Phase.On || vpn.notAnswering.isEmpty()) return emptySet()
    val checked = vpn.passed?.takeIf { it.engine == vpn.engine && it.net == net && it.net != 0L } ?: return emptySet()
    return running.activeRoutes.filter { route ->
        route.imported && route.id in vpn.servers && route.id in vpn.notAnswering && Health.failed(checked, route)
    }.mapTo(HashSet()) { it.id }
}

/** A draft or a replacement under the same id has no warning from the running tunnel. */
internal fun ownWarning(lit: Boolean, route: Route?, failed: Set<String>, vpn: VpnState) =
    lit && route != null && route.id in failed && vpn.passed?.let { Health.failed(it, route) } == true

internal fun wifiSignInNotice(net: Long?, signInOn: Long?) =
    if (net != null && net == signInOn) "Android reports a Wi-Fi sign-in. Check the system notification." else null

/** The engine's [error] with the [blocked] server links by the name the user gave them (the engine says only their kind), and of many routes two names, so the reason stays in view. */
internal fun homeError(error: String, setup: Setup, blocked: List<String>): String {
    val routes = blocked.map { setup.route(it) ?: return error }
    val engine = "Traffic via ${routes.joinToString { it.relay?.kind ?: it.originalName }} is blocked. "
    if (!error.startsWith(engine)) return error
    val why = error.removePrefix(engine) // the first route's reason
    val first = routes.first()
    val names = routes.take(2).joinToString { it.name } + if (routes.size > 2) " and ${routes.size - 2} more" else ""
    return "Traffic via $names is blocked. " + (first.relay?.let { why.replaceFirst("config for ${it.kind} again", "config for ${first.name} again") } ?: why)
}

internal fun defaultAlert(id: String, running: Setup?, failed: Boolean, notice: String?) =
    if (failed && id == running?.defaultRoute && notice == null) "VPN on" to "⚠ Default route isn’t answering" else null

internal fun connectedHeader(saved: String, running: String?, active: Boolean, compact: Boolean): Pair<String, String> {
    val pause = "Tap to pause or disconnect"
    // A refused change can leave the saved and running defaults different.
    return when {
        active && saved == DIRECT && running == DIRECT -> "Connected" to if (compact) "Default · Direct" else "Default · Direct · $pause"
        saved == DIRECT || running == DIRECT -> "Connected" to pause
        else -> "Protected" to pause
    }
}

/**
 * Whether route [route], as saved now, is a Mullvad route whose location was changed from [previous], the route the
 * engine still runs. Its old exit report belongs to the location currently being replaced.
 */
internal fun mullvadLocationChanging(route: Route?, previous: Route?): Boolean =
    route != null && previous != null && !route.imported && !previous.imported && route.id == previous.id &&
        route.loc.provider == Mullvad.id && previous.loc.provider == Mullvad.id && route.loc != previous.loc

/**
 * Whether an exit's answer taken on server [was] still holds for [live]. An imported WireGuard peer has a key but no
 * provider IP: renaming it leaves its tunnel in place.
 */
internal fun sameExit(was: Server?, live: Server?) =
    was == live || was != null && live != null && live.ip.isEmpty() && live.publicKey.isNotEmpty() && was.copy(name = live.name) == live

internal fun currentExitReport(report: ExitReport?, vpn: VpnState, id: String, net: Long?, hidden: Boolean): ExitReport? =
    report?.takeIf { !hidden && vpn.phase == Phase.On && it.engine == vpn.engine && sameExit(it.server, vpn.servers[id]) && it.net == net }

/** Removing routes affects every profile. Count the one in use only once. */
internal fun Setup.removedSiteCount(gone: Set<String>) = sites.values.count { it in gone } +
    profiles.filter { it.name != profile }.sumOf { p -> p.sites.values.count { it in gone } }

/** A rule that is off goes too. Its list stays. */
internal fun Setup.removedListCount(gone: Set<String>) = rules.count { it.to in gone } +
    profiles.filter { it.name != profile }.sumOf { p -> p.rules.count { it.to in gone } }

internal fun sitesLose(n: Int) = if (n == 0) null else
    "${if (n == 1) "1 website rule is" else "$n website rules are"} removed. A broader website rule or a list can take over. Otherwise the app's route applies."

internal fun listsLose(n: Int) = when (n) {
    0 -> null
    1 -> "1 list rule is removed. What the list holds then follows the rules after it and each app's route."
    else -> "$n list rules are removed. What the lists hold then follows the remaining rules and each app's route."
}

internal fun missingSitesText(n: Int) =
    "${if (n == 1) "1 website is on a route that no longer exists, so it's" else "$n websites are on a route that no longer exists, so they're"} blocked. Remove ${if (n == 1) "it" else "them"}, or choose a route in Rules."

internal fun Setup.missingListRules() = rules.filter { it.on && !builtIn(it.to) && route(it.to) == null }

internal fun missingListsText(n: Int) =
    "${if (n == 1) "1 list uses" else "$n lists use"} a route that no longer exists. Traffic matching ${if (n == 1) "its rule" else "those rules"} is blocked. Choose a route in Rules, Lists."

/** Apps whose chosen route no longer exists: [n] of them, offline until they get another. */
internal fun missingAppsText(n: Int) =
    "${if (n == 1) "1 app uses a route that no longer exists, so it's" else "$n apps use a route that no longer exists, so they're"} offline. Choose a route for ${if (n == 1) "it" else "them"}."

/** The service's own line for apps on a route that no longer exists; Routes says it once, with a way to fix it. */
private val serviceMissingLine = "Apps on a route that no longer exists are blocked. Choose a route for them in $APP."

/**
 * The status line while paused: when it resumes ([time], null = only by hand), [about] when Android may wake it a
 * little later. The title already says Paused, so the time comes first and fits beside the power button.
 */
internal fun pausedLabel(time: String?, about: Boolean) = if (time == null) "Paused" else "Resumes ${if (about) "about " else "at "}$time"

internal fun pauseNote(lockdown: Boolean) =
    if (lockdown) "Blocking is on: every app, Direct apps included, is offline while paused."
    else "While paused, apps use your normal connection."

/** Asked before a new default ([to], null = Direct) moves [n] apps that follow the default. */
internal fun moveText(n: Int, to: String?) =
    "${if (n == 1) "1 app that follows" else "$n apps that follow"} the default will " + if (to == null) "use Direct. $DIRECT_RULES" else "move to $to."

/** Server name and, where the provider publishes it, its load: "nl1256 · 9% load". An own server has neither (its name is the route's). */
internal fun serverId(r: Route, s: Server): String? = if (r.imported) null else listOfNotNull(
    if (r.loc.provider == "nord") s.host.substringBefore('.') else s.name,
    "${s.load}% load".takeIf { s.load >= 0 && Providers.get(r.loc.provider)?.hasLoad == true },
).joinToString(" · ")

/** [r]'s line: where it exits. The route it goes through first is the entry tag beside it ([viaTag]), not words here. */
internal fun place(r: Route, live: Map<String, Server>, routes: List<Route> = emptyList()) =
    if (r.via != null && routes.none { it.id == r.via }) "Entry route removed" else where(r, live)

/** Routes [r] can go through first: one tunnel each, and listed by some profile (as apps are offered them), or its Via now. */
internal fun viaEntries(s: Setup, r: Route): List<Route> {
    // The setup in use counts even when no profile is (its profile deleted), as for Setup.unlisted.
    val listed = if (s.profiles.isEmpty()) null else s.live.own + s.saved.flatMap { it.own }
    return s.routes.filter { it.id != r.id && it.via == null && !it.meshExit && it.relay == null && it.socks5 == null && (listed == null || it.id in listed || it.id == r.via) }
}

/** Two routes through the same saved server can switch to different spares, or only one can switch. */
internal fun Setup.spareSuffix(r: Route, choices: List<Route>? = null): String {
    if (r.own == null || (choices ?: offered(null)).none { it.own == r.own && (it.spares != r.spares || it.fastestFirst != r.fastestFirst) }) return ""
    if (r.spare == null) return " · no spare"
    val names = r.spares.joinToString(", ") { id -> servers.firstOrNull { it.id == id }?.name ?: "unavailable" }
    val label = if (r.moreSpares.isEmpty()) "spare" else "spares"
    return " · $label $names" + if (r.fastestFirst) " · fastest first" else ""
}

private fun Route.choicePlace(): String = when {
    !imported -> listOfNotNull(loc.pinName ?: loc.city ?: originalName,
        NordGroups.firstOrNull { it.first != null && it.first == loc.group }?.second.takeIf { loc.provider == "nord" }).joinToString(" · ")
    else -> wg?.endpoint?.substringBeforeLast(':') ?: ss?.server ?: socks5?.let { "${it.host}:${it.port}" }
        ?: relay?.server ?: tsExit?.takeIf { tsName != null } ?: nbExit?.takeIf { nbName != null } ?: source
}

private fun reservedRouteName(name: String) = name.equals("Direct", true) || name.equals("Block", true) || name.equals("Blocked", true)

/** Qualify a menu label just far enough to tell it from the other choices. */
internal fun Setup.choiceCaption(r: Route, choices: List<Route>, base: (Route) -> String = { it.choiceName }): String {
    val name = base(r)
    val suffix = spareSuffix(r, choices)
    val same = choices.filter { it.id != r.id && base(it) == name && spareSuffix(it, choices) == suffix }
    if (same.isEmpty() && !reservedRouteName(name)) return name + suffix
    val place = r.choicePlace()
    val label = if (place == name) "$name · ${r.source}" else "$name · $place"
    val nearby = same.filter { it.choicePlace() == place }
    val qualified = if (nearby.isEmpty() || place == name) label else "$label · ${r.source}"
    return qualified + suffix + if (nearby.any { it.source == r.source }) " · ${r.id}" else ""
}

/**
 * The Via menu's names: route and provider. Two that read the same also get where they exit ("Netherlands · Nord ·
 * Amsterdam"), and when that is the same too, the profiles that list them ("Netherlands · Nord · Mobile").
 */
internal fun Setup.viaLabels(entries: List<Route>, profiles: List<Profile> = this.profiles): Map<String, String> {
    val short = { r: Route -> listOfNotNull(r.name, Providers.short(r.loc.provider).takeIf { !r.imported }).joinToString(" · ") }
    val tiers = listOf<(Route) -> String?>(
        { r -> "${r.name} · ${where(r, emptyMap())}" },
        { r -> profiles.filter { r.id in it.own && it.name.isNotBlank() }.joinToString(", ") { it.name }.ifEmpty { null }?.let { "${short(r)} · $it" } },
    )
    val names = entries.associate { it.id to short(it) + spareSuffix(it, entries) }.toMutableMap()
    for (tier in tiers) {
        val twice = names.values.groupingBy { it }.eachCount().filterValues { it > 1 }.keys.ifEmpty { break }
        entries.filter { names[it.id] in twice }.forEach { r -> tier(r)?.let { names[r.id] = it } }
    }
    entries.filter { r -> r.providerName != null || reservedRouteName(r.choiceName) ||
        entries.any { it.providerName != null && it.choiceName == r.choiceName } }.forEach { r ->
        names[r.id] = choiceCaption(r, entries)
    }
    return names
}

/** The entry route's code for the small tag after [r]'s line: null without a Via, "?" when the entry route is gone. */
internal fun viaTag(r: Route, routes: List<Route>): String? = r.via?.let { v -> routes.firstOrNull { it.id == v }?.code ?: "?" }

/** What TalkBack adds to the line, since the tag is decorative: ", via Netherlands, one tunnel". */
internal fun Setup.viaSpoken(r: Route): String = route(r.via)?.let { entry ->
    val choices = viaEntries(this, r)
    val label = if (entry.providerName != null) choiceCaption(entry, choices) { it.name } else entry.name + spareSuffix(entry, choices)
    ", via $label${if (r.viaNative) ", one tunnel" else ""}"
}.orEmpty()

/** The small outlined entry tag: mono code, or the bolt for "··"; red "?" when the entry route is gone. Same size at any text scale. */
@Composable
private fun ViaTag(tag: String, broken: Boolean) {
    val bad = broken || tag == "?"
    val ink = if (bad) Ink.bad else Ink.dim
    CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 1f)) {
        Row(Modifier.height(16.dp).border(1.dp, if (bad) Ink.bad else Ink.line, RoundedCornerShape(5.dp)).padding(horizontal = 4.dp).clearAndSetSemantics {}, verticalAlignment = Alignment.CenterVertically) {
            if (tag == "··") Icon(Icons.bolt, null, Modifier.size(10.dp), tint = ink)
            else Text(tag, style = Type.code.copy(fontSize = 10.sp, lineHeight = 12.sp), color = ink, maxLines = 1)
        }
    }
}

/** A route's line with its entry tag after it: the text ellipsises, the tag never. [spoken] is what TalkBack reads instead. */
@Composable
private fun PlaceLine(text: String, tag: String?, spoken: String, maxLines: Int, end: Boolean, broken: Boolean) {
    val line = @Composable { m: Modifier -> Text(text, style = Type.caption, color = Ink.dim, maxLines = maxLines, overflow = TextOverflow.Ellipsis, textAlign = if (end) TextAlign.End else null, modifier = m) }
    if (tag == null) line(Modifier) else Row(
        Modifier.clearAndSetSemantics { contentDescription = text + spoken }, verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = if (end) Arrangement.spacedBy(6.dp, Alignment.End) else Arrangement.spacedBy(6.dp),
    ) { line(Modifier.weight(1f, fill = false)); ViaTag(tag, broken) }
}

internal fun where(r: Route, live: Map<String, Server>) = when {
    r.wg != null -> r.wg.protocol
    r.ovpn != null -> "OpenVPN"
    r.ss != null -> "Shadowsocks"
    r.relay != null -> r.relay.kind
    r.socks5 != null -> if (r.socks5.allowUdp) "Proxy server" else "Proxy server · no UDP"
    r.tsExit != null -> "Tailscale exit node"
    r.nbExit != null -> "NetBird exit node"
    else -> listOfNotNull(
        r.source,
        NordGroups.firstOrNull { it.first != null && it.first == r.loc.group }?.second.takeIf { r.loc.provider == "nord" },
        (r.loc.pinName ?: r.loc.city ?: live[r.id]?.city?.ifBlank { null }).let { city ->
            if (r.providerName == null) city ?: r.loc.automaticLabel
            else listOfNotNull(r.loc.country?.takeUnless { it == city }, city).joinToString(" · ").ifEmpty { r.loc.automaticLabel }
        },
        when (Nord.tech(r.loc).takeIf { r.loc.provider == "nord" } ?: r.loc.protocol) {
            "openvpn_udp" -> "OpenVPN"
            "openvpn_tcp" -> "OpenVPN TCP"
            app.unbraid.data.AUTO_PROTOCOL -> if (app.unbraid.data.AutoProtocol.of(r) == "openvpn_tcp" && r.id in live) "Using OpenVPN TCP" else null
            else -> null
        },
    ).joinToString(" · ")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
/** [quiet]: no sheet, dialog or tour is open over the app (the support card waits for that). [openTailscale], [openNetbird]: Settings on that network, or on its Devices page. [openWifiProfiles]: Settings on Profiles by Wi-Fi. */
fun RoutesScreen(ui: Ui, connect: () -> Unit, leakSetup: () -> Unit, quiet: Boolean = true, openProxy: (String) -> Unit = {}, openProvider: (String) -> Unit = {}, openTailscale: (Boolean) -> Unit = {}, openNetbird: (Boolean) -> Unit = {}, openWifiProfiles: () -> Unit = {}, openPicker: (String) -> Unit) {
    val reveal = firstShow("routes")
    val context = LocalContext.current
    val openSettings = { action: String -> runCatching { context.startActivity(Intent(action)) } }
    val setup by ui.setup.collectAsStateWithLifecycle()
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    // The tailnet's devices, as the engine last reported them: the home row says how many are reachable from here.
    val tsDir by UnbraidVpn.tsDevices.flow.collectAsStateWithLifecycle()
    // The trusted Wi-Fi, as the running engine last published it: the home row says when the Home tunnel is paused.
    val wifi by UnbraidVpn.wifiStatus.collectAsStateWithLifecycle()
    // Whether this phone is signed in to Tailscale, judged as Settings judges it; read again as the engine reports.
    val tsStored by ui.tsStored.collectAsStateWithLifecycle()
    val tsSignIn by ui.tsSignIn.collectAsStateWithLifecycle()
    LaunchedEffect(setup.home.tailscale) { if (setup.home.tailscale) ui.checkTailscale() } // Ui reads it again as the state changes
    val apps by ui.apps.collectAsStateWithLifecycle()
    val disclosed by ui.disclosed.collectAsStateWithLifecycle()
    var sheet by rememberSaveable { mutableStateOf<Pair<String, String?>?>(null) }
    var renaming by retain { mutableStateOf<String?>(null) }
    // Profiles: the Manage page, the sheet ("" = new, else the name being edited), the note shown at the limit.
    var managing by rememberSaveable { mutableStateOf(false) }
    var profileSheet by rememberSaveable { mutableStateOf<String?>(null) }
    var sheetEmpty by rememberSaveable { mutableStateOf(false) }
    var full by rememberSaveable { mutableStateOf(false) }
    var adding by rememberSaveable { mutableStateOf(false) }
    var pickingWifi by rememberSaveable { mutableStateOf<String?>(null) }
    // What the Wi-Fi assign sheet says when the app refused the save it was asked for (cap reached, or name refused).
    var wifiSaveError by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(setup.perWifi) { if (!setup.perWifi) pickingWifi = null }
    val switching by ui.switching.collectAsStateWithLifecycle()
    val failed by ui.switchFailed.collectAsStateWithLifecycle()
    val notSwitched by app.unbraid.vpn.AutoSwitch.notSwitched.collectAsStateWithLifecycle()
    val netModel by app.unbraid.vpn.AutoSwitch.model.collectAsStateWithLifecycle()
    val switchTo = rememberProfileSwitch(ui)
    val addProfile = { empty: Boolean -> if (setup.profiles.size < MAX_PROFILES) { full = false; sheetEmpty = empty; profileSheet = "" } else full = true }
    var newName by retain { mutableStateOf("") } // may hold a password pasted by mistake: never in saved state
    val on = vpn.phase == Phase.On
    // A profile shown but not in use (a draft): the page shows its routes, the connection stays the live one's.
    val viewing by ui.viewing.collectAsStateWithLifecycle()
    val draft = viewing?.takeIf { n -> n != setup.profile && setup.profiles.any { it.name == n } }
    val appRoutes by ui.appRoutes.collectAsStateWithLifecycle()
    val shown = appRoutes.effective
    fun routeTitle(id: String) = shown.route(id)?.let { it.name + shown.spareSuffix(it) }
    val lit = on && draft == null
    // Without the installed-app list, a saved signer says nothing about which app is on the phone now.
    val hideApps = shown.apps.isNotEmpty() && (!disclosed || apps.none { it.identity != null })
    val byRoute = remember(shown, hideApps) { if (hideApps) emptyMap() else shown.apps.entries.groupBy({ it.value }, { it.key }) }
    val sitesBy = remember(shown, vpn.tsSuffix) { sitesBy(shown, vpn.tsSuffix) }
    val listsBy = remember(shown) { shown.rules.filter { it.on && it.list != UDP443 }.groupBy({ it.to }, { ruleName(shown, it) }) }
    val live = if (lit) vpn.servers else emptyMap()
    val actual = remember(shown, live) { shown.onSpares(live) }
    // A profile lists its own routes, and routes nothing uses yet (one just added), never another profile's.
    val hidden = remember(setup, draft) { setup.hiddenRoutes(draft) }
    // Direct and Block are built in: listed once an app, website or list uses them (the default has its own card).
    val exceptions = (shown.routes.map { it.id } + DIRECT + BLOCK).filter { it != shown.defaultRoute && it !in hidden && (!builtIn(it) || it in byRoute || it in sitesBy || it in listsBy) }
    val labels = remember(apps) { apps.associate { it.pkg to it.label } }
    // The default carries every app not sent elsewhere. Its card counts and shows them as the Apps list does by default:
    // hidden system parts (no icon to open) left out, unless one was given this route of its own.
    val defaultPkgs = remember(apps, shown) { defaultApps(apps, shown) }
    // Of those, the apps that chose the default: they stay when the default changes.
    val chosenDefault = defaultPkgs.count { !shown.follows(it) }
    // A new default moves the apps that follow the default: asked first when there are any, for the profile shown then.
    var confirmDefault by rememberSaveable { mutableStateOf<Pair<String, String?>?>(null) }
    fun makeDefault(id: String) { if (ui.moving(id) > 0) confirmDefault = id to appRoutes.profileName else ui.setDefault(id) }
    // A removal refused because the route carries a default: its sentence, and where that default lives ("" = in use).
    var refused by rememberSaveable { mutableStateOf<Pair<String, String>?>(null) }
    val refuse = { r: app.unbraid.data.CarriesDefault -> refused = r.text to (if (r.live) "" else r.profiles.first()) }
    // A removal asked for, waiting for the user's yes: the route's id.
    var removing by rememberSaveable { mutableStateOf<String?>(null) }
    var dropping by rememberSaveable { mutableStateOf<String?>(null) }
    val server = if (lit) vpn.servers[shown.defaultRoute] else null
    // Routes that no longer exist (damaged or older settings): said once on the page, with what fixes it.
    val missingApps = remember(shown, apps) {
        val missing = shown.appsOnMissing
        apps.filter { it.pkg in missing }
    }
    val missingSites = shown.sitesOnMissing
    val missingLists = shown.missingListRules()
    val shownError = vpn.error?.let { e ->
        listOf(serviceMissingLine.takeIf { missingApps.isNotEmpty() }, app.unbraid.vpn.Compiler.MISSING_DEFAULT.takeIf { shown.defaultMissing })
            .fold(homeError(e, setup, vpn.blocked)) { t, line -> if (line == null) t else t.replace(line, "") }.trim().ifEmpty { null }
    }
    val exits by ui.exits.collectAsStateWithLifecycle()
    // The network the phone is on: a report holds only for the network it was asked on too.
    val net by app.unbraid.vpn.AutoSwitch.net.collectAsStateWithLifecycle()
    val signInOn by NetMonitor.wifiSignInOn.collectAsStateWithLifecycle()
    // Tunnels that stopped answering on this network: not asked, and no address of theirs shows.
    val running = UnbraidVpn.running
    val failedMullvad = mullvadFailures(vpn, running, net?.id)
    val failedOwn = ownFailures(vpn, running, net?.id)
    val failedExits = failedMullvad + failedOwn + offlineTsExits(vpn, running)
    val defaultFailed = ownWarning(lit, setup.route(shown.defaultRoute), failedOwn, vpn)
    val changedMullvad: Set<String> = if (!lit) emptySet() else
        shown.activeRoutes.mapNotNullTo(HashSet()) { saved -> saved.id.takeIf { mullvadLocationChanging(saved, running?.route(saved.id)) } }
    val pendingMullvad = if (vpn.refused == setup.hashCode()) emptySet() else changedMullvad
    fun hidesExit(id: String) = id in failedExits || id in changedMullvad
    fun placeRoute(route: Route): Route =
        if (route.id in changedMullvad) running?.route(route.id)?.let { route.copy(loc = it.loc) } ?: route else route
    // Each exit is asked once its tunnels are up after a connect or a restart (a new server restarts them), then again
    // for any that didn't answer yet: a tunnel can take some seconds to carry traffic. Only while Routes is on screen;
    // leaving it stops the asking.
    val activeIds = remember(setup) { setup.activeRoutes.map { it.id } }
    // A speed test holds Tailscale's answer back (it may leave by another node meanwhile): asked again once the test ends.
    val testRun by app.unbraid.stats.SpeedTest.run.collectAsStateWithLifecycle()
    val testAll by app.unbraid.stats.SpeedTest.all.collectAsStateWithLifecycle()
    val testing = remember(testRun, testAll) { app.unbraid.stats.SpeedTest.testing }
    val life = LocalLifecycleOwner.current
    var asking by remember(on, vpn.engine, net?.id, failedExits, activeIds, testing, ui.exitRecovery) { mutableStateOf(on && ui.exitTriesLeft()) }
    LaunchedEffect(on, vpn.engine, net?.id, failedExits, activeIds, testing, ui.exitRecovery) {
        if (!on) return@LaunchedEffect
        life.repeatOnLifecycle(Lifecycle.State.STARTED) {
            delay(3_000)
            for (wait in listOf(10_000L, 20_000L, 40_000L)) { if (ui.checkExits() || !ui.exitTriesLeft()) break; delay(wait) }
            if (!ui.checkExits()) asking = false
        }
    }
    // A route with a tunnel says it is being checked until its first attempt ends, so its card keeps its size meanwhile
    // ([exitText]). A route that fails its checks, or whose location changed and isn't taken yet, says nothing of an
    // address: it isn't asked.
    val exitOf = { id: String ->
        val hidden = !lit || hidesExit(id)
        currentExitReport(exits[id], vpn, id, net?.id, hidden)
            ?: ExitReport(null, 0, vpn.engine, null, net?.id).takeIf { !hidden && id in vpn.servers }
    }
    val pendingOf = { r: ExitReport? -> r != null && r.ip == null && asking }
    // A Mullvad route that stopped answering, or one whose location changed and isn't taken yet: said on its card.
    val mullvadWarning = { id: String ->
        when {
            !lit -> null
            id in failedMullvad -> "Mullvad tunnel isn't answering"
            id in pendingMullvad -> "Changing location…"
            else -> null
        }
    }
    // Right after a sign-in, a provider's new key may not reach all its servers for a minute: say so instead of nothing.
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val ivpnAccount = accounts[Ivpn.id]
    val keyPending = remember(ivpnAccount) { ivpnKeyPending(ivpnAccount) }
    fun keyNote(route: Route?) = ivpnKeyNote(route, lit && route?.id in activeIds, keyPending, vpn)
    val airAccount = accounts[AirVpn.id]
    val airOpenVpn = remember(airAccount) { airAccount?.let(AirVpn::offersOpenVpn) == true }
    fun alternative(route: Route?) = setup.routeAlternative(route, draft != null, accounts.keys, airOpenVpn)
    fun warning(id: String, route: Route?, notAnswering: Boolean) =
        nbSignInWarning(shown.home, route, vpn.nb.takeIf { lit }) ?: routeWarning(
            lit && id in vpn.stalled, notAnswering, offlineExit(vpn, route)?.name?.takeIf { lit }, route?.socks5 != null,
            lit && nbFailed(vpn, route), lit && tsDown(vpn, route), exitGone(vpn, route)?.takeIf { lit }, alternative(route) != null,
        ) ?: mullvadWarning(id)
    val settingUp by produceState(emptySet<String>(), on, setup, accounts) {
        life.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                value = if (on) Providers.settingUp().filterTo(HashSet()) { p -> setup.activeRoutes.any { !it.imported && it.loc.provider == p } } else emptySet()
                if (value.isEmpty()) break
                delay(5_000)
            }
        }
    }
    val scroll = rememberLazyListState()
    var resumed by remember { mutableStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { resumed++ }
    val privateDns = remember(resumed) { context.privateDnsHost() }

    // The snooze ends while the screen may stay open: wake at its end, and look again on every return to the app.
    var tick by remember { mutableStateOf(0) }
    LaunchedEffect(Onboarding.leakUntil) {
        life.repeatOnLifecycle(Lifecycle.State.STARTED) {
            (Onboarding.leakUntil - System.currentTimeMillis()).takeIf { it > 0 }?.let { delay(it); tick++ }
        }
    }
    val leakDue = remember(resumed, tick, Onboarding.leak, Onboarding.leakUntil) { Onboarding.leakDue }
    val leakShown = leakDue && on && !(vpn.alwaysOn && (vpn.lockdown || setup.usesProxy))

    // One card slot at the top: a newer version first, otherwise (rarely) the support ask on a calm visit.
    val updates by ui.updates.collectAsStateWithLifecycle()
    val loaded by ui.updatesLoaded.collectAsStateWithLifecycle()
    val news = BuildConfig.UPDATE_CHECK && updates.enabled && Updates.showCard(updates, BuildConfig.VERSION_CODE)
    val nudges by Unbraid.nudges.collectAsStateWithLifecycle()
    val uncovered = quiet && sheet == null && profileSheet == null && pickingWifi == null && renaming == null && !managing && !adding
    val calm = uncovered && (vpn.phase == Phase.On || vpn.phase == Phase.Off) && vpn.error == null && switching == null && failed == null &&
        !full && draft == null && !news && !leakShown && privateDns == null && !Onboarding.consentFailed &&
        !Onboarding.tourPending && setup.testing.isEmpty() && !SpeedTest.testing
    // The ask counts once, when it is really on screen (the update state is known, the list is at its top). The visit then
    // keeps it (0 = not yet, 1 = counted, 2 = closed), but it shows only while the screen is calm.
    var visit by rememberSaveable { mutableIntStateOf(0) }
    val due = BuildConfig.SUPPORT_ASKS && (!BuildConfig.UPDATE_CHECK || loaded) && nudges?.let { Nudges.due(it, System.currentTimeMillis(), calm) } == true
    val support = BuildConfig.SUPPORT_ASKS && calm && visit != 2 && (visit == 1 || due)
    val onTop = scroll.firstVisibleItemIndex == 0
    LaunchedEffect(support && onTop && visit == 0) {
        if (support && onTop && visit == 0) { visit = 1; withContext(Dispatchers.IO) { Unbraid.nudge { Nudges.shown(it, System.currentTimeMillis()) } } }
    }

    // A connect the service hasn't taken up yet counts as on, so a second tap offers to stop instead of connecting again.
    val asked by UnbraidVpn.asked.collectAsStateWithLifecycle()
    val power = { if (vpnOn(vpn.phase, asked)) sheet = "power" to null else connect() }
    OnReselect(Tab.Routes) { if (managing) managing = false else scroll.animateScrollToItem(0) }
    BackHandler(managing) { managing = false }
    if (managing) {
        ProfilesPage(ui, setup, onBack = { managing = false }, onAdd = { addProfile(it) }, onEdit = { profileSheet = it })
    } else Box(Modifier.fillMaxSize().background(Ink.ground)) {
        val currentWifiLine = rememberCurrentWifiLine(setup, on, net, resumed)
        val fabEnd = LocalConfiguration.current.run { routesFabEndClearance(screenWidthDp, screenHeightDp, fontScale) }
        val notice = switching?.let { "To $it · apps reconnect for a moment" } ?: shownError ?: settingUp.takeIf { it.isNotEmpty() }?.let { ps ->
            "${ps.joinToString(" and ") { Providers.get(it)?.name ?: it }} is setting up your key. Its routes can take a minute to work"
        } ?: when {
            !on -> null
            failedMullvad.isNotEmpty() -> if (failedMullvad.size == 1) "A Mullvad route isn't answering" else "Mullvad routes aren't answering"
            pendingMullvad.isNotEmpty() -> "Changing Mullvad location…"
            else -> null
        }
        val connected = defaultAlert(shown.defaultRoute, running, defaultFailed, notice)
            ?: connectedHeader(setup.defaultRoute, running?.defaultRoute, lit, stackedRows())
        val scrollHeader = shortScreen()
        // On short screens the header itself can scroll out of sight.
        val headerVisible = uncovered && (!scrollHeader || onTop)
        BackHandler(adding) { adding = false }
        Box(Modifier.padding(end = fabEnd.dp).then(if (adding) Modifier.clearAndSetSemantics {} else Modifier)) {
            Screen(
                state = scroll,
                scrollHeader = scrollHeader,
                overline = "",
                overlineContent = { Status(vpn, switching != null, setup.activeRoutes.count { exitDown(vpn, it) }, connected.first == "Connected", headerVisible) },
                title = if (switching != null) "Switching" else when (vpn.phase) {
                    Phase.On -> connected.first
                    Phase.Paused -> "Paused"; Phase.Connecting -> "Connecting"; Phase.Off -> "Unprotected"
                },
                subColor = if (vpn.error != null) Ink.bad else Ink.dim,
                subLines = if (shownError == null) 2 else if (scrollHeader) Int.MAX_VALUE else 8, // read in full; a fixed title leaves room for the list
                sub = notice ?: when (vpn.phase) {
                    Phase.On -> connected.second
                    Phase.Paused -> if (vpn.lockdown) "Apps are offline (Block connections without VPN) · tap to resume" else "Apps skip the VPN · tap to resume"
                    Phase.Connecting -> "Setting up your routes"
                    Phase.Off -> "Tap to connect"
                },
                // Connected: offer pause or disconnect. Paused or off: one tap connects. The status text says "tap to …",
                // so tapping it does the same as the button.
                action = { PowerButton(vpn, busy = switching != null, visible = headerVisible) { power() } },
                onHeader = { power() },
                headerLabel = when (vpn.phase) { Phase.On, Phase.Connecting -> "Pause or disconnect"; Phase.Paused -> "Resume"; Phase.Off -> "Connect" },
            ) {
                if (news) item(key = "update") {
                    val release = updates.latest!!
                    AskCard("Update", "Version ${release.versionName} is out", "Install it from GitHub over this one. Your settings stay.", { ui.dismissUpdate(release.versionCode) }, "Dismiss") {
                        Primary("Download", { context.openUrl(Updates.DOWNLOAD) })
                    }
                } else if (support) item(key = "support") {
                    val done = { f: () -> Unit -> visit = 2; f() }
                    AskCard(
                        "Free and open source", "Support $APP",
                        "Made by one person. If it’s useful to you, there are a few ways to help on our website. Some provider links there earn us a commission; they’re marked. Everything stays free either way.",
                        { visit = 2 }, "Not now", footer = "We ask a few times a year.",
                    ) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            app.unbraid.support.Tips.sponsors?.let { url -> Pill("Ways to help", true) { done { context.openUrl(url) } } }
                            Pill("Browse providers", false) { done { context.openUrl(PROVIDERS_URL) } }
                        }
                        Secondary("Don’t ask again", { done { kotlin.concurrent.thread { Unbraid.nudge(Nudges::disable) } } }, color = Ink.dim)
                    }
                }
                privateDns?.let { host ->
                    item(key = "privateDns") {
                        PrivateDnsNote(host, Modifier.tap({ openSettings(Settings.ACTION_WIRELESS_SETTINGS) }))
                    }
                }
                // A switch the engine couldn't run: the last profile is back, said once, with Try again.
                failed?.let { f ->
                    item(key = "switchFailed") {
                        Notice(Icons.error, Ink.bad, switchFailedText(f.to, f.kept), "Try again", dismiss = { ui.switchFailed.value = null }, live = true) { switchTo(f.to) }
                    }
                }
                // The last switch by network that didn't happen, also when its notice was off or replaced, while it still holds.
                // Checked again on the tap: the phone may have left that network since the page was drawn.
                notSwitched?.takeIf { it.holds(setup, netModel) }?.let { ns ->
                    item(key = "notSwitched") {
                        Notice(Icons.error, Ink.bad, ns.why, "Switch", dismiss = { app.unbraid.vpn.AutoSwitch.notSwitched.value = null }, live = true) { if (ns.holds(ui.setup.value, app.unbraid.vpn.AutoSwitch.model.value)) switchTo(ns.profile) }
                    }
                }
                item(key = "profileLabel") {
                    wifiSignInNotice(net?.id, signInOn)?.let { text ->
                        Text(
                            text, style = Type.sub, color = Ink.text,
                            modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp).semantics { liveRegion = LiveRegionMode.Polite },
                        )
                    }
                    SectionLabel("Profile", tall = true) {
                        if (setup.profiles.size >= MAX_PROFILES) Text("$MAX_PROFILES of $MAX_PROFILES", style = Type.caption, color = Ink.dim, modifier = Modifier.padding(end = 4.dp))
                        if (setup.profiles.isNotEmpty()) Manage { managing = true }
                    }
                }
                item(key = "profiles") {
                    if (setup.profiles.isEmpty()) Row(Modifier.fillMaxWidth().padding(start = 24.dp, end = Gutter - 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Save this setup to switch back to it in one tap.", style = Type.sub, color = Ink.dim, modifier = Modifier.weight(1f))
                        Secondary("Save", { addProfile(false) }, color = Ink.text)
                    } else ProfileStrip(setup, switching, draft) { ui.choose(it) }
                }
                // Shown, not in use: nothing reconnects until Use.
                draft?.let { d ->
                    item(key = "useBar") {
                        UseBar(d, setup.profile, setup.profiles.first { it.name == d }.ready, onBack = { ui.view(null) }) { switchTo(d) }
                    }
                }
                currentWifiLine?.let { wl ->
                    item(key = "wifiLine") {
                        WifiLineRow(wl, onPick = { wifiSaveError = null; pickingWifi = it }, onFix = openWifiProfiles)
                    }
                }
                if (full && setup.profiles.size >= MAX_PROFILES) item(key = "full") {
                    Notice(Icons.layers, Ink.dim, "$MAX_PROFILES profiles is the most. Delete one to add another.", "Manage", dismiss = { full = false }, live = true) { full = false; managing = true }
                }
                item(key = "label") {
                    SectionLabel("Default route", tall = true)
                }
                item(key = "default") {
                    val route = setup.route(shown.defaultRoute)
                    val displayed = route?.let(::placeRoute)
                    // An empty profile has no default route yet: one to choose, never Direct by accident.
                    if (shown.defaultRoute.isEmpty()) NotSet { openPicker("default") }
                    else if (shown.defaultMissing) Notice(Icons.error, Ink.bad, "Your default route no longer exists. Choose one.", "Choose", live = true) { openPicker("default") }
                    else Rise("routes", 0, reveal) {
                        // The default is a route row of its own: its app icons, where it exits, and its chip, under the
                        // tour's anchor. Its outline and soft fill take the route's colour; Direct stays plain grey.
                        val tint = displayed?.let { if (lit) Ink.route(it.hue) else Ink.dim }
                        RouteRow(
                            // No icons when the app list can't be trusted, as the card before it showed none then.
                            ui, appRoutes.saved, actual, displayed, live, if (hideApps || !disclosed) emptyList() else defaultPkgs, labels, lit, RoundedCornerShape(24.dp),
                            exit = exitOf(shown.defaultRoute)?.takeIf { !exitDown(vpn, route) }?.let { it to pendingOf(it) },
                            keyNote = keyNote(route),
                            warning = warning(shown.defaultRoute, route, defaultFailed),
                            appsLabel = defaultLabel(defaultPkgs.size.takeIf { disclosed && !hideApps }, chosenDefault),
                            meta = displayed?.let { place(it, live, setup.routes) } ?: "Your normal connection",
                            outline = tint ?: Ink.line, soft = tint?.copy(alpha = 0.12f)?.compositeOver(Ink.surface),
                            extra = if (route != null && server != null) serverId(route, server) else null,
                            shared = shown.defaultRoute, modifier = Modifier.then(tourAnchor(TourStop.DefaultRoute)),
                        ) { sheet = shown.defaultRoute to appRoutes.profileName }
                    }
                }
                // Android refused the VPN: most often another VPN app holds Always-on.
                if (Onboarding.consentFailed && vpn.phase == Phase.Off) item(key = "consent") {
                    Notice(Icons.block, Ink.bad, "Android didn't start $APP's VPN. If another VPN is set to Always-on, turn that off in Android's VPN settings.", "Open Android VPN settings") {
                        openSettings(Settings.ACTION_VPN_SETTINGS)
                    }
                }
                // The leak-proof setup was snoozed: one quiet reminder once the snooze is over; closing it snoozes it again.
                if (leakShown) item(key = "leak") {
                    Notice(Icons.shield, Ink.accent, "Apps go online without $APP when it's off", "Set up", dismiss = { Onboarding.snoozeLeak() }, dismissLabel = "Not now", onAction = leakSetup)
                }
                if (missingApps.isNotEmpty()) item(key = "missingApps") {
                    Notice(Icons.error, Ink.bad, missingAppsText(missingApps.size), "Follow default", live = true) { missingApps.forEach { ui.followDefault(it, appRoutes.profileName) } }
                }
                if (missingSites.isNotEmpty()) item(key = "missingSites") {
                    Notice(Icons.error, Ink.bad, missingSitesText(missingSites.size), "Remove", live = true) { missingSites.forEach { ui.site(it, null) } }
                }
                if (missingLists.isNotEmpty()) item(key = "missingLists") {
                    Notice(Icons.error, Ink.bad, missingListsText(missingLists.size), if (missingLists.size == 1) "Remove rule" else "Remove rules", live = true) {
                        ui.editRules { it - missingLists.toSet() }
                    }
                }
                if (exceptions.isNotEmpty()) item(key = "exLabel") { SectionLabel("Exceptions", tall = true) }
                itemsIndexed(exceptions, key = { _, id -> id }) { i, id ->
                    val route = shown.route(id)
                    Rise("routes", i + 1, reveal) { RouteRow(
                        ui, appRoutes.saved, actual, route?.let(::placeRoute), live, byRoute[id].orEmpty(), labels, lit, groupShape(i, exceptions.size),
                        sites = sitesBy[id].orEmpty(), lists = listsBy[id].orEmpty(), hideApps = hideApps,
                        exit = if (route == null || exitDown(vpn, route)) null else exitOf(id)?.let { it to pendingOf(it) },
                        keyNote = keyNote(route),
                        warning = warning(id, route, ownWarning(lit, route, failedOwn, vpn)), blocked = id == BLOCK,
                    ) { sheet = id to appRoutes.profileName } }
                }
                if (hideApps) item(key = "verifyApps") {
                    Text("Open Rules to check saved app assignments.", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp))
                }
                // Nothing set apart yet: say what that means instead of leaving the page empty.
                if (!hideApps && shown.apps.values.all { it == shown.defaultRoute } && sitesBy.isEmpty() && listsBy.isEmpty() && shown.defaultRoute.isNotEmpty()) item(key = "allDefault") {
                    Text("Tap + to split apps", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(start = 24.dp, end = Gutter, top = 12.dp))
                }
                // One home is one row; with both, Tailscale's row and the Home tunnel's are drawn one under the other.
                val homes = homeRows(setup.home)
                // NetBird is a home of its own, drawn after the others.
                if (homes.isNotEmpty() || setup.home.netbird) item(key = "home") {
                    SectionLabel("Home network", tall = true)
                    homes.forEach { (tailscale, title) ->
                        // A sign-in Tailscale still waits for is what its row opens; otherwise its devices.
                        HomeRow(setup.home, tailscale = tailscale, title = title, lit = on, signIn = tailscale && tsShownSignIn(tsStored, tsSignIn, on && vpn.tsState == "NeedsLogin") == null, devices = tsDir?.takeIf { on }?.others, approval = on && vpn.tsState == "NeedsMachineAuth", paused = on && wifi.paused, wifiName = wifi.name) { openTailscale(it) }
                    }
                    if (setup.home.netbird) {
                        val nb = vpn.nb.takeIf { on }
                        val signIn = !setup.home.netbirdReady || setup.home.nbLoginRefused(nb)
                        // Settings has the sign-in and says what failed; otherwise a tap shows the devices.
                        val settings = signIn || nb?.state == "failed"
                        HomeRow(setup.home, tailscale = false, title = nb?.routes?.joinToString(", ")?.ifEmpty { null } ?: "Your NetBird network",
                            lit = nb?.running == true, signIn = settings, devices = null, approval = false, via = nbHomeLine(signIn, nb)) { openNetbird(it) }
                    }
                }
                if (setup.activeRoutes.count { !it.imported && it.loc.provider == "nord" } > 6) item(key = "note") {
                    InfoNote("Nord: 10 connections at most", NORD_INFO, Modifier.padding(start = 24.dp, end = Gutter))
                }
                if (fabEnd == 0) item(key = "fabSpace") { Spacer(Modifier.height(88.dp)) }
            }
        }
        if (adding) Box(Modifier.matchParentSize().background(Ink.ground.copy(alpha = 0.72f)).semantics { contentDescription = "Close add menu" }.clickable { adding = false })
        AddMenu(adding, { adding = it }, { adding = false; openPicker("") }, { adding = false; addProfile(false) }, Modifier.align(Alignment.BottomEnd))
    }

    sheet?.let { (id, profile) ->
        // A restored sheet still belongs to the profile that opened it.
        if (id != "power" && (profile != (draft ?: setup.profile) || profile != appRoutes.profileName)) {
            LaunchedEffect(Unit) { sheet = null }
            return@let
        }
        // Open in full, scrolling when taller than the screen: its actions are never below the edge.
        val state = fullSheet()
        val scope = rememberCoroutineScope()
        var closing by remember(id) { mutableStateOf(false) } // taps while the sheet slides away are ignored
        fun act(f: () -> Unit = {}) { if (closing) return; closing = true; f(); scope.launch { state.hide() }.invokeOnCompletion { sheet = null } }
        ModalBottomSheet({ sheet = null }, sheetState = state, containerColor = Ink.surface, contentColor = Ink.text) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 16.dp)) {
                Text(if (id == "power") "Pause or disconnect" else (if (id == DIRECT) "Direct" else if (id == BLOCK) "Block" else routeTitle(id)).orEmpty(), style = Type.title, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
                if (id == "power") {
                    SheetNote(pauseNote(vpn.lockdown), sub = true)
                    val what = if (vpn.lockdown) "Pause internet for" else "Pause"
                    listOf(5 to "5 minutes", 15 to "15 minutes", 60 to "1 hour").forEach { (m, label) -> SheetAction("$what $label") { act { ui.pause(m) } } }
                    // With Always-on, Android brings the VPN straight back: only its own page can turn it off.
                    if (vpn.alwaysOn) {
                        SheetAction("Turn off in Android settings") { act { openSettings(Settings.ACTION_VPN_SETTINGS) } }
                        SheetNote("Always-on is set, so Android keeps $APP running; it can only be turned off there.")
                    } else SheetAction("Disconnect", Ink.bad) { act { ui.disconnect() } }
                } else if (id == BLOCK) {
                    SheetNote(blockNote(BLOCK_SHEET, ui.inbound.collectAsStateWithLifecycle().value.choice, setup.prefs, vpn.lockdown), sub = true)
                    // Only where the local network bypasses the VPN is there something to choose (a setting of every profile).
                    if (setup.prefs.lan) SheetSwitch(BLOCK_LAN, blockLanSub(setup.prefs.blockLan, vpn.lockdown), setup.prefs.blockLan) { on -> ui.setPrefs { it.copy(blockLan = on) } }
                } else if (id == DIRECT) {
                    SheetNote(directSheetNote(vpn.lockdown), sub = true)
                    if (shown.defaultRoute != DIRECT) SheetAction("Make default") { act { makeDefault(DIRECT) } }
                } else {
                    shown.route(id)?.takeIf { it.providerName != null }?.let { r -> SheetNote(where(placeRoute(r), vpn.servers), sub = true) }
                    // In a profile not in use, a route the live setup uses too is copied first: nothing live changes.
                    SheetAction("Change location") { act { openPicker(ui.ownRoute(id)) } }
                    remember(setup, id, draft) { setup.locationChangeNote(id, draft) }?.let { SheetNote(it) }
                    shown.route(id)?.let { r ->
                        when (alternative(r)) {
                            RouteAlternative.Disguise -> SheetAction("VPN blocked? Try Disguise") { act { openProvider(r.loc.provider) } }
                            RouteAlternative.OpenVpnTcp -> SheetAction("VPN blocked? Try OpenVPN TCP under Protocol") { act { openPicker(id) } }
                            null -> Unit
                        }
                    }
                    if (id == shown.defaultRoute) SheetAction("Make Direct the default") { act { makeDefault(DIRECT) } }
                    // Editing a profile not in use never reaches what is shared: no rename, no removal of the route itself.
                    if (draft != null) {
                        if (id != shown.defaultRoute) {
                            SheetAction("Make default") { act { makeDefault(id) } }
                            SheetAction(dropLabel(draft, ui.dropRemoves(id)), Ink.bad) { act { dropping = id } }
                            SheetNote("Its apps in $draft will use its default route.")
                        }
                    } else {
                        setup.route(id)?.let { r -> SheetAction("Rename") { act { newName = if (r.imported) r.name else r.providerName.orEmpty(); renaming = id } } }
                    }
                    shown.route(id)?.let { r -> r.socks5?.let { p ->
                        context.packageManager.getLaunchIntentForPackage(p.packageName)?.let { open -> SheetAction("Open its proxy app") { act { runCatching { context.startActivity(open) } } } }
                        r.own?.let { own -> SheetAction("Proxy server settings") { act { openProxy(own) } } }
                    } }
                    // A Shadowsocks plugin carries TCP only: the engine sends nothing else through it.
                    if (actual.route(id)?.let { it.ss?.plugin != null || it.socks5?.allowUdp == false } == true) SheetNote("Calls and other UDP traffic don't go through this server.", sub = true)
                    // An own server may not reach the internet by design (a home network only): its check is the user's call.
                    setup.route(id)?.takeIf { draft == null && (it.wg != null || it.ovpn != null || it.ss != null || it.relay != null || it.socks5 != null) }?.let { r ->
                        val note = r.spares.firstNotNullOfOrNull { setup.spareRoute(r, it) }?.takeUnless { r.keyless }?.let {
                            when {
                                r.fastestFirst -> "Check which server answers fastest on connect and if the current one stops answering."
                                r.moreSpares.isNotEmpty() -> "If a server stops answering, try the next one in order."
                                else -> "If the main server stops answering, use ${it.name}."
                            }
                        }
                            ?: if (ownWarning(lit, r, failedOwn, vpn) && setup.servers.any { it.id == r.own && it.plainWireGuard && !it.junkPackets })
                                "Not answering. Try Junk packets in this server's settings."
                            else "Shows Not answering when this server stops reaching the internet. Turn off for a server that only reaches a private network."
                        SheetSwitch("Check internet access", note, r.checksInternet) { ui.setCheckInternet(id, it) }
                    }
                    if (draft == null && id != setup.defaultRoute) {
                        SheetAction("Make default") { act { makeDefault(id) } }
                        SheetAction("Remove route", Ink.bad) { act { ui.removeRouteRefused(id)?.let(refuse) ?: run { removing = id } } }
                        val others = setup.saved.filter { p -> p.name != setup.profile && id in p.own }.map { it.name }
                        SheetNote("Its apps will use the default route." + if (others.isEmpty()) "" else " It also goes from ${others.joinToString()}.")
                    }
                }
            }
        }
    }
    profileSheet?.let { editing ->
        ProfileSheet(setup, editing.ifEmpty { null }, sheetEmpty,
            onSave = { n, empty -> if (editing.isEmpty()) ui.newProfile(n, empty) else ui.renameProfile(editing, n); profileSheet = null },
            onDelete = { ui.forgetProfile(editing); profileSheet = null }, onDismiss = { profileSheet = null })
    }
    pickingWifi?.let { wifi ->
        val pickerState = remember(wifi, setup) { wifiAssignPicker(wifi, setup) }
        WifiAssignSheet(
            state = pickerState,
            onSave = { chosen ->
                // A save the app refused (the cap reached meanwhile, or a name kept as no rule) says why, sheet open.
                if (ui.setOnWifi(wifi, chosen)) {
                    pickingWifi = null
                    wifiSaveError = null
                } else wifiSaveError = wifiRuleSaveError(setup, wifi)
            },
            onDismiss = { pickingWifi = null; wifiSaveError = null },
            error = wifiSaveError,
        )
    }
    refused?.let { (text, where) ->
        // Nothing picks another default by itself: the user chooses one, here or in the profile that has it.
        Prompt("Choose another default first", "Choose default", {
            refused = null
            if (where.isNotEmpty()) ui.view(where)
            openPicker("default")
        }, { refused = null }) { Text(text, style = Type.sub) }
    }
    removing?.let { id ->
        val others = setup.saved.filter { p -> p.name != setup.profile && id in p.own }.map { it.name }
        Prompt("Remove ${routeTitle(id) ?: "this route"}?", "Remove", { removing = null; ui.removeRoute(id)?.let(refuse) }, { removing = null }, danger = true) {
            Text(removeText(setup.apps.values.count { it == id }, others, setup.removedSiteCount(setOf(id)),
                setup.routes.filter { it.via == id }.map { it.name }, setup.removedListCount(setOf(id))), style = Type.sub)
        }
    }
    dropping?.let { id ->
        val d = draft
        // Only while that profile is still shown; the prompt goes with it otherwise.
        val removes = ui.dropRemoves(id)
        val name = routeTitle(id) ?: "this route"
        if (d != null) Prompt(if (removes) "Remove $name?" else "Remove $name from $d?", "Remove", { dropping = null; ui.dropRoute(id) }, { dropping = null }, danger = true) {
            val elsewhere = setup.saved.any { p -> p.name != d && id in p.own } || (setup.profile == null && id in setup.live.own)
            Text(dropText(d, shown.apps.values.count { it == id }, elsewhere, removes, shown.sites.values.count { it == id }, shown.rules.count { it.to == id }), style = Type.sub)
        }
    }
    confirmDefault?.takeIf { it.second == appRoutes.profileName }?.let { (id) ->
        val name = if (id == DIRECT) null else routeTitle(id) ?: "this route"
        Prompt("Make ${name ?: "Direct"} the default?", "Make default", { ui.setDefault(id); confirmDefault = null }, { confirmDefault = null }) {
            Text(moveText(ui.moving(id), name), style = Type.sub)
            Text("Apps that chose a route keep it.", style = Type.sub)
            shown.route(id)?.socks5?.let { p ->
                Text("They are offline while the proxy isn't running." + if (p.allowUdp) "" else " Calls, video and other UDP don't work until you allow them in its settings.", style = Type.sub)
            }
        }
    }
    renaming?.let { id -> setup.route(id)?.let { r ->
        val imported = r.imported
        Prompt("Rename", "Save", { ui.renameRoute(id, newName); renaming = null }, { renaming = null },
            enabled = !imported || app.unbraid.data.Manual.cleanName(newName, 40).isNotEmpty()) {
            DialogField(newName, { newName = if (imported) it.asServerName() else it },
                if (imported) "Name" else "Name (optional)", if (imported) "e.g. Home VPS" else r.loc.label)
        }
    } }
}

/** A card on Routes (and on Apps, for the whole setup's refusals) that asks for one thing: [action] does it, [dismiss] (when given) puts it away. */
@Composable
internal fun Notice(
    icon: androidx.compose.ui.graphics.vector.ImageVector, tint: Color, text: String, action: String,
    dismiss: (() -> Unit)? = null, dismissLabel: String = "Dismiss", live: Boolean = false, onAction: () -> Unit,
) = Row(
    // [live]: TalkBack reads it out when it appears (a failure the user didn't tap for).
    Modifier.then(if (live) Modifier.semantics { liveRegion = LiveRegionMode.Polite } else Modifier).padding(horizontal = Gutter, vertical = 8.dp).fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(Ink.surface)
        .border(1.dp, Ink.line, RoundedCornerShape(20.dp)).padding(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
) {
    // At large text the action moves under the text, which keeps the card's width.
    val large = LocalDensity.current.fontScale >= 1.5f
    Icon(icon, null, Modifier.size(22.dp), tint = tint)
    Column(Modifier.weight(1f).padding(vertical = 8.dp), horizontalAlignment = Alignment.End) {
        Text(text, style = Type.sub, color = Ink.text, modifier = Modifier.fillMaxWidth())
        if (large) Secondary(action, onAction)
    }
    if (!large) Secondary(action, onAction)
    dismiss?.let { IconTap(Icons.close, dismissLabel, it, tint = Ink.dim) }
}

/** A card on Routes that asks or tells one thing: [buttons] under the text, [onClose] puts it away. */
internal val NORD_INFO = Info("Routes", "Nord's limit", "Nord allows 10 connections per account; each active location uses one.")

@Composable
private fun AskCard(overline: String, title: String, text: String, onClose: () -> Unit, closeLabel: String, footer: String? = null, buttons: @Composable () -> Unit) = Column(
    Modifier.padding(horizontal = Gutter, vertical = 8.dp).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink.surface)
        .border(1.dp, Ink.line, RoundedCornerShape(28.dp)).padding(start = 20.dp, end = 4.dp, top = 4.dp, bottom = 8.dp),
    verticalArrangement = Arrangement.spacedBy(6.dp),
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(overline.uppercase(), style = Type.overline, color = Ink.accent, modifier = Modifier.weight(1f))
        IconTap(Icons.close, closeLabel, onClose, size = 48.dp, tint = Ink.dim)
    }
    Column(Modifier.padding(end = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = Type.title, color = Ink.text)
        Text(text, style = Type.sub, color = Ink.dim)
        buttons()
        footer?.let { Text(it, style = Type.caption, color = Ink.dim) }
    }
}

/** A card button as a pill, 48 dp high: filled for the main one, outlined for the other. */
@Composable
private fun Pill(text: String, filled: Boolean, onClick: () -> Unit) = Box(
    Modifier.height(48.dp).clip(RoundedCornerShape(24.dp)).then(if (filled) Modifier.background(Ink.accent) else Modifier.border(1.dp, Ink.line, RoundedCornerShape(24.dp)))
        .tap(onClick, role = Role.Button).padding(horizontal = 20.dp),
    Alignment.Center,
) { Text(text, style = Type.title.copy(fontWeight = androidx.compose.ui.text.font.FontWeight.Medium), color = if (filled) Ink.onAccent else Ink.text) }

/** A switch row in a route's sheet; the whole row toggles. */
@Composable
private fun SheetSwitch(title: String, sub: String, on: Boolean, onChange: (Boolean) -> Unit) = Row(
    Modifier.fillMaxWidth().heightIn(min = 56.dp).toggleable(on, role = Role.Switch, onValueChange = onChange).padding(horizontal = 24.dp, vertical = 8.dp),
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp),
) {
    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, style = Type.body, color = Ink.text)
        Text(sub, style = Type.caption, color = Ink.dim)
    }
    Toggle(on)
}

@Composable
private fun SheetNote(text: String, sub: Boolean = false) =
    Text(text, style = if (sub) Type.sub else Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = if (sub) 8.dp else 0.dp))

@Composable
private fun SheetAction(text: String, color: Color = Ink.text, onClick: () -> Unit) = Box(
    Modifier.fillMaxWidth().heightIn(min = 56.dp).tap(onClick).padding(horizontal = 24.dp),
    contentAlignment = Alignment.CenterStart,
) { Text(text, style = Type.body, color = color) }

internal fun VpnState.listedTsExit(ip: String? = tsRouting?.exit) =
    if (ip == null) null else tsExitNodes.firstOrNull { it.ip == ip || sameIpv6(it.ip6, ip) }

/**
 * The Tailscale exit device route [r] goes through now, when Tailscale is running and says that device is offline: its
 * apps get no internet (nothing leaks) until it is back or the route gets another exit. Null otherwise.
 */
internal fun offlineExit(vpn: VpnState, r: Route?) = r?.tsExit?.takeIf { vpn.tsState == "Running" && vpn.servers[r.id]?.host == it }
    ?.let { vpn.listedTsExit(it) }?.takeIf { !it.online }

/** All routes through the installed exit lose their address together when the device goes offline. */
internal fun offlineTsExits(vpn: VpnState, running: Setup?): Set<String> =
    vpn.tsRouting?.routes.orEmpty().filterTo(HashSet()) { offlineExit(vpn, running?.route(it)) != null }

/** Tailscale states in which it carries nothing until someone acts. */
internal val TS_DOWN = setOf("NeedsLogin", "NeedsMachineAuth", "InUseOtherUser", "Stopped")

/** Route [r] runs through a Tailscale exit node in the engine now while Tailscale is signed out or stopped: its apps get no internet. */
internal fun tsDown(vpn: VpnState, r: Route?) = r?.tsExit != null && vpn.servers[r.id]?.host == r.tsExit && vpn.tsState in TS_DOWN

/**
 * Route [r] runs through a NetBird exit node in the engine now while NetBird reports it failed (a refused sign-in) or can't
 * reach its server: its apps get no internet. Not from a node's online flag: a working peer may connect only on its first packet.
 */
internal fun nbFailed(vpn: VpnState, r: Route?) = r?.nbExit != null && vpn.servers[r.id]?.host == r.nbExit && (vpn.nb?.state == "failed" || vpn.nb?.retrying == true)

/**
 * "NetBird" or "Tailscale" when route [r] runs through an exit node that one, running, doesn't list: it was removed, or
 * this phone may not use it. A Tailscale device typed by its name isn't judged, nor any while the engine stops: the list is
 * emptied first, with [VpnState.tsRouting].
 */
internal fun exitGone(vpn: VpnState, r: Route?): String? = when {
    r == null -> null
    r.nbExit != null -> "NetBird".takeIf { vpn.servers[r.id]?.host == r.nbExit && vpn.nb?.running == true && vpn.nb.exitNodes.none { it.id == r.nbExit } }
    r.tsExit != null && (app.unbraid.data.Filters.IPV4.matches(r.tsExit) || ':' in r.tsExit) -> "Tailscale".takeIf {
        vpn.servers[r.id]?.host == r.tsExit && vpn.tsState == "Running" && vpn.tsRouting != null && vpn.listedTsExit(r.tsExit) == null }
    else -> null
}

/** One IPv6 address however it is written: a restored file's may differ from the engine's. Both are literals, so nothing is looked up. */
private fun sameIpv6(listed: String, saved: String) = ':' in listed && ':' in saved &&
    runCatching { java.net.InetAddress.getByName(listed) == java.net.InetAddress.getByName(saved) }.getOrDefault(false)

/** Route [r]'s exit node or its network carries nothing now, as its card says. */
internal fun exitDown(vpn: VpnState, r: Route?) = offlineExit(vpn, r) != null || tsDown(vpn, r) || nbFailed(vpn, r) || exitGone(vpn, r) != null

/** The header line while connected: how long, or how many routes wait for their exit device ([waiting]). */
internal fun connectedLabel(elapsed: String, waiting: Int, connectedTitle: Boolean = false): String {
    val detail = if (waiting == 0) elapsed else "${if (waiting == 1) "1 route" else "$waiting routes"} waiting"
    return if (connectedTitle) detail else "Connected · $detail"
}

/** Header overline. Owns the once-a-second clock so that tick recomposes only this line, not the whole screen. */
@Composable
private fun Status(vpn: VpnState, switching: Boolean, waiting: Int, connectedTitle: Boolean, visible: Boolean) {
    val on = vpn.phase == Phase.On
    val life = LocalLifecycleOwner.current
    val ticking = visible && on && !switching && waiting == 0
    val now by produceState(System.currentTimeMillis(), ticking) {
        if (ticking) life.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) { value = System.currentTimeMillis(); delay(1000) }
        }
    }
    val elapsed = ((now - vpn.since) / 1000).coerceAtLeast(0).let { "%02d:%02d:%02d".format(it / 3600, it / 60 % 60, it % 60) }
    val label = if (switching) "Switching profile" else when (vpn.phase) {
        Phase.On -> connectedLabel(elapsed, waiting, connectedTitle)
        Phase.Connecting -> "Connecting"
        Phase.Off -> "Not connected"
        Phase.Paused -> pausedLabel(vpn.pausedUntil.takeIf { it > 0 }?.let { java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(it)) }, vpn.pausedAbout)
    }
    // Two lines rather than a cut: the time a pause ends is the one thing this line must show.
    Text(label.uppercase(), style = Type.overline, color = if (switching) Ink.dim else if (on && waiting > 0) Ink.accent else stateColor(vpn.phase), maxLines = 2, overflow = TextOverflow.Ellipsis)
}

/** Green protected, orange paused, red unprotected: the button and the status line say the same thing. */
private fun stateColor(phase: Phase) = when (phase) { Phase.On -> Ink.good; Phase.Paused -> Ink.accent; Phase.Off -> Ink.bad; Phase.Connecting -> Ink.dim }

/** Milliseconds between steps, zero when still. At one turn in 40 seconds a step moves the rim less than 1 dp. */
internal fun powerStep(phase: Phase, durationScale: Float) =
    if (phase == Phase.On && durationScale > 0f) (100 * durationScale).toLong().coerceIn(50L, 100L) else 0L

/**
 * The expressive power button. A cookie that turns slowly while protected; while connecting it relaxes
 * into a circle around a loader, then springs back and blooms once when protection is up. A pause shows its time
 * draining as a still, wavy ring.
 */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun PowerButton(vpn: VpnState, busy: Boolean, visible: Boolean, onClick: () -> Unit) {
    // A profile switch reconnects every app: the button shows it as it shows a connect.
    val phase = if (busy && vpn.phase == Phase.On) Phase.Connecting else vpn.phase
    val haptic = LocalHapticFeedback.current
    val motion = MaterialTheme.motionScheme
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.96f else 1f, motion.fastSpatialSpec(), label = "press")
    val fill by animateColorAsState(if (phase == Phase.Connecting) Ink.surfaceTop else stateColor(phase), motion.fastEffectsSpec(), label = "fill")
    val round by animateFloatAsState(if (phase == Phase.Connecting) 1f else 0f, motion.defaultSpatialSpec(), label = "morph")
    val morph = remember { Morph(MaterialShapes.Cookie9Sided, MaterialShapes.Circle) }
    val cookie = remember(round) { MorphShape(morph, round) }
    // Bloom and a Confirm tick only when protection comes up after connecting, not when the screen opens on it.
    val bloom = remember { Animatable(1f) }
    var was by remember { mutableStateOf(phase) }
    LaunchedEffect(phase) {
        val before = was
        was = phase
        if (phase == Phase.On && before == Phase.Connecting) {
            haptic.performHapticFeedback(HapticFeedbackType.Confirm)
            bloom.snapTo(0f)
            bloom.animateTo(1f, motion.slowEffectsSpec())
        } else if (phase != Phase.On) bloom.snapTo(1f) // an interrupted bloom never lingers
    }
    val life = LocalLifecycleOwner.current
    val durationScale = rememberCoroutineScope().coroutineContext[MotionDurationScale]?.scaleFactor ?: 1f
    val step = powerStep(phase, durationScale)
    var turnMs by remember(phase, durationScale) { mutableLongStateOf(0L) }
    if (visible && step > 0) {
        val view = LocalView.current
        LifecycleResumeEffect(view, durationScale) {
            // Resume at the same angle. Reuse one callback and let uptime set the speed even after a late frame.
            val start = SystemClock.uptimeMillis() - turnMs
            val tick = object : Runnable {
                override fun run() {
                    turnMs = SystemClock.uptimeMillis() - start
                    view.postDelayed(this, step)
                }
            }
            view.postDelayed(tick, step)
            onPauseOrDispose { view.removeCallbacks(tick) }
        }
    }
    val draining = visible && phase == Phase.Paused && vpn.pausedUntil > vpn.pausedAt
    val left by produceState(1f, draining, vpn.pausedUntil) {
        if (draining) life.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                value = ((vpn.pausedUntil - System.currentTimeMillis()).toFloat() / (vpn.pausedUntil - vpn.pausedAt)).coerceIn(0f, 1f)
                delay(1000)
            }
        }
    }
    Box(
        Modifier.size(104.dp).then(tourAnchor(TourStop.Power)).graphicsLayer { scaleX = scale; scaleY = scale }
            // The header carries the status and the same action for TalkBack ([Screen] onHeader): one focus stop, not two.
            .semantics { hideFromAccessibility() }
            .clickable(source, ripple(bounded = false, radius = 52.dp), role = Role.Button, onClick = onClick), // Confirm comes when protection is up
        contentAlignment = Alignment.Center,
    ) {
        if (phase == Phase.Paused && vpn.pausedUntil > 0) {
            CircularWavyProgressIndicator(
                progress = { left }, modifier = Modifier.size(104.dp), color = Ink.accent, trackColor = Ink.surfaceTop,
                stroke = Stroke(3.dp.value * LocalDensity.current.density, cap = StrokeCap.Round), trackStroke = Stroke(3.dp.value * LocalDensity.current.density),
                amplitude = { 1f }, waveSpeed = 0.dp, // wavy for the whole pause, and still
            )
        } else Box(Modifier.size(104.dp).border(1.dp, Ink.tint(fill, 0.25f), CircleShape))
        if (phase == Phase.On && bloom.value < 1f) Box(
            Modifier.size(104.dp).graphicsLayer { val b = bloom.value; scaleX = 1f + 0.22f * b; scaleY = scaleX; alpha = 0.7f * (1f - b) }
                .border(2.dp, Ink.good, CircleShape),
        )
        Box(Modifier.size(if (phase == Phase.Paused && vpn.pausedUntil > 0) 88.dp else 96.dp).graphicsLayer {
            if (step > 0) {
                // Turn the cached cookie alone. The ring and power symbol stay put.
                compositingStrategy = CompositingStrategy.Offscreen
                val period = 40_000f * durationScale
                rotationZ = turnMs % period * 360f / period
            }
        }.background(fill, cookie))
        if (phase == Phase.Connecting && visible) LoadingIndicator(Modifier.size(52.dp), color = Ink.good)
        else Icon(Icons.power, null, tint = Ink.ground, modifier = Modifier.size(32.dp))
    }
}

/** What a typed server name keeps: 40 characters, and never more than the 128 units a backup accepts. */
internal fun String.asServerName(): String = generateSequence(40) { it - 1 }.map { takeGraphemes(it) }.first { it.length <= 128 }

/** Side clearance (dp) kept for the add button on wide short screens at large text so it never sits over Manage or row actions. */
internal fun routesFabEndClearance(widthDp: Int, heightDp: Int, fontScale: Float): Int {
    val short = heightDp < maxOf(700f, 480f * fontScale) || widthDp > heightDp
    return if (fontScale >= 1.3f && short && widthDp >= 520) 80 else 0
}

/** The page's add actions, with Route nearest the toggle. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun AddMenu(expanded: Boolean, onExpanded: (Boolean) -> Unit, onRoute: () -> Unit, onProfile: () -> Unit, modifier: Modifier = Modifier) {
    FloatingActionButtonMenu(
        expanded = expanded, modifier = modifier,
        button = {
            ToggleFloatingActionButton(
                checked = expanded, onCheckedChange = onExpanded,
                modifier = Modifier.then(sharedRoute("", RoundedCornerShape(16.dp))).then(tourAnchor(TourStop.AddRoute))
                    .semantics { contentDescription = "Add route or profile" },
                containerColor = { Ink.accent }, containerSize = { 56.dp }, containerCornerRadius = { 16.dp },
            ) { Icon(if (checkedProgress > 0.5f) Icons.close else Icons.add, null, Modifier.size(24.dp), tint = Ink.onAccent) }
        },
    ) {
        FloatingActionButtonMenuItem(
            onClick = onProfile, text = { Text("Profile", style = Type.title) }, icon = { Icon(Icons.layers, null) },
            containerColor = Ink.accentContainer, contentColor = Ink.accent,
        )
        FloatingActionButtonMenuItem(
            onClick = onRoute, text = { Text("Route", style = Type.title) }, icon = { Icon(Icons.routes, null) },
            containerColor = Ink.accentContainer, contentColor = Ink.accent,
        )
    }
}

/** App labels for a small group ("Signal", "Bank A, Bank B"), the app count for a larger one ("7 apps"). */
internal fun appsLabel(pkgs: List<String>, labels: Map<String, String>, sites: List<String> = emptyList(), lists: List<String> = emptyList()) = when {
    pkgs.isEmpty() && sites.isEmpty() && lists.isEmpty() -> "No apps assigned"
    pkgs.size + sites.size + lists.size <= 3 -> (pkgs.map { labels[it] ?: it.substringAfterLast('.') } + sites.map(Sites::shown) + lists).joinToString(", ")
    else -> usesLabel(pkgs.size, sites.size, lists = lists.size)
}

/**
 * One route row: its apps on the left (five icons at most, then +N unless [appsLabel] is set), where it exits on the
 * right. A null [route] is Direct, or Block when [blocked] is true. The default route draws itself with the same
 * anatomy, saying what it shows itself: [appsLabel] replaces the app line, [meta] the place, [extra] adds the server
 * line, and [outline]/[soft] give it the card's own colours.
 */
@Composable
private fun RouteRow(
    ui: Ui, setup: Setup, /** With the servers in use: the entry can be on its spare too. */ running: Setup, route: Route?, live: Map<String, Server>, pkgs: List<String>, labels: Map<String, String>, lit: Boolean, shape: Shape,
    exit: Pair<ExitReport, Boolean>? = null, warning: String? = null, keyNote: String? = null, sites: List<String> = emptyList(), lists: List<String> = emptyList(), blocked: Boolean = false, hideApps: Boolean = false,
    appsLabel: String? = null, meta: String? = null, outline: Color? = null, soft: Color? = null, extra: String? = null,
    shared: String? = route?.id, modifier: Modifier = Modifier, onClick: () -> Unit,
) {
    val source = remember { MutableInteractionSource() }
    val press = squish(source)
    val direct = route == null
    val fill = soft ?: if (direct) Color.Transparent else Ink.surface
    val chip = if (blocked) Ink.bad else if (direct) Ink.direct else if (lit) Ink.route(route!!.hue) else Ink.dim // ground text on faint would be about 3:1
    val stacked = stackedRows()
    // Allow 9 dp per character in 12 sp mono. An IPv4 address that won't fit gets the same full line as IPv6.
    val room = LocalConfiguration.current.screenWidthDp.dp - Gutter * 2 - 32.dp - AppsColumn - 24.dp - 36.dp
    val wide = exit?.first?.ip?.let { ':' in it || !stacked && room < 9.dp * it.length * LocalDensity.current.fontScale } == true
    // The default row says more than an exception ("123 apps · 12 chosen", the server): its lines wrap, as its card's did.
    val full = appsLabel != null
    val spare = route?.let { setup.runningRoute(it, live) }?.takeUnless { it === route }
    val spareLine = remember(setup, route, live) { route?.let { setup.spareLine(it, live) } }
    val apps = @Composable {
        val noRules = sites.isEmpty() && lists.isEmpty()
        if (pkgs.isEmpty() && !noRules) Box(Modifier.size(24.dp).clip(RoundedCornerShape(8.dp)).background(Ink.surfaceTop), Alignment.Center) {
            Icon(if (sites.isEmpty()) Icons.rule else Icons.link, null, Modifier.size(16.dp), tint = Ink.text)
        }
        // The default's line already counts its apps: no "+N" beside its icons to read against it.
        else AppStack(ui, pkgs, labels, edge = if (direct) Ink.ground else fill, more = !full)
        // The helper is reached through its package: this row's own [appsLabel] parameter shadows its name.
        val text = appsLabel ?: if (hideApps && noRules) "App list unavailable" else app.unbraid.ui.appsLabel(pkgs, labels, sites, lists)
        Text(text, style = Type.caption, color = if (pkgs.isEmpty() && noRules) Ink.dim else Ink.text, maxLines = if (stacked || full) 2 else 1, overflow = TextOverflow.Ellipsis)
    }
    val where = @Composable { end: Boolean ->
        val suffix = route?.let { setup.spareSuffix(it) }.orEmpty()
        Text(route?.let { it.name + suffix } ?: if (blocked) "Block" else "Direct", style = Type.title, color = Ink.text,
            maxLines = if (suffix.isNotEmpty()) Int.MAX_VALUE else if (stacked) 2 else 1, overflow = TextOverflow.Ellipsis, textAlign = if (end) TextAlign.End else null)
        val routes = setup.routes
        val lines = when {
            route?.loc?.pinCity != null || stacked && full -> Int.MAX_VALUE
            stacked -> 2
            else -> 1
        }
        val line = spare?.let { place(it, live, routes) } ?: meta ?: route?.let { place(it, live, routes) } ?: if (blocked) "No internet" else "Your normal connection"
        val broken = route?.let { setup.viaProblem(it) } != null
        val tag = route?.let { viaTag(it, running.routes) }
        val text = if (broken && tag != "?") "Via unavailable · $line" else line
        PlaceLine(text, tag, route?.let { running.viaSpoken(it) }.orEmpty(), if (broken) Int.MAX_VALUE else lines, end, broken = broken)
        spareLine?.let { s ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(if (s.warn) WifiIcons.warning else Icons.swap, null, Modifier.size(16.dp), tint = if (s.warn) Ink.accent else Ink.dim)
                Text(s.text, Modifier.weight(1f, fill = false), style = Type.caption, color = if (spare == null && !s.warn) Ink.dim else Ink.text, textAlign = if (end) TextAlign.End else null)
            }
        }
        // The server it exits through, under the place it reads beside.
        extra?.let { Text(it, style = Type.code, color = Ink.dim, maxLines = if (stacked) Int.MAX_VALUE else 1, textAlign = if (end) TextAlign.End else null, overflow = TextOverflow.Ellipsis) }
        (warning ?: keyNote)?.let { Text(it, style = Type.caption, color = if (warning != null) Ink.bad else Ink.dim, textAlign = if (end) TextAlign.End else null) }
        if (!wide) exit?.let { (r, pending) -> ExitLine(r, pending) }
    }
    Column(
        Modifier.padding(horizontal = Gutter, vertical = 1.dp).then(modifier).graphicsLayer { scaleX = press.value; scaleY = press.value }
            .then(shared?.let { sharedRoute(it, shape) } ?: Modifier)
            .fillMaxWidth().heightIn(min = 72.dp).clip(shape).background(fill)
            .then(when { outline != null -> Modifier.border(1.5.dp, outline, shape); direct -> Modifier.dashed(shape); else -> Modifier })
            .clickable(source, ripple(), onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(if (stacked) 10.dp else 6.dp, Alignment.CenterVertically),
    ) {
        if (stacked) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) { apps() }
            Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) { where(false) }
                Slot { RouteMark(spare?.code ?: route?.code ?: "··", chip, Modifier.clearAndSetSemantics {}, direct = direct, hops = route?.hops ?: 1, block = blocked) }
            }
        } else Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            // Fixed width, so the exit column always takes the rest and every row's chip ends on the same edge.
            Column(Modifier.width(AppsColumn), verticalArrangement = Arrangement.spacedBy(8.dp)) { apps() }
            // The exit reads right-aligned beside its chip, which closes the row on the right.
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(3.dp)) { where(true) }
            Slot { RouteMark(spare?.code ?: route?.code ?: "··", chip, Modifier.clearAndSetSemantics {}, direct = direct, hops = route?.hops ?: 1, block = blocked) }
        }
        exit?.takeIf { wide }?.let { (r, pending) -> Box(Modifier.fillMaxWidth().padding(end = 48.dp), contentAlignment = Alignment.CenterEnd) { ExitLine(r, pending) } }
    }
}

/**
 * The address in [r], or how far its check is; [pending] while more attempts follow. A failed one is said at once, but
 * not as final: a server that refuses and a tunnel still connecting look the same.
 */
internal fun exitText(r: ExitReport, pending: Boolean) = r.ip ?: when {
    !pending -> "Couldn't check this exit's address"
    r.at == 0L -> "Checking the exit…"
    else -> "No answer through this exit yet"
}

/**
 * The address a route's exit reported ([app.unbraid.vpn.ExitCheck]), in the size of the server line above it. A check
 * that failed is said quietly, never in red: the route may well be working.
 */
@Composable
private fun ExitLine(r: ExitReport, pending: Boolean) = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
    if (r.ip == null && (r.at != 0L || !pending)) Icon(Icons.info, null, Modifier.size(14.dp), tint = Ink.dim)
    Text(
        exitText(r, pending),
        style = if (r.ip != null) Type.code else Type.caption.copy(fontSize = 12.sp, lineHeight = 16.sp),
        color = Ink.dim,
    )
}

/** Up to five overlapping icons, then a "+N" pill; an empty slot when no app is assigned. */
@Composable
private fun AppStack(ui: Ui, pkgs: List<String>, labels: Map<String, String>, edge: Color, more: Boolean = true) = Row(
    Modifier.height(24.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy((-6).dp),
) {
    if (pkgs.isEmpty()) Box(Modifier.size(24.dp).dashed(RoundedCornerShape(8.dp)))
    pkgs.take(5).forEach { pkg ->
        Box(Modifier.border(1.5.dp, edge, RoundedCornerShape(8.dp))) { AppIcon(ui, pkg, labels[pkg] ?: pkg, 24.dp) }
    }
    if (more && pkgs.size > 5) Text(
        "+${pkgs.size - 5}", style = Type.code.copy(fontSize = 11.sp), color = Ink.text, maxLines = 1,
        modifier = Modifier.padding(start = 10.dp).height(24.dp).widthIn(min = 40.dp).clip(RoundedCornerShape(12.dp)).background(Ink.surfaceTop)
            .padding(horizontal = 7.dp).wrapContentHeight(Alignment.CenterVertically),
        textAlign = TextAlign.Center,
    )
}

/**
 * The home network's line: where it goes and, for Tailscale, what a tap opens — the sign-in Settings › Tailscale waits
 * for, the devices it has through this phone, or the tailnet itself. WireGuard has nowhere to tap. [paused] is the
 * trusted-Wi-Fi pause of the Home tunnel ([wifiName] the Wi-Fi it runs on, when Android let it be read).
 */
internal fun homeLine(tailscale: Boolean, wg: WgPeer?, signIn: Boolean, devices: Int?, approval: Boolean = false, paused: Boolean = false, wifiName: String? = null): String = when {
    // Paused on a trusted Wi-Fi, the Home tunnel is not used: the row says where its traffic goes instead.
    !tailscale && paused -> "Home tunnel paused · Direct on ${wifiName ?: "trusted Wi-Fi"}"
    !tailscale -> wg?.let { "${it.protocol} · ${it.endpoint.substringBeforeLast(':')}" } ?: "WireGuard"
    // Signed in, the server still has to let this phone in: nothing to sign in to, Settings says so.
    signIn && approval -> "Tailscale · Waiting for approval ›"
    signIn -> "Tailscale · Sign-in needed ›"
    devices != null -> "Tailscale · ${if (devices == 1) "1 device" else "$devices devices"} ›"
    else -> "Tailscale ›"
}

/** [homeLine] for NetBird: a sign-in or a failure is what a tap goes to, else its devices. */
internal fun nbHomeLine(signIn: Boolean, nb: app.unbraid.vpn.NbStatus?): String = when {
    signIn -> "NetBird · Sign-in needed ›"
    nb?.state == "failed" || nb?.retrying == true -> "NetBird · Couldn't connect ›"
    nb?.running == true -> "NetBird · ${if (nb.peers.size == 1) "1 device" else "${nb.peers.size} devices"} ›"
    nb?.state == "starting" -> "NetBird · Connecting ›"
    else -> "NetBird ›"
}

/**
 * What the Home network section draws, in order: which home each row is ([Pair.first]: Tailscale or the Home tunnel)
 * and its title. One home keeps the single row it always had; with both, the section draws Tailscale's row and the
 * Home tunnel's beside it, since one row would hide the other. Empty when no home is set up.
 */
internal fun homeRows(home: Home): List<Pair<Boolean, String>> {
    // Tailscale's title: the LANs behind its subnet router, or the tailnet itself.
    val tailnet = home.subnets.joinToString(", ").ifEmpty { "Your tailnet" }
    val wg = home.wg ?: return if (home.tailscale) listOf(true to tailnet) else emptyList()
    // A Home tunnel alone keeps the title it always had; beside Tailscale's, it names the ranges it reaches instead.
    val tunnel = (if (home.tailscale) app.unbraid.vpn.Compiler.homeCidrs(wg) else home.subnets).joinToString(", ").ifEmpty { "Home tunnel" }
    return if (home.tailscale) listOf(true to tailnet, false to tunnel) else listOf(false to tunnel)
}

/** The home network as one row, in the route rows' shape. Apps left outside never reach it through unbraid. */
@Composable
private fun HomeRow(
    home: Home, tailscale: Boolean, title: String, lit: Boolean, signIn: Boolean, devices: Int?, approval: Boolean,
    paused: Boolean = false, wifiName: String? = null, via: String? = null, open: (Boolean) -> Unit,
) {
    // [via]: the line of a home [homeLine] doesn't know (NetBird), which opens as Tailscale's does.
    val opens = tailscale || via != null
    val line = via ?: homeLine(tailscale, home.wg, signIn, devices, approval, paused, wifiName)
    // Paused on a trusted Wi-Fi the Home tunnel carries nothing: the row is drawn as one that isn't lit.
    val inUse = lit && !signIn && !(paused && !tailscale)
    val stacked = stackedRows()
    val shape = RoundedCornerShape(24.dp)
    val apps = @Composable {
        Box(Modifier.size(24.dp).clip(RoundedCornerShape(8.dp)).background(Ink.surfaceTop), Alignment.Center) { Icon(Icons.apps, null, Modifier.size(16.dp), tint = Ink.text) }
        Text("Home access", style = Type.caption, color = Ink.text, maxLines = if (stacked) 2 else 1, overflow = TextOverflow.Ellipsis)
    }
    val where = @Composable { end: Boolean ->
        Text(title,
            style = Type.title, color = Ink.text, maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = if (end) TextAlign.End else null)
        // What a tap opens stands out from the rest of the line: the devices, or the sign-in it waits for.
        val rest = line.substringAfter(" · ").takeIf { opens && it != line }
        // One text, so a narrow row wraps the action onto a second line instead of cutting it.
        val text = androidx.compose.ui.text.buildAnnotatedString {
            if (rest == null) append(line) else {
                append(line.removeSuffix(rest))
                withStyle(androidx.compose.ui.text.SpanStyle(color = if (signIn) Ink.accent else Ink.route(3), fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold)) { append(rest) }
            }
        }
        Text(text, style = Type.caption, color = Ink.dim, maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = if (end) TextAlign.End else null)
    }
    Column(
        Modifier.padding(horizontal = Gutter, vertical = 1.dp).fillMaxWidth().heightIn(min = 72.dp).clip(shape).background(Ink.surface)
            .border(1.5.dp, if (inUse) Ink.route(3) else Ink.line, shape)
            .then(if (opens) Modifier.tap({ open(!signIn) }, if (signIn) "Open ${if (tailscale) "Tailscale" else "NetBird"} settings" else "Show devices", Role.Button) else Modifier).padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(if (stacked) 10.dp else 6.dp, Alignment.CenterVertically),
    ) {
        if (stacked) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) { apps() }
            Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) { where(false) }
                Slot { RouteMark("HM", if (inUse) Ink.route(3) else Ink.dim, Modifier.clearAndSetSemantics {}, hops = 0) }
            }
        } else Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.width(AppsColumn), verticalArrangement = Arrangement.spacedBy(8.dp)) { apps() }
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(3.dp)) { where(true) }
            Slot { RouteMark("HM", if (inUse) Ink.route(3) else Ink.dim, Modifier.clearAndSetSemantics {}, hops = 0) }
        }
    }
}

/** Large text, or a narrow phone with somewhat larger text: a row's apps go above its exit, which side by side is cut. */
@Composable
private fun stackedRows(): Boolean {
    val scale = LocalDensity.current.fontScale
    return scale >= 1.5f || LocalConfiguration.current.screenWidthDp / scale < 330
}

/** The apps column of every row on Routes: one width, so the exits and their chips line up. */
private val AppsColumn = 136.dp

/** The chip at a row's end, in one width whatever its code ("IT", "WG", Direct's glyph): the exits' text lines up too. */
@Composable
private fun Slot(chip: @Composable () -> Unit) = Box(Modifier.width(36.dp), contentAlignment = Alignment.CenterEnd) { chip() }

/** Dashed outline: rows and slots that are outside the VPN or still empty. */
private fun Modifier.dashed(shape: Shape) = drawBehind {
    val w = 1.5.dp.toPx()
    val outline = shape.createOutline(size, layoutDirection, this)
    drawOutline(outline, Ink.line, style = Stroke(w, pathEffect = PathEffect.dashPathEffect(floatArrayOf(7.dp.toPx(), 5.dp.toPx()))))
}
