@file:OptIn(app.unbraid.data.SavedSites::class) // the Websites list holds every saved website

package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.fadeOut
import androidx.compose.animation.fadeIn
import androidx.compose.animation.expandVertically
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.DisposableEffect
import app.unbraid.APP
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.withFrameNanos
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonGroupDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.Text
import androidx.compose.material3.ToggleButton
import androidx.compose.material3.ToggleButtonDefaults
import androidx.compose.material3.ToggleButtonShapes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Prefs
import app.unbraid.data.RestoreTraffic.AppPath
import app.unbraid.data.RestoreTraffic.AppRule
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.UDP443
import app.unbraid.data.listFrom
import app.unbraid.stats.SpeedTest
import app.unbraid.vpn.AppExplanation
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Health
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private fun Setup.codeOf(id: String) = route(id)?.code ?: "··"
private fun Setup.colorOf(id: String) = route(id)?.let { Ink.route(it.hue) } ?: if (id == BLOCK) Ink.bad else Ink.direct

/** Said under an app's choices and on the Block sheet. */
internal const val BLOCK_NOTE = "$APP blocks internet access only while connected."
internal const val BLOCK_SHEET = "While $APP is connected, apps here have no internet. Websites here are blocked in apps that pass through $APP, only when it handles the name lookup. Paused or off, $APP blocks nothing. Assign them in Rules."
internal fun blockNote(text: String, inbound: Boolean, prefs: Prefs, lockdown: Boolean) = text +
    (if (prefs.lan && !prefs.blockLan && !lockdown) " Some local addresses may bypass this block." else "") +
    (if (inbound) " Some Tailscale devices may still connect. See Settings › Tailscale › $INBOUND_SWITCH." else "")

internal const val BLOCK_LAN = "Block the local network too"
internal fun blockLanSub(on: Boolean, lockdown: Boolean) = when {
    on -> "Blocked apps can't reach devices on your Wi-Fi either. While an app is blocked, the local network goes through $APP: casting or printing may not find devices."
    lockdown -> "Android's Block connections without VPN is on. Blocked apps still can't reach devices on your Wi-Fi."
    else -> "Blocked apps may still reach devices on your Wi-Fi."
}

/** Ping while an app is on a VPN: whether it goes out on the phone's own connection, and what each position costs. */
internal const val DIRECT_PING = "Ping over your normal connection"
internal fun directPingSub(on: Boolean) = if (on) "On · may show your IP" else "Off · may block internet ping"
internal fun directPingInfo(on: Boolean) =
    if (on) Info("VPN behaviour", "Ping can show your address", "When Direct is the default, ping goes out on your normal connection.", listOf(
        "If an app on a VPN pings, as some games do, the server sees your real IP address.",
        "A name it pings is looked up outside the VPN.",
        "Ping stays blocked while an app is on Block.",
    )) else Info("VPN behaviour", "When ping is blocked", "When Direct is the default and an app is on a VPN, ping to the internet is refused.", listOf(
        "Your router and home devices still answer while no app is blocked.",
        "Blocking any app also blocks local pings that pass through $APP.",
    ))

/**
 * The Apps list when nothing shows: why, and the one action that brings apps back ("Show system apps" or "Show all"),
 * or null. [query] typed, [filter] the route filter's name (null = All), [hiddenSystem] matching system apps hidden.
 */
internal fun emptyApps(query: String, filter: String?, hiddenSystem: Int): Pair<String, String?> = when {
    hiddenSystem > 0 -> "${if (hiddenSystem == 1) "1 system app matches" else "$hiddenSystem system apps match"}. System apps are hidden." to "Show system apps"
    filter != null -> (if (query.isEmpty()) "No apps use $filter." else "No apps on $filter match \"$query\".") to "Show all"
    query.isNotEmpty() -> "No apps match \"$query\"." to null
    else -> "No apps" to null
}

/** The line under the Apps filters: how many system apps the switch hides or shows, and its action; null with none. */
internal fun systemLine(count: Int, shown: Boolean): Pair<String, String>? = when {
    count == 0 -> null
    shown -> "Showing ${if (count == 1) "1 system app" else "$count system apps"}" to "Hide"
    else -> "${if (count == 1) "1 system app" else "$count system apps"} hidden" to "Show"
}

private const val APP_RULES = "App rules"

/** The header and filter count saved choices, including one equal to today's default. */
internal fun Setup.appRules(installed: List<AppInfo>): Set<String> = installed.mapNotNullTo(mutableSetOf()) { it.pkg.takeIf(apps::containsKey) }

internal fun AppRoutes.appRuleSummary(rules: Set<String>): String {
    val blocked = rules.count { saved.apps[it] == BLOCK }
    val held = rules.count { this.held(it) }
    return listOfNotNull(if (rules.size == 1) "1 app rule" else "${rules.size} app rules",
        "$blocked blocked".takeIf { blocked > 0 }, "$held held".takeIf { held > 0 }).joinToString(" · ")
}

/** The "Follow default" tile in an app's menu. */
internal const val FOLLOW = "follow"

/** The tile ticked in app [pkg]'s menu: [FOLLOW] when it has no route of its own, else the route it chose (the default too). */
internal fun tickedTile(s: Setup, pkg: String) = s.apps[pkg] ?: FOLLOW

/** The line under "Follow default": where the default goes. A Direct default still runs through the app (filter, home). */
internal fun followSub(s: Setup): String? = if (s.defaultRoute == DIRECT) "Direct, through $APP" else s.choiceLabel(s.defaultRoute)

internal fun Setup.choiceLabel(id: String?) = route(id)?.let { choiceCaption(it, if (it.own == null) routes else offered(null)) }

/** The apps of [kin], the others of app [pkg]'s Android user id, that keep it from going Direct on its own, by label. */
internal fun keptWith(s: Setup, pkg: String, kin: List<AppInfo>) = kin.filter { s.apps[pkg] == DIRECT && app.unbraid.vpn.Compiler.keeps(s, pkg, it.pkg) }.map { it.label }

/** The proxy app stays in the VPN so Android can identify its sockets. */
internal fun Setup.isProxyApp(pkg: String) = activeRoutes.any { it.socks5?.packageName == pkg }
private const val PROXY_DIRECT = "Proxy app · Direct, without the DNS filter"

internal const val DIRECT_RULES = "Website and local rules can override Direct."

private fun directLockdown(who: String) =
    "With ‘Block connections without VPN’ on, $who can still see a VPN. $DIRECT_RULES"

internal fun directSheetNote(lockdown: Boolean) =
    (if (lockdown) directLockdown("apps here") else "Direct apps usually skip the VPN. Apps using the DNS filter stay in $APP. $DIRECT_RULES") + " Choose Direct in Rules."

/** Only when the two Direct choices would put this app on different sides of the VPN. */
internal fun directChoiceNote(routes: AppRoutes, app: AppInfo, lockdown: Boolean, sharedUid: Boolean): String? {
    val s = routes.saved
    val pkg = app.pkg
    if (lockdown || sharedUid || app.identity == null || routes.profileName != s.profile) return null
    if (s.defaultRoute != DIRECT || !s.follows(pkg) || s.isProxyApp(pkg) || pkg in s.prefs.filter.apps) return null
    if (!s.chooseAppRoute(null, pkg, DIRECT, app.identity).outside(pkg)) return null
    return "‘Follow default’ keeps website rules and home access. Direct takes this app out of $APP."
}

/** Said under a Direct app's routes, including when apps of its Android user id keep it inside. */
internal fun outsideNote(s: Setup, pkg: String, lockdown: Boolean, keptBy: List<String> = emptyList(), filterName: String? = null, draft: Boolean = false): String? = when {
    keptBy.isNotEmpty() -> "Shares its Android user id with ${keptBy.joinToString()}, so it can't be Direct on its own: it goes as ${if (keptBy.size == 1) "that app does" else "those apps do"}."
    filterName != null && s.prefs.filter.through(pkg) -> "Through $APP, with $filterName. The app can see a VPN is on. $DIRECT_RULES"
    !s.outside(pkg) -> null
    lockdown -> if (draft || s.isProxyApp(pkg)) null else directLockdown("this app") + if (filterName != null) " Its lookups use the phone's DNS." else ""
    s.isProxyApp(pkg) -> PROXY_DIRECT
    filterName != null -> "Outside $APP: phone's DNS, no home network"
    else -> "Outside $APP: no filter, no home network"
}

/** What changing this switch does to Direct websites in all apps passing through unbraid. */
internal fun lookupsSub(s: Setup, pkg: String): String {
    val f = s.prefs.filter
    return when {
        (f.direct && s.defaultRoute == DIRECT) || s.apps.any { (p, id) -> p != pkg && id == DIRECT && f.through(p) } ->
            "Direct sites stay filtered across $APP either way."
        f.through(pkg) -> "Turning this off stops filtering Direct sites across $APP."
        else -> "Turning this on filters Direct sites across $APP too."
    }
}

private const val MISSING_ROUTE = "Missing route"

/** What TalkBack hears for app [pkg]'s route: where it goes, and whether it chose that or follows the default. */
internal fun routeState(s: Setup, pkg: String, destination: String = s.appChoice(s.routeOf(pkg))): String {
    val where = when {
        s.routeOf(pkg) == BLOCK -> "Block, no internet"
        destination == MISSING_ROUTE -> "A route that no longer exists"
        else -> destination
    }
    return "$where, " + if (s.follows(pkg)) "follows default" else "chosen"
}

internal fun duplicateAppLabels(apps: List<AppInfo>) = apps.groupingBy { it.label }.eachCount().filterValues { it > 1 }.keys

internal fun showAppPackage(a: AppInfo, expanded: Boolean, duplicates: Set<String>, query: String) =
    expanded || a.system || a.label in duplicates || query.isNotEmpty() && a.pkg.contains(query, true)

// Telling namesakes apart can require checking every profile. Do it once per saved destination.
internal fun Setup.appRouteLabels() = (apps.values.toSet() + defaultRoute).associateWith { appChoice(it) }

internal fun appRowChoice(routes: AppRoutes, pkg: String, destination: String) = when {
    routes.held(pkg) -> "Blocked until you choose a route"
    routes.saved.follows(pkg) -> savedAppChoice(routes.saved, pkg, destination)
    else -> "Chosen · $destination"
}

/**
 * The line Apps says over its list when the engine refused a hand-made switch — the same line Routes says — and the action
 * beside it. Over the list, never a row of it: a row scrolls away, and the news is the whole setup's.
 */
internal fun refusedSwitch(f: app.unbraid.vpn.Profiles.Refused) = switchFailedText(f.to, f.kept) to "Try again"

@Composable
fun AppsScreen(ui: Ui, disclose: () -> Unit, openPicker: (String) -> Unit) {
    val disclosed by ui.disclosed.collectAsStateWithLifecycle()
    // The setup as the viewed profile routes it; its route list and prefs are the live ones.
    val routes by ui.appRoutes.collectAsStateWithLifecycle()
    val setup = routes.effective
    val viewing by ui.viewing.collectAsStateWithLifecycle()
    val apps by ui.apps.collectAsStateWithLifecycle()
    // Apps by Android user id: an app on Direct may have to go as another app of its id ([keptWith]).
    val byUid = remember(apps) { apps.groupBy { it.uid } }
    val duplicates = remember(apps) { duplicateAppLabels(apps) }
    val labels = remember(routes.saved) { routes.saved.appRouteLabels() }
    val lockdown = ui.vpn.collectAsStateWithLifecycle().value.lockdown
    val switchTo = rememberProfileSwitch(ui)
    // A switch by hand the engine refused: rolled back already, said here as well as on Routes.
    val failed by ui.switchFailed.collectAsStateWithLifecycle()
    var q by rememberSaveable { mutableStateOf("") }
    // What points at one profile's exits starts over when another is viewed; the search stays.
    var filter by rememberSaveable(viewing) { mutableStateOf<String?>(null) }
    var showSystem by rememberSaveable { mutableStateOf(false) }
    // The page's lists: apps, websites with a route of their own, and lists of websites and addresses.
    var shelf by rememberSaveable { mutableStateOf(Shelf.Apps) }
    val sites = shelf == Shelf.Websites
    val lists = shelf == Shelf.Lists
    var openRule by rememberSaveable(viewing, routes.profileName) { mutableStateOf<String?>(null) }
    var openList by rememberSaveable { mutableStateOf<String?>(null) }
    // The lists whose contents are on this phone; null while that is being looked up.
    val here by produceState<Set<String>?>(null, setup.lists) { value = withContext(Dispatchers.IO) { setup.lists.filter(app.unbraid.Unbraid.store.lists::has).mapTo(HashSet()) { it.id } } }
    var openSite by rememberSaveable(viewing) { mutableStateOf<String?>(null) }
    // The websites' own search and exit filter: the two lists work alike, each on what it lists.
    var siteQ by rememberSaveable { mutableStateOf("") }
    var listQ by rememberSaveable { mutableStateOf("") }
    var listFilter by rememberSaveable(viewing, routes.profileName) { mutableStateOf<String?>(null) }
    var siteFilter by rememberSaveable(viewing) { mutableStateOf<String?>(null) }
    // The profile it was opened for ("" = none): the sheet goes when another is in use.
    var addSite by rememberSaveable { mutableStateOf<String?>(null) }
    var findList by rememberSaveable { mutableStateOf<String?>(null) }
    var open by rememberSaveable(viewing, routes.profileName) { mutableStateOf<String?>(null) }
    // The app and profile it was opened for: a restored tab never opens it for another.
    val explaining = "$open|${routes.profileName}|${setup.profile}"
    var explain by rememberSaveable(explaining) { mutableStateOf("") }
    // The exit the open app had when it was opened: it keeps its place (and filter) until closed, then regroups.
    var openedAs by rememberSaveable(viewing) { mutableStateOf<String?>(null) }
    fun placeOf(pkg: String) = openedAs?.takeIf { pkg == open } ?: setup.routeOf(pkg)
    // A closed row that changed exit lands in its new group; follow it there if that is off-screen.
    val list = rememberLazyListState()
    val scrollControls = shortScreen()
    // On a short screen the keyboard may leave room for just the search and a result.
    @OptIn(ExperimentalLayoutApi::class) val typing = scrollControls && shelf == Shelf.Apps && WindowInsets.isImeVisible
    LaunchedEffect(typing) { if (typing) list.scrollToItem(0) }
    var land by remember(viewing) { mutableStateOf<String?>(null) }
    // Tapping Rules again closes the open app and the exit filter; the search stays. With neither, it scrolls to the top.
    OnReselect(Tab.Apps) {
        if (lists) { if (openRule != null || listFilter != null) { openRule = null; listFilter = null } else list.animateScrollToItem(0) }
        else if (sites) { if (openSite != null || siteFilter != null) { openSite = null; siteFilter = null } else list.animateScrollToItem(0) }
        else if (open != null || filter != null) { open = null; openedAs = null; filter = null } else list.animateScrollToItem(0)
    }

    val query = q.trim()
    // The viewed profile's routes only: never another profile's, nor one no profile uses any more.
    val offered = remember(routes, viewing) { routes.saved.offered(viewing) }
    val siteRoutes = remember(offered) { offered.filter { it.socks5 == null } }
    val motion = MaterialTheme.motionScheme
    // Grouped by exit: the other exits A to Z by name (Albania, Bulgaria, United States), then Direct, then Block, then the default.
    val rank = remember(setup) {
        (setup.routes.sortedBy { it.originalName.lowercase() }.map { it.id } + DIRECT + BLOCK).filter { it != setup.defaultRoute }
            .withIndex().associate { (i, id) -> id to i }
    }
    // `apps` is already sorted by label, and sortedBy is stable, so each group stays in label order.
    val rules = remember(apps, routes.saved) { routes.saved.appRules(apps) }
    val shown = remember(apps, setup, rules, query, filter, showSystem, open, openedAs) {
        apps.filter { a ->
            // After Follow default the count changes at once, but the open row stays until closed.
            val matches = if (filter == APP_RULES) a.pkg in rules || a.pkg == open
                else (showSystem || !a.system || a.pkg in setup.apps) && (filter == null || placeOf(a.pkg) == filter)
            matches && (query.isEmpty() || a.label.contains(query, true) || a.pkg.contains(query, true))
        }.sortedBy { rank[placeOf(it.pkg)] ?: Int.MAX_VALUE }
    }
    // The system apps the System switch hides or shows in this view: an app given a route of its own always shows.
    val system = if (filter == APP_RULES) 0 else remember(apps, setup, query, filter, open, openedAs) {
        apps.count { a ->
            a.system && a.pkg !in setup.apps && (filter == null || placeOf(a.pkg) == filter) &&
                (query.isEmpty() || a.label.contains(query, true) || a.pkg.contains(query, true))
        }
    }
    // A list just added must show: a search or filter still set from before would hide it, as if nothing was added.
    val listIds = remember(setup) { (setup.lists.map { "list:" + it.id } + setup.rules.filter { it.list != UDP443 }.map { "rule:" + it.list }).toSet() }
    var knownLists by remember(viewing, routes.profileName) { mutableStateOf(listIds) }
    LaunchedEffect(listIds, viewing, routes.profileName) {
        if ((listIds - knownLists).isNotEmpty()) { listQ = ""; listFilter = null }
        knownLists = listIds
    }
    // Who keeps each list. The catalogue is read off the main thread, and only once a list came from it.
    val listsFrom by produceState(emptyMap<String, String>(), setup.lists) {
        value = withContext(Dispatchers.Default) { setup.lists.mapNotNull { l -> listFrom(l)?.let { l.id to it } }.toMap() }
    }
    val drag = remember(list, viewing, routes.profileName) { routes.profileName.let { profile -> ListDrag(list) { before, now -> ui.orderRules(profile, before, now) } } }
    // Another profile's rules came up under the finger: the row it held goes back, and nothing is saved.
    DisposableEffect(drag) { onDispose { drag.end(false) } }
    // The dropped order stays on screen until it is saved, so the row doesn't jump back for a moment. A save that never comes gives way.
    LaunchedEffect(drag, drag.list, setup.rules) {
        val order = drag.order
        if (drag.list == null && order != null) { if (setup.rules.map { it.list } != order) delay(1000); drag.clear() }
    }
    // Before the page is laid out with the new order, so nothing jumps in between.
    SideEffect { if (lists) drag.landed(setup.rules, if (scrollControls) 1 else 0) }
    // Held near an edge, the page scrolls under the finger.
    LaunchedEffect(drag, drag.list) { while (drag.list != null) { withFrameNanos {}; drag.edge().takeIf { it != 0f }?.let { list.scrollBy(it) }; drag.settle() } }
    val visibleSites = remember(setup, siteQ, siteFilter) { siteSearch(setup, siteQ.trim(), siteFilter).second }
    var lastSiteRoute by remember(viewing) { mutableStateOf<Pair<String, String>?>(null) }
    val openSiteRoute = openSite?.let(setup.sites::get)

    LaunchedEffect(shown, land) {
        val key = land ?: return@LaunchedEffect
        val at = shown.indexOfFirst { it.pkg == key }
        if (at >= 0 && list.layoutInfo.visibleItemsInfo.none { it.key == key }) {
            list.animateScrollToItem(at + if (scrollControls) 1 else 0)
        }
        // Cleared only now: clearing first would recompose with a new key and cancel the scroll on its way.
        if (land == key) land = null
    }
    LaunchedEffect(sites, openSite, openSiteRoute) {
        val site = openSite
        val route = openSiteRoute
        val moved = siteRouteChanged(lastSiteRoute, site, route)
        lastSiteRoute = if (site != null && route != null) site to route else null
        if (!sites || !moved || site == null) return@LaunchedEffect
        withFrameNanos {}
        val layout = list.layoutInfo
        val seen = layout.visibleItemsInfo.firstOrNull { it.key == "site:$site" }
        val target = siteFollowIndex(
            visibleSites, site, headerItems = if (scrollControls) 1 else 0,
            itemOffset = seen?.offset, itemSize = seen?.size,
            viewportStart = layout.viewportStartOffset, viewportEnd = layout.viewportEndOffset,
        )
        if (target != null) list.animateScrollToItem(target)
    }

    val searchControls = @Composable {
        if (!typing && viewing != null && viewing != setup.profile) Column(Modifier.padding(start = 24.dp, end = Gutter, bottom = 4.dp)) {
            Text("Editing $viewing · not in use. ${setup.profile?.let { "$it is in use." } ?: "No profile is in use."}", style = Type.caption, color = Ink.dim)
            if (setup.defaultRoute.isEmpty()) Text("Choose a default route on Routes", style = Type.caption, color = Ink.dim, modifier = Modifier.padding(top = 4.dp))
            FlowRow {
                Secondary("Back to ${setup.profile ?: "current setup"}", { ui.view(null) })
                if (setup.defaultRoute.isNotEmpty()) Secondary("Use $viewing", { switchTo(viewing.orEmpty()) })
            }
        }
        if (!typing) Shelves(shelf) { shelf = it }
        when (shelf) {
            Shelf.Apps -> SearchField(q, { q = it }, "Search apps")
            Shelf.Websites -> SearchField(siteQ, { siteQ = it }, "Search websites")
            Shelf.Lists -> SearchField(listQ, { listQ = it }, "Search lists")
        }
    }
    val listControls = @Composable {
        // The same exits filter each list: the one in use is the open list's own.
        val chosen = when (shelf) { Shelf.Apps -> filter; Shelf.Websites -> siteFilter; Shelf.Lists -> listFilter }
        val choose = { id: String? -> when (shelf) { Shelf.Apps -> filter = id; Shelf.Websites -> siteFilter = id; Shelf.Lists -> listFilter = id } }
        val forApps = shelf == Shelf.Apps
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = Gutter, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip("All", Ink.text, chosen == null) { choose(null) }
            if (forApps && disclosed) FilterChip("$APP_RULES (${rules.size})", null, chosen == APP_RULES) {
                if (open?.let { it !in rules } == true) { open = null; openedAs = null }
                choose(APP_RULES)
            }
            // Two routes with one country code (NordVPN NL, Mullvad NL) are told apart by provider.
            val filterRoutes = if (forApps) offered else siteRoutes
            filterRoutes.forEach { r ->
                // Same code and source too (two WireGuard servers): the route's own name.
                val label = when {
                    filterRoutes.count { it.code == r.code } == 1 -> r.code
                    filterRoutes.count { it.code == r.code && it.source == r.source } == 1 -> "${r.code} · ${r.source}"
                    else -> "${r.code} · ${setup.choiceLabel(r.id)}"
                }
                FilterChip(label, Ink.route(r.hue), chosen == r.id) { choose(r.id) }
            }
            if (forApps && setup.defaultRoute.isEmpty()) FilterChip("Not set", null, filter == "") { filter = "" }
            FilterChip("Direct", Ink.direct, chosen == DIRECT, direct = true) { choose(DIRECT) }
            FilterChip("Block", Ink.bad, chosen == BLOCK) { choose(BLOCK) }
        }
        // Keep the visibility control separate from the route filters.
        if (forApps && disclosed) systemLine(system, showSystem)?.let { (text, action) ->
            Row(Modifier.fillMaxWidth().padding(start = 24.dp, end = Gutter), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(if (showSystem) Icons.eye else Icons.eyeOff, null, Modifier.size(18.dp), tint = Ink.dim)
                Text(text, style = Type.caption, color = Ink.dim, modifier = Modifier.weight(1f))
                // TalkBack hears "Show system apps", not a bare "Show".
                Secondary(action, { showSystem = !showSystem }, Modifier.semantics { contentDescription = "$action system apps" })
            }
        }
    }

    Screen(
        state = list,
        // Before the app list may be read its counts are unknown, not 0.
        overline = if (disclosed) "${apps.size} apps installed" else "", title = if (typing) "" else Tab.Apps.label,
        sub = listOfNotNull(if (disclosed) routes.appRuleSummary(rules) else null,
            setup.sites.size.takeIf { it > 0 }?.let { if (it == 1) "1 website" else "$it websites" },
            setup.rules.count { it.on && it.list != UDP443 }.takeIf { it > 0 }?.let { if (it == 1) "1 list" else "$it lists" }).joinToString(" · "),
        scrollHeader = scrollControls,
        search = {
            searchControls()
            if (scrollControls && !typing) listControls()
        },
        // Websites are added from the bar under their list, where Profiles has Add profile.
        bottom = {
            if (lists) AddListBar(ui, routes.profileName) { findList = routes.profileName.orEmpty() }
            else if (sites) AddSiteBar(ui, setup, routes.profileName) { addSite = routes.profileName.orEmpty() }
            else ui.appUndo.collectAsStateWithLifecycle().value?.takeIf { it.current(routes.saved) }?.let { offer ->
                fun choice(id: String?) = if (id == null) "Follow default (${setup.appChoice(setup.defaultRoute)})" else setup.appChoice(id)
                Notice(Icons.apps, Ink.accent, "${offer.label}: ${choice(offer.chosen)}.",
                    "Undo", dismiss = { ui.appUndo.compareAndSet(offer, null) }, live = true) { ui.undoApp(offer) }
            }
        },
        belowSearch = {
            // A switch the engine refused is the whole setup's, not this list's: said over the list, as Routes says it, with
            // Try again — never as a row of it, where scrolling down and tapping Use would leave the news above the screen.
            failed?.let { f ->
                val (text, action) = refusedSwitch(f)
                Notice(Icons.error, Ink.bad, text, action, dismiss = { ui.switchFailed.value = null }, live = true) { switchTo(f.to) }
            }
            if (!scrollControls) listControls()
        },
    ) {
        if (sites) {
            websites(ui, setup, siteRoutes, siteQ.trim(), siteFilter, { siteFilter = null }, openSite, { openSite = it }, outside = !lockdown && setup.apps.keys.any(setup::outside))
            return@Screen
        }
        if (lists) {
            lists(ui, setup, siteRoutes, here, listsFrom, listQ.trim(), listFilter, { listFilter = null }, drag, openRule, { openRule = it }) { openList = it }
            return@Screen
        }
        if (!disclosed) item("disclose") {
            Column(Modifier.padding(horizontal = 12.dp, vertical = 12.dp).then(tourAnchor(TourStop.AppsList)).padding(12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("$APP needs the list of installed apps to route each one. It stays on this phone.", style = Type.sub, color = Ink.dim)
                Secondary("Show my apps", disclose)
            }
        } else if (shown.isEmpty()) item("empty") {
            // Say what hides them (a filter whose chip may be off-screen, or the system-apps filter) and undo it in one tap.
            val hidden = if (showSystem) 0 else system
            val name = when (filter) { null -> null; DIRECT -> "Direct"; BLOCK -> "Block"; "" -> "no route yet"; else -> setup.choiceLabel(filter) ?: "this route" }
            val (text, action) = if (filter == APP_RULES)
                (if (query.isEmpty()) "No app rules yet." else "No apps with rules match \"$query\".") to "Show all"
            else emptyApps(query, name, hidden)
            Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(text, style = Type.sub, color = Ink.dim)
                action?.let { Secondary(it, { if (hidden > 0) showSystem = true else filter = null }) }
            }
        }
        itemsIndexed(shown, key = { _, a -> a.pkg }) { i, a ->
            // Regrouping slides rows to their new place instead of jumping.
            Box(Modifier.animateItem(fadeInSpec = null, placementSpec = motion.defaultSpatialSpec(), fadeOutSpec = null).then(if (i == 0) tourAnchor(TourStop.AppsList) else Modifier)) {
                val expanded = open == a.pkg
                AppRow(ui, a, routes, offered, byUid[a.uid].orEmpty().filter { it.pkg != a.pkg },
                    labels.getValue(routes.saved.routeOf(a.pkg)), showAppPackage(a, expanded, duplicates, query), expanded, onToggle = {
                        if (open == a.pkg) { if (openedAs != setup.routeOf(a.pkg)) land = a.pkg; open = null; openedAs = null }
                        else { open = a.pkg; openedAs = setup.routeOf(a.pkg) }
                    }, openPicker, draft = viewing != null && viewing != setup.profile, lockdown = lockdown, explain = { explain = explaining })
            }
        }
    }

    if (explain == explaining) apps.firstOrNull { it.pkg == open }?.let { a -> AppConnectionSheet(ui, routes, a) { explain = "" } }
    if (addSite == routes.profileName.orEmpty()) SiteSheet(setup, siteRoutes, offered.size != siteRoutes.size,
        ui.vpn.collectAsStateWithLifecycle().value.tsSuffix, { site, to -> ui.site(site, to); addSite = null }, { addSite = null })
    if (findList == routes.profileName.orEmpty()) FindListSheet(ui, setup, siteRoutes, routes.profileName) { findList = null }
    OwnRulesSheet(ui, setup, siteRoutes, routes.profileName)
    openList?.let { id -> ListSheet(ui, routes, siteRoutes, id, here == null || id in here.orEmpty()) { openList = null } }
}

@Composable
private fun FilterChip(label: String, dot: Color?, on: Boolean, direct: Boolean = false, onClick: () -> Unit) {
    val seen = remember { BringIntoViewRequester() }
    // The chosen route filter's chip scrolls into view, also when chosen from elsewhere (a restored filter, an empty list's Show all).
    LaunchedEffect(on) { if (on) seen.bringIntoView() }
    Box(
        // Exit filters are one choice among many.
        Modifier.bringIntoViewRequester(seen).heightIn(min = 48.dp).selectable(on, role = Role.RadioButton, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        val shape = RoundedCornerShape(12.dp)
        // Selection fades in with the effects spring, like the other selectable pills.
        val bg by animateColorAsState(if (on) Ink.surfaceTop else Color.Transparent, MaterialTheme.motionScheme.fastEffectsSpec(), label = "chip")
        val edge by animateColorAsState(if (on) Ink.surfaceTop else Ink.line, MaterialTheme.motionScheme.fastEffectsSpec(), label = "chipEdge")
        Row(
            Modifier.heightIn(min = 36.dp).clip(shape).background(bg).border(1.dp, edge, shape).padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            if (direct) Icon(Icons.direct, null, Modifier.size(14.dp), tint = Ink.direct)
            else dot?.let { Box(Modifier.size(8.dp).clip(CircleShape).background(it)) }
            Text(label, style = Type.sub.copy(fontWeight = FontWeight.Medium), color = if (on) Ink.text else Ink.dim, maxLines = 1)
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun AppRow(ui: Ui, a: AppInfo, routes: AppRoutes, offered: List<app.unbraid.data.Route>, kin: List<AppInfo>,
                   destination: String, showPackage: Boolean, expanded: Boolean, onToggle: () -> Unit, openPicker: (String) -> Unit,
                   draft: Boolean = false, lockdown: Boolean = false, explain: () -> Unit) {
    val haptic = LocalHapticFeedback.current
    val setup = routes.effective
    val held = routes.held(a.pkg)
    val explicit = setup.apps[a.pkg]
    // The filter belongs to every profile. Its switch is only on the one in use.
    val f = setup.prefs.filter
    val filterName = if (expanded && explicit == DIRECT && !draft) f.server()?.name else null
    // Apps of its user id that keep it from going Direct on its own: said in its menu.
    val keptBy = keptWith(setup, a.pkg, kin)
    val current = setup.routeOf(a.pkg)
    val motion = MaterialTheme.motionScheme
    val ground by animateColorAsState(if (expanded) Ink.surface else Color.Transparent, motion.fastEffectsSpec(), label = "row")
    val state = if (held) "Blocked until you choose a route for this app" else routeState(routes.saved, a.pkg, destination)
    Column(Modifier.padding(horizontal = 8.dp).fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(ground)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 60.dp).tap(onToggle, if (expanded) "Close" else "Choose a route")
                .semantics { stateDescription = state + if (expanded) ", open" else "" }.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = closedCentre(expanded), horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            AppIcon(ui, a.pkg, a.label)
            Column(Modifier.weight(1f).padding(vertical = 1.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(a.label, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                // The row already announces the choice, including when the package takes its place.
                if (held || !showPackage) Text(appRowChoice(routes, a.pkg, destination), modifier = Modifier.clearAndSetSemantics {},
                    style = Type.caption, color = if (held) Ink.bad else Ink.dim)
                if (showPackage) Text(a.pkg, style = Type.small, color = Ink.dim, maxLines = if (expanded) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
            }
            // An empty profile has no default route yet: its unassigned apps have no exit.
            // Filled: the app chose this route (the default too); outlined: it follows the default.
            if (current.isEmpty()) Text("Not set", modifier = Modifier.clearAndSetSemantics {}, style = Type.caption, color = Ink.dim)
            else RouteMark(setup.codeOf(current), setup.colorOf(current), Modifier.clearAndSetSemantics {}, filled = !setup.follows(a.pkg), direct = current == DIRECT, hops = setup.route(current)?.hops ?: 1, block = current == BLOCK)
        }
        // The exits spring open under the row and fade in; closing reverses it.
        AnimatedVisibility(
            expanded,
            enter = expandVertically(motion.defaultSpatialSpec()) + fadeIn(motion.fastEffectsSpec()),
            exit = shrinkVertically(motion.fastSpatialSpec()) + fadeOut(motion.fastEffectsSpec()),
        ) {
            // Follow default first: the app then goes wherever the default goes. The default's own tile is a choice that stays.
            val d = setup.route(setup.defaultRoute)
            val tiles = listOfNotNull(
                Tile(FOLLOW, "Follow default", Icons.layers, d?.let { Ink.route(it.hue) } ?: Ink.direct, tinted = false,
                    sub = followSub(setup), wrap = d != null && (d.loc.pinCity != null || setup.spareSuffix(d).isNotEmpty())).takeIf { setup.defaultRoute.isNotEmpty() },
            ) + routeTiles(setup, offered.filter { it.socks5?.packageName != a.pkg }) + Tile("", "More locations", Icons.more, Ink.dim, tinted = false)
            val note = when {
                held -> "Choose a route below to authorize this installed app."
                explicit == null && !draft && setup.defaultRoute == DIRECT -> remember(routes, a, kin, lockdown) {
                    directChoiceNote(routes, a, lockdown, kin.isNotEmpty() || ui.sharesUid(a.pkg))
                }
                else -> outsideNote(setup, a.pkg, lockdown, keptBy, filterName, draft)
                    ?: blockNote(BLOCK_NOTE, ui.inbound.collectAsStateWithLifecycle().value.choice, setup.prefs, lockdown).takeIf { explicit == BLOCK }
            }
            RouteTiles(tiles, tickedTile(setup, a.pkg), note) { id ->
                if (id.isEmpty()) ui.appPicker(a, routes.profileName)?.let(openPicker)
                else ui.chooseTile(a, routes, id.takeUnless { it == FOLLOW })
            }
        }
        if (expanded) Secondary("How this app connects", explain, Modifier.padding(start = 52.dp, end = 8.dp, bottom = 8.dp)
            .semantics { contentDescription = "How ${a.label} connects" })
        if (filterName != null) {
            val on = f.through(a.pkg)
            GroupRow(0, 1, "Filter its lookups", lookupsSub(setup, a.pkg),
                onClick = { ui.appFilter(a, !on) },
                checked = on, trailing = { Toggle(on) }, modifier = Modifier.padding(start = 60.dp, end = 6.dp, bottom = 12.dp))
        }
    }
}

private val TileWidth = 96.dp

/** A route tile's width: [TileWidth] grown with the font scale (never shrunk), at most the line's [max]. */
internal fun tileWidth(fontScale: Float, max: androidx.compose.ui.unit.Dp) = minOf(TileWidth * fontScale.coerceAtLeast(1f), max)

internal class Tile(val id: String, val label: String, val icon: ImageVector, val color: Color, val tinted: Boolean = true, val sub: String? = null, val wrap: Boolean = false)

/** Route choices as tiles under a row ([ticked] the one chosen), wrapped onto as many lines as it takes so none hides off-screen; each line is one connected group. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun RouteTiles(tiles: List<Tile>, ticked: String?, note: String?, indent: Boolean = true, onPick: (String) -> Unit) {
    val haptic = LocalHapticFeedback.current
    BoxWithConstraints(Modifier.padding(start = if (indent) 68.dp else 14.dp, end = 14.dp, bottom = 14.dp).fillMaxWidth()) {
        val gap = ButtonGroupDefaults.ConnectedSpaceBetween
        // Wider with large text, so labels keep whole words; fewer tiles per line then, one when it must.
        val tileWidth = tileWidth(androidx.compose.ui.platform.LocalDensity.current.fontScale, maxWidth)
        val perLine = ((maxWidth + gap) / (tileWidth + gap)).toInt().coerceAtLeast(1)
        Column {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) { tiles.chunked(perLine).forEach { line -> Row(horizontalArrangement = Arrangement.spacedBy(gap)) {
                line.forEachIndexed { i, t ->
                    val on = t.id == ticked
                    ToggleButton(
                        checked = on,
                        onCheckedChange = { haptic.performHapticFeedback(HapticFeedbackType.SegmentTick); onPick(t.id) },
                        // One width for every route, whatever its name; taller when the text is large.
                        modifier = Modifier.width(tileWidth).heightIn(min = 72.dp),
                        // The check marks the choice; a press squishes and springs back.
                        shapes = when {
                            i == 0 -> ButtonGroupDefaults.connectedLeadingButtonShapes()
                            i == line.lastIndex -> ButtonGroupDefaults.connectedTrailingButtonShapes()
                            else -> ButtonGroupDefaults.connectedMiddleButtonShapes()
                        }.let { ToggleButtonShapes(it.shape, it.pressedShape, it.shape) },
                        colors = ToggleButtonDefaults.colors(
                            containerColor = Ink.surfaceTop, contentColor = Ink.dim,
                            checkedContainerColor = t.color.takeIf { t.id.isNotEmpty() } ?: Ink.surfaceTop, checkedContentColor = Ink.ground,
                        ),
                        contentPadding = PaddingValues(horizontal = 8.dp),
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Icon(if (on) Icons.check else t.icon, null, Modifier.size(16.dp), tint = if (!on && t.tinted) t.color else LocalContentColor.current)
                            // Centred, so a wrapped line keeps clear of the tile's rounded ends.
                            Text(
                                t.label, style = Type.caption.copy(fontSize = 11.sp, lineHeight = 14.sp, fontWeight = FontWeight.Medium),
                                color = if (!on && t.tinted) Ink.text else LocalContentColor.current,
                                maxLines = if (t.wrap) Int.MAX_VALUE else 1, overflow = if (t.wrap) TextOverflow.Clip else TextOverflow.MiddleEllipsis,
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                            )
                            t.sub?.let {
                                Text(
                                    it, style = Type.caption.copy(fontSize = 10.sp, lineHeight = 12.sp),
                                    color = if (!on) Ink.dim else LocalContentColor.current, maxLines = if (t.wrap) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                )
                            }
                        }
                    }
                }
            } } }
            note?.let { Text(it, style = Type.caption, color = Ink.dim, modifier = Modifier.padding(top = 8.dp)) }
        }
    }
}

/** A route as a tile: the tiles of every profile route, in the order an app's menu shows them. */
internal fun routeTiles(setup: Setup, offered: List<Route>) = offered.sortedByDescending { it.id == setup.defaultRoute }.map {
    val label = setup.choiceCaption(it, offered) { r -> r.providerName ?: r.loc.pinName ?: r.loc.city?.takeUnless { r.imported } ?: r.name }
    Tile(it.id, label, if (it.meshExit) Icons.home else Icons.tunnel,
        Ink.route(it.hue), sub = it.source.takeIf { s -> s != it.name }, wrap = it.loc.pinCity != null || label != it.name)
} + Tile(DIRECT, "Direct", Icons.direct, Ink.direct, tinted = false) + Tile(BLOCK, "Block", Icons.block, Ink.bad, tinted = false, sub = "No internet")

internal fun Setup.appChoice(id: String): String {
    if (id == DIRECT) return "Direct"
    if (id == BLOCK) return "Block"
    if (id.isEmpty()) return "Not set"
    val r = route(id) ?: return MISSING_ROUTE
    if (r.meshExit && r.tsName.isNullOrBlank() && r.nbName.isNullOrBlank()) return "Route ${r.source} exit"
    val same = (if (r.own == null) routes else offered(null)).filter { it.choiceName == r.choiceName }
    val label = if (r.providerName != null || same.any { it.providerName != null }) choiceLabel(id)
        else if (same.size <= 1) r.choiceName else viaLabels(same).getOrDefault(id, r.choiceName)
    return "Route $label"
}

internal fun savedAppChoice(s: Setup, pkg: String, destination: String = s.appChoice(s.routeOf(pkg))) =
    (if (s.follows(pkg)) "Follows default → " else "") + destination

internal fun Setup.appProtocols(pkg: String, path: AppPath, live: Map<String, Server> = emptyMap()): String {
    val r = route(path.route)
    val spare = r?.let { runningRoute(it, live) }?.takeUnless { it === r }
    val way = when {
        path.blocked -> "Blocked"
        r != null && spare != null -> "Route ${r.choiceName} on spare ${spare.name} · ${spare.source}"
        else -> appChoice(path.route)
    }
    val lines = "TCP · $way\nUDP · ${if (path.tcpOnly) "Not available. Calls may fail." else way}"
    val saved = routeOf(pkg)
    return if (saved != path.route && appChoice(saved) == way) "A different route with the same name applies.\n$lines" else lines
}

internal fun appCaption(rule: AppRule, mesh: Boolean) = if (rule in setOf(AppRule.Outside, AppRule.Block, AppRule.Proxy)) null
    else "Website and local rules can change this route." + if (mesh) " Sign-in pages may go Direct." else ""

internal fun savedOnly(routes: AppRoutes, vpn: VpnState, homePaused: Boolean): String? = when {
    routes.profileName != routes.saved.profile -> "Saved choice only · ${routes.profileName} isn't in use."
    vpn.phase == VpnState.Phase.Off -> "VPN is off. Open Routes to connect."
    vpn.phase == VpnState.Phase.Paused -> "VPN is paused. Open Routes to resume."
    vpn.phase == VpnState.Phase.Connecting -> "Connecting…"
    homePaused -> "Trusted Wi-Fi can change home tunnel routing. Only the saved choice is shown."
    else -> null
}

private const val NO_CHECK = "No current route check."

/** A check belongs to one route, network and engine. An idle mesh peer tells us nothing. */
internal fun appRouteCheck(r: Route, vpn: VpnState, net: Long?, testing: Boolean): String {
    if (testing || vpn.phase != VpnState.Phase.On || net == null || net == 0L || r.id !in vpn.servers) return NO_CHECK
    if (r.meshExit) return when {
        offlineExit(vpn, r) != null -> "⚠ The exit device is offline. Choose another device on Routes."
        tsDown(vpn, r) && vpn.tsState == "NeedsLogin" -> "⚠ Sign in to Tailscale in Settings."
        tsDown(vpn, r) -> "⚠ Tailscale isn't connected. Check Settings → Tailscale."
        nbFailed(vpn, r) -> "⚠ NetBird couldn't connect. Check Settings → NetBird."
        exitGone(vpn, r) != null -> "⚠ This exit is no longer listed. Choose another device on Routes."
        r.tsExit != null && vpn.servers[r.id]?.host == r.tsExit && vpn.tsState == "Running" &&
            vpn.tsExitNodes.any { it.ip == r.tsExit && it.inUse && it.online } -> "Last Tailscale report · exit online"
        r.nbExit != null && vpn.servers[r.id]?.host == r.nbExit && vpn.nb?.running == true &&
            vpn.nb.exitNodes.any { it.id == r.nbExit && it.selected && it.online } -> "Last NetBird report · exit connected"
        else -> NO_CHECK
    }
    if (!Health.eligible(r)) return "Route checks are off."
    val checked = vpn.passed?.takeIf { it.engine == vpn.engine && it.net == net } ?: return NO_CHECK
    return when {
        Health.failed(checked, r) -> if (r.id !in vpn.notAnswering && r.id !in vpn.stalled) "⚠ The last route check didn't answer. Check Routes."
            else "⚠ This route stopped answering. " + if (r.socks5 != null) "Check that the proxy app is running." else "Choose another server on Routes."
        Health.answered(checked, r) -> "✓ The last route check answered. That doesn't test this app."
        else -> NO_CHECK
    }
}

/** The problem and where to act on it come before the protocol details, even on a short screen. */
internal fun appAdvice(answer: AppExplanation?, s: Setup, vpn: VpnState, inbound: Boolean, needsLan: Boolean): String? {
    val ready = when (answer) {
        null -> return "Reading rules…"
        AppExplanation.Partial -> return "Can't confirm all saved rules yet. Check Routes."
        AppExplanation.Pending -> return "⚠ Your latest change isn't in use. Check Routes."
        AppExplanation.Changed -> return "Rules changed. Reopen this sheet to check again."
        AppExplanation.Tailscale -> return "Can't confirm the Tailscale exit right now. Check Routes."
        AppExplanation.Unknown -> return "Can't tell which rule would apply."
        is AppExplanation.Ready -> answer
    }
    val p = ready.path
    val r = s.route(p.route)
    val keyless = r != null && (r.keyless || s.servers.any { it.id == r.own && it.keyless })
    return when {
        p.rule == AppRule.Block -> blockNote("⚠ No internet while connected.", inbound, s.prefs, vpn.lockdown) +
            if (ready.held) " Choose a route for this installed app." else ""
        p.rule == AppRule.Outside || p.rule == AppRule.Proxy -> "${p.rule.label} · Direct. Website rules don't apply."
        p.route == DIRECT -> "Direct through $APP"
        r == null -> "⚠ The saved route is missing. Choose another route."
        r.socks5 != null && (keyless || r.socks5.needsConfirmation) -> "⚠ Confirm the proxy app in Settings → Providers & servers."
        keyless -> "⚠ This server needs its config again. Open Settings → Providers & servers."
        r.socks5 != null && vpn.lockdown -> "⚠ Android's Block connections without VPN prevents this proxy. Choose another route."
        r.nbExit != null && nbSignInWarning(s.home, r, vpn.nb) != null -> "⚠ Sign in to NetBird in Settings."
        p.blocked -> "⚠ This connection is blocked. Check the warning on Routes."
        needsLan && s.runningRoute(r, vpn.servers).onLan() -> "⚠ Nearby devices permission is missing. Check Settings → Local & home access."
        else -> null
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppConnectionSheet(ui: Ui, routes: AppRoutes, app: AppInfo, close: () -> Unit) {
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val net = AutoSwitch.net.collectAsStateWithLifecycle().value?.id
    val inbound = ui.inbound.collectAsStateWithLifecycle().value.choice
    val run by SpeedTest.run.collectAsStateWithLifecycle()
    val all by SpeedTest.all.collectAsStateWithLifecycle()
    val testing = remember(run, all) { SpeedTest.testing }
    val s = routes.saved
    val only = savedOnly(routes, vpn, UnbraidVpn.wifiStatus.collectAsStateWithLifecycle().value.paused)
    val context = LocalContext.current
    var resumed by remember { mutableStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { resumed++ }
    val needsLan = remember(s, vpn.servers, vpn.lockdown, resumed) { context.needsLocalNetwork(s.onSpares(vpn.servers), vpn.lockdown) }
    val revision = SpeedTest.tsSwitchRevision
    val answer = if (only != null) null else key(routes, vpn.engine, vpn.lockdown, vpn.applied, vpn.refused, net, testing, revision, vpn.tsRouting) {
        produceState<AppExplanation?>(null) { value = UnbraidVpn.explainApp(app.pkg, app.uid, s, vpn.engine, net, revision) }.value
    }
    val path = (answer as? AppExplanation.Ready)?.path
    ModalBottomSheet(close, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text,
        properties = ModalBottomSheetProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        SecureWindow()
        Column(Modifier.verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(app.label, style = Type.title, modifier = Modifier.semantics { heading() })
            Text(routes.profileName?.let { "Profile · $it" } ?: "Current setup", style = Type.caption, color = Ink.dim)
            val note = only ?: appAdvice(answer, s, vpn, inbound, needsLan)
                ?: s.route(path?.route)?.let { appRouteCheck(it, vpn, net, testing) }
            Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (note != null) Text(note, style = Type.body)
                Text("Saved · ${savedAppChoice(s, app.pkg)}", style = Type.sub)
                if (path != null) {
                    val mesh = s.route(path.route)?.meshExit == true
                    Text("${if (mesh) "Typical" else "New"} internet connection · ${path.rule.label}", style = Type.body)
                    if (path.shared) Text("Other apps share this Android user ID. Their rules apply together.", style = Type.sub)
                    Text(s.appProtocols(app.pkg, path, vpn.servers), style = Type.sub)
                    appCaption(path.rule, mesh)?.let { Text(it, style = Type.caption, color = Ink.dim) }
                }
            }
            Secondary("Back to app routes", close, Modifier.fillMaxWidth())
        }
    }
}
