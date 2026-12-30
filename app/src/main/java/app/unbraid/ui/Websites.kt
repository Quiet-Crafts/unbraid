@file:OptIn(app.unbraid.data.SavedSites::class) // the list, its rows and the Add sheet show every saved website

package app.unbraid.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.APP
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRules
import app.unbraid.data.builtIn
import app.unbraid.data.Route
import app.unbraid.data.SavedSites
import app.unbraid.data.Setup
import app.unbraid.data.SiteImport
import app.unbraid.data.Sites
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The website tile that takes a website's own route away. */
internal const val NO_ROUTE = "none"

/** Why website [site] on route [id] doesn't apply now ([Sites.off]), or that one of NetBird's records is that very name. */
private fun offWhy(s: Setup, site: String, id: String?, reported: String?) = Sites.off(site, id, s, reported = reported)?.why
    ?: if (id == BLOCK) null else DnsRules.answer(site, s, reported)?.takeIf { DnsRules.record(it.rule) }?.let {
        if (it.placed) "NetBird answers this name itself while Reach your NetBird network is on, so only the names under it take the route"
        else "this name is refused until you sign in to NetBird again. Only the names under it take the route"
    }

/** Where website [site] goes, for its row and for TalkBack, with the tailnet domain Tailscale [reported]. */
internal fun siteState(s: Setup, site: String, reported: String? = null): String {
    val id = s.sites[site]
    val off = offWhy(s, site, id, reported)
    return when {
        id == BLOCK -> "Blocked, no traffic"
        off != null -> "Not applied: $off"
        id == DIRECT -> "Direct, skips the VPN"
        else -> s.choiceLabel(id) ?: "A route that no longer exists"
    }
}

/** The website rows of a Routes page: each route's websites whose rule applies, A to Z. */
internal fun sitesBy(s: Setup, reported: String? = null) = Sites.applied(s, reported = reported).entries.groupBy({ it.value }, { it.key }).mapValues { it.value.sorted() }

/** A profile's websites in a summary (" · 3 websites"), with how many of them don't apply now; empty for none. */
internal fun websitesText(s: Setup, sites: Map<String, String>, reported: String? = null): String {
    val off = sites.size - Sites.applied(s, sites, reported).size
    return if (sites.isEmpty()) "" else (if (sites.size == 1) " · 1 website" else " · ${sites.size} websites") + if (off > 0) ", $off not applied" else ""
}

/** Said in the Add website sheet under the address: what the rule covers, and why it won't apply now when a lookup rule comes first. */
internal fun siteHint(s: Setup, site: String, to: String?, reported: String? = null) =
    (if (Sites.wide(site)) "Covers every website ending in .${Sites.shown(site)}, unrelated ones too. More specific rules still apply."
    else "Covers ${Sites.shown(site)} and addresses under it. More specific rules can still apply.") +
        (to?.let { offWhy(s, site, it, reported) }?.let { " Not applied now: $it" } ?: "")

/** The button and the route name that can wrap above it. A restored choice must still be on offer. */
internal fun siteAddLabels(tiles: List<Tile>, id: String?): Pair<String, String?>? = tiles.firstOrNull { it.id == id }?.let {
    if (builtIn(it.id)) "Add · ${it.label}" to null else "Add" to "Route ${it.label}"
}

/** [name] cut in the middle when it is too long for two lines of a row, so its start and its end both show. */
internal fun shortName(name: String) = if (name.length <= 56) name else name.take(26) + "…" + name.takeLast(26)

/** Said under a website's choices when it is on Direct or on Block: what that means for every app. */
internal fun siteNote(id: String) = when (id) {
    DIRECT -> "Direct: skips the VPN in every app that passes through $APP."
    BLOCK -> "Block: while $APP is connected, apps that pass through it, even on Direct, can't look this website up or reach it by name. Apps using their own secure DNS aren't covered."
    else -> null
}

/** Why [raw] can't be added as a website of [s], or null when it can (or nothing is typed yet). */
internal fun siteError(s: Setup, raw: String): String? = if (raw.isBlank()) null else Sites.refusal(raw) ?: when {
    Sites.clean(raw) in s.sites -> "This website is already on the list"
    s.sites.size >= Sites.MAX -> "A profile holds up to ${Sites.MAX_TEXT} websites"
    else -> null
}

/** Under the websites: what the rules on the list don't reach. */
internal fun sitesLine(outside: Boolean) = if (outside) "Direct apps and a browser's secure DNS can skip rules" else "A browser's secure DNS skips rules"

/** Behind the line under the websites: what a rule covers and what it can't reach. [outside] = some app is left outside unbraid by Android. */
internal fun sitesInfo(outside: Boolean) = Info("Websites", "How website rules work", "Website routes override app routes unless the app is blocked.", listOf(
    "They work only in apps that pass through $APP." + if (outside) " Website rules don't apply to Direct apps kept outside $APP." else "",
    "A rule for example.com also covers www.example.com unless a more specific rule applies. A service that uses other addresses too needs each added.",
    "A rule for an ending, such as .it or .co.uk, sends every website with that ending through the route you pick.",
    "A browser set to its own secure DNS keeps its app's route, and website blocks don't apply there.",
), "exclude-website-from-vpn")

/**
 * The websites the list shows: those on route [filter] (null = all) whose address has [query] in it, grouped like the
 * apps: the other exits A to Z by name, then Direct, then Block, then the default; addresses A to Z inside each.
 */
internal fun shownSites(s: Setup, query: String, filter: String?): List<String> {
    val rank = (s.routes.sortedBy { it.originalName.lowercase() }.map { it.id } + DIRECT + BLOCK).filter { it != s.defaultRoute }.withIndex().associate { (i, id) -> id to i }
    return s.sites.filter { (site, id) -> (filter == null || id == filter) && (query.isEmpty() || Sites.readings(site).any { it.contains(query, true) }) }.keys
        .sortedWith(compareBy({ rank[s.sites[it]] ?: Int.MAX_VALUE }, { it }))
}

/** True when the open website row stayed open and switched to another route. */
internal fun siteRouteChanged(previous: Pair<String, String>?, site: String?, route: String?): Boolean =
    previous != null && site != null && route != null && previous.first == site && previous.second != route

/**
 * The list index to scroll [site] to after a reorder in [shown] (with [headerItems] before the sites), or null when it
 * is gone or already on screen with its name in view. [itemOffset] and [itemSize] come from the list layout info (null
 * when off screen) against [viewportStart]..[viewportEnd].
 */
internal fun siteFollowIndex(
    shown: List<String>,
    site: String,
    headerItems: Int,
    itemOffset: Int?,
    itemSize: Int?,
    viewportStart: Int,
    viewportEnd: Int,
): Int? {
    val at = shown.indexOf(site)
    if (at < 0) return null
    val onScreen = itemOffset != null && itemSize != null &&
        itemOffset >= viewportStart &&
        (itemOffset + itemSize <= viewportEnd || itemOffset == viewportStart)
    return if (onScreen) null else at + headerItems
}

/** The parent to explain, if any, and the rows to show. A hidden closer rule must never give way to a broader one. */
internal fun siteSearch(s: Setup, query: String, filter: String?): Pair<String?, List<String>> {
    val host = query.removeSuffix(".").lowercase()
    val closest = if (query.all { it.code < 128 } && Sites.stored(host)) Sites.match(host, s.sites.keys) else null
    val hits = shownSites(s, query, filter)
    if (closest == null || filter != null && s.sites[closest] != filter) return null to hits
    // A trailing dot can leave even an exact match out of the substring hits.
    val rows = if (closest in hits) hits else listOf(closest) + hits
    return closest.takeUnless { it == host } to rows
}

/** The Websites list when nothing shows: why, and whether "Show all" brings websites back (a route filter hides them). */
internal fun emptySites(any: Boolean, query: String, filter: String?): Pair<String, Boolean> = when {
    !any -> "No websites yet" to false
    filter != null -> (if (query.isEmpty()) "No websites use $filter." else "No websites on $filter match \"$query\".") to true
    else -> "No websites match \"$query\"." to false
}

/** The lists of the Apps page. */
internal enum class Shelf { Apps, Websites, Lists }

/** They stand as connected segments. A check marks the selected one, not the colour alone. */
@Composable
internal fun Shelves(shelf: Shelf, onPick: (Shelf) -> Unit) =
    Row(Modifier.fillMaxWidth().padding(horizontal = Gutter, vertical = 4.dp).then(tourAnchor(TourStop.Websites)).selectableGroup(), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
        Shelf.entries.forEachIndexed { i, s ->
            val on = shelf == s
            val bg by animateColorAsState(if (on) Ink.accentContainer else Ink.surfaceHigh, MaterialTheme.motionScheme.fastEffectsSpec(), label = "list")
            BoxWithConstraints(
                Modifier.weight(1f).heightIn(min = 48.dp).clip(segmentShape(i, Shelf.entries.size)).background(bg).selectable(on, role = Role.Tab) { onPick(s) }.padding(horizontal = 8.dp, vertical = 4.dp),
                contentAlignment = Alignment.Center,
            ) {
                val style = wholeWords("Websites", Label, maxWidth - 24.dp) // the check and its gap
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (on) Icon(Icons.check, null, Modifier.size(18.dp), tint = Ink.accent)
                    Text(s.name, style = style, color = if (on) Ink.accent else Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }

/** Whether another website fits: the same limit [siteError] names, so the add control is never a tap that does nothing. */
internal fun siteRoom(s: Setup) = s.sites.size < Sites.MAX

/** Add website, under the list: the same square as the add button on Routes. Greyed, and not tappable, at the most a profile holds. */
@Composable
internal fun AddSiteBar(ui: Ui, setup: Setup, profile: String?, onAdd: () -> Unit) {
    val room = siteRoom(setup)
    val undo by ui.siteUndo.collectAsStateWithLifecycle()
    undo?.takeIf { it.into(profile) }?.let { batch ->
        Notice(Icons.link, Ink.accent, "Blocked ${siteCount(batch.names.size)}", "Undo", dismiss = { ui.siteUndo.compareAndSet(batch, null) }, live = true) {
            ui.undoSites(batch)
        }
    }
    ImportSiteSheet(ui, setup, profile) { ui.importDraft.siteList = null }
    if (!room) Text("This profile is full (${Sites.MAX_TEXT} websites). Remove one to add another.", style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = Gutter))
    Row(Modifier.fillMaxWidth().padding(Gutter), horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically) {
        Secondary("Import list", { ui.importDraft.siteList = "" })
        Box(
            Modifier.size(56.dp).clip(RoundedCornerShape(16.dp)).background(if (room) Ink.accent else Ink.surfaceHigh)
                // Nothing to add at the limit: no button role and no tap for a control that could only do nothing.
                .then(if (room) Modifier.tap(onAdd, role = Role.Button) else Modifier)
                .semantics { contentDescription = "Add website" },
            contentAlignment = Alignment.Center,
        ) { Icon(Icons.add, null, Modifier.size(24.dp), tint = if (room) Ink.onAccent else Ink.faint) }
    }
}

private fun siteCount(n: Int) = if (n == 1) "1 website" else "${String.format(java.util.Locale.ROOT, "%,d", n)} websites"

internal fun blockPreview(list: SiteImport.Preview, setup: Setup): Pair<String, List<String>> {
    val (blocked, kept) = list.listed.partition { setup.sites[it] == BLOCK }
    val additions = if (list.names.size == 1) "1 new block" else "${list.names.size} new blocks"
    val rules = when (kept.size) {
        0 -> ""
        1 -> " · 1 keeps its existing rule"
        else -> " · ${kept.size} keep their existing rules"
    }
    val summary = "$additions · ${blocked.size} already blocked$rules · ${list.skipped.size} skipped"
    return summary to buildList {
        fun rule(name: String) = "${Sites.shown(name)} · ${setup.appChoice(setup.sites.getValue(name))}"
        kept.take(3).forEach { add("${rule(it)} unchanged") }
        if (list.under.isNotEmpty()) {
            val saved = if (list.under.size == 1) "1 saved rule" else "${list.under.size} saved rules"
            add(if (list.names.size == 1) "$saved under this block" else "$saved under these blocks")
            list.under.take(3).forEach { add("${rule(it)} stays saved") }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ImportSiteSheet(ui: Ui, setup: Setup, profile: String?, onDismiss: () -> Unit) {
    val raw = ui.importDraft.siteList ?: return
    val target by rememberSaveable { mutableStateOf(profile) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    var reading by remember { mutableStateOf(false) }
    val limit = "${SiteImport.CAP / 1024} KiB"
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            reading = true
            val text = withContext(Dispatchers.IO) { readCapped(context.contentResolver, uri, SiteImport.CAP) }
            if (text != null) ui.importDraft.siteList = text
            error = if (text == null) "Couldn't read that file. Choose a text file up to $limit." else null
            reading = false
        }
    }
    // Clear the old preview immediately so a tap can't confirm the previous text while a large list is checked.
    var preview by remember(raw, setup.sites) { mutableStateOf<SiteImport.Preview?>(null) }
    val tooLarge = "This list is too large. The limit is $limit."
    LaunchedEffect(raw, setup.sites) {
        val text = raw
        preview = withContext(Dispatchers.Default) { SiteImport.parse(text, setup.sites) }
        if (preview == null) error = tooLarge
    }
    val names = preview?.names.orEmpty()
    val room = Sites.MAX - setup.sites.size
    val problem = when {
        target != profile -> "The profile changed. Reopen Import list to start again."
        error != null -> error
        names.size > room -> "You can add ${siteCount(room)}. Shorten the list or remove websites first."
        else -> null
    }
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 24.dp).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Import list", style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
            if (setup.profiles.isNotEmpty()) Text(target?.let { "Profile: $it" } ?: "Current setup", style = Type.sub, color = Ink.dim)
            OutlinedTextField(
                raw, {
                    error = if (SiteImport.tooLarge(it)) tooLarge else null
                    if (error == null) ui.importDraft.siteList = it
                }, Modifier.fillMaxWidth(), enabled = !reading, minLines = 3, maxLines = 6,
                label = { Text("One website per line", style = Type.caption) }, textStyle = Type.body,
                colors = inkFieldColors(), shape = RoundedCornerShape(16.dp),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
            )
            Secondary("Open file", { context.openSystemScreen(NO_FILE_PICKER) { pick.launch(arrayOf("text/*", "application/octet-stream")) } }, enabled = !reading)
            preview?.let { list ->
                val (summary, kept) = remember(list, setup) { blockPreview(list, setup) }
                Text(summary, style = Type.sub)
                kept.forEach { Text(it, style = Type.caption, color = Ink.dim) }
                list.skipped.take(3).forEach {
                    Text("Line ${it.line}: ${shortName(it.text)} · ${it.reason}", style = Type.caption, color = Ink.dim)
                }
            }
            problem?.let { Text(it, style = Type.caption, color = Ink.bad) }
            Text(siteNote(BLOCK)!!, style = Type.caption, color = Ink.dim)
            Primary("Block ${siteCount(names.size)}", {
                if (ui.blockSites(names, target)) onDismiss() else error = "Couldn't add these websites. Close the list and try again."
            }, enabled = !reading && problem == null && names.isNotEmpty())
            Secondary("Cancel", onDismiss, color = Ink.dim)
        }
    }
}

/** The Websites list: each saved address opens the same route tiles as an app. */
internal fun LazyListScope.websites(
    ui: Ui, setup: Setup, offered: List<Route>, query: String, filter: String?, showAll: () -> Unit,
    open: String?, onOpen: (String?) -> Unit, outside: Boolean,
) {
    val (parent, shown) = siteSearch(setup, query, filter)
    if (shown.isEmpty()) item("sites-empty") {
        val name = when (filter) { null -> null; DIRECT -> "Direct"; BLOCK -> "Block"; else -> setup.choiceLabel(filter) ?: "this route" }
        val (text, all) = emptySites(setup.sites.isNotEmpty(), query, name)
        Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(text, style = Type.sub, color = Ink.dim)
            if (all) Secondary("Show all", showAll)
        }
    }
    items(shown, key = { "site:$it" }) { site ->
        Column(Modifier.animateItem(fadeInSpec = null, fadeOutSpec = null)) {
            if (site == parent) SectionLabel("Closest saved rule")
            SiteRow(ui, site, setup, offered, open == site) { onOpen(site.takeIf { open != site }) }
        }
    }
    item("sites-note") { InfoNote(sitesLine(outside), sitesInfo(outside), Modifier.padding(start = 24.dp, end = Gutter), warn = true) }
}

@Composable
private fun SiteRow(ui: Ui, site: String, setup: Setup, offered: List<Route>, expanded: Boolean, onToggle: () -> Unit) {
    val motion = MaterialTheme.motionScheme
    val id = setup.sites[site].orEmpty()
    val route = setup.route(id)
    val state = ui.vpn.collectAsStateWithLifecycle().value.let { siteState(setup, site, it.tsSuffix) }
    val ground by animateColorAsState(if (expanded) Ink.surface else Color.Transparent, motion.fastEffectsSpec(), label = "row")
    Column(Modifier.padding(horizontal = 8.dp).fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(ground)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 60.dp).tap(onToggle, if (expanded) "Close" else "Choose a route")
                .semantics { stateDescription = state + if (expanded) ", open" else "" }.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Box(Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop), contentAlignment = Alignment.Center) { Icon(Icons.link, null, Modifier.size(22.dp), tint = Ink.text) }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                // A long name keeps both ends in view, which tell it apart; open, it shows whole. TalkBack always reads it whole.
                val name = Sites.shown(site)
                Text(if (expanded) name else shortName(name), style = Type.body, color = Ink.text, maxLines = if (expanded) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.semantics { contentDescription = name })
                Text(state, style = Type.caption, color = if (!builtIn(id) && route == null) Ink.bad else Ink.dim,
                    maxLines = if (expanded || route != null && setup.spareSuffix(route).isNotEmpty()) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
            }
            RouteMark(route?.code ?: "··", route?.let { Ink.route(it.hue) } ?: if (id == BLOCK) Ink.bad else Ink.direct, Modifier.clearAndSetSemantics {}, direct = id == DIRECT, hops = route?.hops ?: 1, block = id == BLOCK)
        }
        AnimatedVisibility(
            expanded,
            enter = expandVertically(motion.defaultSpatialSpec()) + fadeIn(motion.fastEffectsSpec()),
            exit = shrinkVertically(motion.fastSpatialSpec()) + fadeOut(motion.fastEffectsSpec()),
        ) {
            RouteTiles(routeTiles(setup, offered) + Tile(NO_ROUTE, "Remove", Icons.close, Ink.bad, tinted = false), id, siteNote(id)) {
                ui.site(site, it.takeIf { t -> t != NO_ROUTE })
            }
        }
    }
}

/** Adding a website: its address (a pasted link works), then where it goes. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SiteSheet(setup: Setup, offered: List<Route>, hasProxy: Boolean, reported: String?, onAdd: (String, String) -> Unit, onDismiss: () -> Unit) {
    var raw by rememberSaveable { mutableStateOf("") }
    var chosen by rememberSaveable { mutableStateOf<String?>(null) }
    val tiles = routeTiles(setup, offered)
    val labels = siteAddLabels(tiles, chosen)
    val to = chosen.takeIf { labels != null }
    val site = Sites.clean(raw)
    val error = siteError(setup, raw)
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(Modifier.padding(horizontal = 24.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Box(Modifier.size(48.dp).clip(RoundedCornerShape(16.dp)).background(Ink.accentContainer), contentAlignment = Alignment.Center) { Icon(Icons.link, null, Modifier.size(24.dp), tint = Ink.accent) }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("Add website", style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
                    Text("It gets its own route in apps that pass through $APP", style = Type.caption, color = Ink.dim)
                }
            }
            Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    raw, { raw = it.take(Sites.PASTE + 1) }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Address", style = Type.caption) },
                    placeholder = { Text("example.com", style = Type.body, color = Ink.dim) }, textStyle = Type.body, isError = error != null, colors = inkFieldColors(), shape = RoundedCornerShape(16.dp),
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                )
                Text(error ?: site?.let { siteHint(setup, it, to, reported) } ?: "Type the address or paste a link", style = Type.caption, color = if (error != null) Ink.bad else Ink.dim, modifier = Modifier.padding(horizontal = 4.dp))
            }
            Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Choose how to handle this website", style = Type.sub)
                if (hasProxy) Text("Proxy servers can't be used for website rules", style = Type.caption, color = Ink.dim)
            }
            Box(Modifier.padding(start = 10.dp)) { RouteTiles(tiles, to, to?.let(::siteNote), indent = false) { chosen = it } }
            Column(Modifier.padding(horizontal = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                labels?.second?.let { Text(it, style = Type.sub, modifier = Modifier.padding(bottom = 8.dp)) }
                Primary(labels?.first ?: "Add", { if (site != null && error == null && to != null) onAdd(site, to) }, enabled = site != null && error == null && to != null)
                Secondary("Cancel", onDismiss, color = Ink.dim)
            }
        }
    }
}
