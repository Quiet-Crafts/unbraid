@file:OptIn(ExperimentalMaterial3Api::class)

package app.unbraid.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.APP
import app.unbraid.data.Act
import app.unbraid.data.BLOCK
import app.unbraid.data.DIALLED
import app.unbraid.data.DIRECT
import app.unbraid.data.ListRule
import app.unbraid.data.Lists
import app.unbraid.data.NewRule
import app.unbraid.data.PlannedRow
import app.unbraid.data.Policy
import app.unbraid.data.ReadyRule
import app.unbraid.data.Route
import app.unbraid.data.RuleCatalog
import app.unbraid.data.RuleDat
import app.unbraid.data.RuleImport
import app.unbraid.data.Setup
import app.unbraid.data.Terms
import app.unbraid.data.UDP443
import app.unbraid.data.builtIn
import app.unbraid.data.families
import app.unbraid.data.hostOf
import app.unbraid.data.list
import app.unbraid.data.moved
import app.unbraid.data.plan
import app.unbraid.data.size
import app.unbraid.data.toAdd
import app.unbraid.vpn.ListUpdate
import app.unbraid.vpn.Redact
import app.unbraid.vpn.VpnState
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// ---- what a list and its rule say ----

private fun counted(n: Int, one: String, many: String) = if (n == 1) "1 $one" else "${String.format(Locale.ROOT, "%,d", n)} $many"

/** "1,204 names, 35 address ranges". */
internal fun listCounts(names: Int, addresses: Int) = listOfNotNull(counted(names, "name", "names").takeIf { names > 0 },
    counted(addresses, "address range", "address ranges").takeIf { addresses > 0 }).joinToString(", ")

private const val QUIC = "QUIC (UDP port 443)"

internal fun ruleName(s: Setup, r: ListRule) = if (r.list == UDP443) QUIC else s.list(r)?.name ?: "A list that no longer exists"

/** Where a list's rule sends what it holds, for its row and for TalkBack. [here] = its list is on this phone. */
internal fun ruleState(s: Setup, r: ListRule, here: Boolean): String {
    val where = when (r.to) {
        BLOCK -> "Blocked, no traffic"
        DIRECT -> "Direct, skips the VPN"
        else -> s.choiceLabel(r.to) ?: "A route that no longer exists"
    }
    return if (!here) "Off · needs ${if (s.list(r)?.url == null) "importing" else "downloading"} again"
    else if (r.on) where else "Off · $where"
}

/** Under the tiles of a list's rule: what the choice means. */
internal fun ruleNote(to: String) = when (to) {
    DIRECT -> "Direct: these skip the VPN in every app that passes through $APP."
    BLOCK -> "Block: while $APP is connected, apps that pass through it can't reach these. An app using its own secure DNS is only stopped by the addresses on the list."
    else -> null
}

internal val LISTS_INFO = Info("Lists", "How lists work", "Your own websites come first, then these lists from the top down. The first match decides, and an app's own route comes after them.", listOf(
    "They work only in apps that pass through $APP. A blocked app stays blocked.",
    "Your home network, tailnet and local network keep their own routes.",
    "A website is checked by name first, in all lists. Only then do its addresses count, as the app's own route finds them. For an app on Direct, your phone's connection looks them up.",
    "When a list's route is down, what the list holds is refused. It never moves to another route.",
))

/** "Russia · geoip:ru", or the list's own name where it isn't about one country. */
internal fun RuleCatalog.Entry.title() = country?.let { "$it · $reference" } ?: reference
internal fun RuleCatalog.Entry.about() = "${if (kind == RuleCatalog.Kind.Names) "Websites" else "Addresses"} · $family · " +
    if (bytes < 1024) "$bytes B" else if (bytes < 1024 * 1024) "${bytes / 1024} KB" else "${bytes / (1024 * 1024)} MB"

/** Shown before anything is typed: what people most often look for. */
private val POPULAR = listOf("geosite:category-ads-all", "geosite:youtube", "geosite:telegram", "geoip:telegram", "geosite:category-ai-chat-!cn", "geosite:meta",
    "geosite:discord", "geosite:tiktok", "geosite:twitter", "geosite:netflix", "geosite:spotify", "geosite:steam", "geosite:github")

/** The catalogue for [query]. Empty: this phone's [country] and what people look for most, one publisher each. */
internal fun catalogue(query: String, country: String): List<RuleCatalog.Entry> = if (query.isNotBlank()) RuleCatalog.search(query) else {
    val own = country.takeIf { it.length == 2 }?.let { RuleCatalog.search(Locale.Builder().setRegion(it).build().getDisplayCountry(Locale.ENGLISH)) }.orEmpty()
    own + POPULAR.mapNotNull { RuleCatalog.resolve(it).firstOrNull() }.filter { it !in own }
}

// ---- reading what was typed, pasted or opened ----

/** What a text turned out to be. */
internal sealed interface Pasted {
    /** Rules that say where each part goes. */
    class Rules(val policy: Policy) : Pasted { val families = policy.families() }
    /** Names and addresses only: where they go is still to be chosen. */
    class One(val terms: Terms) : Pasted { val wide = terms.wide() }
    /** The address of a list. */
    class Link(val url: String) : Pasted
    class Bad(val why: String) : Pasted
}

internal fun pasted(text: String): Pasted? {
    val s = text.trim()
    if (s.isEmpty()) return null
    if (s.startsWith("https://", true) && s.none(Char::isWhitespace)) return Pasted.Link(s)
    val rules = runCatching { RuleImport.read(s) }
    rules.getOrNull()?.let { return Pasted.Rules(it) }
    // A list has no targets, so the rules reader refuses it. Text that is neither gets the likelier reason: a JSON with a version is a list.
    val one = runCatching { RuleImport.list(s) }
    return one.getOrNull()?.let { Pasted.One(it) } ?: Pasted.Bad(Redact.message((if (s.first() in "[{" && "\"version\"" !in s) rules else one).exceptionOrNull()!!, "Couldn't read these rules."))
}

/**
 * Lists and rules being typed or read for profile [profile], with the choices made about them; [editing] = the own list
 * whose contents these are. Held by [Ui] while its sheet is open, so turning the phone loses nothing. What was started
 * for one that is closed or replaced meanwhile is dropped.
 */
@Stable
internal class ListDraft(val profile: String?, text: String = "", val editing: String? = null, name: String = "") {
    var text by mutableStateOf(text)
    /** The file it was read from: its contents aren't shown in the field. */
    var file by mutableStateOf<String?>(null)
    /** What it holds; null while that is being read. */
    var read by mutableStateOf<Pasted?>(null)
    /** A geosite.dat or geoip.dat, by its categories, to choose from. */
    var dat by mutableStateOf<Pair<android.net.Uri, List<RuleDat.Category>>?>(null)
    var picked by mutableStateOf(listOf<String>())
    /** A file is being opened, or this is being saved. */
    var busy by mutableStateOf(false)
    /** Why it couldn't be saved. */
    var problem by mutableStateOf<String?>(null)
    var name by mutableStateOf(name)
    var to by mutableStateOf<String?>(null)
    var family by mutableStateOf<String?>(null)
    var via by mutableStateOf<String?>(null)
    var auto by mutableStateOf(true)
}

/** Rules on their way into profile [profile]: read or downloaded one by one, then added together in their order. */
@Stable
internal class ListAdd(val rules: List<NewRule>, val via: String?, val auto: Boolean, val profile: String?) {
    /** Both by place in [rules]. */
    val ready = mutableStateMapOf<Int, ReadyRule>()
    val failed = mutableStateMapOf<Int, String>()
    /** The one being read now; -1 = none. */
    var at by mutableIntStateOf(-1)
    /** Why they couldn't be added. */
    var problem by mutableStateOf<String?>(null)
    var saving by mutableStateOf(false)
    var saved = false
}

// ---- the page ----

/** The Lists page of Apps: the profile's rules in the order they are checked, then the saved lists it has no rule for. */
internal fun LazyListScope.lists(ui: Ui, setup: Setup, offered: List<Route>, here: Set<String>?, open: String?, onOpen: (String?) -> Unit, onDetails: (String) -> Unit) {
    if (setup.rules.isEmpty() && setup.lists.isEmpty()) item("lists-empty") {
        Text("No lists yet. Add a public list of websites or addresses, or bring the rules of another VPN app.", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp))
    }
    itemsIndexed(setup.rules, key = { _, r -> "rule:${r.list}" }) { i, r ->
        Box(Modifier.animateItem(fadeInSpec = null, fadeOutSpec = null)) {
            RuleRow(ui, setup, r, i, offered, r.list == UDP443 || here == null || r.list in here, open == r.list, { onOpen(r.list.takeIf { open != it }) }, { onDetails(r.list) })
        }
    }
    val unused = setup.lists.filter { l -> setup.rules.none { it.list == l.id } }
    if (unused.isNotEmpty()) {
        item("lists-unused") { SectionLabel("Saved, no rule here") }
        itemsIndexed(unused, key = { _, l -> "list:${l.id}" }) { i, l ->
            GroupRow(i, unused.size, l.name, listCounts(l.names, l.addresses), onClick = { onDetails(l.id) }, trailing = { Chevron() })
        }
    }
    if (setup.rules.none { it.list == UDP443 }) item("lists-quic") {
        Gap(12.dp)
        GroupRow(0, 1, "Block $QUIC", "Most apps then use ordinary HTTPS. Helps where a server carries UDP badly.", onClick = { ui.editRules { listOf(ListRule(UDP443, BLOCK)) + it } },
            checked = false, trailing = { Toggle(false) })
    }
    item("lists-note") { InfoNote("Checked from the top, after your own websites", LISTS_INFO, Modifier.padding(start = 24.dp, end = Gutter)) }
}

@Composable
private fun RuleRow(ui: Ui, setup: Setup, r: ListRule, place: Int, offered: List<Route>, here: Boolean, expanded: Boolean, onToggle: () -> Unit, onDetails: () -> Unit) {
    val list = setup.list(r)
    val route = setup.route(r.to)
    val state = ruleState(setup, r, here)
    val ground by animateColorAsState(if (expanded) Ink.surface else Color.Transparent, MaterialTheme.motionScheme.fastEffectsSpec(), label = "row")
    fun change(f: (ListRule) -> ListRule) = ui.editRules { rules -> rules.map { if (it.list == r.list) f(it) else it } }
    Column(Modifier.padding(horizontal = 8.dp).fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(ground)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 60.dp).tap(onToggle, if (expanded) "Close" else "Change this rule")
                .semantics { stateDescription = "Number ${place + 1}, $state" + if (expanded) ", open" else "" }.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // The place in the order: it decides which rule wins.
            Box(Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop).clearAndSetSemantics {}, contentAlignment = Alignment.Center) {
                Text("${place + 1}", style = Type.code, color = if (r.on) Ink.text else Ink.dim)
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(ruleName(setup, r), style = Type.body, color = if (r.on) Ink.text else Ink.dim, maxLines = if (expanded) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
                Text(state, style = Type.caption, color = if (!builtIn(r.to) && route == null) Ink.bad else Ink.dim)
                if (expanded && list != null) Text(listCounts(list.names, list.addresses), style = Type.caption, color = Ink.dim)
                if (expanded && list?.noResolve == true) Text(DIALLED, style = Type.caption, color = Ink.dim)
            }
            if (!r.on) Icon(Icons.pause, null, Modifier.size(20.dp), tint = Ink.dim)
            RouteMark(route?.code ?: "··", route?.let { Ink.route(it.hue) } ?: if (r.to == BLOCK) Ink.bad else Ink.direct, Modifier.clearAndSetSemantics {}, direct = r.to == DIRECT, hops = route?.hops ?: 1, block = r.to == BLOCK)
        }
        AnimatedVisibility(expanded) {
            Column {
                if (r.list != UDP443) RouteTiles(routeTiles(setup, offered), r.to, ruleNote(r.to)) { to -> change { it.copy(to = to) } }
                GroupRow(0, 1, "Use this rule", if (here) null else if (list?.url == null) "Import the list again first." else "Download the list first, in Details.", onClick = { if (here || r.on) change { it.copy(on = !it.on) } else onDetails() },
                    checked = r.on, trailing = { Toggle(r.on) })
                FlowRow(Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
                    if (place > 0) Secondary("Move up", { ui.editRules { it.moved(r.list, -1) } })
                    if (place < setup.rules.lastIndex) Secondary("Move down", { ui.editRules { it.moved(r.list, 1) } })
                    if (list != null) Secondary("Details", onDetails)
                    Secondary("Remove", { ui.editRules { rules -> rules.filter { it.list != r.list } } }, color = Ink.bad)
                }
            }
        }
    }
}

/** Under the list: a public list from the catalogue, or rules and addresses of your own. */
@Composable
internal fun AddListBar(ui: Ui, profile: String?, onFind: () -> Unit) = Row(
    Modifier.fillMaxWidth().padding(Gutter), horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically,
) {
    Secondary("Type or import", { ui.listDraft = ListDraft(profile) })
    Box(Modifier.size(56.dp).clip(RoundedCornerShape(16.dp)).background(Ink.accent).tap(onFind, role = Role.Button), contentAlignment = Alignment.Center) {
        Icon(Icons.add, "Find a public list", Modifier.size(24.dp), tint = Ink.onAccent)
    }
}

// ---- shared parts of the sheets ----

/** A row that opens its choices under itself. */
@Composable
private fun ChoiceRow(title: String, current: String, choices: List<Pair<String, String>>, choose: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    GroupRow(0, 1, title, choices.firstOrNull { it.first == current }?.second ?: "Choose a route", onClick = { open = !open },
        modifier = Modifier.semantics { stateDescription = if (open) "Expanded" else "Collapsed" },
        trailing = { Icon(Icons.expand, null, Modifier.size(24.dp).rotate(if (open) 180f else 0f), tint = Ink.dim) })
    if (open) choices.forEachIndexed { i, (id, label) ->
        GroupRow(i, choices.size, label, null, onClick = { choose(id); open = false }, selected = id == current, trailing = { Radio(id == current) })
    }
}

/** The routes a download can take ([ListUpdate.choices]), and [idle], those of them that would be connected for it. */
private class Ways(val on: Boolean, val routes: List<Route>, val idle: Set<String>)

@Composable
private fun ways(vpn: VpnState, offered: List<Route>) = remember(vpn, offered) {
    val running = ListUpdate.routes(vpn).mapTo(HashSet()) { it.id }
    ListUpdate.choices(vpn, offered).let { all -> Ways(vpn.phase == VpnState.Phase.On, all, all.map { it.id }.filterTo(HashSet()) { it !in running }) }
}

/** The route a download takes: the [chosen] one, else a running one, the default first, else the one the lists go [to], else the first. */
private fun usable(ways: Ways, chosen: String?, to: String?, setup: Setup): String? {
    val running = ways.routes.filter { it.id !in ways.idle }
    return (ways.routes.firstOrNull { it.id == chosen } ?: running.firstOrNull { it.id == setup.defaultRoute } ?: running.firstOrNull() ?: ways.routes.firstOrNull { it.id == to } ?: ways.routes.firstOrNull())?.id
}

/** Which route a download takes, and whether it is repeated every day. */
@Composable
private fun Through(ways: Ways, setup: Setup, via: String?, onVia: (String) -> Unit, auto: Boolean, onAuto: (Boolean) -> Unit) {
    Column {
        if (ways.routes.isEmpty()) Text("${if (ways.on) "Add a VPN route" else "Connect"} first. Lists are downloaded through one of your routes, never beside the VPN.", style = Type.sub, color = Ink.text, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
        else ChoiceRow("Download through", via.orEmpty(), ways.routes.map { it.id to (setup.choiceLabel(it.id) ?: it.name) }, onVia)
        if (via in ways.idle) Text("Nothing uses this route now. $APP connects it for the download, which restarts the VPN.", style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 4.dp))
        GroupRow(0, 1, "Update every day", "Through the same route, while it is in use.", onClick = { onAuto(!auto) }, checked = auto, trailing = { Toggle(auto) })
    }
}

/** How far a download is, what failed, and what can be done about it. */
@Composable
private fun Progress(ui: Ui, add: ListAdd) = Column(Modifier.padding(horizontal = 24.dp).semantics { liveRegion = LiveRegionMode.Polite }, verticalArrangement = Arrangement.spacedBy(10.dp)) {
    if (add.at >= 0) Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(Modifier.size(16.dp), color = Ink.accent, strokeWidth = 2.dp)
        Text("${add.at + 1} of ${add.rules.size} · ${add.rules[add.at].name}", style = Type.sub)
    }
    add.failed.toSortedMap().forEach { (i, why) -> Text("✗ ${add.rules[i].name}: $why", style = Type.sub, color = Ink.text) }
    add.problem?.let { Text(it, style = Type.sub, color = Ink.bad) }
    if (add.saving) Text("Saving…", style = Type.sub)
    else if (add.at < 0) {
        Primary(if (add.failed.isNotEmpty() || add.problem != null) "Try again" else "Add", { ui.addRules(add) })
        if (add.failed.isNotEmpty() && add.ready.isNotEmpty()) Secondary("Add the other ${add.ready.size}", { ui.saveRules(add) })
    }
    Secondary("Back", { ui.dropRules() }, enabled = !add.saving, color = Ink.dim)
}

@Composable
private fun SheetTitle(title: String, sub: String?) = Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
    Text(title, style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
    sub?.let { Text(it, style = Type.caption, color = Ink.dim) }
}

@Composable
private fun TickRow(title: String, sub: String, on: Boolean, onTick: () -> Unit) = Row(
    Modifier.fillMaxWidth().toggleable(on, role = Role.Checkbox) { onTick() }.heightIn(min = 60.dp).padding(start = 24.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
) {
    Column(Modifier.weight(1f)) {
        Text(title, style = Type.body, color = Ink.text)
        Text(sub, style = Type.caption, color = Ink.dim)
    }
    Checkbox(on, null, colors = CheckboxDefaults.colors(checkedColor = Ink.text, checkmarkColor = Ink.ground, uncheckedColor = Ink.dim))
}

// ---- finding a public list ----

/** The catalogue: tick lists, then choose where they go. */
@Composable
internal fun FindListSheet(ui: Ui, setup: Setup, offered: List<Route>, profile: String?, close: () -> Unit) {
    val add by ui.listAdd.collectAsStateWithLifecycle()
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val ways = ways(vpn, offered)
    var query by rememberSaveable { mutableStateOf("") }
    var picked by rememberSaveable { mutableStateOf(listOf<String>()) }
    var next by rememberSaveable { mutableStateOf(false) }
    var to by rememberSaveable { mutableStateOf<String?>(null) }
    var via by rememberSaveable { mutableStateOf<String?>(null) }
    var auto by rememberSaveable { mutableStateOf(true) }
    val through = usable(ways, via, to, setup)
    // Read off the main thread: the first search opens the whole index.
    val shown by produceState<List<RuleCatalog.Entry>?>(null, query) { value = withContext(Dispatchers.Default) { catalogue(query, Locale.getDefault().country) } }
    var last by remember { mutableStateOf<ListAdd?>(null) }
    // Added: the sheet has nothing left to do. Stopped before that: the choices are still here.
    LaunchedEffect(add) { if (add != null) last = add else if (last?.saved == true) close() }
    ModalBottomSheet({ if (ui.listAdd.value?.saving != true) { ui.dropRules(); close() } },
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true, confirmValueChange = { it != SheetValue.Hidden || ui.listAdd.value?.saving != true }),
        containerColor = Ink.surface, contentColor = Ink.text) {
        val running = add
        if (running != null) Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            SheetTitle("Getting lists", null)
            Progress(ui, running)
        } else if (!next) Column(Modifier.imePadding(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            // With the keyboard up there may be room for no more than the search and what it finds.
            @OptIn(ExperimentalLayoutApi::class) val typing = WindowInsets.isImeVisible
            if (!typing) SheetTitle("Public lists", "Kept by volunteers. $APP downloads only the ones you pick.")
            SearchField(query, { query = it }, "Country, service or list name")
            LazyColumn(Modifier.weight(1f, fill = false)) {
                val found = shown
                if (found?.isEmpty() == true) item { Text("No list matches \"$query\". Try a country, a service or a name such as youtube.", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp)) }
                items(found.orEmpty(), key = { it.url }) { e ->
                    TickRow(e.title(), e.about(), e.url in picked) { picked = if (e.url in picked) picked - e.url else picked + e.url }
                }
            }
            if (!typing || picked.isNotEmpty()) Column(Modifier.padding(horizontal = 24.dp).padding(bottom = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Primary(if (picked.isEmpty()) "Pick a list" else "Next · ${counted(picked.size, "list", "lists")}", { next = true }, enabled = picked.isNotEmpty())
            }
        } else Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            val loaded = shown != null
            val entries = remember(picked, loaded) { if (loaded) picked.mapNotNull { url -> RuleCatalog.entries.firstOrNull { it.url == url } } else emptyList() }
            SheetTitle("Where should these go?", entries.joinToString { it.reference })
            Box(Modifier.padding(start = 10.dp)) { RouteTiles(routeTiles(setup, offered), to, to?.let(::ruleNote), indent = false) { to = it } }
            Through(ways, setup, through, { via = it }, auto) { auto = it }
            Column(Modifier.padding(horizontal = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                val goal = to
                Primary("Download and add", {
                    if (goal != null) ui.addRules(ListAdd(entries.map { NewRule(it.reference, goal, url = it.url, ref = it.reference, from = it.family) }, through, auto, profile))
                }, enabled = goal != null && through != null && entries.isNotEmpty())
                Secondary("Back", { next = false }, color = Ink.dim)
            }
        }
    }
}

// ---- typing, pasting and opening ----

/** Rules, a list or an address of one, typed, pasted or read from a file; also the editor of a list of your own. */
@Composable
internal fun OwnRulesSheet(ui: Ui, setup: Setup, offered: List<Route>, profile: String?) {
    val draft = ui.listDraft ?: return
    val add by ui.listAdd.collectAsStateWithLifecycle()
    // A whole config can hold a server's password, and a list's address a token.
    val canClose = { ui.listAdd.value?.saving != true && (draft.editing == null || !draft.busy) }
    ModalBottomSheet({ if (canClose()) { ui.dropRules(); ui.listDraft = null } },
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true, confirmValueChange = { it != SheetValue.Hidden || canClose() }),
        containerColor = Ink.surface, contentColor = Ink.text, properties = ModalBottomSheetProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        SecureWindow()
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            val running = add
            if (running != null) { SheetTitle("Getting lists", null); Progress(ui, running) }
            else if (draft.profile != profile) SheetTitle("The profile changed", "Close this and start again in the profile you want.")
            else OwnRules(ui, setup, offered, draft)
        }
    }
}

@Composable
private fun OwnRules(ui: Ui, setup: Setup, offered: List<Route>, draft: ListDraft) {
    val dat = draft.dat
    val context = LocalContext.current
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val goal = draft.to
    val ways = ways(vpn, offered)
    val through = usable(ways, draft.via, goal, setup)
    val tiles = routeTiles(setup, offered)
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) ui.openRules(draft, uri) }
    LaunchedEffect(draft, draft.text) {
        val text = draft.text
        val read = withContext(Dispatchers.Default) { pasted(text) }
        if (draft.file == null && !draft.busy && draft.text == text) draft.read = read
    }
    fun add(rules: List<NewRule>, via: String?, auto: Boolean) = ui.addRules(ListAdd(rules, via, auto, draft.profile))
    SheetTitle(if (draft.editing != null) "Edit list" else "Your own rules", if (draft.editing != null) null else "Websites and addresses, or the rules of v2rayNG, Hiddify, Clash, sing-box, Happ and others")
    if (dat != null) DatChoice(dat.second, draft.picked) { draft.picked = it }
    else if (draft.file != null) Text("From ${draft.file}", style = Type.sub, modifier = Modifier.padding(horizontal = 24.dp))
    else OutlinedTextField(
        draft.text, {
            // What the old text held goes at once, so a tap can't add it while the new one is being read.
            if (it.length > LIST_FIELD) draft.read = Pasted.Bad("This is too long to paste. Save it as a file and open that.")
            else { if (it != draft.text) draft.read = null; draft.text = it }
        }, Modifier.fillMaxWidth().padding(horizontal = 24.dp), enabled = !draft.busy, minLines = 4, maxLines = 10,
        label = { Text("One per line, a link or a whole config", style = Type.caption) }, placeholder = { Text("example.com\n203.0.113.0/24", style = Type.body, color = Ink.dim) },
        textStyle = Type.body, colors = inkFieldColors(), shape = RoundedCornerShape(16.dp),
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
    )
    if (draft.editing == null) FlowRow(Modifier.padding(horizontal = 8.dp)) {
        Secondary("Open file", { context.openSystemScreen(NO_FILE_PICKER) { pick.launch(arrayOf("*/*")) } }, enabled = !draft.busy)
        if (draft.file != null) Secondary("Type instead", { ui.listDraft = ListDraft(draft.profile) }, color = Ink.dim)
    }
    if (draft.busy) Text(if (draft.editing != null) "Saving…" else "One moment…", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp))
    draft.problem?.let { Text(it, style = Type.sub, color = Ink.bad, modifier = Modifier.padding(horizontal = 24.dp)) }
    if (dat != null) {
        Destination(tiles, goal) { draft.to = it }
        Finish("Add ${counted(draft.picked.size, "list", "lists")}", goal != null && draft.picked.isNotEmpty() && !draft.busy) { if (goal != null) ui.addFromDat(draft, dat.first, goal) }
    } else when (val read = draft.read) {
        null -> {}
        is Pasted.Bad -> Text(read.why, style = Type.sub, color = Ink.text, modifier = Modifier.padding(horizontal = 24.dp))
        is Pasted.Link -> {
            Text("A list to download from ${hostOf(read.url)}.", style = Type.sub, modifier = Modifier.padding(horizontal = 24.dp))
            NameField(draft.name, "Name") { draft.name = it }
            Destination(tiles, goal) { draft.to = it }
            Through(ways, setup, through, { draft.via = it }, draft.auto) { draft.auto = it }
            Finish("Download and add", goal != null && through != null) {
                if (goal != null) add(listOf(NewRule(draft.name.trim().ifEmpty { hostOf(read.url) }, goal, url = read.url)), through, draft.auto)
            }
        }
        is Pasted.One -> {
            val terms = read.terms
            Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(holds(terms).ifEmpty { "Nothing $APP can use" }, style = Type.sub)
                if (read.wide.isNotEmpty()) Text(endings(read.wide), style = Type.caption, color = Ink.dim)
                if (terms.noResolve) Text(DIALLED, style = Type.caption, color = Ink.dim)
                if (terms.ip6 > 0) Text("IPv6 ranges left out: ${terms.ip6}. $APP routes IPv4.", style = Type.caption, color = Ink.dim)
            }
            NameField(draft.name, "Name") { draft.name = it }
            val editing = draft.editing
            if (editing == null) Destination(tiles, goal) { draft.to = it }
            Finish(if (editing != null) "Save" else "Add", terms.size > 0 && (editing != null || goal != null) && !draft.busy) {
                val called = draft.name.trim().ifEmpty { draft.file?.substringBeforeLast('.') ?: Lists.DEFAULT_NAME }
                if (editing != null) ui.saveOwnList(draft, editing, called, terms)
                else if (goal != null) add(listOf(NewRule(called, goal, terms = terms)), null, false)
            }
        }
        is Pasted.Rules -> {
            val policy = read.policy
            // Block isn't offered for a policy's proxy rules: one chosen for what was here before doesn't count.
            val to = goal.takeIf { it != BLOCK }
            val family = draft.family
            var planned by remember(policy, to, family) { mutableStateOf(emptyList<PlannedRow>()) }
            LaunchedEffect(policy, to, family) { planned = withContext(Dispatchers.Default) { policy.plan(to, family) } }
            val rules = remember(planned) { planned.toAdd() }
            val downloads = rules.any { it.url != null }
            val proxied = policy.rows.any { it.act == Act.PROXY && it.problem == null }
            Text("${policy.format}${policy.name?.let { " · ${shortName(it)}" }.orEmpty()} · ${counted(policy.rows.size, "rule", "rules")}", style = Type.sub, modifier = Modifier.padding(horizontal = 24.dp))
            if (proxied) {
                Text("Its proxy rules go to", style = Type.sub, modifier = Modifier.padding(horizontal = 24.dp))
                Box(Modifier.padding(start = 10.dp)) { RouteTiles(tiles.filter { it.id != BLOCK }, to, null, indent = false) { draft.to = it } }
            }
            if (read.families.size > 1) ChoiceRow("Named lists come from", draft.family.orEmpty(), listOf("" to "The first that has them") + read.families.map { it to it }) { draft.family = it.ifEmpty { null } }
            LazyColumn(Modifier.heightIn(max = 400.dp).padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                itemsIndexed(planned) { i, p -> PlanLine(i, p, setup) }
            }
            Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                policy.final?.let { Text("It sends everything else ${when (it) { Act.DIRECT -> "Direct"; Act.BLOCK -> "nowhere"; Act.PROXY -> "through a proxy" }}. Your default route stays as it is; change it on Routes.", style = Type.caption, color = Ink.dim) }
                policy.notes.forEach { Text(it, style = Type.caption, color = Ink.dim) }
            }
            if (downloads) Through(ways, setup, through, { draft.via = it }, draft.auto) { draft.auto = it }
            Finish(if (rules.isEmpty()) "Nothing to add" else "Add ${counted(rules.size, "rule", "rules")}", rules.isNotEmpty() && (!proxied || to != null) && (!downloads || through != null)) {
                add(rules, through.takeIf { downloads }, draft.auto)
            }
        }
    }
}

private fun holds(t: Terms) = listCounts(t.size - t.ip.size, t.ip.size)

private fun endings(wide: Set<String>) = "Whole endings: ${wide.sorted().take(8).joinToString { ".$it" }}${if (wide.size > 8) " and ${wide.size - 8} more" else ""}. Each covers every website under it."

/** What the field takes: a longer text comes as a file. */
internal const val LIST_FIELD = 256 * 1024
/** The largest file of rules or of one list that is read whole. */
internal const val LIST_FILE = 4 * 1024 * 1024
@Composable
private fun NameField(name: String, label: String, onName: (String) -> Unit) = OutlinedTextField(
    name, { onName(it.asServerName()) }, Modifier.fillMaxWidth().padding(horizontal = 24.dp), singleLine = true, label = { Text(label, style = Type.caption) },
    textStyle = Type.body, colors = inkFieldColors(), shape = RoundedCornerShape(16.dp),
)

@Composable
private fun Destination(tiles: List<Tile>, to: String?, onTo: (String) -> Unit) {
    Text("Where should it go?", style = Type.sub, modifier = Modifier.padding(horizontal = 24.dp))
    Box(Modifier.padding(start = 10.dp)) { RouteTiles(tiles, to, to?.let(::ruleNote), indent = false, onPick = onTo) }
}

@Composable
private fun Finish(label: String, enabled: Boolean, onDone: () -> Unit) = Column(Modifier.padding(horizontal = 24.dp)) { Primary(label, onDone, enabled = enabled) }

/** One imported rule: what it does here (✓), partly (⚠) or not at all (✗), and why. */
@Composable
private fun PlanLine(i: Int, p: PlannedRow, setup: Setup) = Column {
    val mark = if (p.rules.isEmpty()) "✗" else if (p.note != null) "⚠" else "✓"
    val to = p.rules.firstOrNull()?.to?.let { if (it == BLOCK) "Block" else if (it == DIRECT) "Direct" else setup.choiceLabel(it) }
        ?: when (p.row.act) { Act.PROXY -> "proxy"; Act.DIRECT -> "Direct"; Act.BLOCK -> "Block" }
    Text("$mark ${i + 1}. ${shortName(p.row.name)} → $to${if (p.row.on) "" else " · off"}", style = Type.sub, color = if (p.rules.isEmpty()) Ink.dim else Ink.text)
    val parts = p.rules.joinToString { r -> r.terms?.let(::holds) ?: (shortName(r.name) + r.from?.let { " ($it)" }.orEmpty()) }
    if (parts.isNotEmpty()) Text(parts, style = Type.caption, color = Ink.dim)
    val wide = remember(p) { p.rules.firstNotNullOfOrNull { it.terms }?.wide().orEmpty() }
    if (wide.isNotEmpty()) Text(endings(wide), style = Type.caption, color = Ink.dim)
    p.note?.let { Text(it, style = Type.caption, color = Ink.dim) }
}

/** The categories of a .dat file, searched and ticked. */
@Composable
private fun DatChoice(all: List<RuleDat.Category>, picked: List<String>, onPick: (List<String>) -> Unit) {
    var query by rememberSaveable { mutableStateOf("") }
    val found = remember(all, query) { all.filter { query.isBlank() || query.trim().lowercase() in it.name } }
    SearchField(query, { query = it }, "Search ${all.size} categories")
    LazyColumn(Modifier.heightIn(max = 320.dp)) {
        items(found) { c ->
            TickRow(c.name, counted(c.entries, "entry", "entries"), c.name in picked) { onPick(if (c.name in picked) picked - c.name else picked + c.name) }
        }
    }
}

// ---- one saved list ----

internal fun AppRoutes.usesList(id: String): Boolean = (raw.saved + raw.live).any { p -> p.rules.any { it.list == id } }

/** A saved list: what it holds, where it comes from, its updates, and its rule here when it has none. */
@Composable
internal fun ListSheet(ui: Ui, routes: AppRoutes, offered: List<Route>, id: String, here: Boolean, close: () -> Unit) {
    val setup = routes.effective
    val list = setup.lists.firstOrNull { it.id == id }
    if (list == null) { LaunchedEffect(Unit) { close() }; return }
    val scope = rememberCoroutineScope()
    var name by retain(id) { mutableStateOf(list.name) }
    val asked = ui.listAsked?.takeIf { it.first == id }
    var deleting by rememberSaveable(id) { mutableStateOf(false) }
    val used = routes.usesList(id)
    val url = list.url
    val ref = list.ref
    val publisher by produceState<String?>(null, url, ref) {
        value = if (url != null && ref != null) withContext(Dispatchers.Default) {
            RuleCatalog.resolve(ref).firstOrNull { it.url == url }?.publisher
        } else null
    }
    ModalBottomSheet({ ui.renameList(id, name); ui.dropRules(); close() }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            SheetTitle(list.name, listCounts(list.names, list.addresses))
            NameField(name, "Name") { name = it }
            Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                val from = url?.let { publisher ?: hostOf(it) }
                if (from != null || here) Text(if (from != null) "From $from" else "Kept on this phone, with no address to update it from", style = Type.sub)
                if (list.checked > 0) Text("Checked ${android.text.format.DateUtils.getRelativeTimeSpanString(list.checked)}", style = Type.caption, color = Ink.dim)
                if (list.noResolve) Text(DIALLED, style = Type.caption, color = Ink.dim)
                if (list.wide > 0) Text("Holds ${counted(list.wide, "whole ending", "whole endings")}. Each covers every website under it.", style = Type.caption, color = Ink.dim)
                if (!here) Text("What it holds isn't on this phone. " + if (list.url != null) "Update it, then turn its rules on." else "Import it again to use it.", style = Type.caption, color = Ink.text)
            }
            if (list.url != null) {
                val vpn by ui.vpn.collectAsStateWithLifecycle()
                val ways = ways(vpn, offered)
                val via = ListUpdate.via(setup, list)
                Through(ways, setup, via, { v -> ui.editList(id) { it.copy(via = v) } }, list.auto) { on -> ui.editList(id) { it.copy(auto = on) } }
                Column(Modifier.padding(horizontal = 24.dp).semantics { liveRegion = LiveRegionMode.Polite }) {
                    Primary("Update now", { ui.updateList(id, via) }, enabled = ways.routes.any { it.id == via }, busy = asked != null && asked.second == null)
                    asked?.second?.let { Text(it, style = Type.sub, modifier = Modifier.padding(top = 8.dp)) }
                }
            }
            if (setup.rules.none { it.list == id }) {
                Text("Add a rule for it here", style = Type.sub, modifier = Modifier.padding(horizontal = 24.dp))
                Box(Modifier.padding(start = 10.dp)) { RouteTiles(routeTiles(setup, offered), null, null, indent = false) { to -> ui.editRules { it + ListRule(id, to, on = here) } } }
            }
            FlowRow(Modifier.padding(horizontal = 8.dp)) {
                if (list.url == null && here) Secondary("Edit", { scope.launch { if (ui.openOwnList(id)) close() } })
                Secondary("Delete list", { if (used) deleting = true else { ui.deleteList(id); close() } }, color = Ink.bad)
            }
        }
    }
    if (deleting) Prompt("Delete ${list.name}?", "Delete", { deleting = false; ui.deleteList(id); close() }, { deleting = false }, danger = true) {
        Text("Its rules go too, in every profile. What it holds then follows the rules after it and each app's route.", style = Type.sub)
    }
}
