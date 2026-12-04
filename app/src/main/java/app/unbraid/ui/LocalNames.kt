package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.unbraid.APP
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Setup
import app.unbraid.vpn.VpnState

/**
 * Local names (issue 10, batch B4): the user's own DNS rules, one per name ending. Names ending in [DnsRule.names] are
 * answered by [DnsRule.server], through [DnsRule.via]. [app.unbraid.data.DnsRules] says what a rule may hold; this file
 * says what the page and its two sheets say about one, and saves them where the filter settings go.
 *
 * The "From your tailnet" group the design has second on this page is batch B9: the tailnet's rules are not read or
 * stored yet, so the group, its switch and the tailnet half of the entrance summary are left to that batch (see the
 * mark in [LocalNamesPage]).
 */

/** A rule's row and its state when nothing stands in its way. */
internal const val APPLIED = "Applied"

/** A row while unbraid itself isn't on: the names wait for it, so nothing about them is broken. */
internal const val WAITING = "Applied when $APP is on"

/** How a tunnel is named in a row, in a sheet and in its words. */
internal fun viaName(via: String) = if (via == "wg") "Home WireGuard" else "Tailscale"

/** The tunnels this phone has to answer local names with, in the order the sheets offer them. */
internal fun homeTunnels(setup: Setup): List<String> = listOfNotNull("ts".takeIf { setup.home.tailscale }, "wg".takeIf { setup.home.wg != null })

/**
 * Whether [via]'s tunnel answers right now: it is set up on this phone, [APP] is on, and, for Tailscale, its node runs.
 * The same two facts the Tailscale page and Local & home access read ([VpnState.phase], [VpnState.tsState]).
 */
internal fun answering(via: String, setup: Setup, vpn: VpnState): Boolean = when (via) {
    "wg" -> setup.home.wg != null && vpn.phase == VpnState.Phase.On
    else -> setup.home.tailscale && vpn.phase == VpnState.Phase.On && vpn.tsState == "Running"
}

/** Whether [via] is a tunnel this phone has at all, whether or not it answers right now. */
internal fun setUp(via: String, setup: Setup) = via in homeTunnels(setup)

/**
 * Why [rule] doesn't answer now, in the row's own words, or [APPLIED] when it does. A tunnel gone from this phone says it
 * isn't set up; a server that doesn't lie where its tunnel reaches says that; while unbraid itself isn't on, the rule only
 * waits for it ([WAITING]) and nothing is wrong with it; and a tunnel that is there but down says it is off.
 */
internal fun ruleState(rule: DnsRule, setup: Setup, vpn: VpnState): String = when {
    !setUp(rule.via, setup) -> "${viaName(rule.via)} isn't set up, these names won't resolve"
    !DnsRules.placeable(rule, setup) -> "Not applied: ${rule.server} isn't reached through ${viaName(rule.via)}"
    vpn.phase != VpnState.Phase.On -> WAITING
    !answering(rule.via, setup, vpn) -> "${viaName(rule.via)} is off, these names won't resolve"
    else -> APPLIED
}

/** One rule's sub line: what answers those names, through what, then whether it applies. */
internal fun ruleLine(rule: DnsRule, setup: Setup, vpn: VpnState) =
    "Answered by ${rule.server} through ${viaName(rule.via)} · ${ruleState(rule, setup, vpn)}"

/**
 * The Edit sheet's accent line: why the names won't resolve through [via] — the tunnel picked in THROUGH, not the saved
 * rule's — right now, or null when there is nothing to warn about. A tunnel this phone no longer has won't answer at all;
 * one that is off comes back. While unbraid itself isn't on, nothing is said: the names wait for it, as their row says.
 */
internal fun tunnelNote(via: String, names: String, setup: Setup, vpn: VpnState): String? = when {
    !setUp(via, setup) -> "${viaName(via)} isn't set up. Names ending in $names won't resolve."
    vpn.phase != VpnState.Phase.On -> null
    !answering(via, setup, vpn) -> "${viaName(via)} is off. Names ending in $names won't resolve until it is on again."
    else -> null
}

/**
 * The entrance row's line: how many rules the user has, how many of them don't work, and (B9) how many the tailnet has.
 * [tailnet] stays null until those rules are read; an empty list with none of the tailnet's reads "None yet". While
 * unbraid isn't on, no rule is counted as not working: they all wait for it, and the count is all there is to say.
 */
internal fun localNamesSummary(setup: Setup, vpn: VpnState, tailnet: Int? = null): String {
    val rules = setup.prefs.dnsRules
    val failing = if (vpn.phase == VpnState.Phase.On) rules.count { ruleState(it, setup, vpn) != APPLIED } else 0
    val own = if (rules.isEmpty()) "None yet" else "${rules.size} of yours" + if (failing > 0) " · $failing not working" else ""
    return own + (if (tailnet != null && tailnet > 0) " · $tailnet from your tailnet" else "")
}

/** What the Settings hub's Protection row adds: how many local names apply now (" · 5 local names"), or nothing. */
internal fun localNamesHub(setup: Setup, vpn: VpnState): String {
    val n = setup.prefs.dnsRules.count { ruleState(it, setup, vpn) == APPLIED }
    return when (n) {
        0 -> ""
        1 -> " · 1 local name"
        else -> " · $n local names"
    }
}

/** The sheets' words for a name that already has a rule: the one to change instead of adding a second. */
internal fun duplicateError(names: String) = "You already have a rule for $names. Edit that one instead."

/**
 * Why the names in a sheet can't be saved yet, in its words, or null: red under the names field, replacing the hint.
 * [editing] is the rule being changed, which its own names are not a duplicate of.
 */
internal fun namesError(setup: Setup, raw: String, editing: String? = null): String? {
    if (raw.isBlank()) return null
    val names = DnsRules.canonical(raw) ?: return "Use a name ending like lan or home.arpa"
    DnsRules.refusal(names)?.let { return it }
    return if (setup.prefs.dnsRules.any { it.names == names && it.names != editing }) duplicateError(names) else null
}

/**
 * Why [rule] can't be saved into [rules] as they are now, in the sheet's own words, or null: a rule that arrived meanwhile
 * (a restore, another window) already answers these names, or the list is full. Asked where a sheet saves as well as where
 * it types, so a sheet left open never writes a second rule for the same names (its names field is red by then) or one too
 * many. [editing] is the name of the rule [rule] replaces, which is not a duplicate of itself and leaves the list no
 * longer than it was.
 */
internal fun saveError(rule: DnsRule, rules: List<DnsRule>, editing: String? = null): String? = when {
    rules.any { it.names == rule.names && it.names != editing } -> duplicateError(rule.names)
    editing == null && rules.size >= DnsRules.MAX -> "You can keep up to ${DnsRules.MAX} rules."
    else -> null
}

/**
 * Why the address in a sheet can't be saved yet, or null: red under the address field, replacing the hint. Said when the
 * address isn't one a rule may have, and when that address isn't reached through the tunnel picked. [before] is the rule
 * as it is saved: a rule whose tunnel or address stopped working can still be renamed, so the reach is left unchecked
 * only when the address and the tunnel are the saved rule's own. Any other change is checked like a new rule's.
 */
internal fun serverError(setup: Setup, rawNames: String, rawServer: String, via: String, before: DnsRule? = null): String? {
    if (rawServer.isBlank()) return null
    val server = DnsRules.server(rawServer) ?: return "Use an address like 192.168.1.1"
    if (before != null && server == before.server && via == before.via) return null
    val names = DnsRules.canonical(rawNames) ?: return null // no name to answer yet: the names field says why
    return if (DnsRules.placeable(DnsRule(names, server, via), setup)) null else when (via) {
        "wg" -> "Can't be reached through Home WireGuard. Use a server on your home network."
        else -> "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard."
    }
}

/** Whether a sheet can be saved: a name that can have a rule, an address to answer it, and neither error. */
internal fun ruleReady(setup: Setup, rawNames: String, rawServer: String, via: String, editing: String? = null, before: DnsRule? = null) =
    namesError(setup, rawNames, editing) == null && serverError(setup, rawNames, rawServer, via, before) == null &&
        DnsRules.canonical(rawNames) != null && DnsRules.server(rawServer) != null

/** What the page says under the rules: which rule wins, what an off tunnel means, and what these names skip. */
internal const val LOCAL_NAMES_NOTE = "If you and your tailnet both have a rule for the same names, yours is used. " +
    "When a tunnel is off, its names don't resolve: they never go to another server. These names skip $APP's filter; " +
    "blocked websites stay blocked. Apps set to Direct are outside $APP and use the phone's DNS."

/** Protection's Private DNS caption, said here too: with Android's Private DNS on, these names are looked up there. */
internal fun privateDnsNote(host: String) = "Android's Private DNS ($host) does lookups itself, for every app: apps on " +
    "routes skip their routes' DNS. Set it to Automatic in Android settings."

/**
 * As many characters a sheet takes for a name: 64, a label's own length, so a pasted name is never cut down to a shape
 * that happens to be valid. A name a rule can't have is refused by [namesError], not shortened.
 */
internal const val NAME_TYPED = 64

/**
 * As many characters a sheet takes for an address: well past "255.255.255.255", so a pasted value arrives whole and
 * [serverError] says whether it is one, rather than the field silently keeping the first 15 characters of it.
 */
internal const val SERVER_TYPED = 40

/**
 * Settings › Local names: the user's own rules, one row each, then Add names; a tap opens the Edit sheet. [over] is where
 * Back goes (Protection or Tailscale), [onHome] opens Local & home access for a phone with no tunnel yet.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun LocalNamesPage(
    ui: Ui, setup: Setup, vpn: VpnState, privateDns: String?, over: String, onBack: () -> Unit, onHome: () -> Unit,
) {
    // "" opens the Add sheet; a rule's names opens the Edit sheet for it; null = no sheet.
    var sheet by rememberSaveable { mutableStateOf<String?>(null) }
    val rules = setup.prefs.dnsRules
    val has = homeTunnels(setup)
    val addable = has.isNotEmpty() && rules.size < DnsRules.MAX
    val rows = rules.size + (if (addable) 1 else 0) + (if (has.isEmpty()) 1 else 0)
    Page("Local names", onBack, over = over) {
        localNames(setup, vpn, privateDns, rules, rows, addable, has.isEmpty(), onHome) { names -> sheet = names }
    }
    val open = sheet
    val editing = rules.firstOrNull { it.names == open }
    // A rule that is gone while its sheet was open (deleted elsewhere, a restore) closes it: no blank page left behind.
    LaunchedEffect(open, editing) { if (open != null && open.isNotEmpty() && editing == null) sheet = null }
    when {
        open == null -> Unit
        open.isEmpty() -> AddRuleSheet(setup, has, { rule ->
            // Checked again against what is saved now: a rule that arrived while this sheet was open (a restore) keeps
            // it open, saying why, instead of writing a second rule for the same names or one too many.
            if (saveError(rule, ui.setup.value.prefs.dnsRules) == null) {
                sheet = null
                ui.setPrefs { it.copy(dnsRules = it.dnsRules + rule) }
            }
        }, { sheet = null })
        editing != null -> EditRuleSheet(setup, editing, (has + editing.via).distinct(), vpn, { rule ->
            // As for Add: the rule replaces this one only if nothing else has taken its names meanwhile.
            if (saveError(rule, ui.setup.value.prefs.dnsRules, editing = editing.names) == null) {
                sheet = null
                ui.setPrefs { p -> p.copy(dnsRules = p.dnsRules.map { if (it == editing) rule else it }) }
            }
        }, {
            sheet = null
            ui.setPrefs { p -> p.copy(dnsRules = p.dnsRules - editing) }
        }, { sheet = null })
    }
}

/** The page's list: Your rules, its rows, Add names, and what the rules mean. */
private fun LazyListScope.localNames(
    setup: Setup, vpn: VpnState, privateDns: String?, rules: List<DnsRule>, rows: Int, addable: Boolean,
    noTunnel: Boolean, onHome: () -> Unit, onOpen: (String) -> Unit,
) {
    item("names-label") { SectionLabel("Your rules") }
    if (rules.isEmpty() && !noTunnel) item("names-empty") {
        Text(
            "No names yet. Add one so names like printer.lan are answered at home.",
            style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
        )
    }
    rules.forEachIndexed { i, rule ->
        item("names:" + rule.names) {
            GroupRow(i, rows, rule.names, ruleLine(rule, setup, vpn), onClick = { onOpen(rule.names) }, trailing = { Chevron() })
        }
    }
    if (addable) item("names-add") {
        GroupRow(rules.size, rows, "Add names", null, titleColor = Ink.accent, onClick = { onOpen("") })
    }
    // No tunnel at all: nothing can be added, and the one thing to do is set one up.
    if (noTunnel) item("names-home") {
        GroupRow(rules.size, rows, "Set up Tailscale or a home WireGuard tunnel first", null, onClick = onHome, trailing = { Chevron() })
    }
    if (!noTunnel && rules.size >= DnsRules.MAX) item("names-max") {
        Text(
            "You can keep up to ${DnsRules.MAX}.",
            style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
        )
    }
    // -------------------------------------------------------------------------------------------------------------
    // Batch B9 adds "From your tailnet" here: the "Use your tailnet's rules" switch in its own group, then the
    // tailnet's own rules as read-only rows (no chevron), and the " · N from your tailnet" half of the entrance
    // summary in localNamesSummary. Nothing reads or keeps a tailnet rule yet, so this page has only the user's own.
    // -------------------------------------------------------------------------------------------------------------
    item("names-note") { Caption(LOCAL_NAMES_NOTE) }
    privateDns?.let { host -> item("names-private-dns") { Caption(privateDnsNote(host)) } }
}

/** Adding a rule: its name ending, the server that answers it, and the tunnel it asks through. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AddRuleSheet(setup: Setup, options: List<String>, onAdd: (DnsRule) -> Unit, onDismiss: () -> Unit) {
    var names by rememberSaveable { mutableStateOf("") }
    var server by rememberSaveable { mutableStateOf("") }
    var via by rememberSaveable { mutableStateOf(options.first()) }
    val nameError = namesError(setup, names)
    val addressError = serverError(setup, names, server, via)
    val ready = ruleReady(setup, names, server, via)
    val add: () -> Unit = { DnsRules.canonical(names)?.let { n -> DnsRules.server(server)?.let { s -> onAdd(DnsRule(n, s, via)) } } }
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            RuleSheetTitle("Add names", "Answered by your home network, through a home tunnel")
            RuleField(
                names, { names = it.take(NAME_TYPED) }, "Names ending in", "lan", nameError, "Covers printer.lan and nas.lan",
                KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
            )
            RuleField(
                server, { server = it.take(SERVER_TYPED) }, "Answered by", "192.168.1.1", addressError, "A server on your home network",
                KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                onDone = add,
            )
            Text("THROUGH", style = Type.overline, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp))
            Box(Modifier.padding(horizontal = 24.dp)) { TunnelChoice(options, via) { via = it } }
            Row(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                Secondary("Cancel", onDismiss, color = Ink.dim)
                Primary("Add", add, enabled = ready)
            }
        }
    }
}

/**
 * Editing a rule: the same fields prefilled, Save, and Delete last with its own question. A tunnel that is off, or gone
 * from this phone, says so in the accent, so a name that won't resolve now is no surprise.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun EditRuleSheet(
    setup: Setup, rule: DnsRule, options: List<String>, vpn: VpnState, onSave: (DnsRule) -> Unit, onDelete: () -> Unit,
    onDismiss: () -> Unit,
) {
    var names by rememberSaveable(rule.names) { mutableStateOf(rule.names) }
    var server by rememberSaveable(rule.names) { mutableStateOf(rule.server) }
    var via by rememberSaveable(rule.names) { mutableStateOf(rule.via) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    val nameError = namesError(setup, names, editing = rule.names)
    val addressError = serverError(setup, names, server, via, before = rule)
    val ready = ruleReady(setup, names, server, via, editing = rule.names, before = rule)
    val save: () -> Unit = { DnsRules.canonical(names)?.let { n -> DnsRules.server(server)?.let { s -> onSave(DnsRule(n, s, via)) } } }
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            RuleSheetTitle("Edit names", "What answers those names, and through which tunnel")
            RuleField(
                names, { names = it.take(NAME_TYPED) }, "Names ending in", "lan", nameError, "Covers printer.lan and nas.lan",
                KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
            )
            RuleField(
                server, { server = it.take(SERVER_TYPED) }, "Answered by", "192.168.1.1", addressError, "A server on your home network",
                KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                onDone = save,
            )
            Text("THROUGH", style = Type.overline, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp))
            Box(Modifier.padding(horizontal = 24.dp)) { TunnelChoice(options, via) { via = it } }
            // The tunnel picked above, not the saved rule's: changing THROUGH changes what this line is about.
            tunnelNote(via, rule.names, setup, vpn)?.let { note -> Text(
                note, style = Type.caption, color = Ink.accent, modifier = Modifier.padding(horizontal = 24.dp),
            ) }
            Row(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                Secondary("Delete", { deleting = true }, color = Ink.bad)
                Box(Modifier.weight(1f))
                Secondary("Cancel", onDismiss, color = Ink.dim)
                // The profile sheet's Save width: the row is as wide as the sheet, so Delete keeps the bottom-left corner.
                Primary("Save", save, Modifier.widthIn(min = 150.dp).width(IntrinsicSize.Max), enabled = ready)
            }
        }
    }
    // The tailnet sentence ("Your tailnet's rule (… ) will be used instead") belongs to B9, when those rules are read.
    if (deleting) Prompt("Delete your rule for ${rule.names}?", "Delete", { deleting = false; onDelete() }, { deleting = false }, danger = true) {}
}

/** A sheet's head: the glyph in a tinted square, then what the sheet is for. */
@Composable
private fun RuleSheetTitle(title: String, sub: String) = Row(
    Modifier.padding(horizontal = 24.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp),
) {
    Box(Modifier.size(48.dp).clip(RoundedCornerShape(16.dp)).background(Ink.accentContainer), contentAlignment = Alignment.Center) {
        Icon(Icons.lan, null, Modifier.size(24.dp), tint = Ink.accent)
    }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
        Text(sub, style = Type.caption, color = Ink.dim)
    }
}

/** One field of a sheet, with its error in red under it where the hint would be. */
@Composable
private fun RuleField(
    value: String, onChange: (String) -> Unit, label: String, placeholder: String, error: String?, hint: String,
    keyboard: KeyboardOptions, onDone: () -> Unit = {},
) = Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
    OutlinedTextField(
        value, onChange, Modifier.fillMaxWidth(), singleLine = true, label = { Text(label, style = Type.caption) },
        placeholder = { Text(placeholder, style = Type.body, color = Ink.dim) }, textStyle = Type.body, isError = error != null,
        colors = inkFieldColors(), shape = RoundedCornerShape(16.dp), keyboardOptions = keyboard,
        keyboardActions = KeyboardActions(onDone = { onDone() }),
    )
    Text(error ?: hint, style = Type.caption, color = if (error != null) Ink.bad else Ink.dim, modifier = Modifier.padding(horizontal = 4.dp))
}

/**
 * THROUGH: the tunnels this phone has. Two of them are a choice; one is a plain row at the same left edge as the overline
 * and the fields, so nothing stands where a radio button would.
 */
@Composable
private fun TunnelChoice(options: List<String>, via: String, onPick: (String) -> Unit) {
    if (options.size < 2) {
        Text(
            viaName(options.first()), style = Type.body, color = Ink.text,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 12.dp),
        )
        return
    }
    Column(Modifier.fillMaxWidth().selectableGroup(), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        options.forEachIndexed { i, t ->
            val on = via == t
            Row(
                Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(groupShape(i, options.size)).background(Ink.surfaceHigh)
                    .selectable(on, role = Role.RadioButton) { onPick(t) }.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                RadioButton(on, null, colors = RadioButtonDefaults.colors(selectedColor = Ink.text, unselectedColor = Ink.dim))
                Text(viaName(t), style = Type.body, color = Ink.text)
            }
        }
    }
}
