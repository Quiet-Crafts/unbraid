@file:OptIn(app.unbraid.data.SavedSites::class) // a profile carries its websites as saved

package app.unbraid.ui

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.indication
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.unbraid.data.DIRECT
import app.unbraid.data.MAX_PROFILES
import app.unbraid.data.MOBILE
import app.unbraid.data.WIFI
import app.unbraid.APP
import app.unbraid.data.PROFILE_NAME
import app.unbraid.data.PREVIOUS
import androidx.compose.material3.AlertDialog
import app.unbraid.data.Profile
import app.unbraid.data.Setup
import app.unbraid.data.graphemes
import app.unbraid.data.takeGraphemes
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState

/** The label style of the profile controls: the title face at body size. */
internal val Label = Type.title.copy(fontSize = Type.sub.fontSize)

/** A connected button group's segment [i] of [n]: outer corners 22 dp, inner ones 8 dp. */
internal fun segmentShape(i: Int, n: Int): RoundedCornerShape {
    val start = if (i == 0) 22.dp else 8.dp
    val end = if (i == n - 1) 22.dp else 8.dp
    return RoundedCornerShape(start, end, end, start)
}

/** [glyph] with a small + badge for adding a profile. */
@Composable
fun AddMark(glyph: ImageVector, ink: Color, badge: Color, plus: Color, ring: Color) = Box(Modifier.size(24.dp)) {
    Icon(glyph, null, Modifier.size(24.dp), tint = ink)
    Box(Modifier.align(Alignment.BottomEnd).offset(5.dp, 4.dp).size(15.dp).clip(CircleShape).background(ring).padding(2.dp).clip(CircleShape).background(badge), contentAlignment = Alignment.Center) {
        Icon(Icons.add, null, Modifier.size(10.dp), tint = plus)
    }
}

/** "Manage ›": quiet, in the text colour, so the accent stays with the add actions. */
@Composable
fun Manage(onClick: () -> Unit) = Row(
    Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(24.dp)).clickable(role = Role.Button, onClick = onClick).padding(start = 8.dp, end = 2.dp),
    verticalAlignment = Alignment.CenterVertically,
) {
    Text("Manage", style = Label, color = Ink.text)
    Icon(Icons.chevron, null, Modifier.size(20.dp), tint = Ink.dim)
}

/** Scrolling profile segments, keeping the selected profile in view. */
@Composable
fun ProfileStrip(setup: Setup, switching: String?, viewing: String?, onView: (String) -> Unit) {
    val names = setup.profiles.map { it.name }
    val inUse = switching ?: setup.profile
    val selected = viewing ?: inUse
    val list = rememberLazyListState()
    val clear = with(LocalDensity.current) { 28.dp.toPx() } // clear of the fade, with a neighbour peeking
    LaunchedEffect(selected, names) {
        val i = names.indexOf(selected).takeIf { it >= 0 } ?: return@LaunchedEffect
        if (list.layoutInfo.visibleItemsInfo.none { it.index == i }) list.scrollToItem(i)
        val seen = list.layoutInfo.visibleItemsInfo.firstOrNull { it.index == i } ?: return@LaunchedEffect
        val end = list.layoutInfo.viewportEndOffset - clear
        val by = when {
            seen.offset < clear && i > 0 -> seen.offset - clear
            seen.offset + seen.size > end && i < names.lastIndex -> seen.offset + seen.size - end
            else -> 0f
        }
        if (by != 0f) list.animateScrollBy(by)
    }
    Box(Modifier.fillMaxWidth().padding(horizontal = Gutter).height(48.dp)) {
        LazyRow(Modifier.fillMaxSize().selectableGroup(), state = list, horizontalArrangement = Arrangement.spacedBy(2.dp), verticalAlignment = Alignment.CenterVertically) {
            itemsIndexed(names, key = { _, n -> n }) { i, n -> Segment(n, i, names.size, shown = n == selected, inUse = n == inUse, busy = n == switching) { onView(n) } }
        }
        // A fade where more profiles are hidden.
        val fade = { start: Boolean -> Brush.horizontalGradient(if (start) listOf(Ink.ground, Color.Transparent) else listOf(Color.Transparent, Ink.ground)) }
        if (list.canScrollBackward) Box(Modifier.align(Alignment.CenterStart).width(20.dp).fillMaxHeight().background(fade(true)))
        if (list.canScrollForward) Box(Modifier.align(Alignment.CenterEnd).width(20.dp).fillMaxHeight().background(fade(false)))
    }
}

/**
 * One profile; corners follow its place in the group, and state is colour, never shape. The one shown is tinted; the
 * one in use carries the check (and a loader while it is being switched to).
 */
@Composable
private fun Segment(name: String, i: Int, n: Int, shown: Boolean, inUse: Boolean, busy: Boolean, onClick: () -> Unit) {
    val source = remember { MutableInteractionSource() }
    val press = squish(source)
    val fill by animateColorAsState(if (shown) Ink.accentContainer else Ink.surfaceHigh, MaterialTheme.motionScheme.fastEffectsSpec(), label = "segment")
    val scale = LocalDensity.current.fontScale.coerceIn(1f, 2f) // larger text widens the segment rather than cutting the name
    val shape = segmentShape(i, n)
    Box(
        Modifier.height(48.dp).selectable(shown, source, null, role = Role.Tab, onClick = onClick).semantics { if (inUse) stateDescription = "In use" },
        contentAlignment = Alignment.Center,
    ) {
        Row(
            Modifier.graphicsLayer { scaleX = press.value; scaleY = press.value }.heightIn(min = 40.dp).widthIn(72.dp, 156.dp * scale).clip(shape).background(fill)
                .indication(source, ripple()).padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterHorizontally),
        ) {
            if (busy) CircularProgressIndicator(Modifier.size(16.dp), color = Ink.accent, strokeWidth = 2.dp, trackColor = Ink.tint(Ink.accent, 0.25f))
            else if (inUse) Icon(Icons.check, null, Modifier.size(18.dp), tint = Ink.accent)
            Text(name, style = Label.copy(fontWeight = if (shown) Type.title.fontWeight else Type.body.fontWeight),
                color = if (shown) Ink.accent else Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

/**
 * Under the strip while a profile is shown but not in use: what is in use, Back to it, and Use, the one thing that
 * switches (every app reconnects). An empty profile can't be used until it has a default route.
 */
@Composable
fun UseBar(name: String, inUse: String?, ready: Boolean, onBack: () -> Unit, onUse: () -> Unit) = Row(
    Modifier.padding(horizontal = Gutter, vertical = 4.dp).fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(Ink.surface)
        .border(1.dp, Ink.line, RoundedCornerShape(20.dp)).padding(start = 16.dp, end = 6.dp, top = 6.dp, bottom = 6.dp)
        .semantics(mergeDescendants = false) { liveRegion = LiveRegionMode.Polite },
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp),
) {
    Column(Modifier.weight(1f).padding(vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text("$name · not in use", style = Label, color = Ink.text)
        Text(if (!ready) "Choose a default route to use it" else inUse?.let { "$it is in use" } ?: "No profile is in use", style = Type.caption, color = Ink.dim)
    }
    Secondary(inUse?.let { "Back" } ?: "Close", onBack, color = Ink.dim)
    Box(
        Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(24.dp)).background(if (ready) Ink.accent else Ink.surfaceHigh)
            .clickable(enabled = ready, role = Role.Button, onClickLabel = "Use $name", onClick = onUse).padding(horizontal = 16.dp),
        contentAlignment = Alignment.Center,
    ) { Text("Use", style = Label, color = if (ready) Ink.onAccent else Ink.faint) }
}

/**
 * The name a setup in use that no profile holds is saved under before switching to [target]: [raw] if it can name a
 * profile, "Previous" when left blank (an older Previous is replaced). Null with the sentence to show when it can't.
 */
internal fun keepName(s: Setup, raw: String, target: String): Pair<String?, String?> = when {
    raw.isBlank() && target.equals(PREVIOUS, ignoreCase = true) -> null to "$PREVIOUS is the profile you're switching to. Give this one another name."
    raw.isBlank() -> PREVIOUS to null
    else -> s.profileName(raw)?.let { it to null } ?: (null to "You already have a profile with this name, or it can't be used as one.")
}

/** Said when the setup in use couldn't be kept because every profile place is taken. */
internal const val NO_ROOM = "There's no room for another profile. Delete one first, or switch without saving."

/**
 * Switching to a profile from a screen. When no profile holds the setup in use, it first asks "Save your current setup
 * first?" (Save, Don't save, Cancel). Returns the function that starts a switch.
 */
@Composable
fun rememberProfileSwitch(ui: Ui): (String) -> Unit {
    val setup by ui.setup.collectAsStateWithLifecycle()
    var asking by rememberSaveable { mutableStateOf<String?>(null) }
    var name by rememberSaveable { mutableStateOf("") }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    asking?.let { target ->
        val close = { asking = null; error = null }
        AlertDialog(
            onDismissRequest = close, containerColor = Ink.surface, textContentColor = Ink.dim,
            text = {
                AboveKeyboard()
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Save your current setup first?", style = Type.title, color = Ink.text)
                    Text("No profile holds the routes your apps use now. Without saving, $target replaces them.", style = Type.sub)
                    DialogField(name, { name = it.takeGraphemes(PROFILE_NAME); error = null }, "Save as", PREVIOUS)
                    if (name.isBlank() && setup.profiles.any { it.name.equals(PREVIOUS, ignoreCase = true) })
                        Text("Left blank, it replaces your older $PREVIOUS profile.", style = Type.caption, color = Ink.dim)
                    error?.let { Text(it, style = Type.caption, color = Ink.bad) }
                }
            },
            confirmButton = {
                Row {
                    Secondary("Don't save", { close(); ui.useProfile(target) }, color = Ink.dim)
                    Secondary("Save", {
                        val (keep, why) = keepName(ui.setup.value, name, target)
                        when {
                            keep == null -> error = why
                            ui.useProfile(target, keepAs = keep) -> close()
                            else -> error = NO_ROOM
                        }
                    })
                }
            },
            dismissButton = { Secondary("Cancel", close, color = Ink.dim) },
        )
    }
    return { target -> if (ui.switchLoses(target)) { name = ""; error = null; asking = target } else ui.useProfile(target) }
}

/** The default route of an empty profile: not chosen yet, so it can't be used. Choose opens the picker. */
@Composable
fun NotSet(onChoose: () -> Unit) = Row(
    Modifier.padding(horizontal = Gutter).fillMaxWidth().heightIn(min = 96.dp).clip(RoundedCornerShape(28.dp))
        .border(1.5.dp, Ink.line, RoundedCornerShape(28.dp)).clickable(role = Role.Button, onClick = onChoose).padding(horizontal = 20.dp, vertical = 18.dp),
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
) {
    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("ALL OTHER APPS", style = Type.overline, color = Ink.dim)
        Text("Not set", style = Type.title.copy(fontSize = Type.headline.fontSize * 0.55f), color = Ink.text)
        Text("Choose where apps go by default", style = Type.caption, color = Ink.dim)
    }
    Text("Choose", style = Label, color = Ink.accent)
}

/** What a profile keeps, in words: "Netherlands · 3 apps elsewhere" (apps on a route other than its default). */
fun summary(s: Setup, p: Profile, reported: String? = null): String {
    val n = p.apps.values.count { it != p.defaultRoute }
    if (!p.ready) return "Empty · no default route yet"
    val default = if (p.defaultRoute == DIRECT) "Direct" else s.route(p.defaultRoute)?.name ?: "Default route no longer exists"
    return "$default · ${if (n == 0) "no apps elsewhere" else if (n == 1) "1 app elsewhere" else "$n apps elsewhere"}" +
        websitesText(s, p.sites, reported)
}

/**
 * New profile ([editing] null) or edit one: a name of at most [PROFILE_NAME] characters people see, what it keeps,
 * and, when editing, Delete last.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileSheet(setup: Setup, editing: String?, startEmpty: Boolean, onSave: (String, Boolean) -> Unit, onDelete: () -> Unit, onDismiss: () -> Unit) {
    var name by rememberSaveable { mutableStateOf(editing.orEmpty()) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    // New: the current setup (saved and in use when none is), a copy of the one in use, or empty; the last two not in use.
    var empty by rememberSaveable { mutableStateOf(startEmpty) }
    val ok = setup.profileName(name, except = editing)
    val taken = name.isNotBlank() && ok == null && graphemes(name.trim()) <= PROFILE_NAME
    val shown = setup.saved.firstOrNull { it.name == editing } ?: if (empty) Profile("", "") else Profile("", setup.defaultRoute, setup.apps, sites = setup.sites)
    val title = when { editing != null -> "Edit profile"; setup.profile == null && !empty -> "Save this setup"; else -> "New profile" }
    val sub = when {
        editing != null -> "Rename it, or delete it"
        empty -> "Empty, not in use until you tap Use"
        setup.profile == null -> "Saves this setup so you can switch back in one tap"
        else -> "A copy of ${setup.profile}, not in use until you tap Use"
    }
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Box(Modifier.size(48.dp).clip(RoundedCornerShape(16.dp)).background(Ink.accentContainer), contentAlignment = Alignment.Center) {
                    if (editing == null) AddMark(Icons.layers, Ink.accent, Ink.accent, Ink.accentContainer, Ink.accentContainer)
                    else Icon(Icons.layers, null, Modifier.size(24.dp), tint = Ink.accent)
                }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(title, style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
                    Text(sub, style = Type.caption, color = Ink.dim)
                }
            }
            if (editing == null) Row(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                listOf(false to (setup.profile?.let { "Copy of $it" } ?: "Current setup"), true to "Empty").forEachIndexed { i, (e, label) ->
                    val on = empty == e
                    Row(
                        // Taller rather than cut when the label needs a second line (large text, a narrow phone).
                        Modifier.weight(1f).heightIn(min = 48.dp).clip(segmentShape(i, 2))
                            .background(if (on) Ink.accentContainer else Ink.surfaceHigh).selectable(on, role = Role.Tab) { empty = e }.padding(horizontal = 12.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterHorizontally),
                    ) {
                        if (on) Icon(Icons.check, null, Modifier.size(18.dp), tint = Ink.accent)
                        Text(label, style = Label, color = if (on) Ink.accent else Ink.text, maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                    }
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    name, { name = it.takeGraphemes(PROFILE_NAME) }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Name", style = Type.caption) },
                    textStyle = Type.body, isError = taken, colors = inkFieldColors(), shape = RoundedCornerShape(16.dp),
                )
                Row(Modifier.padding(horizontal = 4.dp)) {
                    Text(if (taken) "You already have a profile with this name" else "Up to $PROFILE_NAME characters", style = Type.caption, color = if (taken) Ink.bad else Ink.dim, modifier = Modifier.weight(1f))
                    Text("${graphemes(name)}/$PROFILE_NAME", style = Type.code, color = Ink.dim)
                }
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(Ink.surfaceHigh).padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("WHAT IT KEEPS", style = Type.overline, color = Ink.dim)
                Keeps("Default route", listOf(if (!shown.ready) "Not set" else setup.route(shown.defaultRoute)?.name ?: "Direct"))
                val ex = shown.apps.entries.filter { it.value != shown.defaultRoute }.groupBy({ it.value }, { it.key }).map { (id, pkgs) -> "${if (id == DIRECT) "Direct" else if (id == app.unbraid.data.BLOCK) "Block" else setup.route(id)?.name ?: id} · ${if (pkgs.size == 1) "1 app" else "${pkgs.size} apps"}" }
                Keeps("Apps elsewhere", ex.take(3).ifEmpty { listOf("None") } + listOfNotNull(if (ex.size > 3) "+${ex.size - 3} more" else null))
            }
            if (shown.sites.isNotEmpty()) Text(if (shown.sites.size == 1) "And 1 website with its own route." else "And ${shown.sites.size} websites with their own routes.", style = Type.caption, color = Ink.dim)
            Text("Routes are shared: changing a route's location changes it in every profile that uses it.", style = Type.caption, color = Ink.dim)
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalArrangement = Arrangement.spacedBy(8.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                if (editing != null) { Secondary("Delete", { deleting = true }, color = Ink.bad); Box(Modifier.weight(1f)) }
                Secondary("Cancel", onDismiss, color = Ink.dim)
                Primary(if (editing == null) "Save profile" else "Save", { ok?.let { onSave(it, empty) } }, Modifier.widthIn(min = 150.dp).width(androidx.compose.foundation.layout.IntrinsicSize.Max), enabled = ok != null)
            }
        }
    }
    if (deleting) Prompt("Delete $editing?", "Delete", { deleting = false; onDelete() }, { deleting = false }, danger = true) {
        Text("Your routes stay as they are now.", style = Type.sub)
    }
}

@Composable
private fun Keeps(label: String, lines: List<String>) = Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
    Text(label, style = Type.sub, color = Ink.dim, modifier = Modifier.weight(1f))
    Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(2.dp)) { lines.forEach { Text(it, style = Type.sub) } }
}

/** The kinds of network a profile can follow, as the Profiles page names them. */
internal val NETS = listOf(WIFI to "On Wi-Fi", MOBILE to "On mobile data")

/** Under a kind of network's row: what it counts, or why its profile can't be used yet. */
internal fun onNetSub(s: Setup, kind: String): String? = when {
    s.onNet[kind]?.let { n -> s.saved.none { it.name == n && it.ready } } == true -> "This profile needs a default route first"
    kind == WIFI -> "Any Wi-Fi, public ones too, and a cable"
    else -> null
}

internal const val ON_NET_NOTE = "Switches while $APP is connected, a few seconds after the phone moves to another network, and not while $APP is open on screen. " +
    "$APP can't tell one Wi-Fi from another: each one gets the Wi-Fi profile. " +
    "A profile you pick by hand stays while the phone stays on the network you picked it on, also if you turn $APP off and on. " +
    "It ends when the phone joins another network or rejoins this one, when you change the profile for that kind of network, when you restore a backup, or when $APP restarts. " +
    "Every app reconnects for a moment."

/** The handle's menu and TalkBack offer the same moves. */
internal fun profileMoves(index: Int, last: Int, move: (Int) -> Unit) = buildList {
    if (index > 0) add(CustomAccessibilityAction("Move up") { move(-1); true })
    if (index < last) add(CustomAccessibilityAction("Move down") { move(1); true })
}

/** Manage profiles: rename or delete behind the pencil, drag or open the handle to reorder. */
@Composable
fun ProfilesPage(ui: Ui, setup: Setup, onBack: () -> Unit, onAdd: (empty: Boolean) -> Unit, onEdit: (String) -> Unit) {
    val profiles = setup.saved
    val context = LocalContext.current
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val reported = vpn.tsSuffix
    var dragging by remember { mutableStateOf<String?>(null) }
    var drift by remember { mutableFloatStateOf(0f) }
    var rowPx by remember { mutableFloatStateOf(1f) }
    // The kind of network whose profile is being chosen.
    var picking by rememberSaveable { mutableStateOf<String?>(null) }
    var showSwitchInfo by rememberSaveable { mutableStateOf(false) }
    // Named Wi-Fi picker, typed-name prompt, reassign confirmation, and save error (only while perWifi is on).
    var pickingWifi by rememberSaveable { mutableStateOf<String?>(null) }
    var pickingWifiConfirmReassign by rememberSaveable { mutableStateOf(false) }
    var typingWifi by rememberSaveable { mutableStateOf(false) }
    var reassignWifi by rememberSaveable { mutableStateOf<String?>(null) }
    var reassignFrom by rememberSaveable { mutableStateOf<String?>(null) }
    var reassignTo by rememberSaveable { mutableStateOf<String?>(null) }
    var wifiError by rememberSaveable { mutableStateOf<String?>(null) }
    var wifiTick by remember { mutableIntStateOf(0) }
    LaunchedEffect(setup.perWifi) {
        if (!setup.perWifi) {
            pickingWifi = null; pickingWifiConfirmReassign = false; typingWifi = false
            reassignWifi = null; reassignFrom = null; reassignTo = null; wifiError = null
        }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        if (ui.setup.value.perWifi) wifiTick++
    }
    // Read location checks and the active Wi-Fi name only while switching by Wi-Fi name is on.
    val (fine, bg, loc) = remember(setup.perWifi, wifiTick) { context.readTrustedWifiChecks(setup.perWifi) }
    val canReadWifi = setup.perWifi && fine && bg && loc
    val vpnNet by AutoSwitch.net.collectAsStateWithLifecycle()
    val vpnWifi by UnbraidVpn.wifiNow.collectAsStateWithLifecycle()
    val pageWifi = rememberPageWifiStatus(canReadWifi, vpnNet, wifiTick)
    val liveWifi = remember(canReadWifi, vpn.phase, vpnNet, vpnWifi, pageWifi) {
        effectivePageWifi(canReadWifi, vpn.phase == VpnState.Phase.On, vpnNet, vpnWifi, pageWifi)
    }
    val addCurrent = remember(liveWifi, canReadWifi) { addCurrentWifiRow(liveWifi, canReadWifi) }

    picking?.let { kind ->
        val options = if (setup.perWifi) wifiPickerProfiles(setup) else profiles.filter { it.ready }.map { it.name }
        Prompt(onNetPickerTitle(kind, setup.perWifi), "Done", { picking = null }, { picking = null }) {
            Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()).selectableGroup()) {
                (listOf<String?>(null) + options).forEach { name ->
                    val on = setup.onNet[kind] == name
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(on, role = Role.RadioButton) { ui.setOnNet(kind, name); picking = null }, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Icon(Icons.check, null, Modifier.size(20.dp), tint = if (on) Ink.accent else Color.Transparent)
                        Text(name ?: "Don't switch", style = Type.body, color = Ink.text)
                    }
                }
            }
        }
    }
    pickingWifi?.let { wifi ->
        WifiProfilePickerDialog(
            wifi = wifi,
            current = setup.onWifi[wifi],
            options = wifiPickerProfiles(setup),
            onChoose = { chosen ->
                val confirm = if (pickingWifiConfirmReassign) reassignPrompt(wifi, ui.setup.value.onWifi[wifi], chosen) else null
                pickingWifi = null
                pickingWifiConfirmReassign = false
                if (confirm != null) {
                    reassignWifi = confirm.wifi
                    reassignFrom = confirm.from
                    reassignTo = confirm.to
                } else if (!ui.setOnWifi(wifi, chosen)) {
                    wifiError = wifiRuleSaveError(ui.setup.value, wifi)
                }
            },
            onDismiss = { pickingWifi = null; pickingWifiConfirmReassign = false },
        )
    }
    if (typingWifi) {
        TypeWifiNameDialog(
            onNext = { name ->
                typingWifi = false
                wifiError = null
                pickingWifi = name
                pickingWifiConfirmReassign = true
            },
            onDismiss = { typingWifi = false },
        )
    }
    val pendingReassign = remember(reassignWifi, reassignFrom, reassignTo) {
        val w = reassignWifi; val f = reassignFrom; val t = reassignTo
        if (w != null && t != null) reassignPrompt(w, f, t) else null
    }
    pendingReassign?.let { prompt ->
        ReassignWifiDialog(
            prompt = prompt,
            onConfirm = {
                reassignWifi = null; reassignFrom = null; reassignTo = null
                if (!ui.setOnWifi(prompt.wifi, prompt.to)) wifiError = wifiRuleSaveError(ui.setup.value, prompt.wifi)
            },
            onDismiss = { reassignWifi = null; reassignFrom = null; reassignTo = null },
        )
    }
    if (showSwitchInfo) {
        SwitchByItselfInfoDialog(
            info = switchByItselfInfo(setup.perWifi),
            onDismiss = { showSwitchInfo = false },
        )
    }
    Box(Modifier.fillMaxSize()) {
        Screen(
            overline = "Routes", title = "Profiles",
            sub = "${profiles.size} of $MAX_PROFILES · drag or tap to reorder",
            navigation = { IconTap(Icons.back, "Back", onBack) },
        ) {
            itemsIndexed(profiles, key = { _, p -> "profile:" + p.name }) { i, p ->
                val route = setup.route(p.defaultRoute)
                val moves = profileMoves(i, profiles.lastIndex) { ui.moveProfile(p.name, it) }
                var moving by remember { mutableStateOf(false) }
                Row(
                    Modifier.padding(horizontal = Gutter, vertical = 1.dp).onSizeChanged { rowPx = it.height.toFloat() }
                        .graphicsLayer { translationY = if (dragging == p.name) drift else 0f; shadowElevation = if (dragging == p.name) 8f else 0f }
                        .fillMaxWidth().heightIn(min = 64.dp).clip(groupShape(i, profiles.size)).background(Ink.surface)
                        .semantics { customActions = moves }
                        .padding(end = 4.dp, top = 8.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    // The handle: dragging past half a row moves the profile one place, and the drag carries on from there.
                    Box(
                        Modifier.size(48.dp).then(if (moves.isEmpty()) Modifier else Modifier.tap({ moving = true }, role = Role.Button)).pointerInput(p.name) {
                            detectDragGestures(
                                onDragStart = { dragging = p.name; drift = 0f },
                                onDragEnd = { dragging = null; drift = 0f }, onDragCancel = { dragging = null; drift = 0f },
                            ) { change, d ->
                                change.consume()
                                drift += d.y
                                val now = ui.setup.value.profiles.indexOfFirst { it.name == p.name }
                                if (drift > rowPx / 2 && now < ui.setup.value.profiles.lastIndex) { ui.moveProfile(p.name, 1); drift -= rowPx }
                                else if (drift < -rowPx / 2 && now > 0) { ui.moveProfile(p.name, -1); drift += rowPx }
                            }
                        },
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.drag, if (moves.isEmpty()) null else "Move ${p.name}", Modifier.size(20.dp), tint = Ink.dim)
                        DropdownMenu(moving, { moving = false }, shape = RoundedCornerShape(18.dp), containerColor = Ink.surfaceTop) {
                            moves.forEach { move ->
                                DropdownMenuItem(text = { Text(move.label, style = Type.body, color = Ink.text) }, onClick = { moving = false; move.action() })
                            }
                        }
                    }
                    RouteMark(route?.code, if (route != null) Ink.route(route.hue) else Ink.direct, Modifier.clearAndSetSemantics {}, direct = route == null, hops = route?.hops ?: 1)
                    Column(Modifier.weight(1f).padding(start = 12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(p.name, style = Type.title, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                            if (p.name == setup.profile) Row(
                                Modifier.height(24.dp).clip(RoundedCornerShape(12.dp)).background(Ink.accentContainer).padding(start = 6.dp, end = 8.dp),
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(2.dp),
                            ) { Icon(Icons.check, null, Modifier.size(14.dp), tint = Ink.accent); Text("In use", style = Type.caption, color = Ink.accent) }
                        }
                        Text(summary(setup, p, reported), style = Type.caption, color = Ink.dim, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    IconTap(Icons.edit, "Edit ${p.name}", { onEdit(p.name) }, tint = Ink.dim)
                }
            }
            // With a profile to switch to: which one each kind of network takes, by itself.
            if (profiles.isNotEmpty()) {
                item(key = "netLabel") {
                    SectionLabel("Switch by itself", tall = true) {
                        IconTap(Icons.info, SWITCH_BY_ITSELF_INFO_LABEL, { showSwitchInfo = true }, tint = Ink.dim)
                    }
                }
                if (setup.perWifi) {
                    perWifiSwitchSection(
                        setup = setup,
                        add = addCurrent,
                        error = wifiError,
                        onPickNet = { wifiError = null; picking = it },
                        onPickWifi = { wifiError = null; pickingWifi = it; pickingWifiConfirmReassign = false },
                        onRemoveWifi = { wifiError = null; ui.setOnWifi(it, null) },
                        onAddCurrent = { wifiError = null; pickingWifi = it; pickingWifiConfirmReassign = true },
                        onTypeName = { wifiError = null; typingWifi = true },
                    )
                } else {
                    itemsIndexed(NETS, key = { _, n -> "net:" + n.first }) { i, (kind, label) ->
                        val name = setup.onNet[kind]
                        GroupRow(i, NETS.size, label, onNetSub(setup, kind), onClick = { picking = kind },
                            leading = { Box(Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop), contentAlignment = Alignment.Center) { Icon(if (kind == WIFI) Icons.router else Icons.phone, null, Modifier.size(22.dp), tint = Ink.text) } },
                            trailing = { Text(name ?: "Don't switch", style = Label, color = if (name == null) Ink.dim else Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis) })
                    }
                    item(key = "netNote") { Caption(switchByItselfShortNote(false)) }
                }
            }
            item(key = "fabSpace") { Gap(88.dp) }
        }
        // Floating add button over the list; at the limit it greys and the reason sits beside it.
        val lit = profiles.size < MAX_PROFILES
        Row(
            Modifier.align(Alignment.BottomEnd).padding(Gutter),
            horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (!lit) Text(
                "$MAX_PROFILES profiles is the most. Delete one to add another.",
                style = Type.caption, color = Ink.dim,
                modifier = Modifier.weight(1f, fill = false)
                    .shadow(4.dp, RoundedCornerShape(16.dp))
                    .clip(RoundedCornerShape(16.dp))
                    .background(Ink.surfaceHigh)
                    .border(1.dp, Ink.line, RoundedCornerShape(16.dp))
                    .padding(horizontal = 14.dp, vertical = 10.dp),
            )
            Box(
                Modifier.size(56.dp)
                    .shadow(6.dp, RoundedCornerShape(16.dp))
                    .clip(RoundedCornerShape(16.dp))
                    .background(if (lit) Ink.accent else Ink.surfaceHigh)
                    .combinedClickable(role = Role.Button, onLongClick = { onAdd(true) }, onClick = { onAdd(false) })
                    .semantics {
                        contentDescription = "Add profile"
                        customActions = listOf(CustomAccessibilityAction("New empty profile") { onAdd(true); true })
                    },
                contentAlignment = Alignment.Center,
            ) { Icon(Icons.add, null, Modifier.size(24.dp), tint = if (lit) Ink.onAccent else Ink.faint) }
        }
    }
}
