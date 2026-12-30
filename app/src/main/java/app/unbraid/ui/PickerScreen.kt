package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.heading
import app.unbraid.APP
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.animation.shrinkHorizontally
import androidx.compose.animation.fadeOut
import androidx.compose.animation.fadeIn
import androidx.compose.animation.expandHorizontally
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.AnimatedVisibility
import app.unbraid.data.KeyProvider
import app.unbraid.data.PROTON_CONFIGURED
import app.unbraid.data.PROTON_CATALOGUE
import app.unbraid.data.PROTON_DIRECT
import app.unbraid.data.MAX_SPARES
import app.unbraid.data.OwnServer
import app.unbraid.data.disguise
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.DropdownMenu
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.data.Addr
import app.unbraid.data.City
import app.unbraid.data.Country
import app.unbraid.data.Location
import app.unbraid.data.DIRECT
import app.unbraid.data.favKey
import app.unbraid.data.ident
import app.unbraid.data.Nord
import app.unbraid.data.NordApi
import app.unbraid.data.Providers
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.validWgKey
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Probe
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A saved server's check, on a line of its own. */
@Composable
private fun CheckLine(c: Probe.ServerCheck) = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
    val color = if (c.passed == false) Ink.bad else Ink.dim
    Icon(when (c.passed) { true -> Icons.check; false -> Icons.error; null -> WifiIcons.unchecked }, null, Modifier.size(16.dp), tint = color)
    Text(c.text, style = Type.caption, color = color)
}

/** The Via choice that uses no other route. */
internal const val STRAIGHT = "Straight to the server"

internal const val SPARE_OFF = "Spare off: no internet check"
/** [draft]: the profile shown while another is in use; its route menu has no switch. */
internal fun spareOffInfo(draft: String?) = Info("Route", "Why spares are off", "Turn on Check internet access to let a spare take over." +
    draft?.let { " Use $it first, then turn on Check internet access in the route menu." }.orEmpty())

/** What route [r]'s row says about its spare: [warn] when it can't take over. */
internal class SpareLine(val text: String, val warn: Boolean = false)

/** Nothing for a route that stays blocked until its own config is back; no name where [spareSuffix] already gives it. */
internal fun Setup.spareLine(r: app.unbraid.data.Route, live: Map<String, app.unbraid.data.Server>): SpareLine? {
    if (r.spare == null || r.keyless) return null
    if (r.moreSpares.isNotEmpty()) {
        val active = runningRoute(r, live)
        if (active !== r) return SpareLine("Using spare ${r.spares.indexOf(active.own.orEmpty()) + 1} of ${r.spares.size} · ${active.name}")
        if (!r.checksInternet) return SpareLine("Spares off · turn on internet checks", warn = true)
        val ready = r.spares.count { spareRoute(r, it) != null }
        if (ready != r.spares.size) return SpareLine("$ready of ${r.spares.size} spares ready · check settings", warn = true)
        return SpareLine("${r.spares.size} spares" + if (r.fastestFirst) " · fastest first" else " in order")
    }
    val named = spareSuffix(r).isNotEmpty()
    val spare = servers.firstOrNull { it.id == r.spare }
    return when {
        runningRoute(r, live) !== r -> SpareLine(if (named) "Using spare" else "Using spare: ${spare?.name}")
        spare?.keyless == true -> SpareLine("Add the spare server’s settings again", warn = true)
        spareRoute(r) == null -> SpareLine("Spare unusable: check settings", warn = true)
        !r.checksInternet -> SpareLine(SPARE_OFF, warn = true)
        r.fastestFirst -> SpareLine("Spare ${spare?.name} · fastest first")
        else -> if (named) null else SpareLine("Spare: ${spare?.name}")
    }
}

internal fun Setup.spareChoice(r: app.unbraid.data.Route, id: String? = r.spare): String {
    val spare = servers.firstOrNull { it.id == id } ?: return "None"
    return when {
        spare.keyless -> "Needs its config · ${spare.name}"
        spareRoute(r, id) == null -> "Unavailable · ${spare.name}"
        !r.checksInternet -> "Checks off · ${spare.name}"
        else -> spare.name
    }
}

internal fun Setup.locationChangeNote(id: String, draft: String?): String? {
    val r = route(id) ?: return null
    if (r.meshExit && draft != null || !sharedRoute(draft, id)) return null
    if (r.meshExit) return "Choosing a provider or your own server also changes other profiles using this route."
    if (draft != null) return "You're editing $draft only."
    return if (tailscale) "A Tailscale exit changes only this profile. Other locations affect all profiles using this route."
        else "Changing this location also changes other profiles using this route."
}

internal const val SPARE_LOSS = "Change main server?"
internal const val SPARE_LOSS_YES = "Change server"

/**
 * What to ask before route [target] of profile [draft] exits through [to] (saved server [server], null for anything else),
 * or null: it has no spare to lose, or keeps the server it has. An exit that [copies] a shared route leaves the other
 * profiles' route alone.
 */
internal fun Setup.spareLoss(target: String?, draft: String?, to: String, server: String? = null, copies: Boolean = false): String? {
    val r = target?.let(::route) ?: return null
    val spare = servers.firstOrNull { it.id == r.spare }?.name ?: return null
    if (server != null && server == r.own) return null
    val loss = when {
        r.moreSpares.isNotEmpty() -> "${r.name} will use $to. All ${r.spares.size} spares will be removed from this route."
        server == r.spare -> "$spare becomes the main server. No spare remains."
        else -> (if (draft == null) "" else "In $draft, ") + "${r.name} will use $to and lose its spare, $spare."
    }
    return if (copies || !sharedRoute(draft, r.id)) loss else "$loss Also changes other profiles using this route."
}

@Composable
internal fun SpareLossPrompt(text: String, change: () -> Unit, cancel: () -> Unit) =
    Prompt(SPARE_LOSS, SPARE_LOSS_YES, change, cancel) { Text(text, style = Type.sub, color = Ink.text) }

private const val NB_SHARED = "Changes other profiles too"
private const val NB_ACROSS = "May change routes across profiles"

/** What choosing an exit node changes besides this route, and what its ⓘ opens where that takes more words. */
internal fun app.unbraid.data.Setup.exitChangeNote(target: String, draft: String?, tailscale: Boolean): Pair<String, Info?>? {
    val count = exitReplacements(target, draft, tailscale).size
    // Use the same distinction between exits and other routes as the picker.
    val route = route(target)
    if (!tailscale && draft == null && route != null && !route.meshExit && sharedRoute(null, target)) {
        return if (count == 0) NB_SHARED to Info("Location", "This route in other profiles", "Choosing a NetBird exit changes this route in other profiles too.")
        else NB_ACROSS to Info("Location", "Other routes can change", "NetBird uses one exit node at a time.",
            listOf("Choosing an exit can change other NetBird routes here and this route in other profiles."))
    }
    if (count == 0) return null
    // An idle route in a draft may already use the selected exit.
    if (!tailscale && draft != null && count > 1) return "Other NetBird routes in $draft may switch to this exit." to null
    val network = if (tailscale) "Tailscale" else "NetBird"
    val routes = if (count == 1) "1 $network route" else "$count $network routes"
    val where = (draft ?: profile)?.let { " in $it" }.orEmpty()
    return "Choosing another exit changes $routes$where." to null
}

/** A change of location keeps the entry route. An exit node couldn't use it. */
internal fun exitViaNote(route: app.unbraid.data.Route?, network: String) = route?.via?.let {
    "A $network exit node can't use Via. To use this node, choose “$STRAIGHT” under Via first."
}

val NordGroups = listOf<Pair<String?, String>>(
    null to "Standard", "legacy_p2p" to "P2P", "legacy_dedicated_ip" to "Dedicated IP",
    "legacy_double_vpn" to "Double VPN", "legacy_onion_over_vpn" to "Onion",
)
/**
 * The Nord server type and protocol the picker opens on for [l]. A restored file may name the standard servers and
 * NordLynx as Nord's API does, which these lists say as null.
 */
internal fun nordOpening(l: Location?) = l?.group?.takeIf { it != "legacy_standard" } to l?.protocol?.takeIf { it != "wireguard_udp" }

/** The labels of Nord's [group] and [protocol]: one a restored file names that these lists lack is Other, kept until another is picked. */
internal fun nordLabels(group: String?, protocol: String?) =
    (NordGroups.firstOrNull { it.first == group }?.second ?: "Other") to (Nord.protocols.firstOrNull { it.first == protocol }?.second ?: "Other")

/** A refused phone needs to sign in again even for a new route or a node named by hand. */
internal fun nbExitSignIn(home: app.unbraid.data.Home, nb: app.unbraid.vpn.NbStatus?, route: app.unbraid.data.Route?) = when {
    home.netbirdReady && home.nbLoginRefused(nb) -> "NetBird's server refused this phone. Sign in again"
    !home.netbirdReady && route?.nbExit != null -> "This phone isn't signed in to NetBird. Sign in"
    else -> null
}

/** A city saved before regions were stored: Mullvad, IVPN and PIA can't tell which city it was, so it must be picked again. */
// Also a pinned favourite saved without its server's address and key (before favourites kept them): star it again.
private fun stale(l: Location) = l.provider != "nord" && l.city != null && l.region == null || l.pinned?.host?.isEmpty() == true

/** Whether the picker ticks [l] for the route's [current] place: whatever protocol is pending, the standard servers however a file names them. */
internal fun ticked(current: Location?, l: Location) = current != null && !stale(l) &&
    current.ident().copy(protocol = null, group = nordOpening(current).first) == l.ident().copy(protocol = null, group = nordOpening(l).first)

/**
 * [picked] as it is saved. A Nord server found over OpenVPN may have no NordLynx key: under NordLynx it is picked again
 * instead. A restored pin has no address or key yet and stays: Nord's list finds it, or refuses it for NordLynx.
 */
internal fun toSave(picked: Location) =
    picked.copy(pinned = picked.pinned?.takeIf { picked.provider != "nord" || picked.protocol != null || it.publicKey.isNotEmpty() || it.ip.isEmpty() })

internal fun matchesNordGroup(saved: Location, group: String?, places: NordApi.GroupPlaces?): Boolean {
    if (saved.provider != "nord") return true
    if (group == null) return saved.pinned == null || nordOpening(saved).first == null
    if (places == null) return false
    val pin = saved.pinned
    if (pin != null) return (saved.group == null || saved.group == group) && pin.host in places.hosts
    val cities = places.cities[saved.countryCode ?: return true] ?: return false
    return saved.city == null || saved.city in cities
}

/** A P2P pin can connect from saved details. Older stars need a saved P2P route to identify the group. */
internal fun savedP2pPins(s: Setup, protocol: String?): List<Location> {
    val hosts = s.routes.filter { !it.imported && it.loc.provider == "nord" && it.loc.group == "legacy_p2p" }
        .mapNotNull { it.loc.pinned?.host }.toSet()
    return s.favorites.filter { f ->
        val pin = f.pinned ?: return@filter false
        f.provider == "nord" && !stale(f) && (f.group == "legacy_p2p" || f.group == null && pin.host in hosts) &&
            Addr.server(pin.ip) && (protocol?.startsWith("openvpn") == true || validWgKey(pin.publicKey))
    }.distinctBy { it.favKey() }
}

internal fun favouriteForPicker(saved: Location, group: String?, protocol: String?): Location {
    val source = when {
        !saved.isProton -> group
        saved.group == PROTON_CONFIGURED -> null
        saved.group == null -> group.takeIf { it == PROTON_CATALOGUE }
        else -> saved.group
    }
    return saved.copy(group = source, protocol = protocol)
}

/** A saved Direct choice keeps its identity while Proton reloads its list or needs a new sign-in. */
internal fun KeyProvider.Account.pickerGroup(choice: String?): String? = when {
    choice == PROTON_DIRECT -> PROTON_DIRECT
    choice == PROTON_CATALOGUE && protonCatalogue -> PROTON_CATALOGUE
    protonDirect != null -> PROTON_DIRECT
    protonCatalogue -> PROTON_CATALOGUE
    else -> null
}

private class Pick(
    val provider: String, val current: Location?, val group: String?, val protocol: String?, val tint: Color, val hasLoad: Boolean, val choose: (Location) -> Unit,
) {
    // The place ticks whatever protocol is pending: tapping it again applies a changed protocol or blocking.
    fun on(l: Location) = ticked(current, l)
}

/**
 * The provider blocking a picked location takes along: the pending choice [pending] when it differs from what the
 * route has now ([now]), else null (nothing to change). Close or Back drop the pending choice.
 */
internal fun blockingToApply(pending: Boolean?, now: Boolean) = pending?.takeIf { it != now }

/** The blocking to set with [loc] on [route]: it belongs to the route's provider, so only when the route stays with it. */
internal fun blockingFor(route: app.unbraid.data.Route, loc: app.unbraid.data.Location, pending: Boolean?, now: Boolean) =
    if (!route.imported && route.loc.provider == loc.provider) blockingToApply(pending, now) else null

/** The protocol line: a Mullvad server reached over Shadowsocks reads WireGuard, so say what carries it. */
internal fun pickerProtocolLabel(label: String, provider: String?, disguise: String?): String =
    if (provider == "mullvad" && disguise == "shadowsocks" && label == "WireGuard") "$label · Shadowsocks" else label

/**
 * What the picker says while a provider lists no location: loading ([fetch] under way or not started), why the last
 * fetch failed, or (with a list that [narrowed] to nothing by server type [group]) that no country offers it. True
 * with a Retry.
 */
internal fun noLocations(narrowed: Boolean, fetch: Fetch?, group: String): Pair<String, Boolean> = when {
    narrowed -> "No country offers $group right now. Choose another server type in Route options." to false
    fetch is Fetch.Failed -> fetch.reason to true
    else -> "Loading locations…" to false
}

/** The line under the picker while choices wait for a location tap ([protocol] and [blocking], null = unchanged). */
internal fun pendingNote(protocol: String?, blocking: Pair<String, Boolean>?): String? {
    val parts = listOfNotNull(protocol, blocking?.let { (name, on) -> "$name blocking ${if (on) "on" else "off"}" })
    return if (parts.isEmpty()) null else "${parts.joinToString(" and ")}: tap a location to use ${if (parts.size == 1) "it" else "them"}. Close keeps the route as it is."
}

/** Most servers a manual list shows; NordVPN's comes from its recommendations, best 20 only. */
private const val SERVER_LIMIT = 200

private suspend fun serverList(ui: Ui, loc: Location): Result<List<Server>> = withContext(Dispatchers.IO) {
    val p = Providers.get(loc.provider)
    val account = p?.let { ui.accounts.value[it.id] } ?: return@withContext Result.success(emptyList())
    runCatching { p.servers(loc.copy(pinned = null), account, if (p.id == "nord") 20 else SERVER_LIMIT) }
}

internal fun Setup.pickerTargetExists(target: String) =
    target.isEmpty() || target == "default" || target.startsWith("app:") || route(target) != null

/**
 * Location picker. Two tabs: Providers (provider and protocol dropdowns, then their locations) and Own servers (Tailscale
 * devices and the servers saved in Settings). The country list starts collapsed; route options sit within thumb reach.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PickerScreen(ui: Ui, target: String, close: () -> Unit, settings: () -> Unit, addProvider: () -> Unit, servers: () -> Unit = settings) {
    val context = LocalContext.current
    val setup by ui.setup.collectAsStateWithLifecycle()
    // Settings can remove the route while the picker is away.
    if (!setup.pickerTargetExists(target)) {
        LaunchedEffect(Unit) { close() }
        return
    }
    val catalogs by ui.countries.collectAsStateWithLifecycle()
    val catalogsRead by ui.catalogsRead.collectAsStateWithLifecycle()
    val fetches by ui.fetches.collectAsStateWithLifecycle()
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val protonUpdates by app.unbraid.data.ProtonDirectory.revocations.collectAsStateWithLifecycle()
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val route = setup.route(target)
    val current = route?.takeIf { !it.imported }?.loc
    val signed = Providers.all.filter { it.id in accounts }
    val viewing by ui.viewing.collectAsStateWithLifecycle()
    // A profile shown but not in use: its default is saved only. Otherwise the default in use changes.
    val draft = viewing?.takeIf { n -> n != setup.profile && setup.profiles.any { it.name == n } }
    val shownSetup = setup.viewAs(draft)
    val existingLocation = current ?: when {
        target == "default" -> shownSetup.route(shownSetup.defaultRoute)
        target.startsWith("app:") -> shownSetup.route(shownSetup.apps[target.removePrefix("app:")])
        else -> null
    }?.takeUnless { it.imported }?.loc?.takeIf { it.isProton }
    var chosen by rememberSaveable { mutableStateOf<String?>(null) }
    val provider = chosen?.takeIf { c -> signed.any { it.id == c } } ?: existingLocation?.provider?.takeIf { c -> signed.any { it.id == c } } ?: signed.firstOrNull()?.id
    val proton = signed.firstOrNull { it.id == provider } as? app.unbraid.data.ProtonVpn
    val protonAccount = proton?.let { accounts[it.id] }
    val protonCatalogue = remember(proton, protonAccount) { protonAccount?.let { proton?.usesCatalogue(it) } == true }
    val protonSettings = remember(proton, protonAccount) {
        runCatching { protonAccount?.let { proton?.account(it) } }.getOrNull()
    }
    var listChoice by rememberSaveable(provider, target) {
        val existingGroup = existingLocation?.takeIf { it.provider == provider }?.group
        mutableStateOf(protonSettings?.pickerGroup(existingGroup))
    }
    val protonGroup = protonSettings?.pickerGroup(listChoice)
    val browsingDirect = protonGroup == PROTON_DIRECT
    val directId = protonSettings?.protonDirect
    var retryDirect by remember(provider) { mutableStateOf(0) }
    var loadingDirect by remember(directId, browsingDirect, retryDirect) { mutableStateOf(true) }
    val directCountries = remember(protonSettings, browsingDirect, protonUpdates, loadingDirect, retryDirect) {
        if (browsingDirect) protonSettings?.let { proton?.directCountries(it) } else null
    }
    val directUnavailable = browsingDirect && directCountries.isNullOrEmpty()
    LaunchedEffect(proton, directId, directUnavailable, retryDirect) {
        if (proton != null && directId != null && directUnavailable) {
            loadingDirect = true
            try { ui.refreshDirectProton(proton, directId) }
            finally { loadingDirect = false }
        }
    }
    // Only the imported config can name a location when consent is off, even if a list is already cached.
    val protonCountries = remember(proton, protonAccount, protonCatalogue, browsingDirect) {
        if (proton != null && protonAccount != null && !protonCatalogue && !browsingDirect) runCatching { proton.countries(protonAccount) } else null
    }
    val hasProtonConfig = protonSettings?.publicKey != null
    val catalog = when {
        browsingDirect -> directCountries.orEmpty()
        protonCountries != null -> protonCountries.getOrNull().orEmpty()
        else -> provider?.let { catalogs[it] }.orEmpty()
    }
    var q by rememberSaveable { mutableStateOf("") }
    val opening = nordOpening(current)
    var groupChoice by rememberSaveable { mutableStateOf(opening.first) }
    val group = protonGroup ?: groupChoice.takeIf { provider == "nord" }
    // The protocol the route has, as the lists say it (Nord's API names for its defaults read as null).
    val openingProtocol = if (current?.provider == "nord") opening.second else current?.protocol
    var protocolChoice by rememberSaveable { mutableStateOf(openingProtocol) }
    // Whose protocol [protocolChoice] is: a choice never carries over to another provider, a fallback provider included.
    var protocolOwner by rememberSaveable { mutableStateOf(current?.provider) }
    // The route's provider blocking as chosen here, applied with the location tap; null = unchanged.
    var blockChoice by rememberSaveable { mutableStateOf<Boolean?>(null) }
    // Double VPN and Onion only run over OpenVPN: UDP unless TCP was chosen.
    val protocols = Providers.get(provider.orEmpty())?.protocols.orEmpty()
    val protocol = protocolChoice.takeIf { c -> c != null && protocolOwner == provider && (protocols.any { it.first == c } || c == openingProtocol && current?.provider == provider) }?.takeIf { provider != "nord" || group !in Nord.openVpnOnly || it.startsWith("openvpn") }
        ?: "openvpn_udp".takeIf { provider == "nord" && group in Nord.openVpnOnly }
    // A route that already uses a Tailscale exit node or a saved server opens on "Own servers".
    var mine by rememberSaveable { mutableStateOf(route?.imported == true || provider == null && (setup.tailscale || setup.home.netbirdReady || setup.servers.isNotEmpty())) }
    var allOpen by rememberSaveable { mutableStateOf(false) }
    var sheet by rememberSaveable { mutableStateOf<String?>(null) } // "options" or "c:<country id>"
    val specialty = group?.takeIf { provider == "nord" && it != "legacy_standard" }?.let { Nord.groupKey(it, protocol) }
    val dedicated = if (specialty?.first == Nord.DEDICATED_IP) accounts[Nord.id] else null
    var retryGroup by remember(specialty) { mutableStateOf(0) }
    var allowed by remember(specialty, dedicated, retryGroup) { mutableStateOf<NordApi.GroupPlaces?>(null) }
    var groupFailed by remember(specialty, dedicated, retryGroup) { mutableStateOf(false) }
    LaunchedEffect(specialty, dedicated, retryGroup) {
        if (specialty != null) {
            allowed = if (specialty.first != Nord.DEDICATED_IP) ui.nordGroupPlaces(specialty) else withContext(Dispatchers.IO) {
                dedicated?.let { runCatching { Nord.dedicatedPlaces(it, protocol) }.getOrNull() }
            }
            groupFailed = allowed == null
        }
    }
    val countries = remember(catalog, specialty, allowed) {
        if (specialty == null) catalog else allowed?.countries(catalog).orEmpty()
    }
    val savedPins = if (groupFailed && group == "legacy_p2p") remember(setup.favorites, setup.routes, protocol) {
        savedP2pPins(setup, protocol)
    } else null
    val tint = Ink.route(route?.hue ?: 0)
    LaunchedEffect(provider, protonCatalogue, browsingDirect, catalog.isEmpty(), catalogsRead) {
        if (!browsingDirect && (proton == null || protonCatalogue) && catalogsRead && provider != null && catalog.isEmpty()) ui.refreshCountries(provider)
    }
    val hasLoad = browsingDirect || Providers.get(provider.orEmpty())?.hasLoad == true
    var closed by remember { mutableStateOf(false) } // a second tap while the picker closes must not run the action again
    fun once(f: () -> Unit) { if (!closed) { closed = true; f() } }
    // Nothing changes before the answer when the choice costs the route its spare.
    var losing by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    fun sparing(to: String, server: String? = null, copies: Boolean = false, change: () -> Unit) {
        val loss = setup.spareLoss(target, draft, to, server, copies)
        if (loss == null) change() else if (!closed) losing = loss to change
    }
    losing?.let { (text, change) -> SpareLossPrompt(text, { losing = null; change() }) { losing = null } }
    var directChanged by remember(provider, listChoice) { mutableStateOf(false) }
    val pick = Pick(provider.orEmpty(), current, group, protocol, tint, hasLoad) { picked ->
        val selection = if (picked.group == PROTON_DIRECT && proton != null) {
            val saved = ui.accounts.value[proton.id]
            saved?.let { runCatching { proton.account(it) }.getOrNull() }?.let { proton.currentDirectPick(picked, it) }
        } else picked
        if (selection == null) {
            retryDirect++
            directChanged = true
            sheet = null
            return@Pick
        }
        val loc = toSave(selection)
        sparing(loc.label) { once {
            when {
                target.isEmpty() -> ui.addRoute(loc)
                target == "default" -> if (draft != null) ui.chooseDefault(loc) else ui.setDefault(ui.addRoute(loc))
                target.startsWith("app:") -> ui.addRouteFor(target.removePrefix("app:"), loc)
                else -> {
                    // One change with the location: a No to the connection-limit question drops both.
                    ui.setLocation(target, loc, route?.let { blockingFor(it, loc, blockChoice, setup.protects(it)) })
                }
            }
            close()
        } }
    }
    val query = q.trim()
    fun hit(s: String) = query.isEmpty() || s.contains(query, ignoreCase = true)
    val ownFavs = remember(setup.favorites, provider, protonSettings, group, allowed, protonUpdates, directCountries, countries) {
        setup.favorites.filter {
            val available = it.provider != "surfshark" || it.pinned != null || countries.any { c ->
                (if (it.country != null) c.name == it.country else it.countryCode == null || c.code == it.countryCode) &&
                    (it.region == null || c.cities.any { city -> city.key == it.region })
            }
            it.provider == provider && available && !stale(it) && matchesNordGroup(it, group, allowed) && (proton == null ||
                protonSettings?.let { account -> proton.favouriteAvailable(it, account, protonGroup) } == true)
        }.distinctBy { it.favKey() }
    }
    val nodes = vpn.tsExitNodes.sortedByDescending { it.online }
    fun exit(ip: String, name: String) {
        exitViaNote(setup.route(target), "Tailscale")?.let { ui.refusal.value = it; return }
        ui.tsLock(ip)?.let { r ->
            ui.refusal.value = "${setup.profile ?: "The setup in use"} uses the Tailscale exit node ${r.tsName ?: r.tsExit}. Tailscale uses one exit node at a time: pick that one here, or this one once this profile is in use."
            return
        }
        sparing(name, copies = true) { if (!closed && ui.addExit(target, ip, name, tailscale = true) != null) once(close) }
    }
    // Protocol and server type are part of the choice: both go with the location tapped, never before.
    fun setProtocol(p: String?) { protocolChoice = p; protocolOwner = provider }
    // A changed protocol or blocking on this route waits for a location tap; said under the list until then.
    val providerName = Providers.get(provider.orEmpty())?.name.orEmpty()
    val blockable = route?.takeIf { !it.imported && current?.provider == provider && Providers.get(provider.orEmpty())?.protection != null }
    val filterOverrides = setup.prefs.filter.routes && setup.prefs.filter.server() != null
    val blockingNow = blockable?.let { blockChoice ?: setup.protects(it) }
    val pending = pendingNote(
        protocols.firstOrNull { it.first == protocol }?.second?.takeIf { current != null && current.provider == provider && protocol != openingProtocol },
        blockable?.let { r -> blockingToApply(blockChoice, setup.protects(r))?.let { providerName to it } },
    )
    val groupLabel = NordGroups.firstOrNull { it.first == group }?.second ?: "Other"
    // A protocol the list lacks (from a restored file) reads Other, kept until another is picked.
    val selectedProtocolLabel = protocols.firstOrNull { it.first == protocol }?.second ?: if (protocol == null) Providers.get(provider.orEmpty())?.protocol.orEmpty() else "Other"
    val protocolLabel = pickerProtocolLabel(selectedProtocolLabel, provider, provider?.let(setup::disguise))

    fun LazyListScope.countryRow(c: Country) = item(key = "c:${c.id}") {
        val all = Location(pick.provider, c.id, c.code, c.name, group = group, protocol = protocol)
        PickRow({ pick.choose(all) }, pick.on(all), tint, Modifier.padding(horizontal = 8.dp)) {
            Box(Modifier.width(36.dp), Alignment.Center) { Code(c.code, Ink.dim, filled = false) }
            Title(c.name)
            Trailing(pick.on(all), tint)
            IconTap(Icons.more, "Cities and servers in ${c.name}", { sheet = "c:${c.id}" }, tint = Ink.dim)
        }
    }

    fun LazyListScope.favorites(list: List<Location>) {
        if (list.isEmpty()) return
        item(key = "favorites") { SectionLabel("Favourites") }
        items(list, key = { "f:${it.favKey().hashCode()}" }) { f ->
            val l = favouriteForPicker(f, group, protocol)
            PickRow({ pick.choose(l) }, pick.on(l), tint, Modifier.padding(horizontal = 8.dp)) {
                Box(Modifier.width(36.dp), Alignment.Center) { Code(f.code, Ink.dim, filled = false) }
                Title(f.label, if (!f.isProton) null else when (l.group) {
                    PROTON_CATALOGUE -> "Gluetun’s server list"
                    PROTON_DIRECT -> "Proton’s server list"
                    else -> "Configured server"
                }, wrap = f.pinCity != null)
                Trailing(pick.on(l), tint)
                Star(true) { ui.setFavorite(f, false) }
            }
        }
    }

    // An empty profile's default can also be Direct (Routes' exceptions list shows Direct only once an app or website uses
    // it): on either tab, and with no provider signed in too.
    fun LazyListScope.direct() {
        if (target == "default") item(key = "direct") {
            PickRow({ once { ui.setDefault(DIRECT); close() } }, false, tint, Modifier.padding(horizontal = 8.dp)) {
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(12.dp)).background(Ink.surfaceTop), Alignment.Center) {
                    Icon(Icons.direct, null, tint = Ink.dim, modifier = Modifier.size(20.dp))
                }
                Title("Direct", "No VPN: apps use your normal connection")
            }
        }
    }

    fun LazyListScope.locations() {
        if (provider == null) return
        if (protonCountries?.isFailure == true) {
            item(key = "configRequired") {
                Caption("In Settings, turn on the third-party server list or sign in again with a WireGuard config from Proton.", Modifier.padding(horizontal = 24.dp))
            }
            return
        }
        if ((directId != null || browsingDirect) && protonCatalogue) item(key = "protonListSource") {
            PickRow({
                listChoice = if (browsingDirect) PROTON_CATALOGUE else PROTON_DIRECT
            }, false, tint, Modifier.padding(horizontal = 8.dp)) {
                Title(if (browsingDirect) "Proton's server list" else "Gluetun's server list",
                    if (browsingDirect) "Tap to browse Gluetun instead" else "Tap to browse Proton instead")
                Chevron()
            }
        }
        if ((protonCatalogue || browsingDirect) && hasProtonConfig) item(key = "configured") {
            val fromFile = Location(provider)
            PickRow({ pick.choose(fromFile) }, pick.on(fromFile), tint, Modifier.padding(horizontal = 8.dp)) {
                Title("Configured server", "From your Proton WireGuard file")
                Trailing(pick.on(fromFile), tint)
            }
        }
        if (directUnavailable) {
            item(key = "directUnavailable") {
                Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp).semantics { liveRegion = LiveRegionMode.Polite }) {
                    Text(when {
                        directId == null -> "Sign in to Proton in Settings to use its server list."
                        loadingDirect -> "Loading Proton’s server list…"
                        else -> "Proton’s server list is unavailable."
                    }, style = Type.sub, color = Ink.dim)
                    if (directId == null) Secondary("Open Settings", settings, Modifier.padding(top = 8.dp))
                    else if (!loadingDirect) Secondary("Retry", { retryDirect++ }, Modifier.padding(top = 8.dp))
                }
            }
            return
        }
        if (directChanged && browsingDirect) item(key = "directChanged") {
            Caption("Proton’s server list changed. Choose a location from the updated list.", Modifier.padding(horizontal = 24.dp))
        }
        if (countries.isEmpty() && protonCountries == null) {
            if (!catalogsRead) return // the saved list is still being read: nothing to say yet
            item(key = "empty") {
                val (text, retry) = when {
                    groupFailed -> "Couldn't load $groupLabel locations." to true
                    specialty != null && allowed == null -> "Loading locations…" to false
                    dedicated != null && allowed?.cities?.isEmpty() == true -> "No Dedicated IP is available for this account and protocol." to false
                    else -> noLocations(catalog.isNotEmpty(), fetches[provider], groupLabel)
                }
                Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp).semantics { liveRegion = LiveRegionMode.Polite }) {
                    Text(text, style = Type.sub, color = Ink.dim)
                    if (retry) Secondary("Retry", { if (groupFailed) retryGroup++ else ui.refreshCountries(provider) }, Modifier.padding(top = 8.dp))
                }
            }
            if (savedPins != null) favorites(savedPins.filter { hit(it.label) })
            return
        }
        item(key = "fastest") {
            val any = Location(provider, group = group, protocol = protocol)
            PickRow({ pick.choose(any) }, pick.on(any), tint, Modifier.padding(horizontal = 8.dp)) {
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(12.dp)).background(Ink.surfaceTop), Alignment.Center) {
                    Icon(Icons.bolt, null, tint = Ink.accent, modifier = Modifier.size(20.dp))
                }
                if (proton != null && !protonCatalogue && !browsingDirect) Title("Configured server", "The peer in your Proton WireGuard file")
                else Title(if (hasLoad) "Fastest anywhere" else "Automatic", when {
                    browsingDirect -> "Any country from Proton's list"
                    protonCatalogue -> "Any country from Gluetun’s list"
                    else -> "Any country, picked on connect"
                })
                Trailing(pick.on(any), tint)
            }
        }
        favorites(ownFavs)
        if (countries.isEmpty()) return
        item(key = "all") {
            PickRow({ allOpen = !allOpen }, false, tint, Modifier.padding(horizontal = 8.dp, vertical = 8.dp)) {
                Box(Modifier.width(36.dp), Alignment.Center) { Text("${countries.size}", style = Type.code, color = Ink.dim) }
                Title("All countries", if (allOpen) null else "Tap a country to pick a server there automatically")
                val turn by animateFloatAsState(if (allOpen) 180f else 0f, MaterialTheme.motionScheme.fastSpatialSpec(), label = "chevron")
                Icon(Icons.expand, null, tint = Ink.dim, modifier = Modifier.size(20.dp).rotate(turn))
            }
        }
        if (allOpen) countries.forEach { countryRow(it) }
    }

    fun LazyListScope.tailscale(list: List<app.unbraid.vpn.TsNode>, typed: String? = null) {
        if (!setup.tailscale) return
        item(key = "tsLabel") { SectionLabel("Tailscale exit node") }
        val note = listOfNotNull(
            "Connect and sign in to Tailscale to see your devices.".takeIf { query.isEmpty() && vpn.tsExitNodes.isEmpty() },
            setup.exitChangeNote(target, draft, tailscale = true)?.first,
        ).joinToString(" ")
        if (note.isNotEmpty()) item(key = "tsNote") { Caption(note) }
        itemsIndexed(list, key = { _, n -> "ts:${n.ip}" }) { i, n ->
            GroupRow(
                i, list.size, n.name, "${n.ip} · ${if (n.online) "online" else "offline"}", if (n.online) Ink.text else Ink.dim, { exit(n.ip, n.name) },
                leading = { Box(Modifier.size(8.dp).clip(CircleShape).background(if (n.online) Ink.good else Ink.faint)) },
                trailing = { if (route?.tsExit == n.ip) Icon(Icons.checkCircle, "Selected", tint = tint, modifier = Modifier.size(22.dp)) },
            )
        }
        // A device the tailnet hasn't listed yet (not connected, or just added) can still be named.
        typed?.let { t -> item(key = "tsTyped") { GroupRow(0, 1, "Use $t", "As this route's Tailscale exit node", onClick = { exit(t, t) }, trailing = { Chevron() }) } }
    }

    val eligibleServers = setup.servers.filter { it.socks5 == null || setup.allowsLocalProxy(target, it.socks5.packageName) }
    val (proxies, savedServers) = eligibleServers.partition { it.socks5 != null }
    val silent by rememberSilentProxies(ui, if (mine) proxies else emptyList())
    val network = AutoSwitch.net.collectAsStateWithLifecycle().value?.id
    // Keep the answers while searching, but only on this visit and this connection.
    val answers = remember(target, mine, closed, network, vpn.phase, vpn.engine, setup) { mutableStateMapOf<String, Probe.ServerCheck>() }
    val scope = rememberCoroutineScope()
    var check by remember(answers) { mutableStateOf<Job?>(null) }
    val checking = check != null
    LifecycleStartEffect(answers) {
        onStopOrDispose { check?.cancel(); check = null; answers.clear() }
    }
    fun checkServers() {
        if (check != null || network == null) return
        answers.clear()
        check = scope.launch {
            try {
                UnbraidVpn.checkServers(setup, vpn.engine, network).collect { (id, result) -> answers[id] = result }
                val missed = if (answers.isEmpty()) "Connect and try again" else "Not checked in time"
                savedServers.filterNot { it.keyless || it.id in answers }.forEach { answers[it.id] = Probe.ServerCheck(missed) }
            } finally { check = null }
        }
    }
    fun useServer(s: OwnServer) {
        if (closed || ui.refusesServer(target, s)) return
        sparing(s.name, s.id) {
            val id = ui.useServer(target, s)
            if (id.isNotEmpty() && (target != "default" || ui.setDefault(id))) once(close)
        }
    }

    fun LazyListScope.proxies(list: List<OwnServer>, add: Boolean) {
        if (!setup.allowsLocalProxy(target) || list.isEmpty() && !add) return
        val n = list.size + if (add) 1 else 0
        item(key = "proxyLabel") { SectionLabel("Proxy servers") }
        itemsIndexed(list, key = { _, s -> "proxy:${s.id}" }) { i, s ->
            val (tone, words) = proxyStatus(setup.viewAs(draft), s, vpn, s.id in silent)
            GroupRow(i, n, s.name, "SOCKS5 · $words", onClick = { useServer(s) },
                leading = { ToneDot(tone) }, trailing = { if (route?.own == s.id) Icon(Icons.checkCircle, "Selected", tint = tint, modifier = Modifier.size(22.dp)) })
        }
        if (add) item(key = "proxyAdd") { GroupRow(n - 1, n, "Add a proxy server", PROXY_LIMIT, titleColor = Ink.accent, onClick = { ui.openProxy(target) }, trailing = { Icon(Icons.add, null, Modifier.size(22.dp), tint = Ink.accent) }) }
    }

    // NetBird exit nodes, from the running client; one at a time, like Tailscale's.
    val cachedNb = rememberNbSaved(ui, setup.home).exitNodes
    // The live map when NetBird runs (no exit nodes there means none); what it last offered when it doesn't.
    val nbNodes = vpn.nb?.takeIf { it.running }?.exitNodes ?: cachedNb
    fun pickNb(id: String, name: String) {
        exitViaNote(route, "NetBird")?.let { ui.refusal.value = it; return }
        ui.nbLock(id)?.let { lock ->
            ui.refusal.value = "${setup.profile ?: "The setup in use"} uses the NetBird exit node ${lock.name}. NetBird uses one exit node at a time: pick that one here, or this one once this profile is in use."
            return
        }
        sparing(name) { if (!closed && ui.addExit(target, id, name, tailscale = false) != null) once(close) }
    }

    fun LazyListScope.netbird(list: List<app.unbraid.vpn.NbStatus.ExitNode>, typed: String? = null) {
        nbExitSignIn(setup.home, vpn.nb, route)?.let { why ->
            item(key = "nbLabel") { SectionLabel("NetBird exit node") }
            item(key = "nbNote") { Caption("$why, or pick another exit for this route.", color = Ink.text) }
            // In this order: opening Settings goes to its first page, and this names NetBird's after.
            item(key = "nbSignIn") { GroupRow(0, 1, "Sign in to NetBird", "Opens Settings", onClick = { settings(); settingsNetbird(false) }, trailing = { Chevron() }) }
            return
        }
        if (!setup.home.netbirdReady) return
        item(key = "nbLabel") { SectionLabel("NetBird exit node") }
        when {
            nbNodes.isNotEmpty() || query.isNotEmpty() -> null
            !setup.netbird -> "In Settings → NetBird, turn on “Reach your NetBird network” and connect. Or type the exit node's network ID above."
            vpn.nb?.running == true -> "Your NetBird network offers this phone no exit nodes."
            else -> "Connect to see your NetBird exit nodes, or type a network ID above."
        }?.let { item(key = "nbNote") { Caption(it) } }
        setup.exitChangeNote(target, draft, tailscale = false)?.let { (line, info) ->
            item(key = "nbChange") { if (info == null) Caption(line) else InfoNote(line, info, Modifier.padding(start = 24.dp, end = Gutter)) }
        }
        // As the route's card says it: NetBird runs and no longer offers this route's node.
        if (query.isEmpty() && exitGone(vpn, route) == "NetBird") item(key = "nbGone") {
            Caption("NetBird no longer offers this route's exit node, ${route?.nbName ?: route?.nbExit}. This route is offline until you pick another.", color = Ink.text)
        }
        itemsIndexed(list, key = { _, n -> "nb:${n.id}" }) { i, n ->
            GroupRow(
                i, list.size, n.label, n.id.takeIf { it != n.label }, Ink.text, { pickNb(n.id, n.label) },
                trailing = { if (route?.nbExit == n.id) Icon(Icons.checkCircle, "Selected", tint = tint, modifier = Modifier.size(22.dp)) },
            )
        }
        // An exit node NetBird hasn't listed here yet (not connected, or just added) can still be named by its network ID.
        typed?.let { t -> item(key = "nbTyped") { GroupRow(0, 1, "Use $t", "As this route's NetBird exit node", onClick = { pickNb(t, t) }, trailing = { Chevron() }) } }
    }

    // Saving a link leaves the route alone until the user picks a saved server.
    var linkAdded by rememberSaveable(target) { mutableStateOf(false) }
    val importer = rememberImporter(ui, null) { linkAdded = true }
    importer.Dialogs()
    fun LazyListScope.saved(list: List<OwnServer>) {
        val block = setup.viaBlock(target)
        val add = query.isEmpty() && block == null
        if (list.isEmpty() && !add) return
        item(key = "savedLabel") { SectionLabel("Saved servers") }
        fun blocked(s: OwnServer) = s.relay != null
        if (block != null && list.any(::blocked)) item(key = "viaBlock") {
            Row(
                Modifier.padding(horizontal = Gutter).padding(bottom = 8.dp).fillMaxWidth().clip(RoundedCornerShape(20.dp)).border(1.dp, Ink.line, RoundedCornerShape(20.dp)).padding(start = 16.dp, end = 4.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Icon(Icons.block, null, Modifier.size(20.dp), tint = Ink.dim)
                Text(block.line, Modifier.weight(1f).padding(vertical = 12.dp), style = Type.caption, color = Ink.text)
                InfoTap(Info("Route", "Why these are blocked", block.full))
            }
        }
        if (query.isEmpty() && list.any { !it.keyless }) item(key = "checkServers") {
            val need = when {
                vpn.phase != VpnState.Phase.On -> "Connect $APP to check your servers."
                network == null -> "Connect to a network to check your servers."
                else -> null
            }
            Secondary(if (checking) "Checking servers…" else "Check servers", ::checkServers,
                Modifier.padding(horizontal = Gutter).semantics { liveRegion = LiveRegionMode.Polite }, enabled = need == null && !checking)
            if (need != null) Caption(need)
        }
        if (add) item(key = "linkAdd") {
            GroupRow(0, 1, "Add server link", titleColor = Ink.accent, onClick = { importer.serverLink() },
                trailing = { Icon(Icons.add, null, Modifier.size(22.dp), tint = Ink.accent) })
            if (linkAdded) Caption("Choose a saved server to change this route", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
        itemsIndexed(list, key = { _, s -> "own:${s.id}" }) { i, s ->
            val result = if (s.keyless) null else answers[s.id]?.latest(vpn, network, UnbraidVpn.running) ?: Probe.ServerCheck("Checking…").takeIf { checking }
            val below: (@Composable () -> Unit)? = result?.let { { CheckLine(it) } }
            if (block != null && blocked(s)) return@itemsIndexed GroupRow(
                i, list.size, s.name, if (s.keyless) "${s.kind} · needs its config again" else "${s.kind} · Blocked by Via", leading = { Code(s.code, Ink.dim, filled = false) },
                trailing = { Icon(Icons.block, null, Modifier.size(22.dp), tint = Ink.dim) },
                modifier = Modifier.clearAndSetSemantics { contentDescription = listOfNotNull("${s.name}, ${s.kind}", "Needs its config again".takeIf { s.keyless }, result?.text, block.full).joinToString(". "); disabled() },
                below = below,
            )
            GroupRow(
                i, list.size, s.name, if (s.keyless) "${s.kind} · needs its config again" else s.kind, onClick = { useServer(s) }, selected = route?.own == s.id,
                leading = { Code(s.code, Ink.dim, filled = false) },
                trailing = { if (route?.own == s.id) Icon(Icons.checkCircle, null, tint = tint, modifier = Modifier.size(22.dp)) },
                below = below,
            )
        }
    }

    fun LazyListScope.settingsNote(empty: Boolean) = item(key = "settingsNote") {
        Row(
            Modifier.padding(horizontal = Gutter).padding(top = 16.dp).fillMaxWidth().clip(RoundedCornerShape(20.dp)).border(1.dp, Ink.line, RoundedCornerShape(20.dp))
                .padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                if (empty) "No servers yet. In Settings, add a server from a file or link, or turn on Tailscale or NetBird."
                else "Add or manage servers in Settings.",
                style = Type.caption, color = Ink.dim, modifier = Modifier.weight(1f),
            )
            Secondary("Open Settings", servers) // opens Providers & servers
        }
    }

    fun LazyListScope.myServers() {
        proxies(proxies, add = true)
        if (proxies.isNotEmpty() && savedServers.isEmpty()) item { Caption("Add a config or server link to check servers.") }
        tailscale(nodes)
        netbird(nbNodes)
        saved(savedServers)
        settingsNote(empty = !setup.tailscale && !setup.home.netbirdReady && setup.servers.isEmpty())
    }

    fun LazyListScope.noProvider() = item(key = "noProvider") {
        Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("No providers signed in. Sign in to browse their locations.", style = Type.sub, color = Ink.dim)
            Secondary("Add a provider", addProvider)
        }
    }

    // Search covers the open tab: favourites, countries and cities, or devices and saved servers.
    fun LazyListScope.results() {
        if (mine) {
            val devices = nodes.filter { hit(it.name) || hit(it.ip) }
            val own = savedServers.filter { hit(it.name) || hit(it.kind) }
            val proxy = proxies.filter { hit(it.name) || hit(it.kind) }
            val typed = query.takeIf { setup.tailscale && app.unbraid.data.validNode(it) && vpn.tsExitNodes.none { n -> n.ip == it || n.name.equals(it, true) } }
            val nbHits = nbNodes.filter { hit(it.label) || hit(it.id) }
            // Network IDs may have spaces ("Exit Node (raspberrypi)"); the query is already trimmed.
            // Only while NetBird doesn't run: then its list may be old. A running one lists every exit node there is.
            val nbTyped = query.takeIf { setup.home.netbirdReady && vpn.nb?.running != true && it.isNotEmpty() && it.length <= 253 && it.none(Char::isISOControl) && nbNodes.none { n -> n.id == it } }
            if (devices.isEmpty() && own.isEmpty() && proxy.isEmpty() && typed == null && nbHits.isEmpty() && nbTyped == null) item(key = "noMatches") { Text("No matches", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp)) }
            proxies(proxy, add = false)
            saved(own)
            if (devices.isNotEmpty() || typed != null) tailscale(devices, typed)
            if (nbHits.isNotEmpty() || nbTyped != null) netbird(nbHits, nbTyped)
            return
        }
        val favs = ownFavs.filter { hit(it.label) }
        val byName = countries.filter { hit(it.name) || hit(it.code) }
        val cities = countries.flatMap { c -> c.cities.filter { hit(it.name) }.map { c to it } }.filter { (c, _) -> c !in byName }
        if (favs.isEmpty() && byName.isEmpty() && cities.isEmpty()) {
            item(key = "noMatches") { Text("No matches", style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp)) }
            return
        }
        favorites(favs)
        if (byName.isNotEmpty() || cities.isNotEmpty()) item(key = "countries") { SectionLabel("Locations") }
        byName.forEach { countryRow(it) }
        items(cities, key = { (c, city) -> "city:${c.id}:${city.id}" }) { (c, city) ->
            val l = Location(pick.provider, c.id, c.code, c.name, city.id, city.name, city.key, group = group, protocol = protocol)
            PickRow({ pick.choose(l) }, pick.on(l), tint, Modifier.padding(horizontal = 8.dp)) {
                Box(Modifier.width(36.dp), Alignment.Center) { Code(c.code, Ink.dim, filled = false) }
                Title(city.name, c.name)
                Trailing(pick.on(l), tint)
            }
        }
    }

    Screen(
        scrollHeader = shortScreen(),
        overline = if (route != null) "${route.code} route · location" else if (target == "default") "Default route" else "New route",
        title = route?.let { it.originalName + shownSetup.spareSuffix(it) } ?: "Choose a location",
        sub = when {
            route?.tsExit != null -> "Tailscale exit node"
            route?.nbExit != null -> "NetBird exit node"
            route?.imported == true -> "Your own server"
            target == "default" -> "Apps that follow the default go where you pick"
            current == null -> "Pick where this route exits"
            else -> listOfNotNull(route?.source, current.pinName ?: current.city, (if (hasLoad) "fastest server" else "automatic server").takeIf { current.pinned == null }).joinToString(" · ")
        },
        navigation = { IconTap(Icons.close, "Close", close) },
        // Tabs, then for providers the two dropdowns, then search: each tab searches only itself.
        search = {
            Tabs(listOf("Providers", "Own servers"), if (mine) 1 else 0, tint) { mine = it == 1; q = "" }
            if (!mine && provider != null) Row(Modifier.padding(horizontal = Gutter, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Dropdown("Provider", Providers.get(provider)?.name.orEmpty()) { done ->
                    signed.forEach { p -> MenuRow(p.name, selected = p.id == provider, tint = tint) { chosen = p.id; allOpen = false; done() } }
                    MenuRow("Add a provider", color = Ink.accent) { done(); addProvider() }
                }
                Dropdown("Protocol", protocolLabel, enabled = protocols.isNotEmpty()) { done ->
                    protocols.forEach { (key, label, note) ->
                        val ok = key != null || provider != "nord" || group !in Nord.openVpnOnly
                        MenuRow(label, if (ok) note else "Double VPN and Onion use OpenVPN", selected = protocol == key, enabled = ok, tint = tint) { setProtocol(key); done() }
                    }
                }
            }
            if (!mine && provider == null) Gap(8.dp)
            // Via: this route's tunnel goes through another route first. Saved at once, apart from the location.
            // Also shown for a Via the route can no longer use (it changed protocol, say), so it can always be cleared.
            if (route != null && (route.via != null || route.wg != null || !route.imported && route.loc.protocol?.startsWith("openvpn") != true)) {
                val entries = viaEntries(setup, route)
                val names = setup.viaLabels(entries, setup.saved + listOfNotNull(setup.live.takeIf { setup.profile == null }))
                fun label(r: app.unbraid.data.Route): String {
                    val name = names[r.id] ?: return setup.viaLabels(listOf(r)).getValue(r.id)
                    return if (names.values.count { it == name } > 1) setup.choiceCaption(r, entries) else name
                }
                Row(Modifier.padding(horizontal = Gutter).padding(bottom = 8.dp)) {
                    val hops = Providers.get(route.loc.provider)?.takeIf { !route.imported && it.nativeHop }
                    Dropdown("Via", setup.route(route.via.orEmpty())?.let { label(it) + if (route.viaNative) ", one tunnel" else "" } ?: if (route.via != null) "Entry route removed" else STRAIGHT) { done ->
                        MenuRow(STRAIGHT, selected = route.via == null, tint = tint) { ui.setVia(route.id, null); done() }
                        // Heads the routes below it, not the straight choice above.
                        if (entries.isNotEmpty()) Text("Connect through another route first", style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp).semantics { heading() })
                        entries.forEach { e ->
                            MenuRow(label(e), selected = route.via == e.id && !route.viaNative, tint = tint) { ui.setVia(route.id, e.id); done() }
                            // The provider's own multi-hop: one tunnel, forwarded by its entry server.
                            if (hops != null && !e.imported && e.loc.provider == route.loc.provider)
                                MenuRow("${label(e)}, one tunnel", "Faster; your network can see the exit server", selected = route.via == e.id && route.viaNative, tint = tint) { ui.setVia(route.id, e.id, native = true); done() }
                        }
                    }
                }
            }
            if (mine && route?.own != null && route.socks5 == null && !route.meshExit) Column(Modifier.padding(horizontal = Gutter).padding(bottom = 8.dp)) {
                val value = if (route.moreSpares.isEmpty()) shownSetup.spareChoice(route) else "${route.spares.size} spares"
                val mode = when {
                    !route.checksInternet && route.moreSpares.isNotEmpty() -> " · checks off"
                    route.fastestFirst && route.checksInternet -> " · fastest first"
                    else -> ""
                }
                BarButton("Spare servers", value + mode, Modifier.fillMaxWidth()) { sheet = "spares" }
            }
            SearchField(q, { q = it }, if (mine) "Server or device" else "Country or city")
            Gap(4.dp)
        },
        bottom = {
            // Not while typing: with the keyboard open there may be no room for it and the search field both.
            val options = query.isEmpty() && !WindowInsets.isImeVisible
            if (!mine && provider != null && (options || pending != null)) Column(
                Modifier.fillMaxWidth().background(Ink.ground).navigationBarsPadding().padding(horizontal = Gutter, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                pending?.let { Text(it, style = Type.caption, color = Ink.accent, modifier = Modifier.padding(horizontal = 8.dp).semantics { liveRegion = LiveRegionMode.Polite }) }
                if (options) BarButton("Route options", when {
                    provider == "nord" -> groupLabel
                    blockingNow != null -> if (filterOverrides) "$APP's filter" else "$providerName blocking ${if (blockingNow) "on" else "off"}"
                    else -> "App settings"
                }, Modifier.fillMaxWidth()) { sheet = "options" }
            }
        },
    ) {
        if (query.isEmpty()) direct()
        when {
            !mine && (directUnavailable || savedPins != null) -> locations()
            query.isNotEmpty() -> results()
            mine -> myServers()
            provider == null -> noProvider()
            else -> locations()
        }
    }

    // Open in full (its list scrolls), so nothing in it starts below the screen's edge.
    LaunchedEffect(directUnavailable) { if (directUnavailable && sheet?.startsWith("c:") == true) sheet = null }
    if (sheet != null) ModalBottomSheet({ sheet = null }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        val s = sheet.orEmpty()
        // A country's servers load on request. Held here, so each one is a row of the sheet's lazy list: a long list
        // composes only the rows on screen.
        val country = countries.firstOrNull { "c:${it.id}" == s }
        val all = country?.let { c -> Location(pick.provider, c.id, c.code, c.name, group = group, protocol = protocol) }
        var serversOpen by rememberSaveable(country?.id) { mutableStateOf(false) }
        // Paired with its notes: servers compare equal without them, and a changed note must still show.
        val listed by key(directId, if (browsingDirect) protonUpdates else 0L, retryDirect, all) {
            produceState<Pair<Result<List<Server>>, List<String>>?>(null, serversOpen) {
                if (serversOpen && all != null) value = serverList(ui, all).map { l -> l.sortedWith(compareBy({ it.flagged }, { if (it.load < 0) Int.MAX_VALUE else it.load })) }
                    .let { r -> r to r.getOrNull().orEmpty().map { it.note } }
            }
        }
        val servers = listed?.first
        LazyColumn(Modifier.padding(bottom = 16.dp)) {
            when {
                s == "spares" && route?.own != null -> spareSheet(ui, setup, route, savedServers, draft, tint)
                s == "options" -> {
                    item { SheetTitle("Route options") }
                    if (provider == "nord") {
                        item { SectionLabel("Server type") }
                        item {
                            FlowRow(Modifier.padding(horizontal = Gutter), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                NordGroups.forEach { (key, label) -> Chip(label, group == key, tint) { groupChoice = key } }
                            }
                        }
                        item { Caption("Lists only the countries that offer it. Pick a location to use it.") }
                        item { Gap(16.dp) }
                    }
                    val blocker = blockable?.let { r -> Providers.get(provider.orEmpty())?.protection?.let { r to it } }
                    blocker?.let { (r, o) ->
                        // unbraid's filter on VPN routes replaces the provider's blocking resolver: shown off, the choice kept.
                        val custom = filterOverrides
                        // Held until a location is tapped, like the protocol.
                        val on = blockingNow ?: setup.protects(r)
                        item { SectionLabel("Protection") }
                        item {
                            val name = Providers.get(provider.orEmpty())?.name
                            GroupRow(0, 1, "$name blocking", if (custom) "Off while unbraid's filter is on for VPN routes" else "${o.label} · " + when { blockChoice != null -> "tap a location to use it"; r.filter == null -> "as set for $name in Settings"; else -> "for this route only" },
                                onClick = { blockChoice = (!on).takeIf { it != setup.protects(r) }; Unit }.takeUnless { custom }, checked = on && !custom, trailing = { Toggle(on && !custom, enabled = !custom) })
                        }
                        item { Gap(16.dp) }
                    }
                    item { GroupRow(0, 1, "App settings", "DNS, local network, Tailscale, NetBird, kill switch", onClick = { sheet = null; settings() }, trailing = { Chevron() }) }
                }
                country != null && all != null -> countrySheet(ui, country, all, ownFavs, pick, serversOpen, { serversOpen = !serversOpen }, servers)
            }
        }
    }
}

private fun LazyListScope.spareSheet(ui: Ui, setup: Setup, route: app.unbraid.data.Route, servers: List<OwnServer>, draft: String?, tint: Color) {
    val ids = route.spares
    val shown = setup.viewAs(draft)
    item {
        SheetTitle("Spare servers")
        Caption("Connect through ${route.name} first. If a server stops answering, try the next one in order. After the last spare, try ${route.name} again.")
        if (setup.sharedRoute(draft, route.id)) Caption("Changes all profiles using this route.")
    }
    itemsIndexed(ids, key = { _, id -> id }) { i, id ->
        val name = servers.firstOrNull { it.id == id }?.name ?: "spare ${i + 1}"
        fun move(to: Int) = ui.setSpares(route, ids.toMutableList().apply { add(to, removeAt(i)) })
        GroupRow(i, ids.size, "${i + 1}. ${shown.spareChoice(route, id)}", trailing = {
            Row {
                if (i > 0) Icon(Icons.expand, "Move $name up", Modifier.size(48.dp).clip(CircleShape)
                    .tap({ move(i - 1) }, role = Role.Button).padding(12.dp).rotate(180f))
                if (i < ids.lastIndex) Icon(Icons.expand, "Move $name down", Modifier.size(48.dp).clip(CircleShape)
                    .tap({ move(i + 1) }, role = Role.Button).padding(12.dp))
                IconTap(Icons.close, "Remove $name from spares", { ui.setSpares(route, ids - id) })
            }
        })
    }
    val others = servers.filter { it.id != route.own && it.id !in ids }
    item {
        when {
            ids.size >= MAX_SPARES -> Caption("Remove a spare to add another. A route can have up to $MAX_SPARES.")
            others.isEmpty() -> Caption("Add another server in Settings to use it as a spare.")
            else -> Row(Modifier.padding(horizontal = Gutter, vertical = 8.dp)) {
                Dropdown("Add a spare", "Choose a server") { done ->
                    others.forEach { s ->
                        val usable = shown.spareRoute(route, s.id) != null
                        MenuRow(s.name, when { s.keyless -> "Add its settings again"; !usable -> "Unavailable for this route"; else -> s.kind },
                            enabled = usable, tint = tint) { ui.setSpares(route, ids + s.id); done() }
                    }
                }
            }
        }
    }
    if (ids.isNotEmpty()) item {
        if (route.via != null) Caption("Spares that need Via can only be tried in order.")
        else GroupRow(0, 1, "Start on the fastest server",
            "After connecting and when a server fails, time an HTTPS check through each ready tunnel. Use the shortest time. If none answer in 4 seconds, follow the order above.",
            onClick = { ui.setSpares(route, ids, !route.fastest) }, checked = route.fastest, trailing = { Toggle(route.fastest) })
        if (!route.checksInternet) {
            InfoNote(if (ids.size == 1) SPARE_OFF else "Spares off · no internet checks", spareOffInfo(draft), warn = true)
            if (draft == null) Secondary("Turn on checks", { ui.setCheckInternet(route.id, true) })
        }
    }
}

/** A country's cities and, on request, its servers. */
private fun LazyListScope.countrySheet(ui: Ui, c: Country, all: Location, favs: List<Location>, p: Pick, open: Boolean, toggle: () -> Unit, servers: Result<List<Server>>?) {
    item { SheetTitle(c.name) }
    item {
        FavoriteLocationRow(ui, all, p, favs, if (p.hasLoad) "Fastest in ${c.name}" else "Automatic in ${c.name}")
    }
    if (c.cities.size > 1) {
        item { SectionLabel("Cities") }
        items(c.cities, key = { "city:${it.id}" }) { city: City ->
            val l = all.copy(cityId = city.id, city = city.name, region = city.key)
            FavoriteLocationRow(ui, l, p, favs, city.name)
        }
    }
    item { SectionLabel("Servers") { Secondary(if (open) "Hide" else "Show", toggle, color = Ink.accent) } }
    if (!open) return
    when {
        servers == null -> item { Caption("Loading servers") }
        servers.isFailure -> item { Caption("Couldn't load the server list. Check your connection.") }
        servers.getOrThrow().isEmpty() -> item { Caption("No servers found") }
        else -> items(servers.getOrThrow()) { s ->
            val l = all.copy(pinned = s)
            FavoriteLocationRow(ui, l, p, favs, s.name, listOfNotNull(s.city.ifBlank { null }, "${s.load}% load".takeIf { p.hasLoad && s.load >= 0 }, s.note.ifBlank { null }).joinToString(" · ").ifEmpty { null }, 16.dp)
        }
    }
}

@Composable
private fun FavoriteLocationRow(ui: Ui, l: Location, p: Pick, favs: List<Location>, title: String, sub: String? = null, radius: Dp = 20.dp) {
    PickRow({ p.choose(l) }, p.on(l), p.tint, Modifier.padding(horizontal = 8.dp), radius = radius) {
        Title(title, sub)
        Trailing(p.on(l), p.tint)
        val saved = favs.firstOrNull { f -> favouriteForPicker(f, p.group, p.protocol).favKey() == l.favKey() }
        Star(saved != null) { ui.setFavorite(saved ?: l, saved == null) }
    }
}

@Composable
private fun SheetTitle(text: String) = Text(text, style = Type.title, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))

/** Two tabs as one connected pill: the highlight slides under the chosen tab, which also shows a check. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun Tabs(labels: List<String>, selected: Int, tint: Color, onPick: (Int) -> Unit) {
    val haptic = LocalHapticFeedback.current
    val motion = MaterialTheme.motionScheme
    BoxWithConstraints(
        Modifier.padding(horizontal = Gutter).padding(top = 12.dp, bottom = 4.dp).fillMaxWidth().height(48.dp)
            .clip(RoundedCornerShape(24.dp)).border(1.dp, Ink.line, RoundedCornerShape(24.dp)).padding(4.dp),
    ) {
        val w = maxWidth / labels.size
        val x by animateDpAsState(w * selected, motion.defaultSpatialSpec(), label = "tab")
        Box(Modifier.offset { IntOffset(x.roundToPx(), 0) }.width(w).fillMaxHeight().clip(RoundedCornerShape(20.dp)).background(tint.copy(alpha = 0.22f)))
        Row(Modifier.fillMaxSize().selectableGroup()) {
            labels.forEachIndexed { i, label ->
                val on = i == selected
                val color by animateColorAsState(if (on) Ink.text else Ink.dim, motion.fastEffectsSpec(), label = "tabLabel")
                Row(
                    Modifier.weight(1f).fillMaxHeight().clip(RoundedCornerShape(20.dp))
                        .selectable(on, role = Role.Tab) { if (!on) { haptic.performHapticFeedback(HapticFeedbackType.SegmentTick); onPick(i) } },
                    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
                ) {
                    AnimatedVisibility(on, enter = fadeIn(motion.fastEffectsSpec()) + expandHorizontally(motion.fastSpatialSpec()), exit = fadeOut(motion.fastEffectsSpec()) + shrinkHorizontally(motion.fastSpatialSpec())) {
                        Icon(Icons.check, null, Modifier.padding(end = 6.dp).size(18.dp), tint = color)
                    }
                    // One line, measured whole and set smaller where large text wouldn't fit beside the check.
                    Text(label, style = wholeWords(label.replace(' ', '\u00a0'), Type.sub, w - 32.dp), color = color, maxLines = 1)
                }
            }
        }
    }
}

/** A labelled field that opens a menu of choices under itself; read-only when there is nothing to choose. */
@Composable
private fun RowScope.Dropdown(label: String, value: String, enabled: Boolean = true, menu: @Composable ColumnScope.(done: () -> Unit) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box(Modifier.weight(1f)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(18.dp)).background(Ink.surfaceHigh)
                .then(if (enabled) Modifier.tap({ open = true }, "$label: $value") else Modifier).padding(start = 16.dp, end = 12.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(label.uppercase(), style = Type.overline.copy(fontSize = 10.sp), color = Ink.dim)
                Text(value, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (enabled) Icon(Icons.dropDown, null, tint = Ink.dim, modifier = Modifier.size(24.dp))
        }
        DropdownMenu(open, { open = false }, shape = RoundedCornerShape(18.dp), containerColor = Ink.surfaceTop) { menu { open = false } }
    }
}

@Composable
private fun MenuRow(text: String, sub: String? = null, selected: Boolean = false, enabled: Boolean = true, tint: Color = Ink.accent, color: Color = Ink.text, onClick: () -> Unit) =
    DropdownMenuItem(
        text = {
            Column {
                Text(text, style = Type.body, color = if (enabled) color else Ink.faint)
                sub?.let { Text(it, style = Type.caption, color = Ink.dim) }
            }
        },
        onClick = onClick, enabled = enabled,
        trailingIcon = if (selected) ({ Icon(Icons.check, "Selected", tint = tint, modifier = Modifier.size(20.dp)) }) else null,
    )

@Composable
private fun BarButton(label: String, value: String, modifier: Modifier, onClick: () -> Unit) = Row(
    modifier.heightIn(min = 56.dp).clip(RoundedCornerShape(20.dp)).background(Ink.surfaceHigh).tap(onClick, label).padding(start = 16.dp, end = 10.dp, top = 8.dp, bottom = 8.dp),
    verticalAlignment = Alignment.CenterVertically,
) {
    Column(Modifier.weight(1f)) {
        Text(label, style = Type.caption, color = Ink.dim)
        Text(value, style = Type.body, color = Ink.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
    Icon(Icons.expand, null, tint = Ink.dim, modifier = Modifier.size(22.dp).rotate(180f))
}

@Composable
private fun Chip(label: String, on: Boolean, tint: Color, onClick: () -> Unit) = FilterChip(
    selected = on, onClick = onClick, label = { Text(label, style = Type.sub.copy(color = Ink.text)) },
    leadingIcon = if (on) ({ Icon(Icons.check, null, Modifier.size(18.dp), tint = Ink.text) }) else null,
    shape = RoundedCornerShape(12.dp),
    colors = FilterChipDefaults.filterChipColors(containerColor = Color.Transparent, selectedContainerColor = tint.copy(alpha = 0.2f)),
    border = FilterChipDefaults.filterChipBorder(true, on, borderColor = Ink.line, selectedBorderColor = Ink.tint(tint, 0.2f)),
)

@Composable
private fun PickRow(onClick: () -> Unit, selected: Boolean, tint: Color, modifier: Modifier = Modifier, radius: Dp = 20.dp, content: @Composable RowScope.() -> Unit) = Row(
    modifier.fillMaxWidth().heightIn(min = if (radius < 20.dp) 48.dp else 56.dp).clip(RoundedCornerShape(radius))
        .background(if (selected) tint.copy(alpha = 0.16f) else Color.Transparent).tap(onClick).padding(horizontal = 16.dp, vertical = 4.dp),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.spacedBy(14.dp),
    content = content,
)

@Composable
private fun RowScope.Title(title: String, sub: String? = null, wrap: Boolean = false) = Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
    Text(title, style = Type.body, color = Ink.text, maxLines = if (wrap) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
    sub?.let { Text(it, style = Type.caption, color = Ink.dim) }
}

@Composable
private fun Trailing(selected: Boolean, tint: Color) {
    if (selected) Icon(Icons.checkCircle, "Selected", tint = tint, modifier = Modifier.size(22.dp))
}

/** Favourite star: it fills and pops (1 → 1.18 → 1) when starred, with a toggle tick either way. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun Star(on: Boolean, onClick: () -> Unit) {
    val haptic = LocalHapticFeedback.current
    val spec = MaterialTheme.motionScheme.fastSpatialSpec<Float>()
    val pop = remember { Animatable(1f) }
    var seen by remember { mutableStateOf(on) }
    LaunchedEffect(on) {
        val starred = on && !seen
        seen = on
        if (starred) pop.snapTo(1.18f)
        pop.animateTo(1f, spec) // also settles a pop cut short by un-starring
    }
    Box(Modifier.graphicsLayer { scaleX = pop.value; scaleY = pop.value }) {
        IconTap(
            if (on) Icons.starFilled else Icons.star, if (on) "Remove from favourites" else "Add to favourites",
            { haptic.performHapticFeedback(if (on) HapticFeedbackType.ToggleOff else HapticFeedbackType.ToggleOn); onClick() },
            tint = if (on) Ink.accent else Ink.faint,
        )
    }
}
