@file:OptIn(app.unbraid.data.SavedSites::class) // editing the websites as saved

package app.unbraid.ui

import app.unbraid.data.reordered
import kotlinx.coroutines.isActive

import androidx.core.content.edit
import app.unbraid.support.TipJar
import app.unbraid.support.Tips
import android.content.Context
import android.app.Application
import android.app.UiModeManager
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.util.LruCache
import android.view.accessibility.AccessibilityManager
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.unbraid.BuildConfig
import app.unbraid.Unbraid
import app.unbraid.data.UpdateState
import app.unbraid.data.Updates
import app.unbraid.support.Report
import app.unbraid.data.AppIdentity
import app.unbraid.data.InstallState
import app.unbraid.data.clearAppWait
import app.unbraid.data.deadline
import app.unbraid.data.resolveWaiting
import app.unbraid.data.BLOCK
import app.unbraid.data.builtIn
import app.unbraid.data.ListRule
import app.unbraid.data.ListText
import app.unbraid.data.Lists
import app.unbraid.data.NewRule
import app.unbraid.data.ReadyRule
import app.unbraid.data.RuleDat
import app.unbraid.data.RuleImport
import app.unbraid.data.RuleList
import app.unbraid.data.SiteImport
import app.unbraid.data.Terms
import app.unbraid.data.freeName
import app.unbraid.data.lines
import app.unbraid.data.newListId
import app.unbraid.data.noRoom
import app.unbraid.data.withRules
import app.unbraid.data.checkedApps
import app.unbraid.data.DIRECT
import app.unbraid.stats.Stats
import app.unbraid.data.Home
import app.unbraid.data.WgKeys
import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.Mullvad
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.data.newServerId
import app.unbraid.data.withImportedServers
import app.unbraid.data.refilled
import app.unbraid.data.setProxyUdp
import app.unbraid.data.Socks5Profile
import app.unbraid.data.asFavourite
import app.unbraid.data.favKey
import app.unbraid.data.ident
import app.unbraid.data.NordApi
import app.unbraid.data.Provider
import app.unbraid.data.Providers
import app.unbraid.data.Prefs
import app.unbraid.data.RelayProfile
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Limits
import app.unbraid.data.Setup
import app.unbraid.data.Subscription
import app.unbraid.data.Subscriptions
import app.unbraid.data.SsProfile
import app.unbraid.data.Store
import app.unbraid.data.MAX_PROFILES
import app.unbraid.vpn.Profiles
import app.unbraid.data.WgConf
import app.unbraid.vpn.NbSignIn
import app.unbraid.vpn.NbStatus
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.ExitReport
import app.unbraid.vpn.Health
import app.unbraid.vpn.ListFetch
import app.unbraid.vpn.ListUpdate
import app.unbraid.vpn.Redact
import app.unbraid.vpn.VpnState
import io.nekohasekai.libbox.Libbox
import app.unbraid.vpn.TsLogin
import java.io.File
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.distinctUntilChangedBy
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Where unbraid's website lists VPN providers, for people without an account (foss build only). */
const val PROVIDERS_URL = "https://unbraid.app/providers/#need-a-vpn"

/**
 * A state read from disk or returned by a check [read], published over what the screen holds now [held]: an answer or a
 * dismissal given meanwhile is newer than anything that started before it, so it is never overwritten.
 */
internal fun mergeUpdates(read: UpdateState, held: UpdateState) =
    (if (held.asked) read.copy(enabled = held.enabled, asked = true, turnedOn = read.turnedOn || held.turnedOn) else read).copy(dismissedCode = maxOf(read.dismissedCode, held.dismissedCode))

/**
 * Whether turning update checks on ([was] off, [now] on) asks unbraid.app at once: only in a build that checks
 * ([available]) and once the terms are accepted. The welcome page asks before that; its check runs on accepting.
 */
internal fun checkAtOnce(available: Boolean, was: Boolean, now: Boolean, termsOk: Boolean) = available && now && !was && termsOk

internal fun failedExits(vpn: VpnState, running: Setup?, net: Long?) =
    mullvadFailures(vpn, running, net) + ownFailures(vpn, running, net)

/** A tunnel can stop answering while its exit check is in flight. Drop both answers then. */
internal fun publishExits(held: Map<String, ExitReport>, reports: Map<String, ExitReport>, vpn: VpnState, running: Setup?, net: Long?): Map<String, ExitReport> {
    val gone = failedExits(vpn, running, net) + offlineTsExits(vpn, running)
    return held.filter { (id, r) -> id !in gone && r.engine == vpn.engine && r.net == net && sameExit(r.server, vpn.servers[id]) } +
        reports.filter { (id, r) -> id !in gone && sameExit(r.server, vpn.servers[id]) }
}

/** A route still missing its exit address has just answered on the same engine and network. */
internal fun recoveredExit(before: Health.Passed?, now: Health.Passed?, exits: Map<String, app.unbraid.vpn.ExitReport>) =
    before != null && now != null && before.engine == now.engine && before.net == now.net &&
        now.routes.any { (id, route) -> before.failed[id] == route && exits[id]?.ip == null }

/** Report what the last exit check found, only for the tunnel and network it checked. */
internal fun exitChecks(vpn: VpnState, running: Setup?, net: Long?, samples: Map<String, app.unbraid.vpn.ExitReport>): Map<String, Report.Exit> {
    if (vpn.phase != VpnState.Phase.On || running == null) return emptyMap()
    val failed = failedExits(vpn, running, net)
    return running.activeRoutes.associate { r ->
        val sample = currentExitReport(samples[r.id], vpn, r.id, net, hidden = false)
        r.id to when {
            exitGone(vpn, r) != null -> Report.Exit.Withdrawn
            exitDown(vpn, r) -> Report.Exit.Offline
            r.id in vpn.stalled -> Report.Exit.Stalled
            r.id in failed -> Report.Exit.NotAnswering
            sample == null -> Report.Exit.Unchecked
            sample.ip == null -> Report.Exit.Failed
            else -> Report.Exit.Seen
        }
    }
}

/** A provider's server list being fetched, or why the last fetch failed. None: no fetch under way, the list shown is the latest. */
sealed interface Fetch {
    object Loading : Fetch
    /** [reason] is a sentence for the screen ([Http.explainList]). */
    data class Failed(val reason: String) : Fetch
}

/** [fetches] with [provider]'s marked as loading, or null while one is under way already (a Retry then starts no second one). */
internal fun startFetch(fetches: Map<String, Fetch>, provider: String) = if (fetches[provider] == Fetch.Loading) null else fetches + (provider to Fetch.Loading)

/** Mullvad filters countries by ownership and reads a different relay list with Disguise on. */
private val mullvadCountryOptions = setOf(Mullvad.OWNED, app.unbraid.data.DISGUISE_OPT)

internal fun changesCountries(provider: String, key: String) =
    provider == Mullvad.id && key in mullvadCountryOptions

internal fun mullvadCountriesChanged(before: Setup, after: Setup) =
    mullvadCountryOptions.any { before.opt(Mullvad.id, it) != after.opt(Mullvad.id, it) }

/** [uid]: its Android user id, which Android and the engine decide by: apps that share one go together. */
internal data class AppInfo(val pkg: String, val label: String, val system: Boolean, val uid: Int, val identity: AppIdentity? = null, val firstInstallTime: Long? = null)

/** Keep the saved choices available to edit, even when the installed app cannot use them. */
internal class AppRoutes(val raw: Setup, val profileName: String? = raw.profile, installed: (String) -> InstallState = { InstallState.Unknown },
                         now: Long = System.currentTimeMillis(), identity: (String) -> AppIdentity?) {
    val saved = raw.viewAs(profileName)
    val effective = raw.resolveWaiting(now, installed, effective = true).viewAs(profileName).checkedApps(identity)
    fun held(pkg: String) = effective.apps[pkg] == BLOCK && saved.apps[pkg] != BLOCK

    fun undoFor(app: AppInfo, accepted: Setup): AppUndo? {
        val pkg = app.pkg
        val previous = saved.apps[pkg]
        val pin = app.identity?.current ?: return null
        if (profileName != saved.profile || held(pkg) || pkg in saved.waiting || previous == accepted.apps[pkg]) return null
        if (pkg in saved.appsOnMissing || previous == null && saved.defaultMissing) return null
        // A choice can also clear a DNS exception. Offer only what one choice can put back.
        if (accepted.chooseAppRoute(null, pkg, previous, app.identity) != saved) return null
        return AppUndo(accepted, pkg, app.label, previous, pin, profileName)
    }
}

internal class AppUndo(val setup: Setup, val pkg: String, val label: String, val previous: String?, val pin: String, val profileName: String?) {
    val chosen get() = setup.apps[pkg]
    fun current(now: Setup) = setup === now
}

/** The user's explicit choice applies to this profile. A different app cannot inherit a per-app DNS exception. */
internal fun Setup.chooseAppRoute(profileName: String?, pkg: String, routeId: String?, identity: AppIdentity?): Setup {
    if (routeId != BLOCK && identity == null) return this
    val next = editing(profileName) { it.assigned(pkg, routeId, identity?.current) }.clearAppWait(profileName, pkg)
    if (routeId == null || routeId == BLOCK || pkg !in prefs.filter.apps || identity == null) return next
    val prior = viewAs(profileName)
    if (identity.accepts(prior.appSigners[pkg]) && deadline(prior.live, pkg) == null) return next
    // Adding a choice to a blank profile doesn't replace a verified Direct app's existing filter preference.
    if (prior.apps[pkg] == null || prior.apps[pkg] == BLOCK) {
        if ((profiles + live).any { it.apps[pkg] == DIRECT && deadline(it, pkg) == null && identity.accepts(it.appSigners[pkg]) }) return next
    }
    return next.copy(prefs = prefs.copy(filter = prefs.filter.copy(apps = prefs.filter.apps - pkg)))
}

/** A grant requires both the signer the user saw and a fresh package read. Before disclosure no package is queried. */
internal fun verifiedAppChoice(disclosed: Boolean, displayedPin: String?, read: () -> AppIdentity?) =
    if (disclosed && displayedPin != null) read()?.takeIf { it.accepts(displayedPin) } else null

internal sealed interface ProxyDirect {
    data object Already : ProxyDirect
    /** [from]: the route the app has now, its own or the default. */
    data class Grant(val filterChanges: Boolean, val from: String) : ProxyDirect
    data class Refuse(val reason: String) : ProxyDirect
}

/** The Direct change shown to the user and checked again when saving. */
internal fun Setup.proxyDirect(profileName: String?, app: AppInfo, sharedUid: Boolean): ProxyDirect {
    val inactive = profileName?.takeIf { it != profile }
    val p = if (inactive == null) live else profiles.firstOrNull { it.name == inactive } ?: return ProxyDirect.Refuse("that profile was removed")
    // The filter's exception for an app holds in every profile.
    val others = profiles.filter { it.name != profile && it.name != inactive } + listOfNotNull(live.takeIf { inactive != null })
    val route = p.apps[app.pkg]
    if (route == BLOCK) return ProxyDirect.Refuse("it is on Block")
    if (app.identity == null) return ProxyDirect.Refuse("Android couldn't verify it")
    if (route != null && (deadline(p, app.pkg) != null || !app.identity.accepts(p.appSigners[app.pkg])))
        return ProxyDirect.Refuse("its saved route is waiting for your choice in Rules")
    if (sharedUid) return ProxyDirect.Refuse("it shares its Android user ID with another app")
    val filterChanges = prefs.filter.through(app.pkg)
    if (filterChanges && others.any { it.apps[app.pkg] == DIRECT })
        return ProxyDirect.Refuse("another profile has it on Direct with the DNS filter")
    return if (route == DIRECT && !filterChanges) ProxyDirect.Already else ProxyDirect.Grant(filterChanges, route ?: p.defaultRoute)
}

/** App [pkg] on Direct outside the filter, as [proxyDirect] allowed. */
internal fun Setup.goingDirect(profileName: String?, pkg: String, identity: AppIdentity): Setup {
    val filtered = prefs.filter.through(pkg)
    return chooseAppRoute(profileName, pkg, DIRECT, identity)
        .let { if (!filtered) it else it.copy(prefs = it.prefs.copy(filter = it.prefs.filter.copy(apps = it.prefs.filter.apps + (pkg to false)))) }
}

/** Why route [target] can't use a server link, as its Own servers list says it. */
internal class ViaBlock(val line: String, val full: String)

/** A server link can't use Via or carry another route. */
internal fun Setup.viaBlock(target: String): ViaBlock? {
    val r = route(target) ?: return null
    if (r.via != null) return ViaBlock("Set Via to $STRAIGHT", route(r.via).let { via ->
        if (via == null) "${r.name} connects through a route that was removed." else "${r.name} connects through ${via.name}."
    } + " To use these servers, choose $STRAIGHT under Via.")
    val others = routes.filter { it.via == target }.ifEmpty { return null }
    val labels = viaLabels(others)
    val names = others.map { o -> if (routes.count { it.name == o.name } == 1) o.name else labels[o.id] ?: o.name }
    val all = listOf(names.dropLast(1).joinToString(), names.last()).filter { it.isNotEmpty() }.joinToString(" and ")
    return ViaBlock("Change Via on $all to use these", if (others.size == 1) "$all connects through ${r.name}. To use these servers, change Via on $all."
        else "$all connect through ${r.name}. To use these servers, change Via on each.")
}

internal fun Setup.allowsServerLink(target: String) = viaBlock(target) == null

/** An existing route can change globally, including for inactive profiles. Local proxies serve apps and the default. */
internal fun Setup.allowsLocalProxy(target: String?, proxyPackage: String? = null): Boolean {
    if (proxyPackage != null && target == "app:$proxyPackage") return false
    if (target == null || target.isEmpty() || target == "default" || target.startsWith("app:")) return true
    val current = route(target) ?: return false
    return current.via == null && routes.none { it.via == target } &&
        (saved + live).none { p -> target in p.sites.values || p.rules.any { it.to == target } }
}

/** Said while a device signed out of here is still listed there. */
private const val NB_LEFT = "Couldn't remove this phone from your NetBird network. Remove it in the NetBird dashboard."

/** Picking the same node again keeps the name the user gave this route. */
internal fun Route.nbNode(exit: String, name: String) = if (nbExit == exit) this else copy(nbExit = exit, nbName = name, customName = null)

/** The active routes whose exit node is used: with two of one network, the second one is blocked, and so is one that kept a Via. */
internal fun Setup.exitsInUse() = app.unbraid.vpn.Compiler.otherNodes(this).let { blocked -> activeRoutes.filter { it.id !in blocked && !(it.meshExit && it.via != null) } }

/** The picker and the save count the same exits. Shared routes get a copy in this profile. */
internal fun Setup.exitReplacements(target: String, draft: String?, tailscale: Boolean) =
    if (tailscale) offered(draft).filter { it.tsExit != null && (it.id == target || it.via == null) } else nbReplacements(target, draft)

/**
 * The NetBird routes the picker says will change. A route only another profile lists stays there. One that kept a Via
 * stays blocked as an exit: it is never reused, unless it is the route being changed.
 */
internal fun Setup.nbReplacements(target: String, draft: String?): List<Route> {
    val listed = offered(draft).filter { it.nbExit != null && (it.id == target || it.via == null) }
    if (draft != null) return listed // pickExit gives the profile its own copies of shared routes
    val active = activeRoutes.filter { it.nbExit != null && it in listed }
    // Editing an idle route changes it alone. Adding a route reuses an idle one when none is in use.
    listed.firstOrNull { it.id == target && it !in active }?.let { return listOf(it) }
    return active.ifEmpty { listed.take(1) }
}

/** Unique even for two routes added in the same millisecond (ids key the route lists). */
private fun Setup.newId() = generateSequence { "r" + java.util.UUID.randomUUID().toString().take(8) }.first { id -> routes.none { it.id == id } }
private fun nextHue(s: Setup) = (0..6).firstOrNull { h -> s.routes.none { it.hue == h } } ?: s.routes.size

private fun Setup.blankRoute(id: String) = route(id)?.copy(loc = Location(), wg = null, ovpn = null, ss = null, relay = null, socks5 = null, tsExit = null, tsName = null, nbExit = null, nbName = null, own = null, spare = null, moreSpares = emptyList(), fastest = false, keyless = false, customName = null) ?: Route(id, hue = nextHue(this))

/** Only the signed-out chooser on a new install. The route picker also uses an empty target. */
internal fun ImportDraft.firstProxy(s: Setup, signedIn: Boolean, hasAccounts: Boolean) =
    !signedIn && !hasAccounts && proxyTarget == "" && proxyRefill == null && proxyProfile == null && s.servers.isEmpty() && s.untouched

/** Replace the starter route in the same edit that puts the helper on Direct. */
internal fun Setup.startWithProxy(server: OwnServer, app: AppInfo, sharedUid: Boolean, shown: ProxyDirect): Setup? {
    val identity = app.identity ?: return null
    if (!untouched || shown !is ProxyDirect.Grant || proxyDirect(null, app, sharedUid) != shown) return null
    val route = blankRoute(defaultRoute).copy(own = server.id, socks5 = server.socks5)
    return copy(servers = servers + server).goingDirect(null, app.pkg, identity).copy(routes = listOf(route))
}

/** Whether anything but profile [d] uses route [id]: the setup in use or another profile, also as the entry of one of its routes. */
internal fun Setup.sharedRoute(d: String?, id: String): Boolean {
    val others = saved.filter { it.name != (d ?: profile) }.flatMap { it.own }.toSet()
    return id in withEntries(if (d == null) others else others + live.own + testing)
}

internal fun Setup.copyRoute(d: String?, id: String, copy: String): Setup {
    val r = route(id) ?: return this
    return this.copy(routes = routes + r.copy(id = copy, hue = nextHue(this))).editing(d) { p ->
        p.copy(defaultRoute = if (p.defaultRoute == id) copy else p.defaultRoute, apps = p.apps.mapValues { (_, v) -> if (v == id) copy else v }, added = p.added.map { if (it == id) copy else it },
            sites = p.sites.mapValues { (_, v) -> if (v == id) copy else v }, rules = p.rules.map { if (it.to == id) it.copy(to = copy) else it })
    }
}

/** Move the exits and give the chosen route its new source in one edit. Another profile can refuse the whole change. */
internal fun Store.pickExit(target: String, exit: String, name: String, draft: String?, identity: AppIdentity?, tailscale: Boolean, save: ((Setup) -> Setup) -> Unit): String? {
    fun Route.node() = if (tailscale) tsExit else nbExit
    fun Route.atNode() = when {
        !tailscale -> nbNode(exit, name)
        tsExit == exit -> this
        else -> copy(tsExit = exit, tsName = name, customName = null)
    }
    // A profile from before could use two nodes of one network at once: picking the checked one again puts its routes on that node.
    val used = setup.value.viewAs(draft).copy(testing = emptySet(), fetching = null).activeRoutes.filter { it.node() != null && it.via == null }
    if (setup.value.route(target)?.node() == exit && (used.none { it.id == target } || used.all { it.node() == exit })) return target
    var picked: String? = null
    var changedFrom: Setup? = null
    save { s ->
        var next = s
        val replace = s.exitReplacements(target, draft, tailscale)
        fun own(id: String): String {
            if (!s.sharedRoute(draft, id)) return id
            val copy = next.newId()
            next = next.copyRoute(draft, id, copy)
            return copy
        }
        val move = replace.associate { it.id to if (it.node() == exit) it.id else own(it.id) }
        val route = move[target] ?: s.route(target)?.let { if (tailscale || it.meshExit) own(target) else target }
            ?: replace.firstOrNull { it.node() == exit }?.id
            ?: move.values.firstOrNull()
            ?: s.routes.firstOrNull { !tailscale && draft != null && it.nbExit == exit && it.via == null }?.id
            ?: next.newId()
        if (move.isNotEmpty()) next = next.copy(routes = next.routes.map { if (it.id in move.values) it.atNode() else it })
        if (next.route(route)?.node() == null) {
            val r = next.blankRoute(route).atNode()
            next = next.imported(route, r, alone = accounts.value.isEmpty() && draft == null)
        }
        next = when {
            target.startsWith("app:") -> next.chooseAppRoute(draft, target.removePrefix("app:"), route, identity)
            target == "default" -> next.editing(draft) { it.copy(defaultRoute = route) }
            target.isEmpty() -> next.editing(draft) { if (route in it.added) it else it.copy(added = it.added + route) }
            else -> next
        }
        picked = route
        changedFrom = s.takeIf { next != s }
        next
    }
    // A refused edit leaves the old setup in place. Picking the same node again is still a choice.
    return picked.takeUnless { setup.value === changedFrom }
}

/** Removed routes' apps follow the default. The default itself never moves: check [Setup.refusesRemoving] first. */
private fun Setup.without(gone: Set<String>) = copy(routes = routes.filter { it.id !in gone }, apps = apps.filterValues { it !in gone })

private fun Setup.serverRoutes(id: String) = routes.filter { it.own == id }.map { it.id }.toSet()

/** Routes hold their own copies. A spare follows the server by id. */
internal fun Setup.editedServer(id: String, name: String, junk: Boolean?, relay: RelayProfile?, ss: SsProfile? = null): Setup {
    val old = servers.firstOrNull { it.id == id } ?: return this
    val saved = old.copy(wg = old.wg?.copy(name = name), ovpn = old.ovpn?.copy(name = name), ss = (ss ?: old.ss)?.copy(name = name),
        relay = (relay ?: old.relay)?.copy(name = name), socks5 = old.socks5?.copy(name = name), junkPackets = junk ?: old.junkPackets)
    return copy(servers = servers.map { if (it.id == id) saved else it },
        routes = routes.map { r -> if (r.own != id) r else r.copy(wg = r.wg?.copy(name = name), ovpn = r.ovpn?.copy(name = name),
            ss = saved.ss, relay = saved.relay, socks5 = r.socks5?.copy(name = name)) })
}

internal fun Setup.withoutServer(id: String) = without(serverRoutes(id)).let { s ->
    s.copy(servers = s.servers.filter { it.id != id }, routes = s.routes.map { if (id in it.spares) it.withSpares(it.spares - id) else it })
}

/** [f]'s setup, unless removing routes [gone] of it (named [name]) is refused: then [refused] gets why and nothing changes. */
private inline fun Setup.removing(gone: Set<String>, name: String, refused: (app.unbraid.data.CarriesDefault) -> Unit, f: Setup.() -> Setup) =
    refusesRemoving(gone, name)?.let { refused(it); this } ?: f()

/** A route may itself be the entry of another route, even in a profile that isn't in use. */
internal fun Setup.withVia(id: String, via: String?, native: Boolean, draft: String? = null, refused: (String) -> Unit): Setup {
    val r = route(id)?.copy(via = via, viaNative = via != null && native) ?: return this
    val next = copy(routes = routes.map { if (it.id == id) r else it })
    val before = viewAs(draft)
    val after = next.viewAs(draft)
    val why = (if (via == null) null else next.viaProblem(r) ?: routes.firstOrNull { it.via == id && viaProblem(it) == null }?.let(next::viaProblem))
        ?: (listOfNotNull(r, route(via)) + after.activeRoutes).distinctBy { it.id }.firstOrNull {
            it.spares.any { spare -> after.spareRoute(it, spare) == null && route(it.id)?.let { old -> before.spareRoute(old, spare) } != null }
        }?.let { "Clear the spare server for ${it.name} before changing this Via." }
    if (why == null) return next
    refused(why)
    return this
}

/** Everything stored about [pkg]'s choice: its route and wait in the setup in use and in each profile. */
private fun Setup.choiceOf(pkg: String) = listOf(live.apps[pkg], live.waitOverrides[pkg], pkg in waiting, waitingEach[pkg]) +
    profiles.map { Triple(it.name, it.apps[pkg], it.waitOverrides[pkg]) }

/**
 * What an app list read may say when it is written. The read is older than [now], so it calls an app absent only if its
 * choice is still the one [asked] about and Android says absent again: the app may have been installed meanwhile.
 */
internal fun refreshState(asked: Setup, now: Setup, observed: Map<String, InstallState>, askNow: (String) -> InstallState): (String) -> InstallState = { pkg ->
    val seen = observed[pkg] ?: InstallState.Unknown
    when {
        seen != InstallState.Absent -> seen
        asked.choiceOf(pkg) != now.choiceOf(pkg) -> InstallState.Unknown
        else -> askNow(pkg)
    }
}

/**
 * [s] without the choices of apps Android no longer knows ([known]: installed or archived), in the setup and every saved
 * profile: an uninstalled app must not keep a route (and a tunnel) alive, nor bring it back with a profile used later.
 */
internal fun keepKnown(s: Setup, known: Set<String>, now: Long = System.currentTimeMillis(), observed: ((String) -> InstallState)? = null,
                       installedAt: (String) -> Long? = { null }): Setup {
    fun state(pkg: String) = observed?.invoke(pkg) ?: if (pkg in known) InstallState.Present(installedAt(pkg)) else InstallState.Absent
    val next = s.resolveWaiting(now, ::state)
    fun stays(p: app.unbraid.data.Profile, pkg: String) = pkg in known || state(pkg) != InstallState.Absent || next.deadline(p, pkg) != null
    fun keep(p: app.unbraid.data.Profile) = p.copy(apps = p.apps.filterKeys { stays(p, it) },
        waitOverrides = p.waitOverrides.filterKeys { stays(p, it) })
    val live = keep(next.live)
    return next.copy(apps = live.apps, waitOverrides = live.waitOverrides, profiles = next.profiles.map(::keep)).tidyAppSigners()
}

/**
 * The apps Android still knows: [installed], plus those of [withArchived] (name to archived) that are archived. That
 * query also lists apps uninstalled with their data kept, which are gone and keep nothing.
 */
internal fun knownApps(installed: Collection<String>, withArchived: Collection<Pair<String, Boolean>>) =
    (installed + withArchived.filter { it.second }.map { it.first }).toSet()

/**
 * Whether a release of [old], found while the provider is signed in as [current], still runs: only when [provider] shows
 * they are different devices. Otherwise it could remove the device in use, so it is dropped.
 */
internal fun staleRelease(provider: app.unbraid.data.Provider?, old: String, current: String?) =
    provider != null && current != null && runCatching { provider.otherDevice(old, current) }.getOrDefault(false)

internal fun staleNotice(name: String) = "An old device of this phone may still be listed at $name. You can remove it on the $name website."

private val Setup.tsRoutes get() = routes.filter { it.tsExit != null }.map { it.id }.toSet()

/** [s] without Tailscale: its exit routes gone, their apps on the default. */
internal fun withoutTailscale(s: Setup) = s.without(s.tsRoutes).copy(sites = s.sites - s.sites.filterValues { it in s.tsRoutes }.keys, rules = s.rules.filter { it.to !in s.tsRoutes }, home = s.home.copy(tailscale = false, tsAuthKey = null, tsDns = null))

/** The single screen-facing model. Thin: state lives in [app.unbraid.data.Store] and [UnbraidVpn.state]. */
class Ui(app: Application, state: androidx.lifecycle.SavedStateHandle) : AndroidViewModel(app) {
    private companion object {
        /** Outlives the screen: a device slot release finishes even after the app is closed. */
        val background = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + Dispatchers.IO)
        /**
         * One per provider: its releases and its sign-ins run one at a time, so a release never removes a device a sign-in
         * is taking (or took) meanwhile, and two screens never ask for the same release at once.
         */
        val providerLocks = java.util.concurrent.ConcurrentHashMap<String, kotlinx.coroutines.sync.Mutex>()
        fun lock(provider: String): kotlinx.coroutines.sync.Mutex = providerLocks.computeIfAbsent(provider) { kotlinx.coroutines.sync.Mutex() }
        /** Releases that couldn't be kept for retries ([app.unbraid.data.SignedOut.kept]), until tried; a sign-in drops its provider's. */
        val unkept: MutableSet<Pair<String, String>> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    }

    private val store = Unbraid.store
    private val pm = app.packageManager

    val setup = store.setup
    val vpn = UnbraidVpn.state
    /** A Tailscale node is kept on this phone ([app.unbraid.data.Store.tsStored]); refreshed by [checkTailscale]. */
    private val _tsStored = MutableStateFlow(false)
    val tsStored = _tsStored.asStateFlow()
    fun checkTailscale() = viewModelScope.launch(Dispatchers.IO) { _tsStored.value = store.tsStored; _tsSignIn.value = store.tsSignIn; _tsName.value = store.tsName }
    /** How the kept node signed in ([TsLogin.KEY] or BROWSER), or null: not signed in, or not known yet. */
    private val _tsSignIn = MutableStateFlow<String?>(null)
    val tsSignIn = _tsSignIn.asStateFlow()
    /** The name this phone shows in its tailnet ([app.unbraid.data.Store.tsName]); null = "unbraid". */
    private val _tsName = MutableStateFlow<String?>(null)
    val tsName = _tsName.asStateFlow()
    /** Names this phone in its tailnet (null = back to "unbraid"). Kept on this phone only; a change reconnects it. */
    fun setTsName(name: String?) {
        val gen = store.tsNameGen // on the caller's thread: a sign-out or reset after this never takes this name
        viewModelScope.launch(Dispatchers.IO) {
            if (!store.saveTsName(name, gen)) {
                if (gen == store.tsNameGen) notice.value = "Couldn't save this phone's name. Try again."
                return@launch
            }
            _tsName.value = name
            // The service compares it with what runs: a name already applied reloads nothing, an unapplied one is retried.
            UnbraidVpn.refreshFlags(getApplication())
        }
    }
    init {
        viewModelScope.launch(Dispatchers.IO) {
            vpn.map { it.tsState }.distinctUntilChanged().collect {
                // The service records the method; the engine keeps a node it just made: the page must know it is there.
                _tsStored.value = store.tsStored
                _tsSignIn.value = store.tsSignIn
                _tsName.value = store.tsName
            }
        }
    }

    /** The file-sharing choice of this phone and its revocation count ([app.unbraid.data.Store.taildropChoice]). */
    val taildrop = store.taildropChoice
    val taildropSaveFailed = store.taildropSaveFailed
    /** Turns file sharing on or off. On is saved first and shown only once it is; a failed save leaves it off. */
    fun taildropGeneration() = store.taildropSnapshot().generation
    fun setTaildrop(on: Boolean) { viewModelScope.launch(Dispatchers.IO) { store.setTaildrop(on) } }
    /** Whether the tailnet's devices may connect to this phone's apps, as saved; what is open now is [UnbraidVpn.inboundOpen]. */
    val inbound = store.inboundChoice
    val inboundSaveFailed = store.inboundSaveFailed
    fun setInbound(on: Boolean) { store.tapInbound(on, viewModelScope) }
    /** Browser sign-in instead of a saved key: the key goes, or the engine would keep signing in with it. */
    fun forgetTsKey() {
        // The browser sign-in may bring another identity (also with no key saved, after an expired session): this phone's choices go first.
        // One after the other, each in memory at once and then its file: up to three small ones, cleared before the browser opens.
        store.revokeTaildrop(); store.setInbound(false)
        UnbraidVpn.tsTry.value = TsLogin.BROWSER
        UnbraidVpn.tsKeyTry.value = null
        if (setup.value.home.tsAuthKey != null) setHome { it.copy(tsAuthKey = null) }
    }
    /** Signed-in provider accounts, keyed by provider id. */
    val accounts = store.accounts
    // A running VPN keeps its controls, also after its last provider signed out (its routes' apps wait blocked).
    private val _signedIn = MutableStateFlow(store.hasSetup || vpn.value.phase != VpnState.Phase.Off)
    val signedIn = _signedIn.asStateFlow()
    private val _countries = MutableStateFlow<Map<String, List<app.unbraid.data.Country>>>(emptyMap())
    /** Server catalog per provider id. */
    val countries = _countries.asStateFlow()
    /** True once the saved catalogs are read: until then an empty one means not read yet, not missing. */
    val catalogsRead = MutableStateFlow(false)
    // Saved catalogs run to megabytes: read off the main thread. A list fetched meanwhile is newer and stays.
    init {
        viewModelScope.launch(Dispatchers.IO) {
            val saved = Providers.all.associate { it.id to store.countries(it.id) }
            _countries.update { saved + it }
            catalogsRead.value = true
        }
    }
    /** Counts catalog refreshes, also ones that brought the same list (its saved copy is fresh again). */
    val refreshed = MutableStateFlow(0)
    private val _apps = MutableStateFlow<List<AppInfo>>(emptyList())
    internal val apps = _apps.asStateFlow()
    private val pickerApp = state.getMutableStateFlow<Array<String>?>("appPickerIdentity", null)
    /** Store tips (Play build); null in the GitHub build. */
    val tips: TipJar? = Tips.jar(app)

    override fun onCleared() {
        protonSetups.values.forEach(ProtonSetupAttempt::close)
        tips?.close()
    }

    private val uiPrefs = app.getSharedPreferences("unbraid_ui", Context.MODE_PRIVATE)
    /** Play's prominent disclosure: the installed-app list is read only once the user accepted it. */
    val disclosed = MutableStateFlow(uiPrefs.getBoolean("disclosure_accepted", false))

    /** Light, dark or as the phone. Android applies and keeps it for this app, but can't be asked which it is. */
    val theme = Unbraid.themeMode
    fun setTheme(mode: Int) {
        theme.value = mode
        uiPrefs.edit { putInt("theme", mode) }
        getApplication<Application>().getSystemService(UiModeManager::class.java).setApplicationNightMode(mode)
    }

    /** Exit checks by route id ([app.unbraid.vpn.ExitCheck]): kept in memory only, and dropped when the VPN stops. */
    val exits = MutableStateFlow<Map<String, app.unbraid.vpn.ExitReport>>(emptyMap())

    /**
     * Four attempts per engine and network, also when Routes is opened again. A recovered route gets one more.
     */
    @Volatile private var tried: Pair<Pair<Int, Long?>, Int> = (0 to null) to 0
    var exitRecovery by mutableStateOf(0)
        private set

    /** Whether the engine and network that run now may still be asked. */
    fun exitTriesLeft(): Boolean {
        val key = vpn.value.engine to AutoSwitch.net.value?.id
        return tried.first != key || tried.second < 4
    }

    // What each provider counts in use, asked when the app opens and at each sign-in, for the warning before a change.
    init {
        viewModelScope.launch(Dispatchers.IO) {
            accounts.collect { acc ->
                Limits.forgetExcept(acc.keys)
                for ((p, a) in acc) Providers.get(p)?.let { pr -> val own = ownTunnels(p); Limits.counted(p, a, runCatching { pr.inUse(a) }.getOrNull(), own, ownTunnels(p)) }
            }
        }
    }

    // Retire old answers on stop, restart or network change. After a tunnel answers again, check its exit afresh.
    init {
        viewModelScope.launch {
            // The failures the answers were retired for, as the last emission found them: only a change asks again.
            var previousFailures = emptySet<String>()
            var wasOffline = false
            var previous: Health.Passed? = null
            combine(vpn, AutoSwitch.net) { v, n -> v to n?.id }.collect { (v, net) ->
                val failed = failedExits(v, UnbraidVpn.running, net)
                val offline = offlineTsExits(v, UnbraidVpn.running)
                val back = wasOffline && v.tsState == "Running" && v.listedTsExit()?.online == true
                wasOffline = offline.isNotEmpty()
                val checked = v.passed?.takeIf { v.phase == VpnState.Phase.On && it.engine == v.engine && it.net == net }
                // The count starts over for the engine and network that run now, not for the one an older answer was about.
                if (failed != previousFailures) {
                    previousFailures = failed
                    tried = (v.engine to net) to 0
                } else if (tried.second == 4 && tried.first == (v.engine to net) && (back || recoveredExit(previous, checked, exits.value))) {
                    tried = tried.first to 3
                    exitRecovery++
                }
                previous = checked
                val running = UnbraidVpn.running?.activeRoutes.orEmpty().mapTo(HashSet()) { it.id }
                val kept = exits.value.filter { (id, r) -> v.phase == VpnState.Phase.On && r.engine == v.engine && r.net == net && id in running && id !in failed && id !in offline }
                if (kept.size != exits.value.size) exits.value = kept
            }
        }
    }

    /**
     * Asks the exits of running routes that have no answer yet from the engine that runs now; routes sharing a tunnel
     * share one request. Runs in the caller's scope, so leaving the screen stops it. True when every route has an answer.
     */
    suspend fun checkExits(): Boolean = withContext(Dispatchers.IO) {
        val now = vpn.value.takeIf { it.phase == VpnState.Phase.On } ?: return@withContext true
        val net = AutoSwitch.net.value?.id
        val running = UnbraidVpn.running ?: return@withContext true
        // A tunnel the checks say stopped answering isn't asked: its address would only be an old one, or none at all.
        val failed = failedExits(now, running, net) + offlineTsExits(now, running)
        // An answer holds only for the engine, server and network it was taken on.
        val answered = exits.value.filter { (id, r) -> r.engine == now.engine && r.net == net && sameExit(r.server, now.servers[id]) && r.ip != null }
        // While a speed test has Tailscale leave by another exit node, its address isn't the route's: asked once it is back.
        val switched = { app.unbraid.stats.SpeedTest.testing || store.tsTestFrom != null }
        val held = switched()
        val tsRevision = app.unbraid.stats.SpeedTest.tsSwitchRevision
        val tags = UnbraidVpn.tags.filterKeys { id -> id !in answered && id !in failed && running.activeRoutes.any { it.id == id } }
            .filterValues { !held || it != app.unbraid.vpn.Compiler.TS_TAG }
            .filter { (id, tag) -> tag != app.unbraid.vpn.Compiler.TS_TAG || id in now.tsRouting?.routes.orEmpty() }
        if (tags.isEmpty()) return@withContext !held
        // A round while a test holds Tailscale's answer back isn't counted: the route is still asked once it ends. The
        // count is kept for the engine and network it was spent on.
        val key = now.engine to net
        // Admission and the increment run on the main thread, one at a time, so two asks never take the same attempt; and
        // none is taken for an engine, phase or network that stopped running meanwhile, whose answer would be about a
        // tunnel that no longer carries traffic.
        var charged = false
        val complete = try {
            val admitted = held || withContext(Dispatchers.Main) {
                val v = vpn.value
                when {
                    v.phase != VpnState.Phase.On || v.engine != now.engine || AutoSwitch.net.value?.id != net -> false
                    tried.first == key && tried.second >= 4 -> false
                    else -> { charged = true; tried = key to (if (tried.first == key) tried.second + 1 else 1); true }
                }
            }
            if (!admitted) return@withContext false
            app.unbraid.vpn.ExitCheck.ask(tags) { tag, ids, ip ->
                val at = System.currentTimeMillis()
                val ts = tag == app.unbraid.vpn.Compiler.TS_TAG
                if (ts && switched()) return@ask
                val reports = ids.associateWith { id -> app.unbraid.vpn.ExitReport(ip, at, now.engine, now.servers[id], net) }
                // On the main thread, like the clearing above: check again before publishing each tunnel.
                withContext(Dispatchers.Main) {
                    val v = vpn.value
                    if (v.phase == VpnState.Phase.On && v.engine == now.engine && AutoSwitch.net.value?.id == net &&
                        (!ts || tsRevision == app.unbraid.stats.SpeedTest.tsSwitchRevision && now.tsRouting === v.tsRouting)) {
                        exits.value = publishExits(exits.value, reports, v, UnbraidVpn.running, net)
                    }
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            // Leaving Routes mid-check gives that round back to the same engine and network.
            if (charged) withContext(kotlinx.coroutines.NonCancellable + Dispatchers.Main) {
                if (tried.first == key && tried.second > 0) tried = key to (tried.second - 1)
            }
            throw e
        }
        !held && complete && !switched() && tsRevision == app.unbraid.stats.SpeedTest.tsSwitchRevision &&
            now.tsRouting === vpn.value.tsRouting
    }

    fun acceptDisclosure() {
        uiPrefs.edit { putBoolean("disclosure_accepted", true) }
        if (!disclosed.value) { disclosed.value = true; loadApps() }
    }

    /** The update notice's state ([app.unbraid.data.Updates]); read and written one at a time, off the main thread. */
    val updates = MutableStateFlow(UpdateState())
    /** True once the stored state is read: until then an empty one means unknown, not no news. */
    val updatesLoaded = MutableStateFlow(false)
    /** Asks for the newest version (checks are throttled and serialized); the stored answer shows meanwhile. */
    fun checkUpdates(force: Boolean = false) { viewModelScope.launch(Dispatchers.IO) { runCheck(force) } }
    private suspend fun runCheck(force: Boolean = false) {
        updates.update { mergeUpdates(store.updates, it) }
        updatesLoaded.value = true
        val checked = Updates.check(store, BuildConfig.VERSION_CODE, force = force)
        updates.update { mergeUpdates(checked, it) }
    }
    /** Hides the update card until a newer version than [code] comes. */
    fun dismissUpdate(code: Int) = setUpdates { it.copy(dismissedCode = code) }
    /** The answer to the opt-in question on the welcome page: either way it is not asked again. */
    fun answerUpdates(on: Boolean) = setUpdates { it.copy(enabled = on, asked = true, turnedOn = true) }
    /** Turning it on is an answer to the question too. Takes effect at once; the write happens off the main thread. */
    fun setUpdateCheck(on: Boolean) = setUpdates { it.copy(enabled = on, asked = true, turnedOn = true) }
    /** The last of the update-setting writes: each waits for the one before it, so a slow write can't land an older tap last. */
    private var updateWrite: kotlinx.coroutines.Job? = null
    private fun setUpdates(f: (UpdateState) -> UpdateState) {
        val was = updates.value.enabled
        updates.update(f)
        val before = updateWrite
        updateWrite = viewModelScope.launch(Dispatchers.IO) {
            // One write at a time, in the order the taps were made: each applies its change to what the one before it saved.
            before?.join()
            val now = synchronized(store) { f(store.updates).also { store.updates = it } }
            // Just turned on: the first check starts now, not at the next resume (nor before the terms are accepted). In
            // its own job, so the next write doesn't wait for the answer.
            if (checkAtOnce(BuildConfig.UPDATE_CHECK, was, now.enabled, Onboarding.termsOk)) checkUpdates(force = true)
        }
    }

    /** Puts the report for a bug report on the clipboard, marked sensitive so Android hides its preview. */
    fun copyReport() {
        val state = vpn.value
        val running = UnbraidVpn.running
        val rules = UnbraidVpn.runningApps
        val text = Report.build(
            BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + ")", BuildConfig.FLAVOR, android.os.Build.VERSION.RELEASE, android.os.Build.MODEL,
            setup.value, state, running, apps.value.size.takeIf { disclosed.value }, rules?.first, blockedKin = rules?.second.orEmpty(),
            nearby = if (android.os.Build.VERSION.SDK_INT >= 37) getApplication<Application>().checkSelfPermission(LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED else null,
            exits = exitChecks(state, running, AutoSwitch.net.value?.id, exits.value),
        )
        val clip = android.content.ClipData.newPlainText("unbraid report", text)
        clip.description.extras = android.os.PersistableBundle().apply { putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true) }
        getApplication<Application>().getSystemService(android.content.ClipboardManager::class.java).setPrimaryClip(clip)
    }

    /** Whether Check internet access is on for own-server route [id]: written as an explicit choice. */
    fun setCheckInternet(id: String, on: Boolean) = store.edit { s -> s.copy(routes = s.routes.map { if (it.id == id) it.copy(checkInternet = on) else it }) }

    fun setSpares(route: Route, ids: List<String>, fastest: Boolean = route.fastest) = store.edit { s ->
        s.copy(routes = s.routes.map { if (it == route) it.withSpares(ids, fastest) else it })
    }

    /** An action failure or sign-out notice for the user; shown in Settings and sign-in, cleared via [dismissNotice]. */
    val notice = MutableStateFlow<String?>(null)

    /** Sign-in form text, "provider:field" → value. In memory only (it holds secrets), so it survives rotation but not the process. */
    val form = mutableStateMapOf<String, String>()
    /** Last sign-in error per provider id. */
    val formError = mutableStateMapOf<String, String>()
    /** Where the user can fix that error (a device list), per provider id. */
    val formLink = mutableStateMapOf<String, String>()
    /** A question the provider asked before it signs in (a two-factor code, a captcha), per provider id. */
    val challenge = mutableStateMapOf<String, app.unbraid.data.Challenge>()
    /** A provider that can free a slot by signing out the account's other devices, once the user agrees, per provider id. */
    val slotsFull = mutableStateMapOf<String, app.unbraid.data.SlotsFull>()

    /** A completed login waiting for its config, in memory across activity recreation only. */
    private class ProtonSetupAttempt(val session: app.unbraid.data.ProtonAuth.Session) {
        val transferred = java.util.concurrent.atomic.AtomicBoolean()
        var job: kotlinx.coroutines.Job? = null

        fun close() {
            job?.cancel()
            if (transferred.compareAndSet(false, true)) app.unbraid.data.ProtonDirectory.closeLater(session)
        }
    }
    private val protonSetups = mutableStateMapOf<String, ProtonSetupAttempt>()
    internal fun needsProtonConfig(id: String) = id in protonSetups
    internal fun beginProtonSetup(id: String, session: app.unbraid.data.ProtonAuth.Session) {
        protonSetups.put(id, ProtonSetupAttempt(session))?.close()
    }

    /** Files being read into a form, per provider: closing the form or picking another file makes an older read moot. Main thread. */
    private val reads = HashMap<String, Int>()
    private var qrJob: kotlinx.coroutines.Job? = null

    /**
     * Forgets a provider's half-filled sign-in form, on an explicit Back or Close. Leaving the
     * app keeps it, so the user can fetch a key from the browser and come back.
     */
    fun discardForm(id: String) {
        protonSetups.remove(id)?.close()
        reads.merge(id, 1, Int::plus)
        // A sign-in in flight still finishes (a device slot it registers must be saved), but its form is gone for good.
        if (id in signing.value) dismissed += id
        form.keys.filter { it.startsWith("$id:") }.forEach { form.remove(it) }
        formError.remove(id); formLink.remove(id); challenge.remove(id); slotsFull.remove(id)
    }
    /** Every agreement to sign out other devices, and every question asked under one, is dropped (a form left by a shortcut). */
    fun discardForced() {
        slotsFull.clear()
        challenge.entries.filter { it.value.keep.containsKey("force") }.map { it.key }.forEach { challenge.remove(it) }
    }
    /** Sign-ins whose form was closed while they ran: a failure leaves no error and brings nothing back. */
    private val dismissed: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    private val _signing = MutableStateFlow<Set<String>>(emptySet())
    /** Provider ids with a sign-in in flight. It runs here, not in the screen, so rotation can't drop or repeat it. */
    val signing = _signing.asStateFlow()
    /** Import prompts waiting for input; same lifetime as [form]. */
    val importDraft = ImportDraft()

    internal fun getServerList(address: java.net.URI) = importDraft.getList(viewModelScope) { Manual.fetchSubscription(address, setup.value.servers) }

    /**
     * Signs in to [provider] using [input] as typed: secrets are never trimmed. The outcome lands in [formError]
     * (or [accounts] on success). Ignored while one is already running for this provider. [extra] is what a
     * [app.unbraid.data.SlotsFull] asked to add, only after the user agreed to it.
     */
    fun signIn(provider: Provider, input: Map<String, String>, extra: Map<String, String> = emptyMap()) {
        val id = provider.id
        if (id in _signing.value) return
        if (id in store.accounts.value) { formError[id] = "Already signed in to ${provider.name}"; return }
        formError.remove(id); formLink.remove(id); slotsFull.remove(id)
        val asked = challenge[id]
        _signing.update { it + id }
        viewModelScope.launch(Dispatchers.IO) {
            val failure = runCatching {
                val clean = (provider.fields + listOfNotNull(asked?.field)).associate { f -> f.key to input[f.key].orEmpty().let { if (f.secret) it else it.trim() } } + asked?.keep.orEmpty() + extra
                // No release of this provider runs meanwhile, and none of an earlier sign-out runs after: it could remove
                // the device this sign-in uses ([app.unbraid.data.Store.account] drops them).
                val (blob, saved) = lock(id).withLock {
                    val blob = app.unbraid.vpn.Rotation.excluded { provider.signIn(clean) }
                    if (store.pendingReleases.any { it.provider == id } || unkept.removeAll { it.first == id }) unreleased(listOf(id to null))
                    blob to store.account(id, blob)
                }
                val location = (provider as? app.unbraid.data.ProtonVpn)?.initialLocation(blob) ?: Location(id)
                finishSignIn(location)
                if (saved) input.values.forEach(::clearClipboardIf)
                refreshCountries(id)
            }.exceptionOrNull()
            val error = failure?.let { (it as? app.unbraid.data.Challenge)?.message ?: Http.explain(it, provider.name) }
            // On the main thread, like Back: a form closed now never gets this attempt's error.
            withContext(Dispatchers.Main) {
                if (error == null) { // a file still being read must not refill the form just used
                    reads.merge(id, 1, Int::plus)
                    form.keys.filter { it.startsWith("$id:") }.forEach { form.remove(it) }
                }
                // Closed meanwhile: no form to show it in, but a device left taken still has to be removed by hand.
                if (dismissed.remove(id)) { if (failure is app.unbraid.data.DeviceLeftTaken && error != null) warn(error) }
                else {
                    error?.let { formError[id] = it }
                    (failure as? app.unbraid.data.AuthException)?.url?.let { formLink[id] = it }
                    // A new question replaces the last one (its answer is spent); any other outcome ends the questions.
                    val c = failure as? app.unbraid.data.Challenge
                    if (c != null) { challenge[id] = c; form.remove("$id:${c.field.key}") } else challenge.remove(id)
                    (failure as? app.unbraid.data.SlotsFull)?.let { slotsFull[id] = it }
                }
                _signing.update { it - id }
            }
        }
    }

    private fun finishSignIn(location: Location) {
        val before = store.accounts.value.keys - location.provider
        Providers.keyChanged(location.provider)
        // First provider on a fresh install: its placeholder route goes there. Nothing else moves.
        store.update { it.signedIn(location, before) }
        _signedIn.value = true
    }

    /** A network error keeps the form and session available for another try. */
    internal fun addDirectProton(provider: app.unbraid.data.ProtonVpn, config: String) {
        val id = provider.id
        val attempt = protonSetups[id] ?: return
        if (id in _signing.value) return
        formError.remove(id)
        _signing.update { it + id }
        attempt.job = viewModelScope.launch {
            val caller = kotlin.coroutines.coroutineContext
            var completed = false
            try {
                withContext(Dispatchers.IO) {
                    lock(id).withLock {
                        val location = app.unbraid.data.ProtonDirectory.connect(store, provider, null, attempt.session, config) {
                            caller.isActive && attempt.transferred.compareAndSet(false, true)
                        }
                        finishSignIn(location)
                        clearClipboardIf(config)
                    }
                }
                completed = true
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (protonSetups[id] === attempt) {
                    if (e is app.unbraid.data.AuthException || attempt.transferred.get()) protonSetups.remove(id)
                    formError[id] = Http.explain(e, provider.name)
                }
            } finally {
                _signing.update { it - id }
                if (completed) {
                    protonSetups.remove(id)
                    discardForm(id)
                }
            }
        }
    }

    /** Don't leave a secret on the clipboard for the next app to read: cleared only if the clip is [secret] (surrounding space ignored, as pasted configs carry it). */
    fun clearClipboardIf(secret: String) = runCatching {
        val cb = getApplication<Application>().getSystemService(android.content.ClipboardManager::class.java)
        if (secret.isNotBlank() && cb.primaryClip?.getItemAt(0)?.text?.toString()?.trim() == secret.trim()) cb.clearPrimaryClip()
    }

    /** A single plain text item, never a request to read a URI. */
    private fun android.content.ClipboardManager.proxyText(): String? = primaryClip
        ?.takeIf { it.itemCount == 1 && it.description.hasMimeType("text/plain") }
        ?.getItemAt(0)?.takeIf { it.uri == null && it.intent == null && it.htmlText == null }?.text?.toString()

    internal fun pasteProxy() = importDraft.pasteProxy(runCatching {
        getApplication<Application>().getSystemService(android.content.ClipboardManager::class.java).proxyText()
    }.getOrNull())

    private fun warn(text: String) = notice.update { listOfNotNull(it, text).joinToString("\n") }

    /** True if the provider released this phone's slot (or has nothing to release). */
    private fun release(id: String, blob: String) = runCatching { app.unbraid.vpn.Rotation.excluded { Providers.get(id)?.signOut(blob) ?: true } }.getOrDefault(false)

    /** Releases that failed, as (provider id, the account blob when known): the notice names each device that has a name. */
    private fun unreleased(items: List<Pair<String, String?>>) {
        val at = items.map { (p, blob) -> name(p) + (blob?.let { Providers.get(p)?.deviceName(it) }?.let { " ($it)" } ?: "") }.distinct().joinToString(", ")
        val accounts = items.map { name(it.first) }.distinct()
        warn("Couldn't release this phone's device slot at $at. Remove it in your ${accounts.joinToString(", ")} account${if (accounts.size > 1) "s" else ""}.")
    }

    /** Releases that failed while this screen model lived: the user was told to remove them by hand ([dismissNotice]). */
    private val failedReleases: MutableSet<app.unbraid.data.PendingRelease> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    /** The user was told the list of pending releases won't open ([dismissNotice] then deletes it). */
    private val toldUnreadable = java.util.concurrent.atomic.AtomicBoolean()

    private fun name(provider: String) = Providers.get(provider)?.name ?: provider

    /**
     * Asks each provider with a release due ([app.unbraid.data.Store.pendingReleases]) to let go of this phone's slot,
     * outside the screen's lifetime. One that fails is tried later, waiting longer each time, and named in [notice]; after
     * the last try its account is erased ([app.unbraid.data.Store.failedRelease]).
     */
    private fun releasePending() = background.launch {
        if (store.releasesUnreadable && toldUnreadable.compareAndSet(false, true))
            warn("Couldn't open the list of device slots unbraid still has to release. If your VPN accounts list old devices for this phone, remove them there.")
        val now = System.currentTimeMillis()
        val failed = store.pendingReleases.filter { it.next <= now }.map { r ->
            async {
                lock(r.provider).withLock {
                    when {
                        // Signed in there again: this release could remove the device now in use, so it is dropped.
                        r.provider in store.accounts.value -> { store.released(r); stale(r.provider, r.blob); null }
                        !store.due(r, now) -> null // released, dropped or tried meanwhile
                        release(r.provider, r.blob) -> { store.released(r); null }
                        else -> r.also { if (!store.failedRelease(r, now)) failedReleases += it }
                    }
                }
            }
        }.awaitAll().filterNotNull()
        if (failed.isNotEmpty()) unreleased(failed.map { it.provider to it.blob })
    }

    /** A release that couldn't be kept for later ([app.unbraid.data.SignedOut.kept]): tried once, now. */
    private fun releaseNow(provider: String, blob: String) = (provider to blob).let { k ->
        unkept += k
        // Checked under the lock sign-ins hold: one that finished after this sign-out may use the device this would remove.
        background.launch { lock(provider).withLock {
            if (!unkept.remove(k)) return@withLock // a sign-in took it and told the user
            if (provider in store.accounts.value) stale(provider, blob) else if (!release(provider, blob)) unreleased(listOf(provider to blob))
        } }
    }

    /** Providers whose possibly listed old device the user was told about ([stale]). */
    private val toldStale: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    /**
     * A release of [blob] found after [provider] was signed in again, under its lock. Released when the provider shows it
     * is another device than the one in use ([staleRelease]); otherwise not, and the user is told once.
     */
    private fun stale(provider: String, blob: String) {
        if (staleRelease(Providers.get(provider), blob, store.accounts.value[provider])) {
            if (!release(provider, blob)) unreleased(listOf(provider to blob))
        } else if (toldStale.add(provider)) name(provider).let { warn(staleNotice(it)) }
    }

    /** Clears [notice]. Releases it named stop being retried (their accounts are erased): the user knows to remove those slots by hand. */
    fun dismissNotice() {
        notice.value = null
        val told = failedReleases.toList().also { failedReleases.removeAll(it.toSet()) }
        val unreadable = toldUnreadable.getAndSet(false)
        if (told.isNotEmpty() || unreadable) background.launch { told.forEach(store::released); if (unreadable) store.forgetUnreadableReleases() }
    }

    /** Signs out of [provider]: the account goes at once, and its device slot is released, now or later. */
    fun signOut(provider: String) = background.launch {
        val out = store.signOut(provider) ?: return@launch // a failed save shows the unsaved banner; the account is out of memory either way
        resetIfEmpty()
        if (out.kept) releasePending() else releaseNow(provider, out.blob)
    }

    /**
     * Stops the VPN and waits for the engine to let go of its files. With [logoutTailscale] the node is first logged
     * out of its tailnet, which only works while the engine runs. Null = not asked; false = couldn't, so the device
     * lingers in the admin console.
     */
    private suspend fun stopVpn(logoutTailscale: Boolean): Boolean? {
        val out = if (logoutTailscale) UnbraidVpn.tailscaleLogout() else null
        UnbraidVpn.stop(getApplication(), required = true)
        withTimeoutOrNull(5_000) { vpn.first { it.phase == VpnState.Phase.Off } }
        return out
    }

    /** Runs [f] while the VPN is off and can't start, as deleting the engine's files needs; else asks the user to try [what] again. */
    private suspend fun whileStopped(what: String, f: () -> Unit) =
        (UnbraidVpn.whileStopped(f) != null).also { if (!it) notice.value = "Couldn't stop the VPN to $what. Try again." }

    private fun tsListed() = app.unbraid.vpn.TsLogin.mayBeListed(store.tsStored, store.tsSignIn, store.tsNew, store.tsSuffix)

    private fun tailscaleLeft(loggedOut: Boolean?) {
        if (loggedOut == false) warn("Couldn't log this phone out of Tailscale. Remove it in your tailnet's admin console.")
    }

    /** Nothing left to route through: back to the first-run screen, but never by stopping a running VPN (its apps stay blocked). */
    private fun resetIfEmpty() {
        if (vpn.value.phase == VpnState.Phase.Off && !store.hasSetup) signOut()
    }

    /** A new control server or auth key means a new node: drop the old Tailscale state and reconnect fresh. */
    /** Switches control server: the engine must be fully down before its Tailscale state is deleted. */
    fun setTailscaleServer(url: String?, authKey: String?): app.unbraid.data.CarriesDefault? {
        if (url != null && app.unbraid.vpn.TsLogin.control(url) == null) {
            notice.value = app.unbraid.vpn.TsLogin.CONTROL_ERROR
            return null
        }
        // A real server change drops the old server's exit routes, like a sign-out: checked first, and held until done.
        val stored = store.tsStored
        val gone = { s: Setup -> if (tsServerDropsRoutes(url, s.home, stored, s.tsRoutes)) s.tsRoutes else emptySet() }
        val drops = gone(setup.value).isNotEmpty()
        if (drops) store.reserve(gone, "Tailscale")?.let { return it }
        val attempt = authKey?.let { UnbraidVpn.Companion.TsKeyAttempt() }
        if (attempt != null) {
            UnbraidVpn.tsTry.value = null
            UnbraidVpn.tsKeyTry.value = attempt
        } else if (!TsLogin.sameServer(url, setup.value.home.tsControlUrl)) UnbraidVpn.tsKeyTry.value = null
        viewModelScope.launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) {
            switchTailscaleServer(url, authKey, drops, attempt)
        }.invokeOnCompletion {
            if (drops) store.unreserve(gone)
            if (attempt != null && !attempt.saved) UnbraidVpn.tsKeyTry.compareAndSet(attempt, null)
        }
        return null
    }

    private suspend fun switchTailscaleServer(url: String?, authKey: String?, drops: Boolean, attempt: UnbraidVpn.Companion.TsKeyAttempt?) {
        if (authKey == null && TsLogin.sameServer(url, store.setup.value.home.tsControlUrl)) return // nothing changed: keep the sign-in
        store.beginIdentityChange() // a new server or key is a new identity: the file choice goes before anything stops or is deleted
        store.finishIdentityChange { switchTailscaleIdentity(url, authKey, drops, attempt) }
    }

    private suspend fun switchTailscaleIdentity(url: String?, authKey: String?, drops: Boolean, attempt: UnbraidVpn.Companion.TsKeyAttempt?) {
        if (attempt != null && UnbraidVpn.tsKeyTry.value !== attempt) return
        if (authKey == null) UnbraidVpn.tsTry.value = null // a new server: no key is being tried on it
        // Tailscale not in use: nothing runs on the old server, so nothing is stopped or restarted.
        if (!store.setup.value.tailscale) {
            val saved = store.update { it.let { s -> if (drops) s.without(s.tsRoutes) else s }.let { it.copy(home = it.home.copy(tsControlUrl = url, tsAuthKey = authKey ?: it.home.tsAuthKey.takeIf { _ -> url == it.home.tsControlUrl }, tsSuffixAllowed = null, tsDns = null)) } }
            if (attempt != null) attempt.saved = saved
            File(getApplication<Application>().filesDir, "tailscale").deleteRecursively(); store.tsSuffix = null
            authKey?.let(::clearClipboardIf); checkTailscale(); return
        }
        val wasOn = vpn.value.phase == VpnState.Phase.On || vpn.value.phase == VpnState.Phase.Connecting
        // Logs the old node out while the engine runs; on this path it is not signed in, so no warning.
        stopVpn(vpn.value.phase == VpnState.Phase.On && store.tsStored)
        var saved = false
        // The new server is saved before the lock opens: a connect waiting for it starts with the new node, never the old one.
        if (!whileStopped("switch servers") {
            File(getApplication<Application>().filesDir, "tailscale").deleteRecursively()
            store.tsSuffix = null
            saved = store.update { it.let { s -> if (drops) s.without(s.tsRoutes) else s }.let { it.copy(home = it.home.copy(tsControlUrl = url, tsAuthKey = authKey ?: it.home.tsAuthKey.takeIf { _ -> url == it.home.tsControlUrl }, tsSuffixAllowed = null, tsDns = null)) } }
            if (attempt != null) attempt.saved = saved
        }) return
        if (saved) authKey?.let(::clearClipboardIf)
        checkTailscale()
        // A VPN that ran before comes back with the new server or key, so the key signs in straight away.
        if (saved && wasOn) UnbraidVpn.start(getApplication())
    }


    /** Why Tailscale can't be signed out of now (an exit route of it is a default), or null. */
    fun signOutTailscaleRefused() = setup.value.let { s -> s.refusesRemoving(s.tsRoutes, "Tailscale") }

    /**
     * Turns Tailscale off, drops its exit routes (their apps follow the default) and logs this device out of its tailnet.
     * Refused, changing nothing, while one of those routes is a default ([signOutTailscaleRefused]).
     */
    fun signOutTailscale(): app.unbraid.data.CarriesDefault? {
        // Checked before anything that can't be undone (the log-out, the stop), and held: until the routes are gone, no
        // edit can make one of them a default.
        val gone = { s: Setup -> s.tsRoutes }
        store.reserve(gone, "Tailscale")?.let { return it }
        val had = setup.value.tailscale
        UnbraidVpn.tsTry.value = null // signed out: no sign-in is being tried
        UnbraidVpn.tsKeyTry.value = null
        val stays = app.unbraid.vpn.signOutKeepsVpn(vpn.value.phase, withoutTailscale(setup.value)) // as the dialog said, whatever is tapped meanwhile
        store.beginIdentityChange() // accepted: no file transfer relies on this identity from here on
        viewModelScope.launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) { store.finishIdentityChange {
            val listed = tsListed() // read before the log-out, which leaves the node asking to sign in
            val runs = had || vpn.value.tsRouting != null // switched off a moment ago: the engine still has it, and can log it out
            val forget = {
                store.update(::withoutTailscale)
                store.forgetTsName() // signed out: an explicit new identity next time, never this name
                File(getApplication<Application>().filesDir, "tailscale").deleteRecursively()
                store.tsSuffix = null
            }
            // Where the running engine has no Tailscale there is nothing to stop: the other routes stay up.
            var loggedOut: Boolean? = null
            if (UnbraidVpn.unlessTailscaleRuns(had, forget) == null) {
                var kept = false
                if (stays) {
                    // The other routes stay up: the saved change makes the engine restart without Tailscale, its tunnel in place.
                    // Its files go once the engine that had them is closed, asked between reloads.
                    loggedOut = UnbraidVpn.tailscaleLogout()
                    store.update(::withoutTailscale)
                    withTimeoutOrNull(20_000) {
                        while (!kept && vpn.value.phase != VpnState.Phase.Off) { kept = UnbraidVpn.unlessTailscaleRuns(false, forget) != null; if (!kept) delay(200) }
                    }
                }
                // The dialog said the VPN stays on: a reload that takes longer never stops it, nor a pause started meanwhile.
                if (stays && vpn.value.phase != VpnState.Phase.Off) {
                    if (!kept || store.tsStored) warn("Signing out of Tailscale isn't finished: its sign-in is still on this phone. Sign out of Tailscale again in a minute.")
                } else {
                    stopVpn(runs && loggedOut == null)?.let { loggedOut = it }
                    if (!whileStopped("turn Tailscale off", forget)) return@finishIdentityChange
                }
            }
            // Off already (only a node left behind): the engine isn't running, so the tailnet still lists this phone.
            tailscaleLeft(if (!listed) null else if (runs) loggedOut else false)
            checkTailscale()
            resetIfEmpty()
        } }.invokeOnCompletion { store.unreserve(gone) } // also when cancelled before it started
        return null
    }

    /**
     * The NetBird server to sign in at (null = NetBird's own) and the name this phone gives it. Both only before signing in:
     * a server knows a phone by its first name. A real change of server drops the old one's exit routes, as signing out does,
     * and is refused while one of them is a default.
     */
    fun setNetbirdServer(url: String?): app.unbraid.data.CarriesDefault? {
        val home = setup.value.home
        if (home.netbirdReady && !home.nbNew || !nbServerChanges(url, home.nbManagementUrl)) return null
        val gone = { s: Setup -> if (nbServerDropsRoutes(url, s.home, s.nbRouteIds)) s.nbRouteIds else emptySet() }
        val drops = gone(setup.value).isNotEmpty()
        if (drops) store.reserve(gone, "NetBird")?.let { return it }
        NbSignIn.cancel()
        try {
            // Looked at again: a sign-in can have finished before the cancel got through.
            store.update { s -> if (s.home.netbirdReady && !s.home.nbNew) s else s.without(gone(s)).let { it.copy(home = it.home.nbServer(url ?: NbSignIn.CLOUD.takeIf { _ -> it.home.nbNew })) } }
        } finally { if (drops) store.unreserve(gone) }
        return null
    }
    fun setNbHost(name: String?) { setHome { if (it.netbirdReady && !it.nbNew) it else it.copy(nbHost = name) } }

    /** Signs in to NetBird with the browser, at the chosen server: for the first time, or again once the server asks for it. */
    fun signInNetbird() { nbSignedInAgain(); NbSignIn.start() }

    /**
     * Signs in to NetBird with setup key [key] at the chosen server; the running engine picks it up on its own. This
     * phone's own key stays when it has one, so it stays the same device there.
     */
    fun setNetbird(key: String) {
        NbSignIn.cancel(); nbSignedInAgain()
        // Nothing changes in the setup, so nothing restarts by itself.
        if (key == setup.value.home.nbSetupKey && vpn.value.nb?.state == "failed") notice.value = "This key is saved already. To try it once more, disconnect and connect again."
        // A first sign-in turns NetBird on; a new key for the one set up keeps the user's choice.
        if (setHome { it.copy(netbird = it.netbird || !it.netbirdReady, nbManagementUrl = it.nbManagementUrl ?: NbSignIn.CLOUD, nbSetupKey = key, nbNew = it.nbNew || !it.netbirdReady,
                nbPrivateKey = it.nbPrivateKey ?: WgKeys.generate().private) }) clearClipboardIf(key)
    }

    /** What an earlier sign-out left to do is of no use once this phone signs in again. */
    private fun nbSignedInAgain() = notice.update { n -> n?.split("\n")?.filter { it != NB_LEFT }?.joinToString("\n")?.ifEmpty { null } }

    /** Why NetBird can't be signed out of now (an exit route of it is a default), or null. */
    fun signOutNetbirdRefused() = setup.value.let { s -> s.refusesRemoving(s.nbRouteIds, "NetBird") }

    /**
     * Turns NetBird off, drops its exit routes (their apps follow the default), forgets this device's NetBird key and
     * removes the device from its server. Refused while an exit route is a default.
     */
    fun signOutNetbird(): app.unbraid.data.CarriesDefault? {
        val gone = { s: Setup -> s.nbRouteIds }
        store.reserve(gone, "NetBird")?.let { return it }
        NbSignIn.cancel()
        val was = setup.value.home
        val saved = try {
            // The server stays chosen, as Tailscale's does: signing in again goes to the same one.
            store.update { s -> s.without(s.nbRouteIds).copy(home = s.home.withoutNetbird().copy(nbManagementUrl = s.home.nbManagementUrl)) }
        } finally { store.unreserve(gone) }
        // Signed out though the save failed (the banner retries it): the rest goes on.
        if (!saved && setup.value.home.netbirdReady) { notice.value = "Couldn't save the change to sign out of NetBird. Try again."; return null }
        store.dropNbMap()
        viewModelScope.launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) { netbirdLeft(was) }
        resetIfEmpty()
        return null
    }

    /** Removes the signed-out device of [was] from its NetBird server; says so when it couldn't, unless no server ever took it. */
    private fun netbirdLeft(was: Home) {
        if (was.netbirdReady && runCatching { Libbox.netbirdSignOut(was.nbManagementUrl, was.nbPrivateKey) }.isFailure && !was.nbNew) warn(NB_LEFT)
    }

    fun signOut() {
        val tailscale = setup.value.tailscale
        val netbird = setup.value.home
        NbSignIn.cancel()
        store.beginIdentityChange()
        viewModelScope.launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) { store.finishIdentityChange {
            val listed = tsListed()
            val loggedOut = stopVpn(tailscale || vpn.value.tsRouting != null)
            // Each account is kept as a pending release before it goes, under one store lock, so a sign-in racing this
            // can't slip in between and be signed out without its release.
            var now = emptyList<Pair<String, String>>()
            if (!whileStopped("sign out") {
                now = store.signOutAll()
            }) return@finishIdentityChange
            form.clear(); formError.clear(); importDraft.clear(); importDraft.siteList = null; dropRules(); listDraft = null
            _signedIn.value = false
            tailscaleLeft(loggedOut.takeIf { listed })
            netbirdLeft(netbird)
            // Released only now: a running tunnel would lose its key while still carrying traffic.
            releasePending()
            now.forEach { (p, blob) -> releaseNow(p, blob) }
        } }
    }

    /** Changes consent on this account only. The VPN observes the account update like a sign-in. */
    fun setProtonCatalogue(provider: app.unbraid.data.ProtonVpn, expect: String, on: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val saved = runCatching { store.replaceAccount(provider.id, expect, provider.withCatalogue(expect, on)) }.getOrDefault(false)
            if (!saved) warn("Couldn't change the Proton server list setting. Try again.")
            else if (on) refreshCountries(provider.id)
        }
    }

    internal suspend fun refreshDirectProton(provider: app.unbraid.data.ProtonVpn, id: String) = withContext(Dispatchers.IO) {
        app.unbraid.data.ProtonDirectory.refresh(store, provider, id)
    }

    fun disconnectProtonDirectory(provider: app.unbraid.data.ProtonVpn, expect: String) {
        viewModelScope.launch(Dispatchers.IO) {
            if (!app.unbraid.data.ProtonDirectory.disconnect(store, provider, expect)) {
                warn("Couldn't disconnect Proton's server list. Try again.")
            }
        }
    }

    /** Each provider's server-list fetch under way or failed ([Fetch]); the picker says "loading" or why, never both. */
    val fetches = MutableStateFlow<Map<String, Fetch>>(emptyMap())

    fun refreshCountries(provider: String = "nord"): kotlinx.coroutines.Job = viewModelScope.launch(Dispatchers.IO) {
        val p = Providers.get(provider) ?: return@launch
        val acc = store.accounts.value[provider] ?: return@launch
        if (p is app.unbraid.data.ProtonVpn && !p.usesCatalogue(acc)) return@launch
        var mine = false
        fetches.update { m -> startFetch(m, provider).also { mine = it != null } ?: m }
        if (!mine) return@launch
        val asked = setup.value
        runCatching { p.countries(acc).ifEmpty { throw app.unbraid.vpn.Fail("No locations returned.") } }.onSuccess { c ->
            fetches.update { it - provider }
            // A restore changed what this list depends on while it loaded (its own refresh was refused): ask again.
            if (provider == Mullvad.id && mullvadCountriesChanged(asked, setup.value)) { refreshCountries(provider); return@onSuccess }
            _countries.update { it + (provider to c) }
            // A fetched list is shown even when its cache can't be written; only a saved one counts as refreshed.
            if (runCatching { store.countries(provider, c) }.isSuccess) refreshed.update { it + 1 }
        }.onFailure { e -> fetches.update { it + (provider to Fetch.Failed(Http.explainList(e, p.name))) } }
    }

    private val groupPlaces = mutableMapOf<Pair<String, String>, NordApi.GroupPlaces>()

    /** Countries offering a Nord specialty group; null if unknown (offline). */
    suspend fun nordGroupPlaces(key: Pair<String, String>): NordApi.GroupPlaces? = groupPlaces[key] ?: withContext(Dispatchers.IO) {
        runCatching { NordApi.groupPlaces(key.first, key.second) }.getOrNull()?.also { groupPlaces[key] = it }
    }


    /**
     * Reads the installed apps again (on every return to the app: the VPN keeps this process, and so this list, alive for
     * days), so new apps can be routed and removed ones drop their route. Only after the installed-apps notice.
     */
    fun refreshApps() { if (disclosed.value) loadApps() }
    @Volatile private var appsAsked = 0

    /** Named observations only, including archives Android still recognizes. Before disclosure no packages are read. */
    internal fun installation(): (String) -> InstallState = if (!disclosed.value) { _ -> InstallState.Unknown }
        else { pkg -> InstallState.read(pm, pkg, includeArchived = true) }

    private fun loadApps() = (++appsAsked).let { n -> viewModelScope.launch {
        val self = getApplication<Application>().packageName
        val listedAt = System.currentTimeMillis()
        val versions = HashMap<String, Long>()
        // A failed read keeps the list's entries and order, but clears their identities.
        val (list, known) = withContext(Dispatchers.IO) {
            runCatching {
                val all = pm.getInstalledApplications(0)
                // Archived apps (Android 15+) are not installed but still known, and come back with a tap: they keep their route.
                val archived = if (android.os.Build.VERSION.SDK_INT >= 35) pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(PackageManager.MATCH_ARCHIVED_PACKAGES)).map { it.packageName to it.isArchived } else emptyList()
                // One query for every app allowed online, not one permission check per app.
                val online = pm.getPackagesHoldingPermissions(arrayOf(android.Manifest.permission.INTERNET), PackageManager.GET_SIGNING_CERTIFICATES)
                online.mapNotNull { info ->
                    val a = info.applicationInfo ?: return@mapNotNull null
                    if (a.packageName == self || a.flags and ApplicationInfo.FLAG_INSTALLED == 0) return@mapNotNull null
                    versions[a.packageName] = info.lastUpdateTime
                    AppInfo(a.packageName, a.loadLabel(pm).toString(), a.flags and ApplicationInfo.FLAG_SYSTEM != 0 && pm.getLaunchIntentForPackage(a.packageName) == null,
                        a.uid, runCatching { AppIdentity.from(info) }.getOrNull(), info.firstInstallTime.takeIf { it > 0 })
                }.sortedBy { it.label.lowercase() } to knownApps(all.map { it.packageName }, archived)
            }.getOrNull()
        } ?: run {
            if (n == appsAsked) _apps.value = apps.value.map { it.copy(identity = null) }
            return@launch
        }
        if (n != appsAsked) return@launch // a newer read is under way (checked and applied here, on the main thread)
        val observedAt = System.currentTimeMillis()
        val online = list.associate { it.pkg to InstallState.Present(it.firstInstallTime, it.identity, observedAt) }
        // Some phones list only part of what's installed. Ask for each missing app by name before dropping its choice.
        val setup = store.setup.value
        val missing = (setup.profiles + setup.live).flatMapTo(HashSet()) { it.apps.keys } - known
        val observed = withContext(Dispatchers.IO) { online + ((missing + setup.waiting) - online.keys).associateWith(installation()) }
        if (n != appsAsked) return@launch
        // An absence in this list cannot prove the app was still absent after a deadline crossed during the read.
        val askNow = installation()
        fun refreshed(now: Setup) = keepKnown(now, known, listedAt, observed = refreshState(setup, now, observed, askNow))
        if (refreshed(store.setup.value) != store.setup.value) store.edit { refreshed(it) }
        iconVersions = versions
        _apps.value = list
        withContext(Dispatchers.IO) { store.refreshAppSigners { online[it]?.identity } }
    } }

    /** A config file picked in a sign-in form, read here so a rotation during a slow read doesn't lose it. */
    fun loadFormFile(uri: android.net.Uri, formKey: String, provider: String) = viewModelScope.launch {
        val mine = reads.merge(provider, 1, Int::plus)!!
        val text = withContext(Dispatchers.IO) { readCapped(getApplication<Application>().contentResolver, uri) }
        if (reads[provider] != mine) return@launch // the form was closed, or another file chosen, meanwhile
        if (text == null) formError[provider] = "Couldn't read that file. Config files can be up to 64 KiB."
        else { form[formKey] = text; formError.remove(provider) }
    }

    /** A QR code read for a sign-in field, here so a rotation during a slow decode doesn't lose it. */
    fun readQr(uri: android.net.Uri?, formKey: String, provider: String, photo: java.io.InputStream?) {
        val mine = reads.merge(provider, 1, Int::plus)!!
        qrJob?.cancel()
        if (uri == null) return
        if (uri == android.net.Uri.EMPTY) { formError[provider] = "No camera app found"; return }
        val previous = form[formKey]
        qrJob = viewModelScope.launch {
            val text = qrReadLock.withLock {
                if (reads[provider] != mine || form[formKey] != previous) return@launch
                withContext(Dispatchers.IO) { if (photo != null) decodeQr(getApplication(), photo) else decodeQr(getApplication(), uri) }
            }
            if (reads[provider] != mine || form[formKey] != previous) return@launch
            if (text.isNullOrBlank()) formError[provider] = "No QR code found in that picture. Try again closer, or type it in."
            else { form[formKey] = text.trim().take(200); formError.remove(provider); formLink.remove(provider); challenge.remove(provider); slotsFull.remove(provider) }
        }.also { job -> job.invokeOnCompletion { photo?.close() } }
    }

    internal var iconVersions by mutableStateOf<Map<String, Long>>(emptyMap())
        private set
    private val icons = LruCache<Pair<String, Long?>, Bitmap>(200)

    suspend fun icon(pkg: String, version: Long?): Bitmap? = icons.get(pkg to version) ?: withContext(Dispatchers.IO) {
        runCatching { pm.getApplicationIcon(pkg).toBitmap(96, 96) }.getOrNull()?.also { icons.put(pkg to version, it) }
    }

    // ---- connection ----

    fun connect() = UnbraidVpn.start(getApplication())
    fun disconnect() = UnbraidVpn.stop(getApplication())
    fun pause(minutes: Int) = UnbraidVpn.pause(getApplication(), minutes)

    // ---- routes ----

    /** Adds a route for [loc] (or reuses one already exiting there) to the profile shown, and returns its id. */
    fun addRoute(loc: Location) = routeAt(loc).also(::keep)

    /** The route exiting at [loc]: an existing one, or a new one. */
    private fun routeAt(loc: Location): String {
        setup.value.routes.firstOrNull { !it.imported && it.loc.ident() == loc.ident() }?.let { return it.id }
        val id = setup.value.newId()
        store.edit { it.copy(routes = it.routes + Route(id, loc, hue = nextHue(it))) }
        return id
    }

    /** Keeps route [id] on the profile shown, which then lists it even while no app uses it. */
    private fun keep(id: String) = store.edit { it.editing(draft) { p -> if (id in p.added) p else p.copy(added = p.added + id) } }

    /**
     * Points route [id] at a provider location, dropping any imported source it had. [blocking], when set, is the
     * provider's own blocking chosen with it: one change, so a connection-limit question answered No leaves both as they were.
     */
    fun setLocation(id: String, loc: Location, blocking: Boolean? = null) = guarded { s ->
        // A route's blocking choice belongs to its provider: another provider starts from its own page.
        s.copy(routes = s.routes.map { if (it.id == id) it.changingLocation(loc) else it })
            .let { n -> if (blocking == null) n else n.blocking(id, blocking) }
    }

    /** A new route for [loc] (or the one already exiting there) for app [pkg], as one change; in the profile being viewed. */
    fun addRouteFor(pkg: String, loc: Location) {
        val identity = currentChoice(pkg, pickerPin(pkg)) ?: return
        val d = draft
        val f = { s: Setup ->
            val r = s.routes.firstOrNull { !it.imported && it.loc.ident() == loc.ident() } ?: Route(s.newId(), loc, hue = nextHue(s))
            // As [assign]: the app chose this route, also when it is the default.
            s.copy(routes = if (r in s.routes) s.routes else s.routes + r).chooseAppRoute(d, pkg, r.id, identity)
        }
        saveAppChoice(d, pkg, identity, f)
    }

    /** Sets the default route of the profile being viewed to [loc] (a route already exiting there, or a new one). */
    fun chooseDefault(loc: Location) { if (draft != null) setDefault(routeAt(loc)) }

    /** A route change that would take a provider over its connection limit, waiting for the user's answer. */
    class LimitAsk(val text: String, val apply: () -> Unit, val share: Pair<String, () -> Unit>?)
    val limitAsk = MutableStateFlow<LimitAsk?>(null)

    /**
     * Saves [f], unless it takes a provider over its limit ([Limits.over]): then nothing changes until the user answers
     * [limitAsk]. With one route of that provider already on a server, it offers to put both routes on that server.
     * [after] runs once [f] is saved, whether at once or on the user's yes.
     */
    private fun guarded(after: () -> Unit = {}, stillValid: () -> Boolean = { true },
                        persist: ((Setup) -> Setup) -> Unit = { store.edit(it); after() }, f: (Setup) -> Setup) {
        val old = setup.value
        val acc = accounts.value
        val o = Limits.over(old, f(old), { Limits.others(it, acc[it]) }) { p -> acc[p]?.let { a -> Providers.get(p)?.limit(a) } } ?: run { persist(f); return }
        val name = Providers.get(o.provider)?.name ?: o.provider
        // Only a route the engine runs as saved has a server worth sharing; checked again when the user answers.
        // Not with a Via of that provider: a route and its own entry on one server would clash, or be refused as the same server.
        val paired = f(old).let { n -> n.activeRoutes.any { r -> r.via != null && (r.loc.provider == o.provider || n.route(r.via)?.loc?.provider == o.provider) } }
        val anchor = old.activeRoutes.singleOrNull { !it.imported && it.loc.provider == o.provider }?.takeIf { a -> !paired && UnbraidVpn.running?.route(a.id)?.loc == a.loc }
        val server = anchor?.let { vpn.value.servers[it.id] }
        limitAsk.value = LimitAsk(Limits.warning(name, o.limit, o.unit, o.n, o.others, o.noFixedCap), { if (stillValid()) persist(f) }, server?.let { sv ->
            Location(o.provider, pinned = sv).label to {
                if (stillValid() && setup.value.route(anchor.id)?.loc == anchor.loc && vpn.value.servers[anchor.id] == sv) {
                    persist { s ->
                        f(s).let { n -> n.copy(routes = n.routes.map { r -> if (!r.imported && r.loc.provider == o.provider && n.activeRoutes.any { it.id == r.id }) r.copy(loc = anchor.loc.copy(pinned = sv)) else r }) }
                    }
                }
            }
        })
    }

    /** Writes the list contents before their rules, and returns the problem for the open sheet. */
    private suspend fun save(texts: List<ListText>, f: (Setup) -> Setup): String? =
        if (withContext(Dispatchers.IO) { store.update(texts, f) }) null
        else "Couldn't save the lists on this phone. Free some space, then try again."

    // ---- own servers ----

    /**
     * Saves the servers together. A [target] ("" new route, "app:<pkg>" or a route id) uses the first one.
     * On a new install the first config gets a route too ([Setup.importFor]). False if not written.
     */
    fun importServers(target: String?, added: List<OwnServer>, subscription: Subscription? = null): Boolean {
        val s = added.first()
        val to = importedTo(target, s)
        val saved = store.update { setup ->
            require(setup.servers.size + added.size <= app.unbraid.data.Backup.MAX_EACH) { "Choose fewer servers." }
            if (subscription == null) setup.copy(servers = setup.servers + added) else {
                require(setup.subscriptions.size < Subscriptions.MAX) { "Keep up to 16 subscriptions. Remove one or turn off Keep and refresh." }
                val via = setup.route(setup.defaultRoute)?.takeIf { it.socks5 == null }?.id
                setup.copy(servers = setup.servers + added, subscriptions = setup.subscriptions + subscription.copy(via = via))
            }
        }
        _signedIn.value = true
        to?.let { useServer(it, s) }
        return saved
    }

    internal fun saveSubscription(sub: Subscription) = store.update { s ->
        s.copy(subscriptions = s.subscriptions.map { if (it.id == sub.id) sub else it })
    }

    internal suspend fun refreshSubscription(sub: Subscription, phone: Boolean): Subscriptions.Plan = withContext(Dispatchers.IO) {
        val before = setup.value
        require(sub in before.subscriptions) { "The subscription changed. Open it again." }
        val via = if (phone) {
            require(vpn.value.phase == VpnState.Phase.Off) { "Choose a running route to refresh." }
            null
        } else sub.via?.takeIf { ListFetch.resolver(it) != null } ?: error("Choose a running route to refresh.")
        val address = requireNotNull(sub.url?.let(Manual::subscription)) { "Enter the subscription address again." }
        Subscriptions.plan(before, sub, Manual.fetchSubscription(address, emptyList(), via = via))
    }

    internal fun applySubscription(plan: Subscriptions.Plan) = store.edit { Subscriptions.apply(it, plan) }

    internal fun removeSubscription(sub: Subscription, removeServers: Boolean): app.unbraid.data.CarriesDefault? {
        var refused: app.unbraid.data.CarriesDefault? = null
        store.edit { s ->
            val ids = s.servers.filter { it.sub == sub.id }.mapTo(mutableSetOf()) { it.id }
            val gone = if (removeServers) s.routes.filter { it.own in ids }.mapTo(mutableSetOf()) { it.id } else emptySet()
            s.removing(gone, sub.name, { refused = it }) {
                val rest = copy(subscriptions = subscriptions.filterNot { it.id == sub.id })
                if (removeServers) ids.fold(rest) { next, id -> next.withoutServer(id) }
                else rest.copy(servers = servers.map { if (it.id in ids) it.copy(sub = null, panel = null) else it })
            }
        }
        if (refused == null) resetIfEmpty()
        return refused
    }

    private fun importedTo(target: String?, s: OwnServer) =
        if (s.relay != null) target else setup.value.importFor(target, alone = store.accounts.value.isEmpty() && draft == null)

    /** What importing [s] for [target] costs that route: its spare. */
    internal fun importLoss(target: String?, s: OwnServer) = setup.value.spareLoss(importedTo(target, s), draft, s.name)

    /**
     * Route [target] exits through saved server [s]; returns the route id. For a new route ("", "app:<pkg>", "default") a
     * route already through [s] is reused, as a provider location's is, instead of adding another.
     */
    fun useServer(target: String, s: OwnServer): String {
        if (refusesServer(target, s)) return ""
        val reuse = setup.value.takeIf { it.route(target) == null }?.serverRoute(s, draft)
            ?: return addImported(target) { setup, r -> setup.served(target, r, s) }
        if (target.startsWith("app:")) assign(target.removePrefix("app:"), reuse) else if (target.isEmpty()) keep(reuse)
        return reuse
    }

    /** Route [r] of [target] on [s] as saved now: a proxy server edited or removed meanwhile never comes back from an older copy. */
    private fun Setup.served(target: String, r: Route, s: OwnServer): Route? =
        (if (s.socks5 == null) s else servers.firstOrNull { it.id == s.id && it.socks5 != null })
            ?.takeIf { it.socks5 == null || allowsLocalProxy(target, it.socks5.packageName) }
            ?.let {
                val old = route(r.id)?.takeIf { old -> old.own == it.id }
                r.copy(wg = it.wg, ovpn = it.ovpn, ss = it.ss, relay = it.relay, socks5 = it.socks5, own = it.id, keyless = it.keyless,
                    spare = old?.spare, moreSpares = old?.moreSpares.orEmpty(), fastest = old?.fastest == true)
            }

    /** Whether [target] can't use saved server [s] now; says why. */
    fun refusesServer(target: String, s: OwnServer): Boolean {
        if (s.relay != null && !setup.value.allowsServerLink(target)) {
            refusal.value = "Clear Via before choosing a server link."
            return true
        }
        if (s.socks5 != null && !setup.value.allowsLocalProxy(target, s.socks5.packageName)) {
            notice.value = "A proxy server can't be used for its own app, websites, lists or Via."
            return true
        }
        // Asked first, so a default that is refused leaves no route behind.
        if (target == "default" && s.socks5 != null) setup.value.let { now ->
            val named = now.viewAs(draft).let { if (it.outside(s.socks5.packageName)) null else s.socks5.packageName }
            if (named != null) { refusal.value = needsDirect(named, draft); return true }
        }
        val now = setup.value
        return now.route(target) != null && now.served(target, now.blankRoute(target), s)?.let { strands(now, now.imported(target, it, alone = false)) } == true
    }

    /**
     * Gives saved server [id], restored without keys, the config [server] the user imported again (named as the prompt left it), and
     * unblocks every route through it. Returns whether the write succeeded; throws if the server can no longer be refilled.
     */
    fun refillServer(id: String, server: OwnServer): Boolean {
        var done = false
        val saved = store.update { s -> s.refilled(id, server)?.also { done = true } ?: s }
        if (!done) throw IllegalStateException("That server changed or was removed. Open its settings again.")
        return saved
    }

    /** Saved proxy servers: the page that adds, edits or confirms one. [target] as for [importServers]; [refill] an existing server's id. */
    fun openProxy(target: String?, refill: String? = null) {
        val d = importDraft
        d.clear()
        val server = refill?.let { id -> setup.value.servers.firstOrNull { it.id == id && it.socks5 != null } ?: return }
        d.refill = refill; d.proxyRefill = server; d.proxyTarget = target; d.proxyProfile = if (target == null) null else draft; d.proxyLive = setup.value.profile
        d.port = server?.socks5?.port?.toString().orEmpty()
        server?.socks5?.takeIf { !server.keyless && !it.needsConfirmation }?.let { d.user = it.username; d.pass = it.password }
        // The app confirmed before, while it is still the one installed; else it is chosen again.
        d.proxyApp = server?.socks5?.let { p -> apps.value.firstOrNull { it.pkg == p.packageName && it.identity?.accepts(p.identity) == true } }
        d.socksOpen = true
        refreshApps()
    }

    /** Set once a proxy server is saved: where it was opened from and its id. */
    internal val proxySaved = MutableStateFlow<Pair<String?, String>?>(null)

    internal fun sharesUid(pkg: String) = runCatching { pm.getPackagesForUid(pm.getPackageUid(pkg, 0))?.size }.getOrNull() != 1

    /** What saving the open proxy page does to its app's own route. */
    internal fun proxyDirect(app: AppInfo) = setup.value.proxyDirect(importDraft.proxyProfile, app, sharesUid(app.pkg))

    /** The first default always needs a listening port. Later saves can skip the check. */
    internal fun submitProxy(shown: ProxyDirect, asDefault: Boolean, check: Boolean) {
        val d = importDraft
        val app = d.proxyApp ?: return
        if (d.proxyChecking) return
        d.resetProxyCheck()
        d.proxyChecking = true
        val old = d.proxyRefill; val target = d.proxyTarget; val profile = d.proxyProfile; val live = d.proxyLive
        val port = d.port.toIntOrNull() ?: 0; val user = d.user; val pass = d.pass
        val name = old?.name ?: Manual.cleanName(app.label, 40).ifEmpty { "Proxy server" }
        viewModelScope.launch {
            d.unlessReplaced({ withContext(Dispatchers.IO) {
                val signer = verifiedAppChoice(disclosed.value, app.identity?.current) { AppIdentity.read(pm, app.pkg) }
                    ?: throw IllegalStateException("The proxy app changed. Choose it again.")
                require(old?.socks5?.let { (it.needsConfirmation || old.keyless) && it.authRequired } != true || user.isNotEmpty()) { "Enter this proxy server's username and password again." }
                val proxy = Socks5Profile(name, "127.0.0.1", port, app.pkg, signer.current, user, pass).checked()
                signer to proxy.takeIf { (!check && !asDefault) || accepts(port) }
            } }) { r ->
                d.proxyChecking = false
                try {
                    val (signer, proxy) = r.getOrThrow()
                    if (proxy == null) { d.proxySilent = true; return@unlessReplaced }
                    val moved = "Another profile is shown now. Open this page again."
                    if (target != null && draft != profile) throw IllegalStateException(moved)
                    // Before anything is written: the app this was opened for is still the one shown.
                    target?.removePrefix("app:")?.takeIf { it != target }?.let { currentChoice(it, pickerPin(it)) ?: throw IllegalStateException("That app changed. Choose its route again.") }
                    val id = old?.id ?: newServerId(setup.value.servers)
                    val server = OwnServer(id, socks5 = proxy)
                    var refused: String? = null
                    val saved = store.update { s ->
                        if (asDefault) {
                            if (s.profile != live || !d.firstProxy(s, signedIn.value, accounts.value.isNotEmpty()))
                                throw IllegalStateException("Your routes changed. Choose a connection again.")
                            val first = s.startWithProxy(server, app.copy(identity = signer), sharesUid(app.pkg), shown)
                                ?: throw IllegalStateException("The proxy app can't go Direct as shown. Choose it again.")
                            if (strands(s, first)) throw IllegalStateException(refusal.value.also { refusal.value = null })
                            return@update first
                        }
                        val next = if (s.profile != live) null else if (old != null) s.refilled(id, server, old) else if (target == null || s.allowsLocalProxy(target, app.pkg)) s.copy(servers = s.servers + server) else null
                        refused = if (next != null) null else if (s.profile != live) moved else if (old != null) "That server changed or was removed. Open its settings again." else "A proxy server can't be used there any more."
                        // Only what the page said: anything else leaves the app's route as it is.
                        val done = if (shown is ProxyDirect.Grant && s.proxyDirect(profile, app.copy(identity = signer), sharesUid(app.pkg)) == shown) next?.goingDirect(profile, app.pkg, signer) else next
                        if (done != null && strands(s, done)) { refused = refusal.value; refusal.value = null }
                        done?.takeIf { refused == null } ?: s
                    }
                    refused?.let { throw IllegalStateException(it) }
                    _signedIn.value = true
                    var landed = target // not the default after all: its own page instead, with the reason
                    if (old == null && !asDefault) setup.value.importFor(target, alone = store.accounts.value.isEmpty() && draft == null)?.let { to ->
                        useServer(to, server).let { route -> if (to == "default" && (route.isEmpty() || !setDefault(route))) landed = null }
                    }
                    if (saved) {
                        val clip = d.proxyClip
                        if (clip != null) runCatching {
                            val cb = getApplication<Application>().getSystemService(android.content.ClipboardManager::class.java)
                            if (cb.proxyText() == clip) cb.clearPrimaryClip()
                        } else d.manualProxyPassword?.let(::clearClipboardIf)
                    }
                    d.clear()
                    proxySaved.value = landed to id
                } catch (e: Exception) { d.error = problem(e) }
            }
        }
    }

    /** Whether something on this phone accepts a connection on [port]; nothing is sent. Not on the main thread. */
    internal fun accepts(port: Int) = runCatching {
        java.net.Socket().use { it.connect(java.net.InetSocketAddress(java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port), 1_000) }
    }.isSuccess

    /** The app of proxy server [s] on Direct in the setup in use, as [shown] was confirmed. */
    internal fun setProxyDirect(s: OwnServer, shown: ProxyDirect) {
        val p = s.socks5 ?: return
        val app = apps.value.firstOrNull { it.pkg == p.packageName } ?: return
        val identity = currentChoice(app.pkg, p.identity) ?: return
        store.update { now -> if (shown is ProxyDirect.Grant && now.proxyDirect(null, app.copy(identity = identity), sharesUid(app.pkg)) == shown) now.goingDirect(null, app.pkg, identity) else now }
    }

    internal fun proxyDirect(s: OwnServer): ProxyDirect = apps.value.firstOrNull { it.pkg == s.socks5?.packageName }
        ?.let { setup.value.proxyDirect(null, it, sharesUid(it.pkg)) } ?: ProxyDirect.Refuse("it isn't in the app list")

    /** Calls and other UDP traffic through proxy server [shown]: turned on only for exactly what was shown. */
    fun setProxyUdp(shown: OwnServer, on: Boolean) { store.update { it.setProxyUdp(shown, on) } }

    /** Route [id] goes through route [via] first (null: straight to its server); the entry may add a tunnel, so the limit is checked. */
    fun setVia(id: String, via: String?, native: Boolean = false) = guarded { s ->
        s.withVia(id, via, native, draft) { refusal.value = it }
    }

    fun editServer(id: String, name: String, junk: Boolean? = null, relay: RelayProfile? = null, ss: SsProfile? = null) =
        Manual.cleanName(name, 40).takeIf { it.isNotEmpty() }?.let { n -> store.edit { it.editedServer(id, n, junk, relay, ss) } }

    private fun Setup.serverName(id: String) = servers.firstOrNull { it.id == id }?.name.orEmpty().ifEmpty { "This server" }

    /** Why saved server [id] can't be removed now (a route using it is a default), or null. */
    fun removeServerRefused(id: String) = setup.value.let { s -> s.refusesRemoving(s.serverRoutes(id), s.serverName(id)) }

    /** Removes a saved server and the routes using it; their apps follow the default route. Refused, changing nothing, while one of them is a default. */
    fun removeServer(id: String): app.unbraid.data.CarriesDefault? {
        var refused: app.unbraid.data.CarriesDefault? = null
        store.edit { s -> s.removing(s.serverRoutes(id), s.serverName(id), { refused = it }) {
            val server = servers.firstOrNull { it.id == id }
            val key = server?.panel?.key
            val rest = withoutServer(id)
            if (key == null) rest else rest.copy(subscriptions = subscriptions.map {
                if (it.id == server?.sub) it.copy(ignored = it.ignored + key) else it
            })
        } }
        if (refused == null) resetIfEmpty()
        return refused
    }

    /**
     * Gives an imported source to a route and returns its id. [target] is "" (new route), "app:<pkg>" (new route for
     * that app) or a route id (replace that route's source). [source] receives the blank route and sets wg/ovpn/ss/tsExit.
     * On an untouched live setup with no provider signed in, a non-proxy import replaces the placeholder route and becomes the default.
     */
    fun addImported(target: String, source: (Route) -> Route) = addImported(target) { _, r -> source(r) }

    /** [source] null: refused, nothing is written and "" returned. */
    private fun addImported(target: String, source: (Setup, Route) -> Route?): String {
        val id = target.takeIf { setup.value.route(it) != null } ?: setup.value.newId()
        var refused = false
        store.edit { s ->
            val blank = s.blankRoute(id)
            val made = source(s, blank)
            val next = made?.let { s.imported(id, it, alone = store.accounts.value.isEmpty() && draft == null) }?.takeIf { !strands(s, it) }
            refused = next == null
            next ?: s
        }
        if (refused) return ""
        if (target.startsWith("app:")) assign(target.removePrefix("app:"), id)
        if (target.isEmpty()) keep(id) // a new route, added to the profile shown
        _signedIn.value = true
        return id
    }

    /** One exit per network in this profile. Keep the route and its name when the same node is picked again. */
    fun addExit(target: String, id: String, name: String, tailscale: Boolean): String? {
        val lock = if (tailscale) tsLock(id) else nbLock(id)
        if (lock != null) return null
        val pkg = target.removePrefix("app:")
        val identity = if (target.startsWith("app:")) currentChoice(pkg, pickerPin(pkg)) ?: return null else null
        val d = draft
        val picked = store.pickExit(target, id, name, d, identity, tailscale) { choice ->
            if (identity != null) saveAppChoice(d, pkg, identity, choice)
            else {
                val change = { s: Setup -> choice(s).let { if (strands(s, it)) s else it } }
                if (d == null && target == "default") guarded(f = change) else store.edit(change)
            }
        } ?: return null
        _signedIn.value = true
        return picked
    }

    /** [tsLock] for NetBird: while a profile not in use is edited, the live route through another NetBird exit node. */
    fun nbLock(id: String) = if (draft == null) null else setup.value.exitsInUse().firstOrNull { it.nbExit != null && it.nbExit != id }

    /**
     * NetBird's saved map ([app.unbraid.data.Store.nbMap]) with the sign-in it belongs to, for while NetBird isn't running.
     * Read and opened off the main thread, again when the sign-in changes or NetBird stops or starts.
     */
    val nbSaved = combine(setup.map { it.home }.distinctUntilChangedBy { it.nbSignedInAs }, vpn.map { it.nb == null }.distinctUntilChanged()) { home, _ -> home }
        .map { home -> home.nbSignedInAs to NbStatus.parse(store.nbMap(home.nbAccount)) } // one snapshot: a map never carries another sign-in's name
        .flowOn(Dispatchers.IO)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), (null to null) to NbStatus())

    /** Skips providers: Tailscale becomes the only network feature. A new install's unusable placeholder route goes (Direct is the default then); routes set up before stay. */
    fun useTailscaleOnly() {
        store.edit { s ->
            val on = s.copy(home = s.home.copy(tailscale = true))
            if (store.accounts.value.isEmpty() && s.untouched) on.copy(routes = emptyList(), defaultRoute = DIRECT) else on
        }
        _signedIn.value = true
    }

    /** [useTailscaleOnly] for NetBird. */
    fun useNetbirdOnly() {
        store.edit { s ->
            val on = s.copy(home = s.home.copy(netbird = true))
            if (store.accounts.value.isEmpty() && s.untouched) on.copy(routes = emptyList(), defaultRoute = DIRECT) else on
        }
        _signedIn.value = true
    }

    /** A saved own server is renamed everywhere it is used. */
    fun renameRoute(id: String, name: String) {
        if (draft != null || builtIn(id)) return
        setup.value.route(id)?.takeIf { it.imported }?.own?.let { editServer(it, name); return }
        store.edit { s -> s.copy(routes = s.routes.map { if (it.id == id) it.renamed(name) else it }) }
    }

    private fun Setup.routeName(id: String) = route(id)?.let { it.name + spareSuffix(it) } ?: "This route"

    /** Why route [id] can't be removed now (it is a default, here or in a saved profile), or null. */
    fun removeRouteRefused(id: String) = setup.value.let { s -> s.refusesRemoving(setOf(id), s.routeName(id)) }

    /** Removes route [id]; its apps follow the default. Refused, changing nothing, while it is a default. */
    fun removeRoute(id: String): app.unbraid.data.CarriesDefault? {
        var refused: app.unbraid.data.CarriesDefault? = null
        store.edit { s -> s.removing(setOf(id), s.routeName(id), { refused = it }) { without(setOf(id)) } }
        return refused
    }

    /**
     * Makes route [id] the default of the profile being viewed (saved only, nothing connects) or of the live setup. Apps
     * that chose a route keep it; [moving] counts how many installed apps follow the default and so move (asked first).
     * Returns false if refused right away ([refusal]); returns true otherwise, though [limitAsk] may still defer a live
     * save and the save re-checks before writing.
     */
    fun setDefault(id: String): Boolean {
        val s = setup.value
        if (strands(s, s.editing(draft) { it.copy(defaultRoute = id) })) return false
        editRoutes { p -> p.copy(defaultRoute = id) }
        return true
    }

    /** How many installed apps would move if route [id] became the default of the profile being viewed: those that follow it. 0 for the same default, or before the app list is read. */
    fun moving(id: String) = setup.value.viewAs(draft).let { s -> if (id == s.defaultRoute) 0 else s.followers(apps.value.map { it.pkg }) }

    /** Why a change wasn't made, shown over any screen. */
    val refusal = store.refusal

    /** Whether [next] would leave a proxy default unusable, every app on it offline, where [now] doesn't: its own app not on Direct, or Android's blocking on. Says so ([refusal]). */
    private fun strands(now: Setup, next: Setup): Boolean {
        if (now.blocksProxyDefault(next, vpn.value.lockdown)) {
            refusal.value = "Android's Block connections without VPN is on, and a proxy server can't be used with it."
            return true
        }
        val was = now.stuckDefaults()
        val (name, pkg) = next.stuckDefaults().entries.firstOrNull { was[it.key] != it.value } ?: return false
        refusal.value = needsDirect(pkg, name)
        return true
    }

    private fun needsDirect(pkg: String, profile: String?) = (apps.value.firstOrNull { it.pkg == pkg }?.label ?: "The proxy app") +
        " must be on Direct, without the DNS filter, while its proxy is the default route" + (if (profile == null) "" else " of $profile") + ". Set it in Rules, or choose another default first."


    /** [f] on the profile being viewed when it isn't the one in use (nothing connects, no limit to check), else live and guarded. */
    private fun editRoutes(f: (app.unbraid.data.Profile) -> app.unbraid.data.Profile) {
        val d = draft
        // Checked as it is saved: a connection-limit question may be answered later.
        val change = { s: Setup -> s.editing(d, f).let { if (strands(s, it)) s else it } }
        val active = setup.value.profile
        if (d != null) store.edit(change) else guarded(stillValid = { appProfile() == active }, f = change)
    }

    // ---- viewing a profile ----

    /** The profile shown on Routes and Apps when it isn't the one in use; null = the one in use (the live setup). */
    // Kept across process death: a picker or sheet restored for a profile not in use must not act on the live setup.
    val viewing = state.getMutableStateFlow<String?>("viewing", null)

    /** Back up and restore; its steps outlive a rotation here. */
    val backup = BackupFlow(this)

    /** After a restore, show the live profile and use the same setup check as on launch. */
    internal fun restored(before: Setup) {
        siteUndo.value = null
        viewing.value = null
        if (store.hasSetup) _signedIn.value = true
        refreshMullvadCountries(before)
    }

    private fun refreshMullvadCountries(before: Setup) {
        if (mullvadCountriesChanged(before, setup.value)) {
            // The previous list no longer fits, even if the new fetch fails.
            _countries.update { it + (Mullvad.id to emptyList()) }
            store.forgetCountries(Mullvad.id)
            refreshCountries(Mullvad.id)
        }
    }
    /** The setup as the viewed profile routes it: what Routes and Apps show. */
    internal val appRoutes = combine(setup, viewing, apps) { s, v, installed ->
        val byName = installed.associateBy { it.pkg }
        AppRoutes(s, v?.takeIf { n -> s.profiles.any { it.name == n } } ?: s.profile,
            installed = { pkg -> byName[pkg]?.let { InstallState.Present(it.firstInstallTime, it.identity) } ?: InstallState.Unknown }) { pkg -> byName[pkg]?.identity }
    }.stateIn(viewModelScope, SharingStarted.Eagerly, AppRoutes(setup.value, draft ?: setup.value.profile) { null })
    /** The viewed profile, if it exists and isn't the one in use: edits go to it alone. */
    private val draft get() = viewing.value?.takeIf { n -> n != setup.value.profile && setup.value.profiles.any { it.name == n } }

    /**
     * Route [id], ready to be changed for the profile being viewed: if the live setup or another profile uses it too, the
     * viewed one gets its own copy first (same exit, new id), so nothing live or elsewhere changes. Otherwise [id] itself.
     */
    fun ownRoute(id: String): String {
        val d = draft ?: return id
        val s = setup.value
        if (s.route(id) == null || !s.sharedRoute(d, id)) return id
        val copy = s.newId()
        store.edit { it.copyRoute(d, id, copy) }
        return copy
    }

    /**
     * Takes route [id] out of the profile being viewed: its apps there follow that profile's default. The route stays for
     * the others; when none lists it, it goes too, as it would be offered nowhere.
     */
    fun dropRoute(id: String) { draft?.let { d -> store.edit { it.dropped(d, id).withoutUnlisted(setOf(id)) } } }

    /** Taking route [id] out of the profile being viewed removes it altogether: no other profile lists it ([Setup.unlisted]). */
    fun dropRemoves(id: String) = draft?.let { d -> setup.value.dropped(d, id).unlisted(setOf(id)).isNotEmpty() } ?: false

    private fun Setup.dropped(d: String, id: String) = editing(d) { p -> p.copy(apps = p.apps.filterValues { v -> v != id }, added = p.added - id, sites = p.sites.filterValues { v -> v != id }, rules = p.rules.filter { r -> r.to != id }) }

    /**
     * While a profile not in use is edited: the live route through another Tailscale exit node, which keeps [ip] from
     * being chosen (Tailscale uses one exit node at a time, and the live one must not change before Use).
     */
    fun tsLock(ip: String) = if (draft == null) null else setup.value.exitsInUse().firstOrNull { it.tsExit != null && it.tsExit != ip }

    /** Shows profile [name] without using it: nothing reconnects until [useProfile]. */
    fun view(name: String?) { viewing.value = name?.takeIf { it != setup.value.profile } }

    /** Profile [name]'s tab tapped: the one in use is picked again (it holds on this network, [useProfile]); another is shown. */
    fun choose(name: String) { if (name == setup.value.profile) useProfile(name) else view(name) }

    // ---- profiles ----

    /** The activity checks open forms before acting on a widget request. */
    internal val routesWanted = MutableStateFlow<app.unbraid.RoutesRequest?>(null)
    val switching = Profiles.switching
    val switchFailed = Profiles.refused

    /** Switching to profile [name] now would lose the setup in use (no profile holds it): ask whether to save it first. */
    fun switchLoses(name: String) = setup.value.let { s -> s.loose && s.profiles.any { it.name == name && it.ready } }

    /**
     * Switches to profile [name]; [then] runs once it is saved (at once, or after the user's yes to a provider's limit).
     * With [keepAs] (the user chose Save), a setup in use that no profile holds is first saved as that profile. False,
     * changing nothing, when it can't be: [MAX_PROFILES] already, or [keepAs] names [name] itself.
     */
    fun useProfile(name: String, keepAs: String? = null, then: () -> Unit = {}): Boolean {
        switchFailed.value = null
        val s = setup.value
        val p = s.profiles.firstOrNull { it.name == name } ?: return true
        // Picking the profile in use counts too: it stays on this network.
        if (s.profile == name) { viewing.value = null; app.unbraid.vpn.AutoSwitch.pickedByHand(); then(); return true }
        // An empty profile can't be used yet: it is shown, to be given a default route.
        if (!p.ready) { viewing.value = name; return true }
        if (strands(s, s.use(name, keepAs))) return true
        if (keepAs != null && s.loose && s.use(name, keepAs).profile != name) return false
        // Only once it switched: a switch confirmed later may find no room left to keep the setup, and then changes nothing.
        guarded({ if (setup.value.profile == name) {
            if (s.profile == null) {
                val kept = setup.value.profiles.firstOrNull { it.name.equals(keepAs, ignoreCase = true) }?.name
                siteUndo.value = siteUndo.value?.moved(null, kept)
            }
            viewing.value = null; app.unbraid.vpn.AutoSwitch.pickedByHand(); Profiles.started(name); then()
        } }) { it.use(name, keepAs) }
        return true
    }

    /**
     * A new profile [raw]: with none in use, the current setup saved as it and in use (nothing reconnects); otherwise a
     * copy of the current setup, or [empty], shown but not in use.
     */
    fun newProfile(raw: String, empty: Boolean) {
        val first = setup.value.profile == null && !empty
        var added: String? = null
        store.edit { s ->
            val n = s.profileName(raw)?.takeIf { s.profiles.size < MAX_PROFILES } ?: return@edit s
            if (s.profile == null && !empty) s.saveAs(n) else { added = n; s.add(n, empty) }
        }
        if (first) setup.value.profile?.let { siteUndo.value = siteUndo.value?.moved(null, it) }
        viewing.value = added
    }

    fun renameProfile(old: String, name: String) {
        store.edit { s -> s.profileName(name, except = old)?.let { s.rename(old, it) } ?: s }
        if (setup.value.profiles.any { it.name == old }) return
        siteUndo.value = siteUndo.value?.moved(old, name.trim())
        // A switch by network already decided follows the new name. Renamed while shown: keep showing it under its new name.
        app.unbraid.vpn.AutoSwitch.renamed(old, name.trim())
        if (viewing.value == old) viewing.value = name.trim()
    }

    /** On [kind] of network ([app.unbraid.data.NET_KINDS]) the app switches to profile [name] by itself; null = it doesn't switch. */
    fun setOnNet(kind: String, name: String?) { store.edit { s -> s.copy(onNet = if (name == null) s.onNet - kind else s.onNet + (kind to name)) }; app.unbraid.vpn.AutoSwitch.ruleEdited(kind) }

    /**
     * On the Wi-Fi called [wifi] (as [app.unbraid.data.wifiRuleName] keeps it) the app switches to profile [name] by itself;
     * null = that name has no profile of its own. False when the name can't be a rule or the list is full.
     */
    fun setOnWifi(wifi: String, name: String?): Boolean {
        val key = app.unbraid.data.wifiRuleName(wifi) ?: return false
        if (name != null && key !in setup.value.onWifi && setup.value.onWifi.size >= app.unbraid.data.MAX_WIFI_RULES) return false
        store.edit { s -> s.copy(onWifi = if (name == null) s.onWifi - key else s.onWifi + (key to name)) }
        app.unbraid.vpn.AutoSwitch.wifiRuleEdited(key)
        return true
    }

    /** Turns switching by Wi-Fi name on or off; the names and their profiles are kept either way. */
    fun setPerWifi(on: Boolean) {
        if (setup.value.perWifi == on) return
        store.edit { it.copy(perWifi = on) }
        app.unbraid.vpn.AutoSwitch.perWifiTurned(setup.value.onWifi.keys)
    }

    fun forgetProfile(name: String) {
        store.edit { it.forget(name) }
        if (setup.value.profiles.none { it.name == name }) siteUndo.value = siteUndo.value?.moved(name, null)
        app.unbraid.vpn.AutoSwitch.deleted(name)
        if (viewing.value == name) viewing.value = null
    }
    fun moveProfile(name: String, by: Int) = store.edit { it.move(name, by) }

    /** App [pkg] chose route [routeId] (the default too: it stays there when the default changes); null = it follows the default. */
    internal fun assign(pkg: String, routeId: String?, displayedPin: String? = pickerPin(pkg), profileName: String? = appProfile()) {
        if (profileName != appProfile()) return
        if (routeId != null && setup.value.route(routeId)?.socks5?.packageName == pkg) {
            notice.value = "The proxy app needs its own unfiltered Direct route."
            return
        }
        val identity = if (routeId == BLOCK) null else currentChoice(pkg, displayedPin) ?: return
        val d = draft
        val change = { s: Setup -> s.chooseAppRoute(d, pkg, routeId, identity) }
        saveAppChoice(d, pkg, identity, change)
    }

    private fun saveAppChoice(d: String?, pkg: String, identity: AppIdentity?, choice: (Setup) -> Setup) {
        // Checked as it is saved: a connection-limit question may be answered later.
        val change = { s: Setup -> choice(s).let { if (strands(s, it)) s else it } }
        val active = setup.value.profile
        if (d != null) store.edit(change) else guarded(stillValid = {
            appProfile() == active && (identity == null || currentChoice(pkg, identity.current) != null)
        }, f = change)
    }

    /** A picker may outlive a package replacement or process death. Bind its choice to the app that opened it. */
    internal fun appPicker(a: AppInfo, profileName: String?): String? {
        if (profileName != appProfile()) return null
        val identity = currentChoice(a.pkg, a.identity?.current) ?: return null
        pickerApp.value = arrayOf(a.pkg, identity.current, profileName.orEmpty())
        return "app:${a.pkg}"
    }

    private fun appProfile() = draft ?: setup.value.profile
    private fun pickerPin(pkg: String) = pickerApp.value?.takeIf { it.firstOrNull() == pkg && it.getOrNull(2) == appProfile().orEmpty() }?.getOrNull(1)

    private fun currentChoice(pkg: String, displayedPin: String?): AppIdentity? {
        verifiedAppChoice(disclosed.value, displayedPin) { AppIdentity.read(pm, pkg) }?.let { return it }
        android.widget.Toast.makeText(getApplication(), "Couldn't verify this app. Check the app list and choose its route again.", android.widget.Toast.LENGTH_LONG).show()
        refreshApps()
        return null
    }

    internal fun appFilter(a: AppInfo, through: Boolean) {
        val identity = currentChoice(a.pkg, a.identity?.current) ?: return
        store.update { s ->
            if (s.apps[a.pkg] != DIRECT || !identity.accepts(s.appSigners[a.pkg])) s
            else s.copy(prefs = s.prefs.copy(filter = s.prefs.filter.let { f ->
                f.copy(apps = if (through == f.directApps) f.apps - a.pkg else f.apps + (a.pkg to through))
            })).let { next -> if (strands(s, next)) s else next }
        }
    }

    /** Website [site] ([app.unbraid.data.Sites.clean]) goes through route [routeId] in the profile being viewed, whatever app opens it; null = no route of its own. */
    fun site(site: String, routeId: String?) {
        if (routeId != null && setup.value.route(routeId)?.socks5 != null) return
        editRoutes { p -> p.copy(sites = if (routeId == null) p.sites - site else p.sites + (site to routeId)) }
    }

    private suspend fun waitForUndo() {
        val baseline = 10_000
        val manager = getApplication<Application>().getSystemService(AccessibilityManager::class.java)
        val timeout = manager?.getRecommendedTimeoutMillis(baseline, AccessibilityManager.FLAG_CONTENT_TEXT or AccessibilityManager.FLAG_CONTENT_CONTROLS) ?: baseline
        delay(timeout.toLong())
    }

    internal val appUndo = MutableStateFlow<AppUndo?>(null)

    internal fun chooseTile(app: AppInfo, routes: AppRoutes, choice: String?) {
        val before = setup.value
        assign(app.pkg, choice, app.identity?.current, routes.profileName)
        val accepted = setup.value
        if (before === accepted || before !== routes.saved) return
        val offer = routes.undoFor(app, accepted) ?: return
        appUndo.value = offer
        viewModelScope.launch { waitForUndo(); appUndo.compareAndSet(offer, null) }
    }

    internal fun undoApp(offer: AppUndo) {
        if (appUndo.compareAndSet(offer, null) && offer.current(setup.value))
            assign(offer.pkg, offer.previous, offer.pin, offer.profileName)
    }

    internal val siteUndo = MutableStateFlow<SiteImport.Batch?>(null)

    internal fun blockSites(names: Set<String>, target: String?): Boolean {
        if ((viewing.value ?: setup.value.profile) != target) return false
        val batch = SiteImport.Batch(target, names)
        var added = false
        editRoutes { p -> batch.add(p).also { added = it !== p } }
        if (!added || store.unreadable.value) return false
        siteUndo.value = batch
        viewModelScope.launch { waitForUndo(); siteUndo.compareAndSet(batch, null) }
        return true
    }

    internal fun undoSites(batch: SiteImport.Batch) {
        if (batch.into(viewing.value ?: setup.value.profile) && siteUndo.compareAndSet(batch, null)) store.edit(batch::undo)
    }

    // ---- lists ----

    internal var listDraft by mutableStateOf<ListDraft?>(null)
    /** Lists being read or downloaded for a profile; null = none. */
    internal val listAdd = MutableStateFlow<ListAdd?>(null)
    private var listJob: kotlinx.coroutines.Job? = null
    private val listTurn = kotlinx.coroutines.sync.Mutex()

    /** Changes the list rules of the profile being viewed. */
    internal fun editRules(f: (List<ListRule>) -> List<ListRule>) = editRoutes { p -> p.copy(rules = f(p.rules)) }
    /** Saves the order a rule was dragged to, only while [profile] is still the one the rules are changed for and they stand as they did [before]. */
    internal fun orderRules(profile: String?, before: List<ListRule>, order: List<String>) {
        if (appProfile() == profile) editRules { it.reordered(before, order) }
    }
    internal fun editList(id: String, f: (RuleList) -> RuleList) = store.edit { s -> s.copy(lists = s.lists.map { if (it.id == id) f(it) else it }) }
    internal fun renameList(id: String, name: String) {
        val n = name.trim()
        if (n.isNotEmpty() && setup.value.lists.any { it.id == id && it.name != n }) store.edit { s -> s.copy(lists = s.lists.map { l -> if (l.id == id) l.copy(name = s.lists.filter { it.id != id }.freeName(n)) else l }) }
    }
    /** Its rules go with it, in every profile, and so does an update under way. */
    internal fun deleteList(id: String) { dropRules(); store.edit { s -> s.copy(lists = s.lists.filter { it.id != id }) } }

    /** Reads or downloads what [add] holds, then adds it all together. Where one can't be had, the rest waits for an answer: try again, or go on without it. */
    internal fun addRules(add: ListAdd) {
        if (listAdd.value?.saving == true || add.saved || add.at >= 0) return
        reaching(add.via.takeIf { add.rules.any { it.url != null } }) {
            listAdd.value = add
            add.at = 0
            add.problem = null
            add.failed.clear()
            val s = setup.value
            val name = draft
            // Before anything is downloaded.
            withContext(Dispatchers.Default) { s.noRoom(name, add.rules) }?.let { add.at = -1; add.problem = it; return@reaching }
            if (add.rules.any { it.url != null }) connecting(add.via)
            for ((i, r) in add.rules.withIndex()) {
                if (i in add.ready) continue
                add.at = i
                try { add.ready[i] = withContext(Dispatchers.IO) { readyRule(r, add) } }
                catch (e: kotlinx.coroutines.CancellationException) { throw e }
                catch (e: Exception) { add.failed[i] = Redact.message(e, "Couldn't read this list.") }
            }
            add.at = -1
            if (add.failed.isEmpty()) saveRules(add)
        }
    }

    /** Runs [job] instead of the one before it. A route [via] nothing uses is connected for it, within its provider's limit, and goes down however it ends. */
    private fun reaching(via: String?, job: suspend () -> Unit) {
        val idle = via != null && setup.value.copy(testing = emptySet(), fetching = null).activeRoutes.none { it.id == via }
        val start = {
            listJob?.cancel()
            // The one before ends first, and takes its route down.
            listJob = viewModelScope.launch { listTurn.withLock {
                try { if (idle) store.update { it.copy(fetching = via) }; job() }
                finally { if (setup.value.fetching != null) store.update { it.copy(fetching = null) } }
            } }
        }
        if (idle) guarded(after = start) { it.copy(fetching = via) } else start()
    }

    /** Waits until route [via] can carry a download; the download itself says so when it can't. */
    private suspend fun connecting(via: String?) { if (via != null) withTimeoutOrNull(45_000) { while (ListFetch.resolver(via) == null) delay(250) } }

    private suspend fun readyRule(r: NewRule, add: ListAdd): ReadyRule {
        if (r.udp443) return ReadyRule(r, null)
        val got = r.url?.let { ListFetch.get(add.via ?: error("Connect first, then try again."), it) }
        val terms = if (got != null) ListUpdate.read(got.body ?: error("The list didn't arrive in full. Try again.")) else r.terms!!
        val held = ListUpdate.held(terms.copy(noResolve = terms.noResolve || r.noResolve))
        return ReadyRule(r, held.list(newListId(setup.value.lists), r.name.trim().asServerName(), r.url, r.ref, add.via.takeIf { r.url != null }, add.auto && r.url != null, got?.etag, System.currentTimeMillis()), held.text)
    }

    /** Adds what is ready to the profile it was started for. */
    internal fun saveRules(add: ListAdd) {
        if (listAdd.value !== add || add.saving || add.at >= 0) return
        val ready = add.ready.toSortedMap().values.toList()
        val d = draft
        val change = { s: Setup -> s.withRules(d, ready).copy(fetching = null) }
        add.problem = if (appProfile() != add.profile) "The profile changed. Close this and add the lists again." else Lists.tooMany(change(setup.value))
        if (add.problem != null) return
        val stillValid = { listAdd.value === add && !add.saving && add.at < 0 && appProfile() == add.profile }
        val persist: ((Setup) -> Setup) -> Unit = { apply ->
            add.saving = true
            viewModelScope.launch {
                try { add.problem = save(ready.mapNotNull { it.text }, apply) }
                finally { add.saving = false }
                if (add.problem == null) {
                    add.saved = true
                    dropRules()
                    listDraft = null
                }
            }
        }
        if (d != null) persist(change) else guarded(stillValid = stillValid, persist = persist, f = change)
    }

    /** A sheet about lists is closed: what it was waiting for is dropped. */
    internal fun dropRules() {
        if (listAdd.value?.saving == true) return
        listJob?.cancel(); listAdd.value = null; listAsked = null
    }

    /** The list asked for again last, and what came of it; null while it is being asked for. */
    internal var listAsked by mutableStateOf<Pair<String, String?>?>(null)

    /** Asks for a list again through [via]. */
    internal fun updateList(id: String, via: String?) = reaching(via) {
        listAsked = id to null
        var said: String? = null
        try {
            connecting(via)
            said = when (withContext(Dispatchers.IO) { ListUpdate.refresh(store, id) }) {
                true -> "Updated"
                false -> "No changes since the last time"
                null -> null
            }
        } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { said = Redact.message(e, "Couldn't update this list. The saved one stays in use.") }
        finally { listAsked = said?.let { id to it } }
    }

    /** Opens a file of rules into [d]: text and JSON of any kind [pasted] reads, sing-box's compiled list, or a .dat file by its categories. */
    internal fun openRules(d: ListDraft, uri: android.net.Uri) {
        d.busy = true; d.read = null; d.dat = null; d.picked = emptyList(); d.problem = null
        viewModelScope.launch {
            val cr = getApplication<Application>().contentResolver
            val (name, read, dat) = withContext(Dispatchers.IO) {
                val name = runCatching { cr.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null } }.getOrNull() ?: "the file"
                try {
                    if (name.endsWith(".dat", true)) Triple(name, null, cr.openInputStream(uri)!!.use(RuleDat::categories))
                    else {
                        val body = cr.openInputStream(uri)!!.use { it.readNBytes(LIST_FILE + 1) }
                        require(body.size <= LIST_FILE) { "Choose a smaller file. Rules and lists can be up to 4 MiB." }
                        Triple(name, if (ListUpdate.compiled(body)) Pasted.One(ListUpdate.read(body)) else pasted(body.toString(Charsets.UTF_8)), null)
                    }
                } catch (e: Exception) { Triple(name, Pasted.Bad(fileProblem(e)), null) }
            }
            d.file = name
            d.read = read ?: if (dat == null) Pasted.Bad("That file is empty.") else null
            d.dat = dat?.let { uri to it }
            d.busy = false
        }
    }

    private fun fileProblem(e: Throwable) = if (e is java.io.IOException) "Couldn't read that file." else Redact.message(e, "Couldn't read that file.")

    /** The ticked categories of [d]'s .dat file, each a list of its own going [to] one place. */
    internal fun addFromDat(d: ListDraft, uri: android.net.Uri, to: String) {
        val names = d.picked
        d.busy = true; d.problem = null
        viewModelScope.launch {
            val read = withContext(Dispatchers.IO) { runCatching { getApplication<Application>().contentResolver.openInputStream(uri)!!.use { RuleDat.read(it, names.toSet()) } } }
            d.busy = false
            if (listDraft !== d) return@launch // closed or replaced meanwhile
            read.fold({ all -> addRules(ListAdd(names.mapNotNull { n -> all[n]?.let { NewRule(n, to, terms = it) } }, null, false, d.profile)) }, { e -> d.problem = fileProblem(e) })
        }
    }

    /** Opens a list of the user's own in the editor. */
    internal suspend fun openOwnList(id: String): Boolean {
        val l = setup.value.lists.firstOrNull { it.id == id } ?: return false
        val text = withContext(Dispatchers.IO) { runCatching { store.lists.read(l)?.let { b -> listOfNotNull(b.names, b.ips).joinToString("\n") { RuleImport.list(it).copy(noResolve = b.noResolve).lines() } } }.getOrNull() }
        if (text == null || text.length > LIST_FIELD) { refusal.value = "This list is too long to edit here. Delete it and add a new one."; return false }
        listDraft = ListDraft(appProfile(), text, id, l.name)
        return true
    }

    /** Own list [id] with new contents, everywhere it is used. */
    internal fun saveOwnList(d: ListDraft, id: String, name: String, terms: Terms) {
        if (listDraft !== d || d.busy) return
        d.busy = true; d.problem = null
        viewModelScope.launch {
            try {
                val held = withContext(Dispatchers.IO) { runCatching { ListUpdate.held(terms) } }
                if (listDraft !== d) return@launch
                val new = held.getOrElse { d.problem = Redact.message(it, "Couldn't save this list."); return@launch }
                val change = { s: Setup -> s.copy(lists = s.lists.map { if (it.id == id) new.list(id, s.lists.filter { l -> l.id != id }.freeName(name), null, null, null, false, null, 0) else it }) }
                d.problem = Lists.tooMany(change(setup.value)) ?: save(listOf(new.text), change)
                if (d.problem == null && listDraft === d) listDraft = null
            } finally { d.busy = false }
        }
    }

    /** App [a] gives up its own route and follows the default of the profile being viewed. */
    internal fun followDefault(a: AppInfo, profileName: String?) = assign(a.pkg, null, a.identity?.current, profileName)

    /** Route [id]'s own blocking choice; one equal to its provider page's is dropped, so the route follows the page again. */
    fun setFilter(id: String, on: Boolean) = store.update { it.blocking(id, on) }

    /** One setting on [provider]'s page. */
    fun setOpt(provider: String, key: String, value: String) {
        val before = setup.value
        val saved = store.update { s -> s.copy(opts = s.opts + (provider to (s.opts[provider].orEmpty() + (key to value)))) }
        if (saved && changesCountries(provider, key)) refreshMullvadCountries(before)
    }

    fun setFavorite(loc: Location, on: Boolean) = store.edit { s ->
        val favorite = if (on) loc.asFavourite() else loc
        val key = favorite.favKey()
        val others = s.favorites.filterNot { it.favKey() == key }
        s.copy(favorites = if (on) others + favorite else others)
    }

    // Privacy and protection settings wait for the disk, as setHome does: a restart must never bring back an older one.
    fun setPrefs(f: (Prefs) -> Prefs) { store.update { s -> s.copy(prefs = f(s.prefs)).let { if (strands(s, it)) s else it } } }

    /** Statistics on or off; while off nothing is recorded (the app's observer starts and stops the collector). */
    fun setStats(on: Boolean) = setPrefs { it.copy(stats = on) }

    /** Erases all statistics and the engine's record of looked-up domains. Recording, if on, carries on from now. */
    fun deleteStats() { Stats.delete(); UnbraidVpn.forgetLookups(getApplication()) }
    fun setHome(f: (Home) -> Home) = store.update { it.copy(home = f(it.home)) }

    fun importHomeWireGuard(text: String): String? = runCatching {
        val p = WgConf.parse(text, "Home")
        if (setHome { it.copy(wg = p) }) clearClipboardIf(text)
        null
    }.getOrElse { it.message ?: "Not a WireGuard config" }

    // Last in the class: the work started here runs on other threads and uses properties above, which must be set first.
    init {
        // Catalogs are multi-MB: refreshed once a day, not on every launch (the picker refreshes an empty one itself).
        store.accounts.value.keys.filterNot(store::countriesFresh).forEach(::refreshCountries)
        if (setup.value.routes.any { (it.wg != null || it.ovpn != null || it.ss != null) && it.own == null }) store.edit(Setup::withImportedServers)
        // Device slots a sign-out couldn't release, maybe because the app closed first: tried again when due.
        releasePending()
    }
}

/** A backup brings exit routes but no control server. Keep them on the first choice, before any node or key. */
internal fun tsServerDropsRoutes(url: String?, home: Home, stored: Boolean, tsRoutes: Set<String>) =
    !TsLogin.sameServer(url, home.tsControlUrl) && (home.tsControlUrl != null || stored || home.tsAuthKey != null) && tsRoutes.isNotEmpty()

/** Whether [url] is another NetBird server than [current]; null is NetBird's own, however it was saved. */
internal fun nbServerChanges(url: String?, current: String?) = !(url ?: NbSignIn.CLOUD).trimEnd('/').equals((current ?: NbSignIn.CLOUD).trimEnd('/'), ignoreCase = true)

/** A server remembered after sign-out doesn't own the exit routes a backup brought. */
internal fun nbServerDropsRoutes(url: String?, home: Home, nbRoutes: Set<String>) = home.netbirdReady && nbServerChanges(url, home.nbManagementUrl) && nbRoutes.isNotEmpty()

/** The routes through a Tailscale exit node, and those through a NetBird one. */
internal val Setup.tsRouteIds: Set<String> get() = routes.filter { it.tsExit != null }.mapTo(HashSet()) { it.id }
internal val Setup.nbRouteIds: Set<String> get() = routes.filter { it.nbExit != null }.mapTo(HashSet()) { it.id }

/** What tells one NetBird sign-in from another without hashing [Home.nbAccount] on every screen update. */
internal val Home.nbSignedInAs get() = nbManagementUrl to nbPrivateKey
