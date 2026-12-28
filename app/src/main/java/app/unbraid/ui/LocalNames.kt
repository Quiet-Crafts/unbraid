package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.unbraid.APP
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsDns
import app.unbraid.vpn.VpnState

/**
 * Local names (issue 10): the user's own DNS rules (one per name ending), and the tailnet's and the NetBird network's own
 * split DNS rules ("From your tailnet", "From your NetBird network"). Names ending in [DnsRule.names] are answered by [DnsRule.server], through
 * [DnsRule.via]. [app.unbraid.data.DnsRules] decides what a setup may hold and what the compiler runs ([DnsRules.all]);
 * this file says what the page, its two sheets and the entrances say about those rules, and saves them where the filter
 * settings go.
 */

/** A rule's row and its state when nothing stands in its way. */
internal const val APPLIED = "Applied"

/** A row while unbraid itself isn't on: the names wait for it, so nothing about them is broken. */
internal const val WAITING = "Applied when $APP is on"

/** How a tunnel is named in a row, in a sheet and in its words. */
internal fun viaName(via: String) = when (via) { "wg" -> "Home WireGuard"; DnsRules.VIA_NB -> "NetBird"; else -> "Tailscale" }

/** The tunnels this phone has to answer local names with, in the order the sheets offer them. */
internal fun homeTunnels(setup: Setup): List<String> = listOfNotNull("ts".takeIf { setup.home.tailscale }, DnsRules.VIA_NB.takeIf { setup.home.netbird && setup.home.netbirdReady }, "wg".takeIf { setup.home.wg != null })

/**
 * Whether [via]'s tunnel answers right now: it is set up on this phone, [APP] is on, and, for Tailscale and NetBird, it runs.
 * The same facts the Tailscale page and Local & home access read ([VpnState.phase], [VpnState.tsState]).
 */
internal fun answering(via: String, setup: Setup, vpn: VpnState): Boolean = when (via) {
    "wg" -> setup.home.wg != null && vpn.phase == VpnState.Phase.On
    DnsRules.VIA_NB -> setUp(via, setup) && vpn.phase == VpnState.Phase.On && vpn.nb?.running == true
    else -> setup.home.tailscale && vpn.phase == VpnState.Phase.On && vpn.tsState == "Running"
}

/** Whether [via] is a tunnel this phone has at all, whether or not it answers right now. */
internal fun setUp(via: String, setup: Setup) = via in homeTunnels(setup)

/**
 * Whether [via]'s tunnel is coming up rather than gone: it is set up on this phone, [APP] is on, and Tailscale hasn't
 * reported Running yet — no state, "NoState" or "Starting", as it is for the seconds after every rule change restarts the
 * engine ([tailscaleSub]'s own reading). The home WireGuard has no state of its own, so it never is.
 */
internal fun starting(via: String, setup: Setup, vpn: VpnState): Boolean =
    via != "wg" && setUp(via, setup) && vpn.phase == VpnState.Phase.On &&
        if (via == DnsRules.VIA_NB) vpn.nb == null || vpn.nb.state == "starting" && !vpn.nb.retrying else vpn.tsState.isNullOrEmpty() || vpn.tsState == "Starting" || vpn.tsState == "NoState"

/**
 * Why [rule] doesn't answer now, in the row's own words, or [APPLIED] when it does. A tunnel gone from this phone says it
 * isn't set up; a server that doesn't lie where its tunnel reaches says that; while unbraid itself isn't on, the rule only
 * waits for it ([WAITING]) and nothing is wrong with it; and a tunnel that is there but down says it is off, unless it is
 * still coming up ([starting]) and says that instead.
 */
internal fun ruleState(rule: DnsRule, setup: Setup, vpn: VpnState): String = when {
    Compiler.nbFirst(setup.home, rule.names, Compiler.tsDomains(setup.home, vpn.tsSuffix)) -> NB_ALREADY
    setup.home.tailscale && Compiler.tsDomains(setup.home, vpn.tsSuffix).any { Sites.under(rule.names, it) } -> TS_ALREADY
    !setUp(rule.via, setup) -> "${viaName(rule.via)} isn't set up, these names won't resolve"
    !DnsRules.placeable(rule, setup) || outsideNetbird(rule, vpn) -> "Not applied: ${rule.server} isn't reached through ${viaName(rule.via)}"
    else -> liveState(rule.via, setup, vpn)
}

/** NetBird runs, and none of its networks has [rule]'s server. Private addresses never go to an exit node. */
private fun outsideNetbird(rule: DnsRule, vpn: VpnState) =
    rule.via == DnsRules.VIA_NB && vpn.nb?.running == true && vpn.nb.networks.all.none { Compiler.within(rule.server, it) }

/**
 * A rule that can run, as it stands now: waiting for unbraid ([WAITING]), its tunnel coming up or off, or [APPLIED]. A
 * tunnel that is starting isn't said to be off: it comes back on its own.
 */
private fun liveState(via: String, setup: Setup, vpn: VpnState) = when {
    vpn.phase != VpnState.Phase.On -> WAITING
    starting(via, setup, vpn) -> "${viaName(via)} is starting"
    via == DnsRules.VIA_NB && vpn.nb?.retrying == true -> "$NB_UNREACHED, these names won't resolve"
    !answering(via, setup, vpn) -> "${viaName(via)} is off, these names won't resolve"
    else -> APPLIED
}

private const val NB_UNREACHED = "NetBird can't reach its server yet"

/** One rule's sub line: what answers those names, through what, then whether it applies. */
internal fun ruleLine(rule: DnsRule, setup: Setup, vpn: VpnState) = when (val state = ruleState(rule, setup, vpn)) {
    NB_ALREADY, TS_ALREADY -> state
    else -> "Answered by ${rule.server} through ${viaName(rule.via)} · $state"
}

/**
 * The Edit sheet's accent line: why the names won't resolve through [via] — the tunnel picked in THROUGH, not the saved
 * rule's — right now, or null when there is nothing to warn about. A tunnel this phone no longer has won't answer at all;
 * one that is off comes back, and one that is coming up comes back on its own. While unbraid itself isn't on, nothing is
 * said: the names wait for it, as their row says.
 */
internal fun tunnelNote(via: String, names: String, setup: Setup, vpn: VpnState): String? = when {
    !setUp(via, setup) -> "${viaName(via)} isn't set up. Names ending in $names won't resolve."
    vpn.phase != VpnState.Phase.On || starting(via, setup, vpn) -> null
    via == DnsRules.VIA_NB && vpn.nb?.retrying == true -> "$NB_UNREACHED. Names ending in $names won't resolve until it does."
    !answering(via, setup, vpn) -> "${viaName(via)} is off. Names ending in $names won't resolve until it is on again."
    else -> null
}

/**
 * Routes in [setup] that currently have no tunnel, matching the compiler's `refused` set as far as the UI can see:
 * keyless restores, stuck providers while connected, unconfirmed or inside-VPN local proxies, broken Via chains and
 * 2-hop Via routes whose entry has no tunnel.
 */
internal fun unusableRoutes(setup: Setup, vpn: VpnState): Set<String> {
    val direct = setup.routes.mapNotNullTo(HashSet()) { r ->
        val noTunnel = r.keyless ||
            (!r.imported && vpn.phase == VpnState.Phase.On && r.loc.provider in vpn.stuck) ||
            (r.socks5 != null && (r.socks5.needsConfirmation || !setup.outside(r.socks5.packageName))) ||
            setup.viaProblem(r) != null
        r.id.takeIf { noTunnel }
    }
    if (direct.isEmpty()) return direct
    val viaBlocked = setup.routes.mapNotNull { r -> r.id.takeIf { r.via != null && r.via in direct } }
    return if (viaBlocked.isEmpty()) direct else direct + viaBlocked
}

/**
 * The last known tailnet DNS copy when it belongs to the control server [setup] is set to; null otherwise. Matches
 * [DnsRules.all]'s server check, so a copy from another server is never shown or counted.
 */
internal fun tailnetCopy(setup: Setup): TailnetDns? =
    setup.home.tsDns?.takeIf { TsDns.sameServer(setup.home.tsControlUrl, it.controlUrl) }

/** Whether Tailscale is set up on this phone: active, kept signed in, or holding this server's tailnet rules. */
internal fun tailnetSetUp(setup: Setup, tsStored: Boolean): Boolean =
    setup.tailscale || tsStored || tailnetCopy(setup) != null

/**
 * The tailnet routes shown under "From your tailnet": every route of [tailnetCopy], without auto-generated
 * reverse-lookup entries (no resolvers, dropped on parse and filtered here too for any older saved copy).
 */
internal fun tailnetRoutes(setup: Setup): List<TsDnsRoute> =
    tailnetCopy(setup)?.routes.orEmpty().filterNot { r -> TsDns.isReverse(r.names) && r.servers.isEmpty() }

/** The "Use your tailnet's rules" switch sub line: where the rules live, or why the switch is held off. */
internal fun tailnetSwitchSub(setup: Setup): String =
    if (setup.home.tailscale) "Set by your tailnet's admin, in Tailscale"
    else "Off while Reach your tailnet is off"

/** What "From your tailnet" says when it has no rows: the tailnet set none, or its rules haven't been read yet. */
internal fun tailnetEmptyText(setup: Setup) = if (tailnetCopy(setup) != null) "Your tailnet hasn't set any." else "Not read from Tailscale yet."

/** Whether a tailnet or NetBird rule emitted by [DnsRules.all] applies right now. */
internal fun tailnetCompiledApplies(rule: DnsRule, setup: Setup, vpn: VpnState): Boolean = when {
    vpn.phase != VpnState.Phase.On -> false
    rule.via == DnsRules.VIA_TAILNET -> answering("ts", setup, vpn)
    rule.via == DnsRules.VIA_NB -> answering(rule.via, setup, vpn)
    rule.via == DnsRules.VIA_EXIT -> setup.route(setup.defaultRoute).let { (it?.tsExit == null || vpn.tsState == "Running") && (it?.nbExit == null || vpn.nb?.running == true) && exitGone(vpn, it) == null }
    else -> false
}

private const val TS_ALREADY = "Not applied: your tailnet's names are answered through Tailscale already"
private const val NB_ALREADY = "Not applied: NetBird answers these names itself"

/** What "From your tailnet" says when the copy's sign-in is in doubt: its names are refused until a Running Tailscale reports them again. */
internal const val TAILNET_SIGN_IN = "Waiting for Tailscale to sign in again. Until then these names are refused."

/** One route's sub line while the sign-in is in doubt: exactly the rows [TAILNET_SIGN_IN] stands for. */
internal const val TAILNET_ROW = "Refused until Tailscale signs in again"

/** One route's sub line for an admin's explicit reverse-lookup rule (with resolvers), whose names are refused. */
internal const val TAILNET_REVERSE = "Not supported: reverse lookups for these addresses are refused"

/**
 * How a row says its names are answered, and nothing else does: [tailnetSummary] counts a route as used by exactly this,
 * the row's own line ([tailnetRuleLine], [compiledLine]), so the summary and the rows can never disagree.
 */
private const val ANSWERED = "Answered by "

/**
 * One tailnet route's sub line, matching what the compiler ([DnsRules.all]) does with it: off while Reach your tailnet
 * or the switch is off, why an explicit reverse-lookup or listed-only route doesn't apply, which of your own rules
 * wins, or the server and path it uses, or why it is refused ([DnsRules.tailnet], the compiler's own loop).
 */
internal fun tailnetRuleLine(
    route: TsDnsRoute, setup: Setup, vpn: VpnState,
    reported: String? = vpn.tsSuffix, unusable: Set<String> = unusableRoutes(setup, vpn),
): String {
    val magic = Compiler.tsSuffix(reported)
    val domains = Compiler.tsDomains(setup.home, reported)
    val own = setup.prefs.dnsRules.filter { Sites.under(route.names, it.names) }.maxByOrNull { it.names.length }
    return when {
        !setup.home.tailscale -> "Not used while Reach your tailnet is off"
        !setup.prefs.tailnetDns -> "Not used: the switch is off"
        route.names == "." -> "Not applied: $APP doesn't override all DNS"
        TsDns.isReverse(route.names) && route.servers.isNotEmpty() -> TAILNET_REVERSE
        !route.applies -> notApplied(route.names) ?: TS_ALREADY
        Compiler.nbCoversGroup(setup, route.names, reported) -> NB_ALREADY
        domains.any { Sites.under(route.names, it) } ->
            if (route.servers.isEmpty()) "${ANSWERED}Tailscale · ${liveState("ts", setup, vpn)}" else TS_ALREADY
        own != null -> "Your rule for ${own.names} is used instead"
        Sites.under(route.names, "ts.net") -> TS_ALREADY
        magic != null && Sites.under(route.names, magic) -> "Not applied: device names under $magic are off in Tailscale › Advanced"
        else -> compiledLine(route, setup, vpn, unusable, tailnetCopy(setup)?.confirmed != false)
    }
}

/**
 * Summary line under "From your tailnet": counts the listed routes and how many aren't used, a route being used exactly
 * when its own row says its names are answered ([ANSWERED]). Null while the switch (or Reach your tailnet) is off, or when
 * there are no listed routes.
 */
internal fun tailnetSummary(
    setup: Setup, vpn: VpnState,
    reported: String? = vpn.tsSuffix, unusable: Set<String> = unusableRoutes(setup, vpn),
): String? {
    if (!setup.home.tailscale || !setup.prefs.tailnetDns) return null
    val routes = tailnetRoutes(setup)
    if (routes.isEmpty()) return null
    return usedOf("your tailnet", routes.map { tailnetRuleLine(it, setup, vpn, reported, unusable) })
}

/** The summary and the rows share one list, with one set of tailnet rules to compare against. */
internal fun netbirdLines(setup: Setup, vpn: VpnState, unusable: Set<String> = unusableRoutes(setup, vpn)): List<String> {
    if (setup.home.nbDns.isEmpty()) return emptyList()
    val tailnet = if (setup.home.netbird && setup.prefs.netbirdDns) tailnetRules(setup, vpn, unusable) else emptyList()
    return setup.home.nbDns.map { netbirdRuleLine(it, setup, vpn, unusable, tailnet) }
}

/** [tailnetSummary] for "From your NetBird network". */
internal fun netbirdSummary(setup: Setup, lines: List<String>): String? =
    if (!setup.home.netbird || !setup.prefs.netbirdDns || lines.isEmpty()) null
    else usedOf("your NetBird network", lines)

private fun usedOf(whose: String, lines: List<String>): String {
    val notUsed = lines.count { !it.startsWith(ANSWERED) }
    return "${if (lines.size == 1) "1 rule" else "${lines.size} rules"} from $whose, ${if (notUsed == 0) "all used" else "$notUsed not used"}"
}

/**
 * Whether "From your tailnet" says [TAILNET_SIGN_IN]: "Use your tailnet's rules" is on and at least one listed route
 * reaches the compiler with its names refused for that reason alone — its own row says [TAILNET_ROW]. A route that
 * doesn't apply, or that a rule of yours covers, was never applied under this copy or any other, so it says nothing
 * about the sign-in; nor does any route while the switch is off.
 */
internal fun tailnetSignInDue(setup: Setup, vpn: VpnState, unusable: Set<String> = unusableRoutes(setup, vpn)): Boolean =
    setup.home.tailscale && setup.prefs.tailnetDns && tailnetCopy(setup)?.confirmed == false &&
        tailnetRoutes(setup).any { tailnetRuleLine(it, setup, vpn, unusable = unusable) == TAILNET_ROW }

/** Why a network's rule for [names] is only listed: a rule can never have them; null when it can. */
private fun notApplied(names: String) = DnsRules.refusal(names)?.let { "Not applied: ${it.replaceFirstChar(Char::lowercase)}" }

/** A record and a group for the very same name each have a row. */
internal fun netbirdRuleKey(route: TsDnsRoute) = "netbird:${route.servers.isEmpty()}:${route.names}"

/** [tailnetRuleLine] for one of NetBird's own rules. */
internal fun netbirdRuleLine(
    route: TsDnsRoute, setup: Setup, vpn: VpnState, unusable: Set<String> = unusableRoutes(setup, vpn),
    tailnet: List<DnsRule> = tailnetRules(setup, vpn, unusable),
): String {
    val own = setup.prefs.dnsRules.filter { Sites.under(route.names, it.names) }.maxByOrNull { it.names.length }
    val ts = tailnet.firstOrNull { Sites.under(route.names, it.names) }
    val carved = DnsRules.carved(setup, vpn.tsSuffix)
    val domains = Compiler.tsDomains(setup.home, vpn.tsSuffix)
    return when {
        !setup.home.netbird -> "Not used while Reach your NetBird network is off"
        !setup.prefs.netbirdDns -> "Not used: the switch is off"
        TsDns.isReverse(route.names) -> TAILNET_REVERSE
        !route.applies -> notApplied(route.names) ?: "Not applied: many unrelated websites share this ending"
        route.servers.isNotEmpty() && Compiler.nbCoversGroup(setup, route.names, vpn.tsSuffix) -> NB_ALREADY
        setup.home.tailscale && domains.any { Sites.under(route.names, it) } -> TS_ALREADY
        own != null -> "Your rule for ${own.names} is used instead"
        ts != null && (carved == null || !Sites.under(route.names, carved)) -> "Your tailnet's rule for ${ts.names} is used instead"
        setup.home.nbRefused && !setup.home.nbLoginRefused(vpn.nb) -> "Refused until NetBird connects"
        else -> compiledLine(route, setup, vpn, unusable, confirmed = !setup.home.nbRefused, via = DnsRules.VIA_NB)
    }
}

/** A tailnet route the compiler runs ([DnsRules.tailnet]), or one of NetBird's ([via]): who answers it and how, or the compiler's reason for refusing it. */
private fun compiledLine(route: TsDnsRoute, setup: Setup, vpn: VpnState, unusable: Set<String>, confirmed: Boolean, via: String = DnsRules.VIA_TAILNET): String {
    val (rule, no) = DnsRules.tailnet(route, setup, unusable, confirmed, via)
    val def = setup.route(setup.defaultRoute)
    if (no != null) return if (no.signIn) (if (via == DnsRules.VIA_NB) "Refused until you sign in to NetBird again" else TAILNET_ROW) else "These names won't resolve: " + when {
        !no.noExit -> no.outside?.let { "$it isn't reached through ${viaName(via)}" } ?: "$APP can't use this kind of server"
        setup.defaultRoute == DIRECT -> "your default route is Direct"
        setup.defaultRoute == BLOCK -> "your default route is Block"
        else -> "${def?.name ?: "your default route"} has no tunnel right now"
    }
    val by = ANSWERED + if (rule.server == DnsRules.TAILNET_DNS || rule.server.isEmpty()) viaName(via) else rule.server
    return when {
        rule.via == via -> "$by · ${liveState(if (via == DnsRules.VIA_NB) via else "ts", setup, vpn)}"
        vpn.phase != VpnState.Phase.On -> "$by · asked through ${def?.name} · $WAITING"
        tailnetCompiledApplies(rule, setup, vpn) -> "$by · asked through ${def?.name}"
        exitGone(vpn, def) != null -> "$by · ${def?.name}'s exit node is gone, these names won't resolve"
        else -> "$by · ${liveState(if (def?.nbExit != null) DnsRules.VIA_NB else "ts", setup, vpn)}" // an exit default while its client is down
    }
}

/**
 * The Edit sheet's Delete confirmation note when deleting [rule] lets a tailnet rule take over; null otherwise.
 * Simulates the delete through [DnsRules.all], so a tailnet rule that is off, covered by another of your rules, behind
 * MagicDNS, or refused (its names won't resolve at all) is never claimed to take over.
 */
internal fun deleteTakeoverNote(
    rule: DnsRule, setup: Setup, reported: String? = null, unusable: Set<String> = emptySet(),
): String? {
    val after = setup.copy(prefs = setup.prefs.copy(dnsRules = setup.prefs.dnsRules - rule))
    if (after.home.tailscale && Compiler.tsDomains(after.home, reported).any { Sites.under(rule.names, it) }) return null
    val allAfter = DnsRules.all(after, reported, unusable)
    fun runs(r: DnsRule) = r !in after.prefs.dnsRules && r.via.isNotEmpty()
    val nb = DnsRules.netbird(after, unusable, reported)
    fun label(r: DnsRule) = if (r.server == DnsRules.TAILNET_DNS) "Tailscale" else r.server.ifEmpty { "NetBird" }
    fun whose(r: DnsRule) = if (r in nb) "NetBird's" else "Your tailnet's"
    val carved = DnsRules.carved(after, reported)?.takeIf { Sites.under(rule.names, it) }
    val winner = allAfter.filter { DnsRules.covers(it, rule.names) && (carved == null || !DnsRules.tailnets(it, after, reported, unusable)) }.maxByOrNull { it.names.length }
    if (winner != null) return "${whose(winner)} rule (${label(winner)}) will be used instead.".takeIf { runs(winner) }
    val under = allAfter.filter { runs(it) && Sites.under(it.names, rule.names) }
    return when (under.size) {
        0 -> null
        1 -> "${whose(under[0])} rule for ${under[0].names} (${label(under[0])}) will be used instead."
        else -> "${if (under.all { it in nb }) "NetBird's" else if (under.none { it in nb }) "Your tailnet's" else "Your networks'"} rules (${under.joinToString(", ") { it.names }}) will be used instead."
    }
}

/** The tailnet's split rules, except where NetBird answers the whole domain before any split rule. */
private fun tailnetRules(setup: Setup, vpn: VpnState, unusable: Set<String> = unusableRoutes(setup, vpn)): List<DnsRule> =
    DnsRules.all(setup, vpn.tsSuffix, unusable).drop(setup.prefs.dnsRules.size + DnsRules.netbird(setup, unusable, vpn.tsSuffix).size)
        .filterNot { Compiler.nbCoversGroup(setup, it.names, vpn.tsSuffix) }

/** NetBird answers its own records under its domain, without using a resolver group for the same names. */
private fun netbirdRules(setup: Setup, vpn: VpnState): List<DnsRule> =
    DnsRules.netbird(setup, unusableRoutes(setup, vpn), vpn.tsSuffix)
        .filterNot { !DnsRules.record(it) && Compiler.nbCoversGroup(setup, it.names, vpn.tsSuffix) }

/**
 * The entrance row's line: how many rules the user has, how many active rules come from the tailnet and NetBird ([DnsRules.all]),
 * and how many of them don't work. An empty set reads "None yet". While unbraid isn't on, no rule is counted as not
 * working: they all wait for it, and the counts are all there is to say.
 */
internal fun localNamesSummary(setup: Setup, vpn: VpnState): String {
    val rules = setup.prefs.dnsRules
    val tailnet = tailnetRules(setup, vpn)
    val netbird = netbirdRules(setup, vpn)
    // Rules through Tailscale or NetBird aren't counted as failing for the few seconds it is still coming up after a restart
    // ([starting]); a WireGuard rule's problem still is.
    val coming = starting("ts", setup, vpn)
    val nbComing = starting(DnsRules.VIA_NB, setup, vpn)
    val failing = if (vpn.phase == VpnState.Phase.On) {
        rules.count { ruleState(it, setup, vpn) != APPLIED && !(coming && it.via == "ts") && !(nbComing && it.via == DnsRules.VIA_NB) } +
            (if (nbComing) 0 else netbird.count { !tailnetCompiledApplies(it, setup, vpn) }) +
            if (coming) 0 else tailnet.count { !tailnetCompiledApplies(it, setup, vpn) }
    } else 0
    return listOfNotNull(
        "${rules.size} of yours".takeIf { rules.isNotEmpty() },
        "${netbird.size} from NetBird".takeIf { netbird.isNotEmpty() },
        "${tailnet.size} from your tailnet".takeIf { tailnet.isNotEmpty() },
        "$failing not working".takeIf { failing > 0 },
    ).joinToString(" · ").ifEmpty { "None yet" }
}

/** What the Settings hub's Protection row adds: how many local names apply now (" · 5 local names"), or nothing. */
internal fun localNamesHub(setup: Setup, vpn: VpnState): String {
    val n = setup.prefs.dnsRules.count { ruleState(it, setup, vpn) == APPLIED } +
        (netbirdRules(setup, vpn) + tailnetRules(setup, vpn)).count { tailnetCompiledApplies(it, setup, vpn) }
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
 * (a restore, another window) already answers these names, or the list is full. Checked when a sheet saves (while typing,
 * [namesError] checks duplicates, not the rule limit), so a sheet left open never writes a second rule for the same names
 * or one too many. [editing] is the name of the rule [rule] replaces, which is not a duplicate of itself and leaves the
 * list no longer than it was.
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
        "wg", DnsRules.VIA_NB -> "Can't be reached through ${viaName(via)}. Use a server on your home network."
        else -> "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard."
    }
}

/** Whether a sheet can be saved: a name that can have a rule, an address to answer it, and neither error. */
internal fun ruleReady(setup: Setup, rawNames: String, rawServer: String, via: String, editing: String? = null, before: DnsRule? = null) =
    namesError(setup, rawNames, editing) == null && serverError(setup, rawNames, rawServer, via, before) == null &&
        DnsRules.canonical(rawNames) != null && DnsRules.server(rawServer) != null

/** What the page says under the rules: which rule wins, what an off tunnel means, and what these names skip. */
internal val LOCAL_NAMES_INFO = Info("Local names", "How local names work",
    "Tailscale and NetBird answer their own domains first. For other names your rules come before theirs.", listOf(
        "These names skip $APP's filter. Website blocks work only when $APP handles the name lookup.",
        "When a tunnel is off, its names don't resolve: $APP never asks another server.",
        "Apps kept outside $APP use the phone's DNS.",
    ), "tailscale-split-dns-android")
internal val NAMES_INFO = Info("Local names", "What a name does", "Add names that only your home network can answer.",
    listOf("Names like printer.lan are then answered at home."))

/** With Android's Private DNS on, names are looked up there: said on Routes, in Protection and in Local names. */
internal const val PRIVATE_DNS = "Private DNS bypasses routes' DNS and website rules. Set it to Automatic"
internal val PRIVATE_DNS_EFFECTS = listOf(
    "Routes' DNS, website routes and website blocks don't apply.",
    "Blocked apps can still look names up, though not connect.",
)
internal fun privateDnsInfo(host: String) = Info("Protection", "Private DNS is on", "Android uses $host for name lookups across all apps.",
    PRIVATE_DNS_EFFECTS + "Set Private DNS to Automatic in Android settings.", "private-dns-vpn-android")

@Composable
internal fun PrivateDnsNote(host: String, modifier: Modifier = Modifier) =
    InfoNote(PRIVATE_DNS, privateDnsInfo(host), modifier.padding(start = 24.dp, end = Gutter), warn = true)

/**
 * As many characters a sheet takes for a name: two more than a name can have (a final dot is dropped), so a pasted name is never cut down to a
 * shape that happens to be valid. A name a rule can't have is refused by [namesError], not shortened.
 */
internal const val NAME_TYPED = 255

/**
 * As many characters a sheet takes for an address: well past "255.255.255.255", so a pasted value arrives whole and
 * [serverError] says whether it is one, rather than the field silently keeping the first 15 characters of it.
 */
internal const val SERVER_TYPED = 40

/**
 * Settings › Local names: the user's own rules, one row each (a tap opens the Edit sheet), then Add names (opens the Add
 * sheet) when a tunnel exists and under [DnsRules.MAX] (otherwise a tunnel-setup row or the limit note); then, when
 * NetBird or Tailscale is set up, "From your NetBird network" and "From your tailnet", each with its switch and read-only
 * rows. [over] is where Back goes (Protection, Tailscale or NetBird), [onHome] opens Local & home access for a phone with no tunnel yet.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun LocalNamesPage(
    ui: Ui, setup: Setup, vpn: VpnState, tsStored: Boolean, privateDns: String?, over: String, onBack: () -> Unit,
    onHome: () -> Unit,
) {
    // "" opens the Add sheet; a rule's names opens the Edit sheet for it; null = no sheet.
    var sheet by rememberSaveable { mutableStateOf<String?>(null) }
    val rules = setup.prefs.dnsRules
    val has = homeTunnels(setup)
    val unusable = unusableRoutes(setup, vpn)
    Page("Local names", onBack, over = over) {
        localNames(
            setup, vpn, privateDns, has.isEmpty(), tailnetSetUp(setup, tsStored), unusable, onHome,
            { ui.setPrefs { it.copy(tailnetDns = !it.tailnetDns) } }, { ui.setPrefs { it.copy(netbirdDns = !it.netbirdDns) } }, { names -> sheet = names },
        )
    }
    val open = sheet
    val editing = rules.firstOrNull { it.names == open }
    // A rule that is gone while its sheet was open (deleted elsewhere, a restore) closes it: no blank page left behind.
    LaunchedEffect(open, editing) { if (open != null && open.isNotEmpty() && editing == null) sheet = null }
    when {
        open == null -> Unit
        open.isEmpty() -> AddRuleSheet(setup, has, { rule ->
            // Checked again against what is saved now: a rule that arrived while this sheet was open (a restore) keeps
            // it open instead of writing a second rule for the same names or one too many (the returned message is
            // ignored here; duplicates still show under the names field, but a full list does not).
            if (saveError(rule, ui.setup.value.prefs.dnsRules) == null) {
                sheet = null
                ui.setPrefs { it.copy(dnsRules = it.dnsRules + rule) }
            }
        }, { sheet = null })
        editing != null -> EditRuleSheet(setup, editing, (has + editing.via).distinct(), vpn, unusable, { rule ->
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

/** The page's list: Your rules, From your NetBird network and From your tailnet (when set up), and the caption footer. */
private fun LazyListScope.localNames(
    setup: Setup, vpn: VpnState, privateDns: String?, noTunnel: Boolean, showTailnet: Boolean, unusable: Set<String>,
    onHome: () -> Unit, onToggleTailnet: () -> Unit, onToggleNetbird: () -> Unit, onOpen: (String) -> Unit,
) {
    val rules = setup.prefs.dnsRules
    val addable = !noTunnel && rules.size < DnsRules.MAX
    val rows = rules.size + (if (addable || noTunnel) 1 else 0)
    item("names-label") { SectionLabel("Your rules") }
    if (rules.isEmpty() && !noTunnel) item("names-empty") {
        InfoNote("No names yet", NAMES_INFO, Modifier.padding(start = 24.dp, end = Gutter))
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
        GroupRow(rules.size, rows, "Set up Tailscale, NetBird or a home WireGuard tunnel first", null, onClick = onHome, trailing = { Chevron() })
    }
    if (!noTunnel && rules.size >= DnsRules.MAX) item("names-max") {
        Text(
            "You can keep up to ${DnsRules.MAX}.",
            style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
        )
    }
    if (setup.home.netbirdReady) {
        val routes = setup.home.nbDns
        val switchOn = setup.home.netbird && setup.prefs.netbirdDns
        item("netbird-label") { SectionLabel("From your NetBird network") }
        val lines = netbirdLines(setup, vpn, unusable)
        netbirdSummary(setup, lines)?.let { summary ->
            item("netbird-summary") { Text(summary, style = Type.caption, color = Ink.dim, modifier = Modifier.padding(start = 24.dp, end = 24.dp, bottom = 8.dp)) }
        }
        item("netbird-switch") {
            GroupRow(
                0, 1 + routes.size, "Use your NetBird network's rules",
                if (setup.home.netbird) "Change them in the NetBird dashboard" else "Off while Reach your NetBird network is off",
                onClick = onToggleNetbird.takeIf { setup.home.netbird }, checked = switchOn, trailing = { Toggle(switchOn, enabled = setup.home.netbird) },
            )
        }
        routes.forEachIndexed { i, route ->
            item(netbirdRuleKey(route)) { GroupRow(i + 1, 1 + routes.size, route.names, lines[i]) }
        }
        if (routes.isEmpty()) item("netbird-empty") {
            Text(
                if (vpn.nb?.running == true) "Your NetBird network hasn't set any for particular domains. $APP doesn't override all DNS." else "None known. They are read while NetBird is connected.",
                style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
            )
        }
    }
    if (showTailnet) {
        item("tailnet-label") { SectionLabel("From your tailnet") }
        val tsRoutes = tailnetRoutes(setup)
        val signIn = tailnetSignInDue(setup, vpn, unusable)
        tailnetSummary(setup, vpn, unusable = unusable)?.let { summary ->
            item("tailnet-summary") {
                Text(
                    summary,
                    style = Type.caption, color = Ink.dim, modifier = Modifier.padding(start = 24.dp, end = 24.dp, bottom = 8.dp),
                )
            }
        }
        val tailnetRows = 1 + tsRoutes.size
        val switchOn = setup.home.tailscale && setup.prefs.tailnetDns
        item("tailnet-switch") {
            GroupRow(
                0, tailnetRows, "Use your tailnet's rules", tailnetSwitchSub(setup),
                onClick = onToggleTailnet.takeIf { setup.home.tailscale }, checked = switchOn,
                trailing = { Toggle(switchOn, enabled = setup.home.tailscale) },
            )
        }
        tsRoutes.forEachIndexed { i, route ->
            item("tailnet:$i:${route.names}") {
                GroupRow(i + 1, tailnetRows, route.names, tailnetRuleLine(route, setup, vpn, unusable = unusable))
            }
        }
        // Whose rules these are can't be checked while the sign-in is in doubt: the routes it refuses say so, once.
        if (signIn) item("tailnet-sign-in") {
            Text(
                TAILNET_SIGN_IN,
                style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
            )
        }
        if (tsRoutes.isEmpty() && !signIn) item("tailnet-empty") {
            Text(
                tailnetEmptyText(setup),
                style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
            )
        }
    }
    item("names-note") { InfoNote("Names here skip $APP's filter", LOCAL_NAMES_INFO, Modifier.padding(start = 24.dp, end = Gutter)) }
    privateDns?.let { host -> item("names-private-dns") { PrivateDnsNote(host) } }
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
    // The keyboard's Done too: never past an error the sheet shows.
    val add: () -> Unit = { if (ready) DnsRules.canonical(names)?.let { n -> DnsRules.server(server)?.let { s -> onAdd(DnsRule(n, s, via)) } } }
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
            // The names typed: one label that is a public top-level ending answers every name on the internet.
            DnsRules.canonical(names)?.let(DnsRules::publicEnding)?.let { note -> Text(
                note, style = Type.caption, color = Ink.accent, modifier = Modifier.padding(horizontal = 24.dp),
            ) }
            Row(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                Secondary("Cancel", onDismiss, color = Ink.dim)
                Primary("Add", add, enabled = ready)
            }
        }
    }
}

/**
 * Editing a rule: the same fields prefilled, Save, and Delete last with its own question. A tunnel that is off, or gone
 * from this phone, says so in the accent, so a name that won't resolve now is no surprise; so does a name ending that would
 * answer every public name there is ([DnsRules.publicEnding]), which is saved all the same.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun EditRuleSheet(
    setup: Setup, rule: DnsRule, options: List<String>, vpn: VpnState, unusable: Set<String>, onSave: (DnsRule) -> Unit,
    onDelete: () -> Unit, onDismiss: () -> Unit,
) {
    var names by rememberSaveable(rule.names) { mutableStateOf(rule.names) }
    var server by rememberSaveable(rule.names) { mutableStateOf(rule.server) }
    var via by rememberSaveable(rule.names) { mutableStateOf(rule.via) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    val nameError = namesError(setup, names, editing = rule.names)
    val addressError = serverError(setup, names, server, via, before = rule)
    val ready = ruleReady(setup, names, server, via, editing = rule.names, before = rule)
    val save: () -> Unit = { if (ready) DnsRules.canonical(names)?.let { n -> DnsRules.server(server)?.let { s -> onSave(DnsRule(n, s, via)) } } }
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
            // Both the tunnel and the names as edited, not the saved rule's.
            DnsRules.canonical(names)?.let { tunnelNote(via, it, setup, vpn) }?.let { note -> Text(
                note, style = Type.caption, color = Ink.accent, modifier = Modifier.padding(horizontal = 24.dp),
            ) }
            DnsRules.canonical(names)?.let(DnsRules::publicEnding)?.let { note -> Text(
                note, style = Type.caption, color = Ink.accent, modifier = Modifier.padding(horizontal = 24.dp),
            ) }
            // Save goes to a line of its own when the three don't fit, rather than being squeezed.
            FlowRow(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Secondary("Delete", { deleting = true }, Modifier.align(Alignment.CenterVertically), color = Ink.bad)
                Box(Modifier.weight(1f))
                Secondary("Cancel", onDismiss, Modifier.align(Alignment.CenterVertically), color = Ink.dim)
                // The profile sheet's Save width: the row is as wide as the sheet, so Delete keeps the bottom-left corner.
                Primary("Save", save, Modifier.widthIn(min = 150.dp).width(IntrinsicSize.Max), enabled = ready)
            }
        }
    }
    if (deleting) {
        val takeover = deleteTakeoverNote(rule, setup, vpn.tsSuffix, unusable)
        Prompt("Delete your rule for ${rule.names}?", "Delete", { deleting = false; onDelete() }, { deleting = false }, danger = true) {
            takeover?.let { Text(it, style = Type.sub) }
        }
    }
}

/** A sheet's head: the glyph in a tinted square, then what the sheet is for. */
@Composable
internal fun RuleSheetTitle(title: String, sub: String, icon: ImageVector = Icons.lan) = Row(
    Modifier.padding(horizontal = 24.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp),
) {
    Box(Modifier.size(48.dp).clip(RoundedCornerShape(16.dp)).background(Ink.accentContainer), contentAlignment = Alignment.Center) {
        Icon(icon, null, Modifier.size(24.dp), tint = Ink.accent)
    }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
        Text(sub, style = Type.caption, color = Ink.dim)
    }
}

/** One field of a sheet, with its error in red under it where the hint would be. */
@Composable
internal fun RuleField(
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
 * THROUGH: the tunnels this phone has. Two of them are a choice; one is a plain row indented a further 24 dp inside the
 * caller's 24 dp padding (48 dp from the edge), with no radio button.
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
