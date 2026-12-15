package app.unbraid.vpn

import app.unbraid.data.Home
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TailnetClaims
import app.unbraid.data.TailnetRefusals
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.TsChange
import app.unbraid.data.TailnetIdentity
import app.unbraid.data.TailnetState
import app.unbraid.data.TailnetDns
import app.unbraid.data.MAX_TAILNET_HOSTS
import app.unbraid.data.canCancelTailnetSetup
import app.unbraid.data.complete
import app.unbraid.data.verifiedSoleOwner
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

internal fun Map<String, String>.withoutTailnetTags() = filterValues { !Compiler.isTailscaleTag(it) }

internal fun Home.readAccountState(tag: String, generation: Long, register: (String) -> Unit,
                                   open: (String, Long) -> String): String {
    val other = tailnets.singleOrNull()
    check(other?.promoting != true && other?.soleBlocked != true)
    if (tag == Compiler.TS_TAG) check(other?.firstSignedOut != true || tailscale)
    if (tag != Compiler.TS_TAG) {
        check(tailnets.any { "ts-${it.id}" == tag && it.state != TailnetState.SignedOutBlocked })
        register(tag)
    }
    return open(tag, generation)
}

/** Created only after a start succeeds. A replacement gets a new binding even if it uses the same tag. */
class TsBinding(val tag: String, val engine: Int, val writer: Long, val routing: Compiler.TailscaleRouting?,
                val identity: TailnetIdentity?, val grants: Set<String>?, val controlUrl: String? = null)

/** The unfiltered status. Only the directory drops hidden peers and secondary addresses. */
data class TsAccountStatus(
    val binding: TsBinding,
    val backendState: String? = null,
    val loginUrl: String? = null,
    val self: TsPeer? = null,
    val groups: List<TsGroup> = emptyList(),
    val network: String? = null,
    val suffix: String? = null,
    val dns: TsDns.Live? = null,
    val ran: Boolean = false,
    val sequence: Long = 0,
    val dnsReady: Boolean = false,
    val phoneName: String = "unbraid",
    val loginStateSaved: Boolean = true,
) {
    val exitNodes by lazy { TsDevices.exitNodes(groups) }
    val directory by lazy { TsDevices.directory(backendState, self, groups, network) }
    val running get() = backendState == "Running"
}

/** A group is evidence of this phone's login only when its ID matches the self report. */
internal fun TsAccountStatus.reportedIdentity(): TailnetIdentity? {
    val id = dns?.rules?.identity() ?: return null
    val profile = groups.firstOrNull { it.userId != null && "userid:${it.userId}" == id.user }
    val login = profile?.let { listOf(it.login, it.display).map(String::trim)
        .firstOrNull { name -> !name.all(Char::isDigit) && !name.startsWith("userid:", ignoreCase = true) } }
    return id.copy(login = login)
}

/** Include old registrations even when the server assigned this sign-in a different address. */
internal fun TsAccountStatus.phoneAddresses(): Set<String> {
    val names = listOfNotNull(phoneName, self?.hostName).filter { it.isNotBlank() }
    val ips = self?.ips.orEmpty().toMutableList()
    for (group in groups) for (peer in group.peers) {
        val host = peer.hostName.ifBlank { peer.dnsName.substringBefore('.') }
        if (peer.id.isNotBlank() && peer.id == self?.id || names.any { it.equals(host, ignoreCase = true) })
            ips += peer.ips
    }
    return ips.mapTo(hashSetOf()) { it.removeSuffix("/32") }
}

private fun TsAccountStatus.addresses() = sequence {
    for (group in groups) for (peer in group.peers) yieldAll(peer.ips)
    self?.let { yieldAll(it.ips) }
}.map { it.removeSuffix("/32") + "/32" }.filter(TailnetClaims::device)

internal fun TailnetAccount.confirmedExtra() = state == TailnetState.Confirmed &&
    identity?.complete() == true && TsDns.sameServer(controlUrl, identity.server)

/** Review readiness is joint. A later sign-out only withdraws that account's grants. */
internal fun Home.reviewedPair() = confirmedFirst() != null && tailnets.singleOrNull()?.confirmedExtra() == true

internal fun Home.runningAccountStatus() =
    if (tailscale || tailnets.singleOrNull()?.firstSignedOut == true) accountStatus() else null

/** During review only the account with remaining routes can still reach its devices. */
internal fun Home.reviewStatus(): String? {
    val grants = Compiler.TailnetGrants(this)
    return when {
        grants.second.isNotEmpty() -> "You can still reach devices in the second account. Review the first account under Addresses."
        grants.first.isNotEmpty() -> "You can still reach devices in the first account. Review the second account under Addresses."
        else -> null
    }
}

/** Only counts cross into reports, widgets and Quick Settings. A running but unreviewed
 * endpoint does not give apps a connection. Ignore stale reports for signed-out accounts. */
data class TailnetCounts(val total: Int, val connected: Int, val signedOut: Int, val pending: Int, val failed: Int) {
    val fraction get() = "$connected/$total"
    val spoken get() = if (total == 1 && signedOut == 1) "Tailscale account signed out" else "$connected of $total Tailscale accounts connected"
}

internal fun Home.tailnetCounts(vpn: VpnState): TailnetCounts? {
    val extra = tailnets.singleOrNull() ?: return null
    if (extra.soleBlocked) return TailnetCounts(1, 0, 1, 0, 0)
    var connected = 0
    var signedOut = 0
    var pending = 0
    var failed = 0
    fun count(tag: String, blocked: Boolean, enabled: Boolean, reviewed: Boolean) {
        val status = vpn.tsAccounts[tag]
        when {
            blocked -> signedOut++
            !enabled -> return
            !reviewed -> pending++
            vpn.phase != VpnState.Phase.On -> return
            status?.running == true -> connected++
            status?.backendState in setOf("NeedsLogin", "NeedsMachineAuth", "Stopped", "InUseOtherUser") -> failed++
        }
    }
    count(Compiler.TS_TAG, extra.firstSignedOut && !tailscale, tailscale, confirmedFirst() != null)
    if (extra.soleReview) return TailnetCounts(1, connected, signedOut, pending, failed)
    count("ts-${extra.id}", extra.state == TailnetState.SignedOutBlocked, true, extra.confirmedExtra())
    return TailnetCounts(2, connected, signedOut, pending, failed)
}

/** Safe on the lock screen. Never include a profile, account label, server or device identifier. */
internal fun Home.accountStatus(vpn: VpnState? = null): String? {
    val extra = tailnets.singleOrNull() ?: return null
    if (extra.soleReview) return "Review first account ›"
    if (extra.soleBlocked) return "Account signed out"
    if (extra.firstSignedOut && !tailscale)
        return if (extra.state == TailnetState.SignedOutBlocked) "Both accounts signed out" else "First account signed out"
    if (extra.state == TailnetState.SignedOutBlocked) return "Second account signed out"
    if (!reviewedPair()) return when {
        extra.firstSignedOut || extra.confirmedExtra() -> "Review first account ›"
        confirmedFirst() != null -> "Review second account ›"
        else -> "Tailnet devices are paused until you confirm"
    }
    if (vpn?.phase == VpnState.Phase.On) {
        tailnetCounts(vpn)?.let {
            if (it.connected < it.total) return "${it.connected} of ${it.total} connected"
        }
    }
    if (!tailscale) return "Two accounts · Off"
    val grants = Compiler.TailnetGrants(this)
    val count = grants.first.size + grants.second.size
    return "Two tailnets · $count " + if (count == 1) "device" else "devices"
}

internal data class TailnetChoice(val first: List<String>, val second: List<String>, val add: Boolean = false)

internal data class TailnetReview(
    val id: String, val first: TailnetIdentity, val second: TailnetIdentity,
    val homeDevices: List<String>, val extraDevices: List<String>, val disputed: List<String>,
    val choice: TailnetChoice? = null,
)

internal data class TailnetReviewState(val notFinished: Boolean, val review: TailnetReview?, val forgetId: String)

/** Never let a cached DNS answer alone authorize the transition back to one account. */
internal fun VpnState.canConfirmSole(home: Home): Boolean {
    val owner = home.verifiedSoleOwner() ?: return false
    val first = tsAccounts[Compiler.TS_TAG] ?: return false
    return phase == VpnState.Phase.On && first.running && first.dnsReady &&
        first.dns?.rules?.confirmed == true && first.reportedIdentity() == owner
}

/** UI snapshot. Both lists come from the same live update, never a saved pending map. */
internal fun VpnState.tailnetReview(home: Home): TailnetReviewState? {
    val account = home.tailnets.singleOrNull() ?: return null
    fun review(): TailnetReview? {
        if (account.state == TailnetState.SignedOutBlocked) return null
        val a = tsAccounts[Compiler.TS_TAG] ?: return null
        val b = tsAccounts["ts-${account.id}"] ?: return null
        if (!a.running || !b.running || !a.dnsReady || !b.dnsReady || a.sequence != b.sequence) return null
        val first = a.reportedIdentity() ?: return null
        val second = b.reportedIdentity() ?: return null
        if (account.homeIdentity != null && first != account.homeIdentity) return null
        if (!first.complete() || !second.complete() || home.tsDns?.identity() != first || !home.tsDns.confirmed ||
            a.dns?.rules?.confirmed != true || b.dns?.rules?.confirmed != true ||
            !TsDns.sameServer(home.tsControlUrl, first.server) || !TsDns.sameServer(account.controlUrl, second.server) ||
            first.sameNetwork(second) || account.state == TailnetState.Pending &&
            account.identity != null && account.identity != second) return null
        val left = a.addresses().toSet()
        val right = b.addresses().toSet()
        val self = a.phoneAddresses() + b.phoneAddresses()
        val disputed = (left intersect right).filterNot { it.removeSuffix("/32") in self }.toSet()
        fun devices(raw: Set<String>) = (raw - disputed).filter { TailnetClaims.reason(it, self, home.wg) == null }
        return TailnetReview(account.id, first, second, devices(left), devices(right), disputed.toList())
    }
    return TailnetReviewState(!home.reviewedPair(), review(), account.id)
}

/** Keep the complete snapshot for stale checks. A later Add can only append one live, unclaimed address. */
internal fun TailnetReview.applyChoice(home: Home): Home? {
    val old = home.tailnets.singleOrNull()?.takeIf { it.id == id } ?: return null
    if (old.homeIdentity != null && old.homeIdentity != first || old.identity != null && old.identity != second ||
        old.state == TailnetState.SignedOutBlocked) return null
    val selected = choice ?: TailnetChoice(homeDevices, extraDevices)
    if (selected.add != home.reviewedPair()) return null
    val kept = (old.disputed + old.reserved + disputed).toSet()
    val requested = selected.first + selected.second
    if (selected.first.any(old.confirmed.toSet()::contains) || selected.second.any(home.tsDualList.toSet()::contains) ||
        requested.distinct().size != requested.size || requested.any { it in kept } ||
        !homeDevices.toSet().containsAll(selected.first) || !extraDevices.toSet().containsAll(selected.second)) return null
    val account = if (selected.add) {
        if (requested.size != 1 || requested.single() in home.tsDualList || requested.single() in old.confirmed ||
            first != old.homeIdentity || second != old.identity) return null
        old.copy(confirmed = old.confirmed + selected.second,
            firstSkipped = old.firstSkipped - selected.first.toSet(), skipped = old.skipped - selected.second.toSet())
    } else {
        // A device can be absent from the new snapshot. Never turn its old opt-out into a new arrival.
        fun skipped(devices: List<String>, chosen: List<String>, previous: List<String>): List<String> {
            val excluded = kept + chosen
            return (devices.asSequence() + previous).filterNot { it in excluded }.distinct().take(MAX_TAILNET_HOSTS).toList()
        }
        old.copy(state = TailnetState.Confirmed, identity = second, homeIdentity = first, firstSignedOut = false,
            firstReviewPending = false, firstNames = null,
            firstSkipped = skipped(homeDevices, selected.first, old.firstSkipped.takeIf { first == old.homeIdentity }.orEmpty()),
            skipped = skipped(extraDevices, selected.second, old.skipped.takeIf { second == old.identity }.orEmpty()),
            confirmed = selected.second, disputed = (old.disputed + disputed).distinct())
    }
    val grants = if (selected.add) home.tsDualList + selected.first else selected.first
    return home.copy(tsDualList = grants, tailnets = listOf(account))
}

/** The service reads this live state and validates both bindings under the store lock. */
internal fun VpnState.confirmReview(store: Store, shown: TailnetReview): TsChange {
    val setup = store.setup.value
    val home = setup.home
    if (tailnetReview(home)?.review != shown.copy(choice = null)) return TsChange.Changed
    val next = shown.applyChoice(home) ?: return TsChange.Changed
    // Either binding may have been pending. Reserve both verified snapshots in the same write.
    val reviewed = tsAccounts.getValue(Compiler.TS_TAG).reserveIn(setup.copy(home = next))
    val extra = tsAccounts.getValue("ts-${shown.id}")
    return store.confirmTailnets(home, extra.reserveIn(reviewed).home).also {
        if (it == TsChange.Done) BrowserLogin.shared.cancel(shown.id)
    }
}

/** Counts stay in the live status. Only a collision changes an existing grant. */
internal fun TsAccountStatus.newAddressCount(home: Home): Int {
    val account = home.tailnets.singleOrNull() ?: return 0
    if (!running || account.state != TailnetState.Confirmed) return 0
    val known = when (binding.tag) {
        Compiler.TS_TAG -> home.tsDualList + account.firstSkipped
        "ts-${account.id}" -> account.confirmed + account.skipped
        else -> return 0
    }.toSet() + account.disputed + account.reserved
    val self = phoneAddresses()
    return addresses().distinct().count { it !in known && it.removeSuffix("/32") !in self }
}

/** Before the first joint review the existing single login can already supply
 * names. It has no grants to dispute and must match its saved DNS identity. */
private fun Home.verifiedFirstReport(account: TailnetAccount, live: TailnetDns?): Boolean {
    if (confirmedFirst(live) != null) return true
    if (!canCancelTailnetSetup(account.id) || !tailscale || account.firstSignedOut || account.firstReviewPending) return false
    val owner = tsDns?.takeIf { it.confirmed }?.identity() ?: return false
    return owner.complete() && TsDns.sameServer(tsControlUrl, owner.server) && live?.confirmed == true && live.identity() == owner
}

/** A pending node can report another account's entire directory before its identity
 * arrives. Keep it live for review only. confirmReview reserves the accepted snapshot. */
internal fun TsAccountStatus.reserveIn(setup: Setup): Setup {
    val account = setup.home.tailnets.singleOrNull() ?: return setup
    if (!running) return setup
    val first = binding.tag == Compiler.TS_TAG
    if (first) {
        if (!setup.home.verifiedFirstReport(account, dns?.rules)) return setup
    } else if (binding.tag != "ts-${account.id}" || !account.confirmedExtra()) return setup
    val granted = if (first) account.confirmed else setup.home.tsDualList
    // A formerly remote address can also become this phone's own on the same account.
    val own = if (first) setup.home.tsDualList else account.confirmed
    val shared = if (granted.isEmpty()) emptySet() else TailnetClaims.disputed(addresses().asIterable(), granted)
    val collisions = shared + TailnetClaims.disputed(self?.ips.orEmpty(), own)
    val restricted = if (collisions.isEmpty()) account else account.copy(
        disputed = (account.disputed + collisions).distinct(), confirmed = account.confirmed - collisions)
    fun withAccount(next: TailnetAccount): Setup {
        if (account == next && collisions.isEmpty()) return setup
        return setup.copy(home = setup.home.copy(tsDualList = setup.home.tsDualList - collisions, tailnets = listOf(next)))
    }
    if (first) {
        val domains = (account.firstDomains + dns?.splitDomains.orEmpty() + dns?.searchDomains.orEmpty() +
            listOfNotNull(suffix, dns?.suffix)).mapNotNull(TsDns::reservation).distinct()
        // An unavailable DNS report or a status-only callback cannot change the active list.
        val active = dns?.let { live ->
            (live.splitDomains + live.searchDomains).mapNotNull(TsDns::reservation)
                .filterNot { TsDns.isReverse(it) || it == live.suffix || it == suffix }
        } ?: account.firstDns
        val peers = dns?.let { live ->
            val approved = Compiler.trustedSuffix(live.suffix, setup.home)
            val blocked = live.suffix?.takeIf { name ->
                live.magicResolvers.any { Compiler.peerResolver(it, name == approved) }
            }
            (live.peerDomains + listOfNotNull(blocked)).mapNotNull(TsDns::reservation)
        } ?: account.firstPeerDns
        return withAccount(restricted.copy(firstDomains = domains, firstDns = active, firstPeerDns = peers))
    }
    // Status and DNS arrive separately. A status-only callback must not undo the DNS answer.
    val suffixes = listOfNotNull(dns?.suffix, account.suffix, suffix).mapNotNull(TsDns::reservation).distinct()
    val routes = account.splitDns.filter { TsDns.reservation(it.names) != null }.toMutableList()
    val names = routes.mapTo(mutableSetOf()) { it.names }
    for (name in dns?.splitDomains.orEmpty().mapNotNull(TsDns::reservation)) {
        if (names.add(name)) routes += TsDnsRoute(name, emptyList(), applies = false)
    }
    val history = (account.suffixHistory + suffixes.drop(1)).mapNotNull(TsDns::reservation).distinct()
    val next = restricted.copy(suffix = suffixes.firstOrNull(), suffixHistory = history, splitDns = routes,
        searchDomains = (account.searchDomains + dns?.searchDomains.orEmpty()).mapNotNull(TsDns::reservation).distinct())
    return withAccount(next)
}

internal fun VpnState.withAccounts(accounts: Map<String, TsAccountStatus>): VpnState {
    val first = accounts[Compiler.TS_TAG]
    return copy(tsAccounts = accounts, tsRouting = first?.binding?.routing, tsState = first?.backendState,
        tailnetReconnect = tailnetReconnect?.takeUnless { accounts.size == 2 && accounts.values.all { it.running && it.dnsReady } },
        tsLoginUrl = first?.loginUrl, tsExitNodes = first?.exitNodes.orEmpty(), tsAnnounced = first?.suffix)
}

internal fun VpnState.installed(home: Home, routing: Compiler.TailscaleRouting?, config: String,
                               fresh: Boolean = true, writer: (String) -> Long): VpnState {
    val accounts = buildMap<String, TsAccountStatus> {
        fun bind(tag: String, routes: Compiler.TailscaleRouting?, identity: TailnetIdentity?, grants: Set<String>?,
                 controlUrl: String? = null) {
            val prior = if (fresh) null else tsAccounts[tag] ?: return
            val old = prior?.binding
            val generation = writer(tag)
            if (old != null && (generation <= 0 || generation != old.writer || controlUrl != old.controlUrl)) return
            if (old != null && old.routing == routes && old.grants == grants && (grants == null || old.identity == identity)) {
                put(tag, prior)
                return
            }
            val binding = TsBinding(tag, engine, generation, routes, identity, grants, controlUrl)
            put(tag, prior?.copy(binding = binding) ?: TsAccountStatus(binding))
        }
        if (routing != null) {
            val identity = home.confirmedFirst()
            bind(Compiler.TS_TAG, routing, identity, when {
                home.tailnets.isEmpty() && home.tsDualList.isEmpty() -> null
                identity == null || !home.tailscale -> emptySet()
                else -> home.tsDualList.toSet()
            })
        }
        // Saved accounts may be reserved or absent from the config that actually started.
        if (home.tailnets.isNotEmpty()) {
            val tags = Json.parseToJsonElement(config).jsonObject["endpoints"]?.jsonArray.orEmpty()
                .map { it.jsonObject }.filter { it["type"]?.jsonPrimitive?.content == "tailscale" }
                .associate { it.getValue("tag").jsonPrimitive.content to it["control_url"]?.jsonPrimitive?.content }
            for (account in home.tailnets) {
                val tag = "ts-${account.id}"
                if (account.state != TailnetState.SignedOutBlocked && tag in tags)
                    bind(tag, null, account.identity, if (account.confirmedExtra()) account.confirmed.toSet() else emptySet(), tags[tag])
            }
        }
    }
    return withAccounts(accounts)
}

internal fun VpnState.accepts(binding: TsBinding, writer: Long, saved: Home): Boolean =
    engine == binding.engine && tsAccounts[binding.tag]?.binding === binding && writer > 0 && binding.writer == writer &&
        (if (binding.tag == Compiler.TS_TAG) {
            if (binding.grants == null) saved.tailnets.isEmpty() && saved.tsDualList.isEmpty()
            else binding.identity == saved.confirmedFirst() && (binding.grants.isEmpty() ||
                saved.tailscale && saved.tsDualList.containsAll(binding.grants))
        } else saved.tailnets.any {
            "ts-${it.id}" == binding.tag && it.state != TailnetState.SignedOutBlocked && it.identity == binding.identity &&
                (binding.grants.isNullOrEmpty() || it.state == TailnetState.Confirmed && it.confirmed.containsAll(binding.grants))
        })

internal fun VpnState.withdraw(binding: TsBinding): VpnState =
    if (tsAccounts[binding.tag]?.binding !== binding) this else withAccounts(tsAccounts - binding.tag)

/** Invalidate in-flight commands and DNS, but keep listening if the requested stop fails. */
internal fun VpnState.loggedOut(binding: TsBinding): VpnState {
    if (binding.tag != Compiler.TS_TAG) return withdraw(binding)
    val old = tsAccounts[binding.tag]?.takeIf { it.binding === binding } ?: return this
    val next = TsBinding(binding.tag, engine, binding.writer, binding.routing, binding.identity, binding.grants?.let { emptySet() })
    val status = if (old.backendState == "NeedsLogin") old.copy(binding = next)
        else TsAccountStatus(next, ran = old.ran, sequence = old.sequence)
    return withAccounts(tsAccounts + (binding.tag to status))
}

/** Each subscription captures the installed bindings before reading any native objects. */
internal class TsStatusStream(private val installed: Map<String, TsAccountStatus>) {
    fun <T> read(endpoints: Iterator<T>, tag: (T) -> String, convert: (T, TsBinding) -> TsAccountStatus,
                 dns: (String) -> String?, publish: (TsAccountStatus) -> Unit) {
        val sequence = reports.incrementAndGet()
        val running = mutableListOf<TsAccountStatus>()
        for (endpoint in endpoints) {
            val binding = installed[tag(endpoint)]?.binding ?: continue
            val status = convert(endpoint, binding)
            val report = status.copy(sequence = sequence, loginUrl = status.loginUrl.takeUnless { status.running })
            publish(report)
            if (report.running) running += report
        }
        for (report in running) {
            val answer = TsDns.report(runCatching { dns(report.binding.tag) }.getOrNull())
            publish(report.copy(dns = answer, dnsReady = true))
        }
    }

    private companion object { val reports = AtomicLong() }
}

/** Effects decided from a single snapshot. Only the first account can change the login or the exit. */
internal class TsPublication(
    val status: TsAccountStatus,
    val retired: TsAccountStatus?,
    val save: ((Setup) -> Setup)?,
    val publishDevices: Boolean = false,
    val signIn: String? = null,
    val clearAttempt: Boolean = false,
    val eraseKey: ((Setup) -> Setup)? = null,
    val loginPending: Boolean? = null,
    val saveSuffix: Boolean = false,
    val reload: Boolean = false,
    val recover: Boolean = false,
)

/** A late DNS read cannot change a newer report, even on the same engine. */
internal fun VpnState.publishStatus(report: TsAccountStatus, writer: Long, saved: Setup,
    suffix: String?, signIn: String?, attempt: String?, input: Compiler.Input?, loginPending: Boolean): TsPublication? {
    val binding = report.binding
    val tag = binding.tag
    if (!accepts(binding, writer, saved.home)) return null
    val previous = tsAccounts.getValue(tag)
    val home = tag == Compiler.TS_TAG
    val backend = report.backendState ?: return null
    if (report.dnsReady && previous.sequence != report.sequence) return null
    if (!report.dnsReady && previous.sequence >= report.sequence) return null
    // The endpoint status can echo Headscale's network identity (the login host).
    // Only the matching DNS configuration says which names belong to this network.
    val status = if (report.dnsReady) previous.copy(dns = report.dns, dnsReady = true,
        suffix = report.dns?.suffix?.let { if (home) Compiler.tsSuffix(it) else TsDns.reservation(it) })
        else report.copy(suffix = if (home && !report.running) suffix else previous.suffix,
            ran = previous.ran || report.running)
    fun next(s: Setup): Setup {
        if (home) return TsDns.publish(s, status.dns?.rules, backend, true,
            TsDns.lost(binding.engine.takeIf { previous.ran }, binding.engine, backend))
        val other = s.home.tailnets.singleOrNull() ?: return s
        if (other.state != TailnetState.Confirmed || tag != "ts-${other.id}") return s
        val answer = status.dns?.rules
        if (status.running && other.identity?.complete() == true && answer?.confirmed == true &&
            answer.identity() == other.identity && TsDns.sameServer(other.controlUrl, other.identity.server)) return s
        if (!status.running && backend != "NeedsLogin" && backend != "NeedsMachineAuth") return s
        // Keep the expected owner and choices through missing reports, expiry and approval.
        if (!status.running || answer?.confirmed != true || !answer.identity().complete() ||
            !TsDns.sameServer(other.controlUrl, answer.controlUrl)) return s.copy(home = s.home.copy(
            tailnets = listOf(other.copy(state = TailnetState.Pending, previouslyConfirmed = true))))
        val pending = other.copy(state = TailnetState.Pending, identity = null, confirmed = emptyList(), skipped = emptyList(), previouslyConfirmed = true,
            reserved = (other.reserved + other.confirmed).distinct())
        return s.copy(home = s.home.copy(tailnets = listOf(pending)))
    }
    val checked = if (report.dnsReady || !report.running) next(saved) else saved
    val retired = if (accepts(binding, writer, checked.home)) null else {
        val expected = if (home) null else checked.home.tailnets.singleOrNull()?.identity
        val pending = TsBinding(tag, binding.engine, writer, binding.routing, expected, emptySet(), binding.controlUrl)
        previous.copy(binding = pending, dns = null)
    }
    val published = if (retired == null) status else status.copy(binding = retired.binding)
    val save = if (checked !== saved) ::next else null
    if (!home) {
        BrowserLogin.shared.observe(saved.home.tailnets.singleOrNull(), published)
        return TsPublication(published, retired, save)
    }

    val key = input?.setup?.home?.tsAuthKey
    val initial = !report.dnsReady
    val running = initial && status.running
    val method = if (initial) TsLogin.signIn(backend, signIn, attempt, key != null) else signIn
    val pending = if (initial) TsLogin.pending(status.loginUrl.orEmpty(), backend, loginPending) else loginPending
    val suffixChanged = report.dnsReady && report.dns != null && status.suffix != suffix
    // Keep the suffix and the DNS rules in one reload, even when the answer takes a while.
    return TsPublication(published, retired, save, publishDevices = initial, signIn = method.takeIf { it != signIn },
        clearAttempt = running, eraseKey = if (!running || key == null) null else { s ->
            if (s.home.tsAuthKey == key) s.copy(home = s.home.copy(tsAuthKey = null)) else s
        }, loginPending = pending.takeIf { initial }, saveSuffix = suffixChanged,
        reload = !running && (suffixChanged || input != null && pending != input.tsLoginPending),
        recover = running)
}

/** Under the store lock, retire grants before a potentially slow save and sign in before showing Running. */
internal fun MutableStateFlow<VpnState>.publishTs(effects: TsPublication, save: ((Setup) -> Setup) -> Unit,
                                                before: () -> Unit) {
    fun put(status: TsAccountStatus) = update { it.withAccounts(it.tsAccounts + (status.binding.tag to status)) }
    effects.retired?.let { put(it) }
    effects.save?.let(save)
    if (effects.publishDevices) before()
    put(effects.status)
}

internal fun TailnetDns.identity() = TailnetIdentity(controlUrl, tailnet, user)

internal fun Home.confirmedFirst(live: TailnetDns? = tsDns): TailnetIdentity? =
    tailnets.singleOrNull()?.takeUnless { it.firstSignedOut || it.firstReviewPending }?.homeIdentity?.takeIf {
        it.complete() && TsDns.sameServer(tsControlUrl, it.server) && tsDns?.confirmed == true &&
            tsDns.identity() == it && live?.confirmed == true && live.identity() == it
    }

internal fun TsAccountStatus.permitsPing(ip: String, saved: Home): Boolean {
    val grants = binding.grants ?: return saved.tailnets.isEmpty() && saved.tsDualList.isEmpty()
    val cidr = if (':' in ip) "$ip/128" else "$ip/32"
    val live = dns?.rules ?: return false
    if (saved.tailnets.size != 1) return false
    val account = saved.tailnets.first()
    if (!running || cidr !in grants || cidr in account.reserved || cidr in account.disputed ||
        binding.identity != live.identity()) return false
    return if (binding.tag == Compiler.TS_TAG) saved.tailscale && saved.tsDns?.confirmed == true &&
        binding.identity == saved.confirmedFirst() && cidr in saved.tsDualList && cidr !in account.confirmed
    else binding.tag == "ts-${account.id}" && account.confirmedExtra() && cidr !in saved.tsDualList &&
        binding.identity == account.identity && cidr in account.confirmed
}

/** Keep the installed server, even on a server change. Both controls remain reserved and neither earns grants.
 * A superseded suffix is also a refused domain, with no resolvers. */
private fun TailnetAccount.mergeRefusals(saved: TailnetAccount?): TailnetAccount {
    if (saved == null) return this
    val controls = (lastRefusals?.controlUrls ?: setOf(controlUrl)) +
        (saved.lastRefusals?.controlUrls ?: setOf(saved.controlUrl))
    val source = saved.lastRefusals?.copy(controlUrls = controls)
        ?: TailnetRefusals(saved.controlUrl, saved.suffix, saved.splitDns, saved.searchDomains, controls)
    val nextSuffix = saved.suffix ?: suffix
    val extra = suffix?.takeIf { it != nextSuffix }?.let { TsDnsRoute(it, emptyList()) }
    val routes = (splitDns + saved.splitDns + listOfNotNull(extra?.takeIf { reviewed })).distinct()
    val history = (suffixHistory + saved.suffixHistory + listOfNotNull(extra?.names)).mapNotNull(TsDns::reservation).distinct()
    val search = (searchDomains + saved.searchDomains).distinct()
    val merged = TailnetRefusals(controlUrl, nextSuffix, routes, search, setOf(controlUrl))
    return copy(suffix = nextSuffix, suffixHistory = history, splitDns = routes, searchDomains = search,
        firstDomains = (firstDomains + saved.firstDomains).distinct(), firstDns = saved.firstDns,
        firstPeerDns = saved.firstPeerDns,
        lastRefusals = source.takeUnless { it == merged })
}

/** A hot reload or a restore may remove grants. Only a fresh connection can start with a larger list. */
internal fun Setup.restrictTailnets(saved: Home): Setup {
    if (home.tailnets.size > 1 || saved.tailnets.size > 1) {
        // Unsupported account count. Keep the refusals, but grant neither account any shared address.
        val all = home.tailnets + saved.tailnets
        val reserved = (all.flatMap { it.reserved + it.confirmed } + home.tsDualList + saved.tsDualList).distinct()
        val disputed = all.flatMap { it.disputed }.distinct()
        val blocked = all.distinctBy { it.id }.map {
            it.copy(state = TailnetState.SignedOutBlocked, homeIdentity = null, confirmed = emptyList(),
                reserved = reserved, disputed = disputed)
        }
        val reduced = home.copy(tailscale = home.tailscale && saved.tailscale, tsDualList = emptyList(), tailnets = blocked)
        return if (reduced == home) this else copy(home = reduced)
    }
    val old = home.tailnets.firstOrNull()
    val now = saved.tailnets.firstOrNull()
    val access = home.tailscale && saved.tailscale
    if (old == null && now == null && home.tsDualList.isEmpty() && saved.tsDualList.isEmpty())
        return if (access == home.tailscale) this else copy(home = home.copy(tailscale = access))
    val sameFirst = home.tsControlUrl == saved.tsControlUrl &&
        home.confirmedFirst() != null && home.confirmedFirst() == saved.confirmedFirst()
    val sameOther = old != null && now != null && old.id == now.id && old.controlUrl == now.controlUrl &&
        old.identity == now.identity && old.state == now.state
    val disputed = (old?.disputed.orEmpty() + now?.disputed.orEmpty()).distinct()
    val reserved = (old?.reserved.orEmpty() + now?.reserved.orEmpty()).toMutableSet()
    val first = if (access && sameFirst) home.tsDualList.intersect(saved.tsDualList.toSet()) else emptySet()
    val other = if (sameOther && old.state == TailnetState.Confirmed && old.identity?.complete() == true &&
        TsDns.sameServer(old.controlUrl, old.identity.server)) old.confirmed.intersect(now.confirmed.toSet()) else emptySet()
    reserved += (home.tsDualList + saved.tsDualList) - first - disputed.toSet()
    reserved += (old?.confirmed.orEmpty() + now?.confirmed.orEmpty()) - other - disputed.toSet()
    val blocked = reserved + disputed
    val account = (old?.mergeRefusals(now) ?: now)?.let {
        it.copy(homeIdentity = it.homeIdentity.takeIf { sameFirst }, state = if (sameOther) it.state else TailnetState.SignedOutBlocked,
            confirmed = (other - blocked).toList(), disputed = disputed, reserved = reserved.toList())
    }
    val reduced = home.copy(tailscale = access, tsDualList = (first - blocked).toList(), tailnets = listOfNotNull(account))
    return if (reduced == home) this else copy(home = reduced)
}

/** A requested single-account switch can turn on. A restore starts from the old switch instead. */
internal fun verifiedSetup(previous: Setup?, checkedSetup: Setup, saved: Home): Setup {
    val checked = checkedSetup.restrictTailnets(saved)
    if (previous == null) return checked
    val allowed = previous.restrictTailnets(checked.home).home
    return checked.copy(home = checked.home.copy(tsDualList = allowed.tsDualList, tailnets = allowed.tailnets))
}

internal fun tailnetRefusal(installed: Setup?, saved: Home) =
    installed != null && installed.restrictTailnets(saved) !== installed

internal fun requireGrants(setup: Setup, saved: Home) {
    check(!tailnetRefusal(setup, saved)) { "Tailscale permissions changed" }
}

/** Consent can change while the native start is running. Read it again before publishing that engine. */
internal inline fun startWithGrants(setup: Setup, saved: () -> Home, start: () -> Unit) {
    requireGrants(setup, saved())
    start()
    requireGrants(setup, saved())
}

/** Even a running engine must give way to the blocking tunnel if it still grants access that was withdrawn. */
internal fun FakePool.Outcome.mustHoldTraffic(installed: Setup?, saved: Home): Boolean =
    this == FakePool.Outcome.Failed || this == FakePool.Outcome.Superseded || tailnetRefusal(installed, saved)

/** Called under the store lock, independently of the lifecycle mutex. Reroute the
 * phone to a blocking tunnel before publishing or writing a newly discovered conflict. */
internal fun TsAccountStatus.saveRefusals(store: Store, hold: () -> Unit): Boolean {
    val before = store.setup.value
    val next = reserveIn(before)
    if (next === before) return before.home.tailnets.isEmpty() || !store.unsaved.value || store.update { it }
    val old = before.home.tailnets.single()
    val now = next.home.tailnets.single()
    // A name just reported can otherwise escape through the old resolver while
    // installation waits. Never wait for a disk write to close the traffic path.
    if (now.disputed != old.disputed || now.suffix != old.suffix || now.suffixHistory != old.suffixHistory ||
        now.firstDomains != old.firstDomains || now.firstDns != old.firstDns || now.firstPeerDns != old.firstPeerDns ||
        now.splitDns != old.splitDns || now.searchDomains != old.searchDomains) hold()
    return store.update { if (it === before) next else reserveIn(it) }
}
