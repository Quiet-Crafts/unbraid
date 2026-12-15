package app.unbraid.data

import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsLogin
import app.unbraid.vpn.identity
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

internal val tailnetId = Regex("[a-z0-9]{1,32}")

@Serializable
enum class TailnetState { Pending, Confirmed, SignedOutBlocked }

/** The server, network and self identifier from the account's own status. */
@Serializable
data class TailnetIdentity(val server: String, val network: String, val user: String, val login: String? = null) {
    // Login is display metadata. A rename must not change who owns an address.
    private val origin get() = TsLogin.control(server)?.let { "https://${it.host}:${it.port}" } ?: server.trim()
    // Control URLs are HTTPS only. Keep the raw path case and escapes, including encoded slashes.
    private val control get() = TsLogin.control(server)?.let {
        "https://${it.host}:${it.port}" + java.net.URI(it.url).rawPath.orEmpty().trimEnd('/')
    } ?: server.trim()
    private val domain get() = network.trim().trimEnd('.').lowercase()

    internal fun sameNetwork(other: TailnetIdentity): Boolean {
        if (domain != other.domain) return false
        fun official(url: String) = TsLogin.control(url)?.let { TsLogin.tailscaleHost(it.host) } == true
        return origin == other.origin || official(server) && official(other.server)
    }

    override fun equals(other: Any?) = other is TailnetIdentity && user == other.user &&
        domain == other.domain && control == other.control

    override fun hashCode() = 31 * (31 * control.hashCode() + domain.hashCode()) + user.hashCode()
}

/** A name preference may predate the first address review. It never authorizes devices. */
@Serializable
data class TailnetNameConsent(val owner: TailnetIdentity, val suffix: String)

@Serializable
data class TailnetAccount(
    val id: String,
    val label: String,
    val controlUrl: String? = null,
    val state: TailnetState = TailnetState.Pending,
    val identity: TailnetIdentity? = null,
    val confirmed: List<String> = emptyList(),
    /** Shared by both accounts. Neither may claim these addresses. */
    val disputed: List<String> = emptyList(),
    /** Previously granted addresses withdrawn on sign-out, damage or recovery. Never populated from pending peers. */
    val reserved: List<String> = emptyList(),
    val suffix: String? = null,
    val splitDns: List<TsDnsRoute> = emptyList(),
    val searchDomains: List<String> = emptyList(),
    /** All private suffixes seen on either status channel, independent of split DNS and login state. */
    val suffixHistory: List<String> = emptyList(),
    /** First account identity at the combined address review. Never learned from a later DNS report. */
    val homeIdentity: TailnetIdentity? = null,
    /** Full first-account DNS reservations while this extra account exists, independent of displayed routes. */
    val firstDomains: List<String> = emptyList(),
    /** Current split and search names, separate from the history held only for refusal. */
    val firstDns: List<String> = emptyList(),
    /** Current split routes with a peer resolver, including those beyond the saved DNS display limits. */
    val firstPeerDns: List<String> = emptyList(),
    /** Remember a prior review after a change of login clears the identity. Never a grant. */
    val previouslyConfirmed: Boolean = false,
    /** A disabled switch alone does not mean the user signed out. */
    val firstSignedOut: Boolean = false,
    /** The owner and choices still belong to the first account, but confer no access. */
    val firstReviewPending: Boolean = false,
    /** The second node was forgotten while the first still needed confirmation. */
    val soleReview: Boolean = false,
    /** Inactive while signed out. Restore only after the same login reports again. */
    val firstNames: TailnetNameConsent? = null,
    /** Reviewed but unticked. These affect the "new" count only and never grant or reserve addresses. */
    val firstSkipped: List<String> = emptyList(),
    val skipped: List<String> = emptyList(),
    /** First node deleted. Only the surviving directory may occupy its place now. */
    val promoting: Boolean = false,
    /** The last account is signed out. Keep its reservations until its own Forget. */
    val soleBlocked: Boolean = false,
    /** Browser, auth key, or unknown on older records. No link or permission to open it survives a restart. */
    val browserSignIn: Boolean? = null,
    /** Running input only. A removal must trigger one restriction even when the union stays unchanged. */
    @Transient val lastRefusals: TailnetRefusals? = null,
) {
    internal val method get() = when (browserSignIn) {
        true -> TsLogin.BROWSER
        false -> TsLogin.KEY
        null -> null
    }
    internal val reviewed get() = previouslyConfirmed || state == TailnetState.Confirmed ||
        state == TailnetState.SignedOutBlocked && identity != null
}

data class TailnetRefusals(
    val controlUrl: String?, val suffix: String?, val splitDns: List<TsDnsRoute>, val searchDomains: List<String>,
    val controlUrls: Set<String?>,
)

internal val Setup.needsTailnetFormat get() =
    home.tailnets.isNotEmpty() || home.tsDualList.isNotEmpty() || routes.any { it.tsTailnet != null }

internal fun Route.validTailnetSource() = tsTailnet == null ||
    tailnetId.matches(tsTailnet) && tsExit != null && own == null && via == null && !keyless &&
        wg == null && ovpn == null && ss == null && socks5 == null && wgIdentity == null

internal fun Setup.missingTailnet(backup: Setup) = backup.routes.any { r ->
    r.tsTailnet != null && home.tailnets.none { it.id == r.tsTailnet }
}

internal fun TailnetIdentity.complete() = server.isNotBlank() && network.isNotBlank() && user.isNotBlank()

/** Keep claims across a change of login. Only a new address review may assign them again. */
internal fun Home.reserveFirst(): Home {
    val other = tailnets.singleOrNull() ?: return this
    if (other.firstSignedOut || other.firstReviewPending) return this
    if (tsDualList.isEmpty() && other.homeIdentity == null) return this
    return copy(tsDualList = emptyList(), tailnets = listOf(other.copy(homeIdentity = null, firstSkipped = emptyList(),
        reserved = (other.reserved + tsDualList).distinct())))
}

/** Snapshot at confirmation. Verify it under the setup lock before deleting anything. */
internal class TailnetRemoval(val expected: Setup, val first: Boolean, val forget: Boolean) {
    private val extra get() = expected.home.tailnets.single()
    val promote get() = first && forget && extra.state != TailnetState.SignedOutBlocked
    val logoutTag get() = when {
        extra.promoting || extra.soleBlocked -> null
        first -> Compiler.TS_TAG.takeUnless { extra.firstSignedOut && !expected.home.tailscale }
        extra.state == TailnetState.SignedOutBlocked -> null
        else -> "ts-${extra.id}"
    }
    val blocked get() = expected.copy(home = when {
        first -> expected.home.blockFirst()
        else -> expected.home.copy(tailnets = listOf(extra.copy(state = TailnetState.SignedOutBlocked)))
    }).after(expected)

    // Promotion also retires the second account's id. Never activate an old exit on a new node.
    val exits get() = expected.routes.filter {
        (first || extra.soleBlocked) && it.firstAccountExit || it.tsTailnet == extra.id && (!first || promote)
    }.mapTo(mutableSetOf()) { it.id }
}

internal fun Home.firstNameConsent(): TailnetNameConsent? {
    val extra = tailnets.single()
    extra.firstNames?.let { return it }
    val suffix = tsSuffixAllowed ?: return null
    val owner = tsDns?.takeIf { it.confirmed }?.identity() ?: return null
    if (!owner.complete() || extra.homeIdentity != null && owner != extra.homeIdentity) return null
    return TailnetNameConsent(owner, suffix)
}

internal fun Home.blockFirst(): Home {
    val extra = tailnets.single()
    // A restart drops the live suffix and DNS snapshot. Reserve their names before clearing either.
    val domains = extra.firstDomains + listOfNotNull(tsSuffixAllowed, extra.firstNames?.suffix) +
        tsDns?.routes.orEmpty().map { it.names }
    return copy(tailscale = false, tsAuthKey = null, tsDns = null, tsSuffixAllowed = null,
        tailnets = listOf(extra.copy(firstSignedOut = true, firstNames = firstNameConsent(), firstDomains = domains.distinct())))
}

internal fun Home.canCancelTailnetSetup(id: String): Boolean {
    val a = tailnets.singleOrNull() ?: return false
    return a.id == id && a.state == TailnetState.Pending && !a.reviewed &&
        a.identity == null && a.homeIdentity == null && claimCount() == 0L
}

internal fun Home.verifiedSoleOwner(): TailnetIdentity? {
    val account = tailnets.singleOrNull() ?: return null
    if (!tailscale || !account.soleReview || account.firstSignedOut || !account.firstReviewPending ||
        account.state != TailnetState.SignedOutBlocked || tsDns?.confirmed != true) return null
    return account.homeIdentity?.takeIf { it.complete() && it == tsDns.identity() &&
        app.unbraid.vpn.TsDns.sameServer(tsControlUrl, it.server) }
}

internal fun Home.forgetting(first: Boolean): Home {
    val other = tailnets.single()
    val single = copy(tailnets = emptyList(), tsDualList = emptyList())
    if (other.soleBlocked || other.soleReview) return single.copy(tailscale = false, tsAuthKey = null, tsDns = null,
        tsControlUrl = null, tsSuffixAllowed = null, subnets = emptyList())
    val awaitingReview = if (other.firstSignedOut) tailscale else other.firstReviewPending
    if (!first && other.homeIdentity != null && awaitingReview) {
        // Keep the first account under dual-mode restrictions until the user accepts single-account access.
        val pending = TailnetAccount(other.id, "First account", state = TailnetState.SignedOutBlocked,
            homeIdentity = other.homeIdentity, firstSignedOut = other.firstSignedOut, firstReviewPending = true, soleReview = true,
            firstDomains = other.firstDomains, firstDns = other.firstDns, firstPeerDns = other.firstPeerDns,
            firstNames = other.firstNames, firstSkipped = other.firstSkipped, disputed = other.disputed,
            reserved = other.reserved)
        return copy(tailnets = listOf(pending))
    }
    if (!first && !other.firstSignedOut) return single
    val clean = single.copy(tsAuthKey = null, tsDns = null, tsSuffixAllowed = null, subnets = emptyList())
    if (first && other.state != TailnetState.SignedOutBlocked)
        return clean.copy(tailscale = true, tsControlUrl = other.controlUrl)
    // Neither account is live. Retain only the survivor's identity and claims.
    val kept = if (first) other.copy(homeIdentity = null, firstDomains = emptyList(), firstDns = emptyList(),
        firstPeerDns = emptyList(), firstSignedOut = false, firstNames = null, firstSkipped = emptyList(),
        soleBlocked = true)
    else TailnetAccount(other.id, "First account", tsControlUrl, TailnetState.SignedOutBlocked,
        identity = other.homeIdentity, reserved = (tsDualList + other.reserved).distinct(),
        disputed = other.disputed, suffixHistory = other.firstDomains, soleBlocked = true)
    return clean.copy(tailscale = false, tsControlUrl = null, tailnets = listOf(kept))
}

// One combined limit also bounds the lists after withdrawal moves grants into reservations.
internal const val MAX_TAILNET_HOSTS = 4096
internal fun Home.claimCount() = tsDualList.size.toLong() + tailnets.sumOf {
    it.confirmed.size.toLong() + it.disputed.size + it.reserved.size
}

internal fun Home.tailnetProblem(): TailnetProblem? {
    if (claimCount() > MAX_TAILNET_HOSTS) return TailnetProblem.TooManyDevices
    if (wg != null && (tsDualList + tailnets.flatMap { it.confirmed }).any {
            TailnetClaims.reason(it, home = wg) == TailnetClaims.Reason.WireGuard
        }) return TailnetProblem.WireGuard
    return null
}

internal fun Home.validTailnets(): Boolean {
    if (tailnets.size > 1 || tailnetProblem() != null || !tsDualList.all(TailnetClaims::device)) return false
    val other = tailnets.singleOrNull() ?: return true
    val identity = other.identity
    if (identity == null && (other.state == TailnetState.Confirmed || other.confirmed.isNotEmpty())) return false
    if (identity != null && !identity.complete()) return false
    return tailnetId.matches(other.id) && other.label.isNotBlank() &&
        (other.confirmed + other.disputed + other.reserved).all(TailnetClaims::device) &&
        TailnetClaims.disputed(tsDualList, other.confirmed).all(other.disputed.toSet()::contains)
}

internal fun Setup.validTailnets() = home.validTailnets() && routes.all { it.validTailnetSource() }

/** Existing, imported exits remain readable, but cannot run while an account is reserved. */
internal enum class TailnetProblem { ExitConfigured, DualExit, SpeedTest, WireGuard, TooManyDevices }

internal fun Setup.addTailnetProblem() = when {
    routes.any { it.tsExit != null } -> TailnetProblem.ExitConfigured
    home.wg?.let(Compiler::overlapsTailnet) == true -> TailnetProblem.WireGuard
    else -> home.tailnetProblem()
}

internal fun Setup.tailnetExitProblem(route: Route) = TailnetProblem.DualExit.takeIf {
    route.tsTailnet != null || home.tailnets.isNotEmpty() && route.tsExit != null
}

/** Keep Android routes even for a withdrawn address. The compiler decides whether to refuse it. */
internal fun Home.tailnetHosts() = if (tailnets.isEmpty()) emptySet() else
    (tsDualList + tailnets.flatMap { it.confirmed + it.reserved + it.disputed })
        .filterTo(linkedSetOf(), TailnetClaims::device)

// Only local reads may recover an unknown state or a damaged entry. Keep the original file and
// reserve whatever addresses we can read. A malformed record must never acquire a new identity.
private fun Json.recoverTailnets(text: String): Setup {
    val root = parseToJsonElement(text).jsonObject
    val home = root["home"]?.jsonObject ?: JsonObject(emptyMap())
    fun JsonElement?.entries() = (this as? JsonArray)?.toList() ?: listOfNotNull(this)
    fun JsonElement?.string() = (this as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
    val accounts = home["tailnets"].entries().map { entry ->
        val fields = entry as? JsonObject ?: JsonObject(emptyMap())
        val blocked = JsonObject(fields + ("state" to JsonPrimitive(TailnetState.SignedOutBlocked.name)))
        runCatching { decodeFromJsonElement(TailnetAccount.serializer(), blocked) }.getOrElse {
            val addresses = listOf("confirmed", "disputed", "reserved").flatMap { fields[it].entries() }
            TailnetAccount(fields["id"].string(), fields["label"].string(), state = TailnetState.SignedOutBlocked,
                reserved = addresses.map { it.string() }, suffix = fields["suffix"].string().ifBlank { null },
                suffixHistory = listOf("suffixHistory", "firstDomains", "firstDns", "firstPeerDns", "searchDomains").flatMap { key ->
                    fields[key].entries().map { it.string() }
                } + fields["splitDns"].entries().map { (it as? JsonObject)?.get("names").string() })
        }
    }
    val base = root.toMutableMap()
    base["home"] = JsonObject(home - "tailnets" - "tsDualList")
    // An unreadable account reference must never turn into null (the first account).
    (root["routes"] as? JsonArray)?.let { routes ->
        base["routes"] = JsonArray(routes.map { route ->
            val id = route.jsonObject["tsTailnet"]
            if (id == null || id == JsonNull || id is JsonPrimitive && id.isString) route
            else JsonObject(route.jsonObject + ("tsTailnet" to JsonPrimitive("")))
        })
    }
    val setup = decodeFromJsonElement(Setup.serializer(), JsonObject(base))
    return setup.copy(home = setup.home.copy(tailnets = accounts, tsDualList = home["tsDualList"].entries().map { it.string() }))
}

// There is room for one extra account. If several records are damaged, keep their combined
// reservations without assigning any of their identities or existing routes to the placeholder.
private fun Setup.blockDamagedTailnets(): Home {
    val accounts = home.tailnets
    val other = accounts.singleOrNull() ?: TailnetAccount("", "")
    val id = other.id.takeIf(tailnetId::matches) ?: run {
        val referenced = routes.mapNotNullTo(mutableSetOf()) { it.tsTailnet }
        generateSequence(0) { it + 1 }.map { "recovered$it" }.first { it !in referenced }
    }
    val reserved = accounts.flatMap { it.reserved + it.confirmed } + home.tsDualList
    val names = accounts.flatMap { a ->
        listOfNotNull(a.suffix) + a.suffixHistory + a.firstDomains + a.firstDns + a.firstPeerDns + a.searchDomains + a.splitDns.map { it.names }
    }.mapNotNull(app.unbraid.vpn.TsDns::reservation).distinct()
    // On overflow the whole shared range remains closed, including every omitted address.
    val disputes = accounts.flatMap { it.disputed }.filter(TailnetClaims::device).distinct().take(MAX_TAILNET_HOSTS)
    val blocked = other.copy(id = id, label = other.label.ifBlank { "Second account" },
        state = TailnetState.SignedOutBlocked, homeIdentity = null, identity = other.identity?.takeIf { it.complete() },
        confirmed = emptyList(), reserved = reserved.filter(TailnetClaims::device).distinct().take(MAX_TAILNET_HOSTS - disputes.size),
        disputed = disputes, suffixHistory = names, firstDns = emptyList(), firstPeerDns = emptyList())
    return home.copy(tailnets = listOf(blocked), tsDualList = emptyList())
}

internal fun Json.readLocalSetup(text: String, report: () -> Unit): Setup {
    var recovered = false
    val setup = try {
        decodeFromString(Setup.serializer(), text)
    } catch (e: IllegalArgumentException) {
        if ("tailnets" !in text && "tsDualList" !in text && "tsTailnet" !in text) throw e
        recovered = true
        recoverTailnets(text)
    }
    val h = setup.home
    if (!recovered && setup.validTailnets()) return setup
    report()
    val home = if (!h.validTailnets() || recovered && (h.tailnets.isNotEmpty() || h.tsDualList.isNotEmpty()))
        setup.blockDamagedTailnets() else h
    val missing = if (home.tailnets.singleOrNull()?.id == "missing") "missing1" else "missing"
    val routes = setup.routes.map { route ->
        if (route.validTailnetSource()) return@map route
        // Early lab builds marked named exits as keyless. Keep an otherwise intact reference.
        val named = route.copy(keyless = false)
        if (named.validTailnetSource()) named else named.copy(
            tsTailnet = missing, tsExit = named.tsExit.orEmpty(), own = null, via = null, viaNative = false,
            wg = null, wgIdentity = null, ovpn = null, ss = null, socks5 = null)
    }
    return setup.copy(home = home, routes = routes)
}

object TailnetClaims {
    enum class Reason { InvalidAddress, OutsideTailnet, Resolver, Self, Fake, Tunnel, WireGuard, Disputed }

    private fun host(value: String): String? =
        value.takeIf { it == it.trim() && Compiler.ipv4(it)?.second == 32 }?.removeSuffix("/32")

    private fun contains(ip: Long, cidr: String): Boolean {
        val (base, bits) = Compiler.ipv4(cidr) ?: return false
        return (ip xor base) shr (32 - bits) == 0L
    }

    /** Stored claims use a single spelling. Raw status may supply a bare address. */
    internal fun device(cidr: String) = cidr.endsWith("/32") && reason(cidr) == null

    /** Compare every raw address, including secondary addresses and devices hidden in the device list. */
    fun disputed(first: Iterable<String>, second: Iterable<String>): Set<String> {
        val other = second.mapNotNullTo(HashSet(), ::host)
        return first.mapNotNullTo(linkedSetOf()) { raw ->
            host(raw)?.takeIf { it in other }?.let { "$it/32" }?.takeIf(::device)
        }
    }

    fun reason(address: String, self: Set<String> = emptySet(), home: WgPeer? = null,
               disputed: Set<String> = emptySet()): Reason? {
        val host = host(address) ?: return Reason.InvalidAddress
        val ip = Compiler.ipv4(host)!!.first
        return when {
            host == DnsRules.TAILNET_DNS -> Reason.Resolver
            Compiler.FAKE_RANGES.any { contains(ip, it) } -> Reason.Fake
            contains(ip, "${Compiler.TUN_ADDR}/${Compiler.TUN_PREFIX}") -> Reason.Tunnel
            !contains(ip, "100.64.0.0/10") -> Reason.OutsideTailnet
            host in self || "$host/32" in self -> Reason.Self
            home != null && Compiler.homeCidrs(home).any { contains(ip, it) } -> Reason.WireGuard
            "$host/32" in disputed -> Reason.Disputed
            else -> null
        }
    }
}
