package app.unbraid.vpn

import app.unbraid.data.DnsRules
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.TailnetDns
import app.unbraid.data.firstNameConsent
import app.unbraid.data.complete
import app.unbraid.data.reserveFirst
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URI

/**
 * The tailnet's split DNS settings, as the engine reports them (`CommandServer.tailscaleDNSConfig`), and when the app's
 * last known copy ([app.unbraid.data.Home.tsDns]) changes. Pure: nothing here reads the engine or the store.
 */
object TsDns {
    /**
     * Ordinary routes a copy keeps; an explicit reverse-lookup route gets a place under a second cap of the same size.
     * [MAX_SERVERS] is the resolvers kept per route.
     */
    const val MAX_ROUTES = 64
    const val MAX_SERVERS = 4
    private const val MAX_ADDR = 255
    /** Reverse-lookup endings: auto-generated ones (no resolvers) are dropped; explicit ones (with resolvers) are kept and refused. */
    val REVERSE = listOf("in-addr.arpa", "ip6.arpa")

    /** Whether [names] is under a reverse-lookup ending (in-addr.arpa or ip6.arpa). */
    fun isReverse(names: String) = REVERSE.any { Sites.under(names, it) }

    /** A learned refusal must never cover unrelated registrants or a whole reverse namespace. */
    internal fun reservation(raw: String) = DnsRules.canonical(raw)?.takeIf {
        it !in REVERSE && it != "ts.net" && !Sites.publicSuffix(it)
    }

    private val json = Json { ignoreUnknownKeys = true }

    @Serializable private class Report(val available: Boolean, val controlURL: String = "", val tailnet: String = "", val selfUser: String = "",
                                       val magicDNSSuffix: String = "", val routes: List<Route>? = null,
                                       val searchDomains: List<String>? = null)
    @Serializable private class Route(val domain: String, val resolvers: List<Resolver> = emptyList())
    @Serializable private class Resolver(val addr: String = "", val tailnet: Boolean = false, val useWithExitNode: Boolean = false)

    /**
     * The copy [text] gives; null when it is no answer: unavailable (signed out, starting, a cached map), or damaged. An
     * answer with no routes is a tailnet without rules. Names are kept as [DnsRules.canonical] writes them ("." for the
     * root), sorted, each once; no name at all is dropped. The root, and a route with resolvers for a name a rule can never
     * have ([DnsRules.refusal]) or for the MagicDNS suffix, is kept to be listed, marked not [TsDnsRoute.applies]; any other
     * that Tailscale answers itself (no resolvers) applies. Auto-generated reverse lookups (in-addr.arpa, ip6.arpa with no
     * resolvers) are dropped before the [MAX_ROUTES] cap so they keep their usual lookup; an admin's explicit one (with
     * resolvers) is kept, not [TsDnsRoute.applies], so [DnsRules.all] refuses its names, and capped apart from the rest so
     * it never displaces an ordinary route. Resolvers keep the admin's order; a damaged or oversized one stays as "" so its
     * route can't be used, rather than quietly falling to the next.
     */
    fun parse(text: String?): TailnetDns? = report(text)?.rules

    /** Live details kept apart from the saved DNS rules used by the single-account compiler. */
    data class Live(val rules: TailnetDns, val suffix: String?, val searchDomains: List<String>,
                    val splitDomains: Set<String>, val ignoredDomains: Int = 0, val peerDomains: Set<String> = emptySet(),
                    val magicResolvers: List<String> = emptyList())

    fun report(text: String?): Live? {
        val r = text?.let { runCatching { json.decodeFromString<Report>(it) }.getOrNull() } ?: return null
        val routes = r.routes?.takeIf { r.available && r.controlURL.isNotBlank() } ?: return null
        val magic = Compiler.tsSuffix(r.magicDNSSuffix)
        val domains = linkedSetOf<String>()
        val peerDomains = linkedSetOf<String>()
        val magicResolvers = mutableListOf<String>()
        val kept = routes.mapNotNull { route ->
            val names = (if (route.domain.trim() == ".") "." else DnsRules.canonical(route.domain)) ?: return@mapNotNull null
            domains += names
            // The endpoint may choose any resolver. Check the entire report before either display cap.
            // Only the saved Home can tell whether this reported suffix is approved.
            if (names == magic) route.resolvers.mapTo(magicResolvers) { it.addr }
            else if (route.resolvers.any { Compiler.peerResolver(it.addr, false) }) peerDomains += names
            // Auto-generated reverse lookups (no resolvers) are dropped before the cap, so Headscale's own can't crowd out
            // the admin's. An explicit one (with resolvers) is kept as not applying so its names are refused.
            if (isReverse(names) && route.resolvers.isEmpty()) return@mapNotNull null
            val servers = route.resolvers.take(MAX_SERVERS).map { TsDnsServer(it.addr.trim().takeIf { a -> a.length <= MAX_ADDR }.orEmpty(), it.tailnet, it.useWithExitNode) }
            TsDnsRoute(names, servers, names != "." && (servers.isEmpty() || names != magic && DnsRules.refusal(names) == null))
        }
        // Sorted in full before duplicates go, so the same rules in any order give the same copy.
        val sorted = kept.sortedWith(compareBy<TsDnsRoute>({ it.names }, { it.servers.size }, { it.servers.toString() })).distinctBy { it.names }
        // An explicit reverse lookup is capped apart and listed after the ordinary routes, so it can never take one of
        // their [MAX_ROUTES] places.
        val (reverse, ordinary) = sorted.partition { isReverse(it.names) }
        val rules = TailnetDns(r.controlURL.trim(), r.tailnet, r.selfUser, ordinary.take(MAX_ROUTES) + reverse.take(MAX_ROUTES))
        val search = r.searchDomains.orEmpty().mapNotNull(DnsRules::canonical).distinct()
        val learned = domains + search + listOfNotNull(r.magicDNSSuffix.takeIf { it.isNotBlank() })
        return Live(rules, magic ?: reservation(r.magicDNSSuffix), search, domains, learned.count { reservation(it) == null }, peerDomains, magicResolvers)
    }

    /**
     * [setup] with the copy a status leaves; the same object when nothing changes. Only while this connection is [live].
     * A sign-in or an admin's approval wanted, from [lost] or from the status itself, marks the copy unconfirmed and never
     * clears it: a late Running status of an earlier engine can make this start's own sign-in read as [lost], and the user
     * may sign in on the same server as another account, which a tailnet reporting no name and no user can't be told apart
     * by. An unconfirmed copy refuses every name it would have answered ([DnsRules]) until a Running report replaces it:
     * fail closed either way. Nothing here drops the copy; signing out, changing the server and a new key still do. Any
     * other status leaves the copy as it is; a live answer ([parsed]) of a Running Tailscale from the control server the
     * app is set to (null = Tailscale's) replaces it, and an answer that can't tell (null) never clears it.
     */
    fun publish(setup: Setup, parsed: TailnetDns?, backendState: String, live: Boolean, lost: Boolean = false): Setup {
        if (!live) return setup
        val h = setup.home
        val login = lost || backendState == "NeedsLogin" || backendState == "NeedsMachineAuth"
        val answer = parsed?.takeIf { backendState == "Running" && sameServer(h.tsControlUrl, it.controlUrl) }
        val account = h.tailnets.singleOrNull()
        val owner = account?.homeIdentity
        val verified = !login && h.tailscale && answer?.confirmed == true && answer.identity() == owner
        val checked = when {
            account == null || owner == null || !login && backendState != "Running" -> h
            account.firstSignedOut && verified -> h.copy(tailnets = listOf(
                account.copy(firstSignedOut = false, firstReviewPending = true)))
            account.firstSignedOut || account.firstReviewPending || verified -> h
            // A positive replacement is different from an absent or incomplete answer.
            !login && answer?.confirmed == true && answer.identity().complete() && answer.identity() != owner -> h.reserveFirst()
            else -> h.copy(tailnets = listOf(account.copy(firstReviewPending = true)))
        }
        val next = when {
            login -> h.tsDns?.copy(confirmed = false)
            answer != null -> sticky(h.tsDns, answer)
            else -> h.tsDns
        }
        val extra = checked.tailnets.singleOrNull()
        // A second sign-in can replace the first report before the address review finishes.
        // Store consent again on a mismatch so only the original login can use it.
        if (extra != null && (extra.firstSignedOut || extra.firstReviewPending) && (login || backendState == "Running")) {
            val consent = h.firstNameConsent()
            val matches = h.tailscale && !login && answer?.confirmed == true && answer.identity() == consent?.owner
            val active = consent?.suffix.takeIf { matches }
            val stored = consent.takeUnless { matches }
            if (active != h.tsSuffixAllowed || stored != extra.firstNames)
                return setup.copy(home = checked.copy(tsDns = next, tsSuffixAllowed = active,
                    tailnets = listOf(extra.copy(firstNames = stored))))
        }
        return if (checked === h && next == h.tsDns) setup else setup.copy(home = checked.copy(tsDns = next))
    }

    /**
     * [new] with each server [old] had reached through the tailnet still so, for the same names and address: a
     * subnet route withdrawn makes the engine report its resolver as outside, which must fail through Tailscale, never be
     * asked through the default route's provider. Sticky until the copy is cleared (sign-out, server change). A copy
     * whose sign-in was in doubt carries that over only while it names the same tailnet and the same user as [new], both
     * not blank: those rules are then the same account's, whose servers these were. Blank on either side, or different,
     * and it says nothing about them: [new] is read as it is.
     */
    private fun sticky(old: TailnetDns?, new: TailnetDns) = if (old != null && !old.confirmed && !sameIdentity(old, new)) new else new.copy(routes = new.routes.map { r ->
        val id = { a: String -> DnsRules.resolver(a) ?: a }
        val was = old?.routes?.firstOrNull { it.names == r.names }?.servers.orEmpty().filter { it.tailnet }.map { id(it.addr) }
        r.copy(servers = r.servers.map { if (!it.tailnet && id(it.addr) in was) it.copy(tailnet = true) else it })
    })

    /**
     * Whether [a] and [b] name the same tailnet and the same user, neither blank: a copy whose sign-in was in doubt still
     * says whose servers these were when a report names the same account (the same control server is [publish]'s).
     */
    private fun sameIdentity(a: TailnetDns, b: TailnetDns) =
        a.tailnet.isNotBlank() && a.tailnet == b.tailnet && a.user.isNotBlank() && a.user == b.user

    /**
     * Whether [backendState] leaves the copy's rules in doubt: Tailscale was Running on this same engine start ([ranOn] =
     * the start it ran on, null = never; [starts] = the current one) and now wants a sign-in or an admin's approval (the
     * device was removed, its key expired). A restarted engine asking for one at start never is. In doubt, the copy is
     * kept and only marked unconfirmed ([publish]), never cleared: a late Running status of an earlier engine can make a
     * later sign-in at this start read as this, so dropping it would let the tailnet's names be asked the usual way.
     */
    fun lost(ranOn: Int?, starts: Int, backendState: String) = ranOn == starts && (backendState == "NeedsLogin" || backendState == "NeedsMachineAuth")

    /** Whether the engine's [reported] control server is the one the app is set to (null = Tailscale's): host, port and path. */
    fun sameServer(configured: String?, reported: String): Boolean {
        val r = TsLogin.control(reported) ?: return false
        val c = TsLogin.control(configured ?: OFFICIAL) ?: return false
        // Tailscale's own servers under any of their names, but on the same port and path.
        val host = if (TsLogin.tailscaleHost(c.host)) TsLogin.tailscaleHost(r.host) else c.host == r.host
        return host && c.port == r.port && path(c.url) == path(r.url)
    }

    private const val OFFICIAL = "https://controlplane.tailscale.com"

    private fun path(url: String) = runCatching { URI(url).rawPath.orEmpty().trimEnd('/') }.getOrNull()
}
