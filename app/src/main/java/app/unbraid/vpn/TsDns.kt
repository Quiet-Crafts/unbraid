package app.unbraid.vpn

import app.unbraid.data.DnsRules
import app.unbraid.data.Setup
import app.unbraid.data.TailnetDns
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
    /** As many routes, and resolvers per route, as a copy keeps. */
    const val MAX_ROUTES = 64
    const val MAX_SERVERS = 4
    private const val MAX_ADDR = 255

    private val json = Json { ignoreUnknownKeys = true }

    @Serializable private class Report(val available: Boolean, val controlURL: String = "", val tailnet: String = "", val selfUser: String = "",
                                       val magicDNSSuffix: String = "", val routes: List<Route>? = null)
    @Serializable private class Route(val domain: String, val resolvers: List<Resolver> = emptyList())
    @Serializable private class Resolver(val addr: String = "", val tailnet: Boolean = false, val useWithExitNode: Boolean = false)

    /**
     * The copy [text] gives; null when it is no answer: unavailable (signed out, starting, a cached map), or damaged. An
     * answer with no routes is a tailnet without rules. Names are kept as [DnsRules.canonical] writes them ("." for the
     * root), sorted, each once; no name at all is dropped. The root, and a route with resolvers for a name a rule can never
     * have ([DnsRules.refusal]) or for the MagicDNS suffix, is kept to be listed, marked not [TsDnsRoute.applies]; any other
     * that Tailscale answers itself (no resolvers) applies. Resolvers keep the admin's order; a damaged or oversized one stays
     * as "" so its route can't be used, rather than quietly falling to the next.
     */
    fun parse(text: String?): TailnetDns? {
        val r = text?.let { runCatching { json.decodeFromString<Report>(it) }.getOrNull() } ?: return null
        val routes = r.routes?.takeIf { r.available && r.controlURL.isNotBlank() } ?: return null
        val magic = Compiler.tsSuffix(r.magicDNSSuffix)
        val kept = routes.mapNotNull { route ->
            val names = (if (route.domain.trim() == ".") "." else DnsRules.canonical(route.domain)) ?: return@mapNotNull null
            val servers = route.resolvers.take(MAX_SERVERS).map { TsDnsServer(it.addr.trim().takeIf { a -> a.length <= MAX_ADDR }.orEmpty(), it.tailnet, it.useWithExitNode) }
            TsDnsRoute(names, servers, names != "." && (servers.isEmpty() || names != magic && DnsRules.refusal(names) == null))
        }
        // Sorted in full before duplicates go, so the same rules in any order give the same copy.
        val sorted = kept.sortedWith(compareBy<TsDnsRoute>({ it.names }, { it.servers.size }, { it.servers.toString() }))
        return TailnetDns(r.controlURL.trim(), r.tailnet, r.selfUser, sorted.distinctBy { it.names }.take(MAX_ROUTES))
    }

    /**
     * [setup] with the copy a status leaves; the same object when nothing changes. Only while this connection is [live]:
     * cleared when the rules are [lost]; else replaced by a live answer ([parsed]) of a Running Tailscale from the control
     * server the app is set to (null = Tailscale's). An answer that can't tell (null) never clears it.
     */
    fun publish(setup: Setup, parsed: TailnetDns?, backendState: String, live: Boolean, lost: Boolean = false): Setup {
        val h = setup.home
        val next = when {
            !live -> return setup
            lost -> null
            else -> parsed?.takeIf { backendState == "Running" && sameServer(h.tsControlUrl, it.controlUrl) } ?: return setup
        }
        return if (next == h.tsDns) setup else setup.copy(home = h.copy(tsDns = next))
    }

    /**
     * Whether [backendState] means the tailnet's rules are gone for good: Tailscale was Running on this same engine start
     * ([ranOn] = the start it ran on, null = never; [starts] = the current one) and now wants a sign-in or an admin's
     * approval (the device was removed, its key expired). A restarted engine asking for one at start never is.
     */
    fun lost(ranOn: Int?, starts: Int, backendState: String) = ranOn == starts && (backendState == "NeedsLogin" || backendState == "NeedsMachineAuth")

    /** Whether the engine's [reported] control server is the one the app is set to: host, port and path, or Tailscale's for null. */
    private fun sameServer(configured: String?, reported: String): Boolean {
        val r = TsLogin.control(reported) ?: return false
        val c = configured?.let { TsLogin.control(it) ?: return false }
        if (c == null || TsLogin.tailscaleHost(c.host)) return TsLogin.tailscaleHost(r.host)
        return c.host == r.host && c.port == r.port && path(c.url) == path(r.url)
    }

    private fun path(url: String) = runCatching { URI(url).rawPath.orEmpty().trimEnd('/') }.getOrNull()
}
