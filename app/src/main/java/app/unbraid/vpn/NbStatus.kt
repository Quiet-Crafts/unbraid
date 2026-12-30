package app.unbraid.vpn

import app.unbraid.data.DnsRules
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Management took this key. An edit made while the poll ran may already name another one. */
internal fun Setup.afterNbRegistration(account: String, key: String) =
    if (home.nbSetupKey == key && home.nbAccount == account) copy(home = home.copy(nbSetupKey = null, nbNew = false)) else this

/**
 * Each reload restarts every tunnel. Apply the first removal at once and space out later ones, so a peer that returns
 * in time needs no restart. Additions and changed DNS answers go at once too, but only three in a minute: then they are
 * spaced out as well, a minute apart at most.
 */
internal class NbReloads {
    private var at = 0L
    private var wait = 0L
    /** The last additions applied at once, and the wait once there were too many. */
    private var news = emptyList<Long>()
    private var newsWait = 0L

    /** [dns]: its DNS answers changed too. */
    fun due(running: Compiler.NbNets, reported: Compiler.NbNets, now: Long, dns: Boolean = false): Boolean {
        if (now - at >= 600_000L) { wait = 0; newsWait = 0 }
        if (!dns && Compiler.nbUsed(running).all.containsAll(Compiler.nbUsed(reported).all)) {
            if (now - at < wait) return false
            wait = (wait * 2).coerceIn(10_000L, 300_000L)
        } else if (newsWait > 0 || news.count { now - it < 60_000L } >= 3) {
            val next = newsWait.coerceAtLeast(10_000L)
            if (now - at < next) return false
            newsWait = (next * 2).coerceAtMost(60_000L)
        } else news = (news + now).takeLast(3)
        at = now
        return true
    }
}

/**
 * When an exit node that a route uses comes or goes, the engine restarts for it; for any other exit node it never does.
 * One that goes must be missing twice in a row: its route carries nothing meanwhile, and a map just after a start may
 * lack it for a moment. Restarts for exit nodes that keep changing come further and further apart.
 */
internal class NbExitMoves {
    private var at: Long? = null
    private var wait = 0L
    private var missing = 0

    /** [lost], [back]: a route in use lost its exit node, or has it again. */
    fun due(lost: Boolean, back: Boolean, now: Long): Boolean {
        missing = if (lost) missing + 1 else 0
        if (missing < 2 && !back) return false
        val since = at?.let { now - it }
        if (since == null || since >= 600_000L) wait = 0
        if (since != null && since < wait) return false
        wait = (wait * 2).coerceIn(30_000L, 300_000L)
        at = now
        return true
    }
}

/** Android gets the deadline alone. Use NetBird's ten-minute warning lead on the usual status poll. */
internal class NbExpiry(private val notice: (Long?) -> Unit) {
    private var shown: Pair<String, Long>? = null

    fun poll(account: String, setup: Setup, status: NbStatus, now: Long) {
        if (!setup.netbird || setup.home.nbBrowserSignIn == null) return clear()
        // A restart while reloading routes must not repeat a dismissed warning.
        if (status.state == "starting" && shown?.let { it.first == account && now < it.second } == true) return
        val at = status.sessionExpiresAt
        if (!status.running || at - now !in 1L..600L) return clear()
        val next = account to at
        if (shown != next) { shown = next; notice(at) }
    }

    fun clear() { if (shown != null) { shown = null; notice(null) } }
}

/** The built-in NetBird client as the engine reports it (`Libbox.netbirdStatus()`). */
@Serializable
data class NbStatus(
    /** "off", "starting", "running" or "failed". */
    val state: String = "off",
    val error: String? = null,
    /** The server doesn't accept this phone any more: its sign-in expired, or it was removed there. */
    @SerialName("needs_login") val needsLogin: Boolean = false,
    val ip: String? = null,
    val ipv6: String? = null,
    val fqdn: String? = null,
    /** NetBird's own network, e.g. 100.101.0.0/16. */
    val network: String? = null,
    /** Connected to the management server. */
    val management: Boolean = false,
    val peers: List<Peer> = emptyList(),
    @SerialName("exit_nodes") val exitNodes: List<ExitNode> = emptyList(),
    /** Networks behind routing peers that this device reaches. */
    val routes: List<String> = emptyList(),
    val dns: List<Dns> = emptyList(),
    /** Management accepted this phone. An older engine tells us only once it runs. */
    val registered: Boolean = state == "running",
    @SerialName("session_expires_at") val sessionExpiresAt: Long = 0,
) {
    @Serializable
    data class Peer(val fqdn: String = "", val ip: String = "", val connected: Boolean = false, val relayed: Boolean = false,
                    val key: String = "", val ipv6: String = "", /** Last heard from (epoch seconds); 0 = never. */ val handshake: Long = 0,
                    /** It serves an exit node. */ val exit: Boolean = false)

    /** Names ending in [names] are answered by [servers] ("ip:port"), or by NetBird itself when there are none. */
    @Serializable
    data class Dns(val names: String, val servers: List<String> = emptyList())

    /** An exit node by its network ID ([app.unbraid.data.Route.nbExit]) and its routing peer's name. */
    /** [online]: a routing peer that serves it is connected now (an idle one, with lazy connections, is not). */
    @Serializable
    data class ExitNode(val id: String, val name: String = "", val selected: Boolean = false, val online: Boolean = false) {
        val label get() = name.substringBefore('.').ifEmpty { id }
    }

    val running get() = state == "running"
    /** Its server couldn't be reached; the engine keeps trying. */
    val retrying get() = state == "starting" && !error.isNullOrEmpty()

    /** [retrying], and it won't help: the server's certificate isn't trusted. */
    val untrusted get() = retrying && "certificate not trusted" in error.orEmpty()
    /** NetBird's network and its routed networks, for the engine's rules ([Compiler.Input.nbNets]). */
    val networks get() = Compiler.NbNets(network, routes.sorted())
    /** The DNS domain NetBird's names are under, as the device's own name shows it. */
    val domain get() = fqdn?.trim('.')?.substringAfter('.', "")?.takeIf { '.' in it }

    /**
     * [dns] as [app.unbraid.data.Home.nbDns] keeps it: every name once, and which servers NetBird itself reaches, on any
     * port. A name a rule can never have is kept as [TsDns.parse] keeps one: listed, not [TsDnsRoute.applies]. A record of
     * its own may stand for every name under one ("*.dev.lan").
     */
    val dnsRoutes get(): List<TsDnsRoute> {
        val inside = networks.all.filter(Compiler::isPrivate)
        val resolvers = HashMap<String, TsDnsServer>() // A group repeats its servers for every name.
        return dns.mapNotNull { d ->
            val any = if (d.servers.isEmpty() && d.names.startsWith("*.")) "*." else ""
            val names = DnsRules.canonical(d.names.removePrefix(any))?.let { any + it }?.takeIf { d.servers.isNotEmpty() || !TsDns.isReverse(it) } ?: return@mapNotNull null
            val servers = d.servers.map { addr ->
                resolvers.getOrPut(addr) {
                    val host = addr.substringBefore(':')
                    TsDnsServer(addr, inside.any { Compiler.within(host, it) }, withExitNode = false)
                }
            }
            TsDnsRoute(names, servers, DnsRules.refusal(names) == null && !Sites.shares(names.removePrefix("*.")))
        }.distinctBy { it.names to it.servers.isEmpty() }.sortedWith(compareBy({ it.names }, { it.servers.size }))
    }

    /**
     * The Devices page's list while NetBird runs. NetBird only says which peers this phone is connected to: one that isn't
     * may be asleep, off, or simply not used yet, so none is ever called offline.
     */
    fun directory(): TsDirectory? {
        if (!running) return null
        fun name(fqdn: String, ip: String) = TaildropNames.label(fqdn.substringBefore('.')).ifEmpty { ip }
        val me = TsDevice("self", name(fqdn.orEmpty(), ip.orEmpty()), fqdn?.trim('.')?.ifBlank { null }, ip, ipv6?.ifBlank { null }, online = true,
            exitOption = false, lastSeen = 0, os = "", status = if (management) "Connected" else "Connected · management server unreachable")
        val others = peers.filter { it.ip.isNotBlank() }.distinctBy { it.ip }.map { p ->
            TsDevice(p.key.ifEmpty { p.ip }, name(p.fqdn, p.ip), p.fqdn.trim('.').ifBlank { null }, p.ip, p.ipv6.ifBlank { null }, online = p.connected,
                exitOption = p.exit, lastSeen = p.handshake, os = "",
                status = if (p.connected) "Connected · ${if (p.relayed) "relayed" else "direct"}" else NOT_CONNECTED)
        }.sortedWith(compareByDescending<TsDevice> { it.online }.thenBy { it.name.lowercase() })
        return TsDirectory(me, if (others.isEmpty()) emptyList() else listOf(TsOwner("Devices", others)), domain)
    }

    companion object {
        internal const val NOT_CONNECTED = "Not connected"

        // The engine writes null for an empty list (a failed or starting client): read as the default, keeping the error.
        private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }

        /** A status the engine gave; anything unreadable counts as off. */
        fun parse(s: String?): NbStatus = runCatching { json.decodeFromString(serializer(), s!!) }.getOrDefault(NbStatus())
    }
}
