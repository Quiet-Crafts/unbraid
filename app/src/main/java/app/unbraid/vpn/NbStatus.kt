package app.unbraid.vpn

import app.unbraid.data.DnsRules
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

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
    /** NetBird's network and its routed networks, for the engine's rules ([Compiler.Input.nbNetworks]). */
    val networks get() = (listOfNotNull(network) + routes).sorted()
    /**
     * DNS names of this device and its peers ([Compiler.Input.nbNames]): only those under this device's own NetBird
     * domain ("netbird.cloud", a self-hosted one), so a peer named after another site's name can't take its lookups.
     */
    val names get(): List<String> {
        val domain = fqdn?.trim('.')?.lowercase()?.substringAfter('.', "")?.takeIf { '.' in it } ?: return emptyList()
        return (listOfNotNull(fqdn) + peers.map { it.fqdn }).map { it.trim('.').lowercase() }.filter { it.endsWith(".$domain") }.distinct().sorted()
    }
    /** The DNS domain NetBird's names are under, as the device's own name shows it. */
    val domain get() = fqdn?.trim('.')?.substringAfter('.', "")?.takeIf { '.' in it }

    /**
     * [dns] as [app.unbraid.data.Home.nbDns] keeps it: every name once, and which servers NetBird itself reaches, on any
     * port. A name a rule can never have is kept as [TsDns.parse] keeps one: listed, not [TsDnsRoute.applies]. A record of
     * its own may stand for every name under one ("*.dev.lan").
     */
    val dnsRoutes get(): List<TsDnsRoute> {
        val inside = networks.filter(Compiler::isPrivate)
        return dns.mapNotNull { d ->
            val any = if (d.servers.isEmpty() && d.names.startsWith("*.")) "*." else ""
            val names = DnsRules.canonical(d.names.removePrefix(any))?.let { any + it }?.takeIf { d.servers.isNotEmpty() || !TsDns.isReverse(it) } ?: return@mapNotNull null
            TsDnsRoute(names, d.servers.map { a -> TsDnsServer(a, inside.any { Compiler.within(a.substringBefore(':'), it) }, withExitNode = false) }, DnsRules.refusal(names) == null)
        }.distinctBy { it.names }.sortedBy { it.names }
    }

    /**
     * The Devices page's list while NetBird runs. NetBird only says which peers this phone is connected to: one that isn't
     * may be asleep, off, or simply not used yet, so none is ever called offline.
     */
    fun directory(now: Long): TsDirectory? {
        if (!running) return null
        fun name(fqdn: String, ip: String) = TaildropNames.label(fqdn.substringBefore('.')).ifEmpty { ip }
        val me = TsDevice("self", name(fqdn.orEmpty(), ip.orEmpty()), fqdn?.trim('.')?.ifBlank { null }, ip, ipv6?.ifBlank { null }, online = true,
            exitOption = false, lastSeen = 0, os = "", status = if (management) "Connected" else "Connected · management server unreachable")
        val others = peers.filter { it.ip.isNotBlank() }.distinctBy { it.ip }.map { p ->
            TsDevice(p.key.ifEmpty { p.ip }, name(p.fqdn, p.ip), p.fqdn.trim('.').ifBlank { null }, p.ip, p.ipv6.ifBlank { null }, online = p.connected,
                exitOption = p.exit, lastSeen = p.handshake, os = "",
                status = if (p.connected) "Connected · ${if (p.relayed) "relayed" else "direct"}" else listOfNotNull("Not connected", TsDevices.seen(p.handshake, now)).joinToString(" · "))
        }.sortedWith(compareByDescending<TsDevice> { it.online }.thenBy { it.name.lowercase() })
        return TsDirectory(me, if (others.isEmpty()) emptyList() else listOf(TsOwner("Devices", others)), domain)
    }

    companion object {
        // The engine writes null for an empty list (a failed or starting client): read as the default, keeping the error.
        private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }

        /** A status the engine gave; anything unreadable counts as off. */
        fun parse(s: String?): NbStatus = runCatching { json.decodeFromString(serializer(), s!!) }.getOrDefault(NbStatus())
    }
}
