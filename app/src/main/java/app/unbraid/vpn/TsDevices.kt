package app.unbraid.vpn

import kotlinx.coroutines.flow.MutableStateFlow

/** A tailnet peer as libbox reports it, read once into plain values: the Devices page never holds a libbox object. */
data class TsPeer(
    val id: String, val hostName: String, val dnsName: String, val os: String, val ips: List<String>,
    val online: Boolean, val exitNode: Boolean, val exitNodeOption: Boolean, val shareeNode: Boolean,
    /** Epoch seconds; 0 when Tailscale doesn't know. */
    val lastSeen: Long,
)

/** The peers of one tailnet member (a login), as libbox groups them. */
data class TsGroup(val login: String, val display: String, val peers: List<TsPeer>, val userId: Long? = null)

/** One device as the page shows it: [dns] without its trailing dot, [ipv4]/[ipv6] null when it has none. */
data class TsDevice(
    val id: String, val name: String, val dns: String?, val ipv4: String?, val ipv6: String?,
    val online: Boolean, val exitOption: Boolean, val lastSeen: Long, val os: String,
)

/** One member's devices, under the name the page lists it by. */
data class TsOwner(val label: String, val devices: List<TsDevice>)

/** The tailnet as Settings shows it: this phone, the other members' devices, and the network's name. */
data class TsDirectory(val self: TsDevice?, val owners: List<TsOwner>, val tailnet: String?) {
    /** Devices other than this phone. */
    val others: Int get() = owners.sumOf { it.devices.size }
    val online: Int get() = owners.sumOf { o -> o.devices.count { it.online } }
}

/** Holds the shown directory; a [forget] wins over any [publish] that began before it (a callback still converting an old engine's status). */
class TsDeviceSlot {
    val flow = MutableStateFlow<TsDirectory?>(null)
    private var epoch = 0
    @Synchronized fun begin(): Int = epoch
    @Synchronized fun publish(token: Int, dir: TsDirectory?) { if (token == epoch) flow.value = dir }
    @Synchronized fun forget() { epoch++; flow.value = null }
}

object TsDevices {
    /** A member with no login and no display name: still listed, under a label of its own. */
    private const val OTHER = "Other devices"

    /** The peers that offer themselves as exit nodes: what the exit lists, the routes and the widgets already judge by. */
    fun exitNodes(groups: List<TsGroup>): List<TsNode> = groups.flatMap { it.peers }
        .filter { it.exitNodeOption && it.ips.isNotEmpty() }
        .map { TsNode(it.hostName.ifEmpty { it.dnsName.substringBefore('.') }, it.ips.first(), it.online, it.id, it.exitNode) }
        .sortedBy { it.name.lowercase() }

    /** [p] as the page shows it: a peer with no host name is named by the first label of its MagicDNS name. */
    fun device(p: TsPeer) = TsDevice(
        id = p.id,
        name = p.hostName.ifEmpty { p.dnsName.substringBefore('.') },
        dns = p.dnsName.trimEnd('.').takeIf { it.isNotBlank() },
        ipv4 = p.ips.firstOrNull { ':' !in it },
        ipv6 = p.ips.firstOrNull { ':' in it },
        online = p.online, exitOption = p.exitNodeOption, lastSeen = p.lastSeen, os = p.os,
    )

    /**
     * What the page lists, or null unless Tailscale runs. Peers hidden from us are left out (they are only there because
     * we shared something to their owner, and Tailscale's own clients hide them), and this phone is never one of the others.
     * A peer still settling during a change reports no stable id: two such rows would share a lazy-list key.
     */
    fun directory(state: String?, self: TsPeer?, groups: List<TsGroup>, tailnet: String?): TsDirectory? {
        if (state != "Running") return null
        val me = self?.takeIf { it.id.isNotBlank() }
        val owners = groups.mapNotNull { g ->
            val devices = g.peers.filter { !it.shareeNode && it.id.isNotBlank() && it.id != me?.id }.map(::device)
                .sortedWith(compareByDescending<TsDevice> { it.online }.thenBy { it.name.lowercase() })
            devices.takeIf { it.isNotEmpty() }?.let { TsOwner(g.login.ifEmpty { g.display.ifEmpty { OTHER } }, it) }
        }.sortedWith(compareByDescending<TsOwner> { it.devices.size }.thenBy { it.label })
        return TsDirectory(me?.let(::device), owners, tailnet?.takeIf { it.isNotBlank() })
    }

    /** Whether [d] answers [query]: its name, its MagicDNS name or either address. A blank query matches everything. */
    fun matches(d: TsDevice, query: String) =
        query.isBlank() || listOfNotNull(d.name, d.dns, d.ipv4, d.ipv6).any { it.contains(query, ignoreCase = true) }

    /** How long ago [lastSeen] (epoch seconds) was, in words; null when Tailscale didn't say. */
    fun seen(lastSeen: Long, nowSeconds: Long): String? {
        if (lastSeen <= 0) return null
        val ago = (nowSeconds - lastSeen).coerceAtLeast(0)
        return when {
            ago < 120 -> "seen just now"
            ago < 3600 -> "seen ${ago / 60} min ago"
            ago < 172_800 -> "seen ${ago / 3600} h ago"
            else -> "seen ${ago / 86_400} days ago"
        }
    }
}
