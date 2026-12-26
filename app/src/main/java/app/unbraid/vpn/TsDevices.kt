package app.unbraid.vpn

import kotlinx.coroutines.flow.MutableStateFlow

/** A tailnet peer as libbox reports it, read once into plain values: the Devices page never holds a libbox object. */
data class TsPeer(
    val id: String, val hostName: String, val dnsName: String, val os: String, val ips: List<String>,
    val online: Boolean, val exitNode: Boolean, val exitNodeOption: Boolean, val shareeNode: Boolean,
    /** Epoch seconds; 0 when Tailscale doesn't know. */
    val lastSeen: Long,
    /** Tailscale's own verdict that files can be sent to this peer (own device or an admin grant); false when unknown. */
    val canReceiveFiles: Boolean = false,
    /** Whose device it is, by Tailscale's own user data (never a name the device sets), when it is not this phone's own user's; else null. */
    val sharedFrom: String? = null,
    val expired: Boolean = false,
)

/** The peers of one tailnet member (a login), as libbox groups them. */
data class TsGroup(val login: String, val display: String, val peers: List<TsPeer>)

/** One device as the page shows it: [dns] without its trailing dot, [ipv4]/[ipv6] null when it has none. */
data class TsDevice(
    val id: String, val name: String, val dns: String?, val ipv4: String?, val ipv6: String?,
    val online: Boolean, val exitOption: Boolean, val lastSeen: Long, val os: String,
    /** Eligibility to be sent files, as Tailscale reports it: not a promise that the receiver is on or will accept. */
    val canReceiveFiles: Boolean = false,
    /** Whose device it is, by Tailscale's own user data (never a name the device sets), when it is not this phone's own user's; else null. */
    val sharedFrom: String? = null,
    /** What the page says instead of Online or Offline. */
    val status: String? = null,
)

/** One member's devices, under the name the page lists it by. */
data class TsOwner(val label: String, val devices: List<TsDevice>)

/** The tailnet as Settings shows it: this phone, the other members' devices, and the network's name. */
data class TsDirectory(val self: TsDevice?, val owners: List<TsOwner>, val tailnet: String?, /** False when the running node says Send Files is off for it in the admin console; true when it says so or says nothing. */ val canShareFiles: Boolean = true) {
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

    /**
     * The name [p] is shown by: the first label of its MagicDNS name, which is the name the admin console gives it, so a
     * renamed device is listed as renamed; a peer without one falls back to the host name it reports itself.
     */
    private fun shownName(p: TsPeer): String =
        p.dnsName.substringBefore('.').trim().ifEmpty { p.hostName }

    /** The peers that offer themselves as exit nodes: what the exit lists, the routes and the widgets already judge by. */
    fun exitNodes(groups: List<TsGroup>): List<TsNode> = groups.flatMap { it.peers }
        .filter { it.exitNodeOption && !it.expired && it.ips.isNotEmpty() }
        .map { TsNode(shownName(it), it.ips.first(), it.online, it.id, it.exitNode, it.dnsName.trim().trimEnd('.'), it.ips.firstOrNull { a -> ':' in a }.orEmpty()) }
        .sortedBy { it.name.lowercase() }

    /** [p] as the page shows it, named by [shownName]: its MagicDNS label, or the host name when it has no MagicDNS name. */
    fun device(p: TsPeer) = TsDevice(
        id = p.id,
        name = TaildropNames.label(shownName(p)),
        dns = p.dnsName.trimEnd('.').takeIf { it.isNotBlank() },
        ipv4 = p.ips.firstOrNull { ':' !in it },
        ipv6 = p.ips.firstOrNull { ':' in it },
        online = p.online && !p.expired, exitOption = p.exitNodeOption && !p.expired, lastSeen = p.lastSeen, os = p.os,
        canReceiveFiles = p.canReceiveFiles, status = if (p.expired) "Needs to sign in again" else null,
    )

    /**
     * What the page lists, or null unless Tailscale runs. Peers hidden from us are left out (they are only there because
     * we shared something to their owner, and Tailscale's own clients hide them), and this phone is never one of the others.
     * A peer still settling during a change reports no stable id: two such rows would share a lazy-list key.
     */
    fun directory(state: String?, self: TsPeer?, groups: List<TsGroup>, tailnet: String?, canShareFiles: Boolean = true): TsDirectory? {
        if (state != "Running") return null
        val me = self?.takeIf { it.id.isNotBlank() }
        // This phone's own user. The engine does not say whose phone this is, so: the group that holds this phone if the engine lists it
        // there; else the group named like a personal tailnet (its name is the account); else unknown. Unknown with several users
        // names every owner (never hides one); with a single group there is nothing to tell apart and no line is shown.
        val mine = me?.let { m -> groups.firstOrNull { g -> g.peers.any { it.id == m.id } } }
            ?: tailnet?.takeIf { it.isNotBlank() }?.let { t -> groups.firstOrNull { g -> g.login.equals(t, ignoreCase = true) } }
        val tellApart = mine != null || groups.count { g -> g.peers.any { !it.shareeNode && it.id.isNotBlank() && it.id != me?.id } } > 1
        val owners = groups.mapNotNull { g ->
            val label = TaildropNames.label(g.login.ifEmpty { g.display }).ifEmpty { OTHER }
            val from = label.takeIf { tellApart && g !== mine }
            val devices = g.peers.filter { !it.shareeNode && it.id.isNotBlank() && it.id != me?.id }.map { device(it).copy(sharedFrom = from) }
                .sortedWith(compareByDescending<TsDevice> { it.online }.thenBy { it.name.lowercase() })
            devices.takeIf { it.isNotEmpty() }?.let { TsOwner(label, it) }
        }.sortedWith(compareByDescending<TsOwner> { it.devices.size }.thenBy { it.label })
        return TsDirectory(me?.let(::device), owners, tailnet?.takeIf { it.isNotBlank() }, canShareFiles)
    }

    /**
     * The devices a file may be sent to: those Tailscale says can receive, each with a stable id. This phone and peers
     * hidden from us are never in [dir] (see [directory]), so they can't be picked either.
     */
    fun sendTargets(dir: TsDirectory?): List<TsDevice> =
        dir?.owners?.flatMap { it.devices }.orEmpty().filter { it.canReceiveFiles && it.id.isNotBlank() }

    /** The device [id] names, only while it is still an eligible target in the directory shown now; null otherwise (never by name or address). */
    fun sendTarget(dir: TsDirectory?, id: String): TsDevice? {
        if (dir == null || id.isBlank()) return null
        return dir.owners.firstNotNullOfOrNull { owner -> owner.devices.firstOrNull { it.id == id && it.canReceiveFiles } }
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
