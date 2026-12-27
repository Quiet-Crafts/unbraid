package app.unbraid.data

import kotlinx.serialization.Serializable
import java.io.IOException

/** NordVPN: NordLynx (WireGuard), or OpenVPN UDP/TCP — required for Double VPN and Onion over VPN. */
object Nord : Provider {
    @Serializable
    data class Account(val token: String, val key: String, val user: String = "", val pass: String = "")

    override val protocols = listOf<Triple<String?, String, String>>(
        Triple(null, "NordLynx", "Fastest. Built on WireGuard"),
        Triple("openvpn_udp", "OpenVPN UDP", "Wider compatibility"),
        Triple("openvpn_tcp", "OpenVPN TCP", "For networks that block VPNs. Much slower than the others"),
    )
    /** Groups only served over OpenVPN. */
    val openVpnOnly = setOf("legacy_double_vpn", "legacy_onion_over_vpn")

    override val id = "nord"
    override val name = "NordVPN"
    override val fields = listOf(Field("token", "Access token", hint = "Paste token"))
    override val help = "Nord Account → NordVPN → Manual setup → Generate new token."

    override val protection = Opt(PROTECT, "Threat Protection Lite", "Ads and malicious domains")
    override val defaults = mapOf(PROTECT to "on")
    override fun limit(account: String) = Limit("connection", perTunnel = true, 10)
    override fun blockingDns(opts: (String) -> String?) = app.unbraid.vpn.Compiler.NORD_TP

    override fun signIn(input: Map<String, String>): String {
        val t = input["token"].orEmpty().filterNot(Char::isWhitespace)
        require(t.matches(Regex("[A-Za-z0-9]{32,128}"))) { "That doesn't look like a NordVPN token" }
        val (key, user, pass) = Http.signingIn(TOKEN_REFUSED) { NordApi.credentials(t) }
        return NordApi.json.encodeToString(Account.serializer(), Account(t, key, user, pass))
    }

    fun account(blob: String) = Http.parsed("the account store") { NordApi.json.decodeFromString(Account.serializer(), blob) }

    override fun countries(account: String) = NordApi.countries().sortedBy { it.name }

    /** The technology asked of the API; a saved one counts only as an identifier, since it goes into the request. */
    fun tech(loc: Location) = loc.protocol?.takeIf { p -> p.isNotEmpty() && p.all { it in 'a'..'z' || it in '0'..'9' || it == '_' } }.let { p ->
        if (loc.group in openVpnOnly) p?.takeIf { it.startsWith("openvpn") } ?: "openvpn_udp" else p ?: "wireguard_udp"
    }

    /** Every NordVPN server carries its load, and the recommendations come lowest load first. */
    override val hasLoad = true
    override val oneKey = true

    const val DEDICATED_IP = "legacy_dedicated_ip"
    internal const val TOKEN_REFUSED = "NordVPN didn't accept this token. Create a new one in your Nord Account under NordVPN, manual setup, and paste it here."

    /** Standard and P2P pins can use the saved server directly. Other groups need a checked tunnel. */
    internal fun needsGroupCheck(loc: Location) = loc.provider == id && loc.pinned != null &&
        loc.group != null && loc.group != "legacy_standard" && loc.group != "legacy_p2p"

    override fun connect(loc: Location, account: String): Link {
        val a = account(account)
        val tech = tech(loc)
        // A pinned server as Nord lists it now (address and key can change); as saved when the list can't be read.
        val sv = loc.pinned?.let { p ->
            // A Dedicated IP server comes from the account's own list, which a refused login must not hide.
            val group = loc.group ?: "legacy_standard"
            val place = try {
                if (group == DEDICATED_IP) NordApi.dedicated(a.token, tech).let { NordApi.Place(it.servers, it.named) }
                else NordApi.inPlace(loc.countryId ?: countryOf(p), loc.cityId, tech, group)
            } catch (e: AuthException) { throw e } catch (e: Exception) {
                if (needsGroupCheck(loc)) throw app.unbraid.vpn.Fail("Can't check ${p.name} in this server group. Try again later")
                null
            }
            p.refreshed(place).also {
                if (group == DEDICATED_IP && !matchesDedicated(loc, it)) throw dedicatedUnavailable(loc)
            }
        }
            ?: if (loc.group == DEDICATED_IP) dedicated(a, loc, tech).firstOrNull() ?: throw dedicatedUnavailable(loc)
            // One of the three least loaded, not always the first: Nord gives an account one WireGuard key for every
            // device, and two devices with one key on one server knock each other off. Every device at the same
            // place (and Nord's own apps) is told the same first choice.
            else NordApi.recommend(loc, tech = tech).randomOrNull() ?: run {
                if (loc.group != null && loc.group != "legacy_standard") throw Unsupported("No NordVPN server for ${loc.label} in this group. Choose another location")
                throw IOException("No NordVPN server for ${loc.label}")
            }
        Addr.usable(sv)
        if (tech == "wireguard_udp") return WgLink(sv, peer(sv, a.key))
        // OpenVPN: Nord publishes one profile per server; the login is the account's service credentials.
        val (user, pass) = if (a.user.isNotEmpty()) a.user to a.pass else NordApi.credentials(a.token).let { it.second to it.third }
        val proto = tech.removePrefix("openvpn_")
        require(sv.host.matches(Regex("[a-z0-9-]+\\.nordvpn\\.com"))) { "Unexpected server name" }
        val text = Http.get("https://downloads.nordcdn.com/configs/files/ovpn_$proto/servers/${sv.host}.$proto.ovpn")
        return OvpnLink(sv, Manual.parseOvpn(withLegacyCiphers(text), sv.name, user, pass))
    }

    /**
     * A pin made from Fastest anywhere has no country of its own: its server's country code (a backup keeps it) finds the
     * list, else the whole list has it by its exact host name ([refreshed]).
     */
    private fun countryOf(p: Server) = p.country.takeIf { it.isNotEmpty() }?.let { c ->
        // Only narrows the list: when the countries can't be read, the whole list still has it.
        runCatching { NordApi.countries() }.getOrNull()?.firstOrNull { it.code.equals(c, true) }?.id
    }

    /**
     * The pinned server as Nord lists it now; as saved when the list couldn't be read ([place] null). A server the list
     * no longer names is [NoLongerOffered]; one it names but whose key or address this phone can't use now is only
     * unusable now: an [IOException] the next attempt may get past, never a pin blocked for the whole VPN session.
     */
    internal fun Server.refreshed(place: NordApi.Place?): Server = place?.let { l ->
        l.servers.firstOrNull { it.host == host }
            ?: throw if (host in l.named) IOException("NordVPN sent details for $name this phone can't use. Try again later.") else NoLongerOffered(this, " in this server group")
    } ?: this

    /** A specialty group's cities and servers depend on the protocol used to connect. */
    internal fun groupKey(group: String, protocol: String?) = group to tech(Location(id, group = group, protocol = protocol))

    /** Dedicated IP locations also depend on the account. */
    internal fun dedicatedPlaces(blob: String, protocol: String?): NordApi.GroupPlaces {
        val mine = NordApi.dedicated(account(blob).token, tech(Location(id, group = DEDICATED_IP, protocol = protocol))).servers
        return NordApi.GroupPlaces(mine.groupBy { it.country }.mapValues { (_, servers) -> servers.map { it.city }.toSet() },
            mine.map { it.host }.toSet())
    }

    internal fun matchesDedicated(loc: Location, server: Server) =
        (loc.countryCode == null || server.country.equals(loc.countryCode, true)) &&
            (loc.city == null || server.city.equals(loc.city, true))

    private fun dedicatedUnavailable(loc: Location) =
        Unsupported("No Dedicated IP for ${loc.copy(pinned = null).label} on this account. Choose another location")

    /**
     * The servers of the account's own Dedicated IP, narrowed to [loc]'s country and city. An account without one is told so; one
     * whose servers Nord named but left none this phone can use is told that instead, never to add what it already owns.
     */
    private fun dedicated(a: Account, loc: Location, tech: String): List<Server> {
        val mine = NordApi.dedicated(a.token, tech)
        if (mine.unusable) throw IOException("NordVPN sent details for your Dedicated IP this phone can't use. Try again later, or pick another server group.")
        if (mine.servers.isEmpty()) throw Unsupported("This NordVPN account has no Dedicated IP. Add one in your Nord Account, or pick another server group.")
        return mine.servers.filter { matchesDedicated(loc, it) }
    }

    override fun servers(loc: Location, account: String, limit: Int) =
        if (loc.group == DEDICATED_IP) dedicated(account(account), loc, tech(loc)).take(limit) else NordApi.recommend(loc.copy(pinned = null), limit, tech(loc))

    /**
     * Nord's profiles rely on `cipher AES-256-CBC`, which OpenVPN 2.6 (and our engine) ignore for negotiation; Nord's
     * servers still need CBC offered, so the 2.6-style equivalent is spelled out (verified live: without it the
     * tunnel never comes up).
     */
    private const val LEGACY_CIPHERS = "\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\n"

    internal fun withLegacyCiphers(profile: String) = profile + LEGACY_CIPHERS

    fun peer(sv: Server, key: String) = WgPeer(
        name = sv.name, privateKey = key, address = listOf("10.5.0.2/32"), publicKey = sv.publicKey,
        endpoint = "${sv.ip}:51820", allowedIps = listOf("0.0.0.0/0"),
    )
}
