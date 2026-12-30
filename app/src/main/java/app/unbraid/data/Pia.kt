package app.unbraid.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.SerialName
import kotlinx.serialization.json.Json
import java.io.IOException
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/** "US Denver" → "Denver": compiled once, it runs inside sort comparators. */
private val COUNTRY_PREFIX = Regex("^[A-Z]{2} (?=.)")

/**
 * Private Internet Access over WireGuard, following PIA's official scripts
 * (https://github.com/pia-foss/manual-connections): `get_token.sh`, `get_region.sh` and
 * `connect_to_wireguard_with_token.sh`. Account blob: [Account] (login, last token, WireGuard key pair).
 * TLS to a WireGuard server is by IP, pinned to PIA's CA, with the server's `cn` as host name.
 */
object Pia : Provider {
    /** Its key is registered with the server itself (port 1337), which would see the phone's address before any Via. */
    override val viaUnsafe = true

    @Serializable
    data class Account(val username: String, val password: String, val token: String, val tokenTime: Long, val privateKey: String, val publicKey: String)

    @Serializable
    internal data class Wg(val ip: String, val cn: String)

    @Serializable
    internal data class Servers(val wg: List<Wg> = emptyList())

    @Serializable
    internal data class Region(
        val id: String,
        val name: String,
        val country: String,
        val geo: Boolean = false,
        @SerialName("port_forward") val portForward: Boolean = false,
        val offline: Boolean = false,
        val servers: Servers = Servers(),
    ) {
        /** [name] without the country prefix PIA puts on some regions ("DE Berlin" -> "Berlin"). */
        val city get() = name.replace(COUNTRY_PREFIX, "")
    }

    @Serializable
    private class ServerList(val regions: List<Region>)

    internal class AddKey(val serverKey: String, val serverPort: Int, val peerIp: String, val dns: List<String>)

    @Serializable
    private class TokenReply(val token: String? = null)

    @Serializable
    private class AddKeyReply(
        val status: String? = null,
        val message: String? = null,
        @SerialName("server_key") val serverKey: String? = null,
        @SerialName("server_port") val serverPort: Int? = null,
        @SerialName("peer_ip") val peerIp: String? = null,
        @SerialName("dns_servers") val dns: List<String> = emptyList(),
    )

    private class Token(val value: String, val at: Long)

    private const val TOKEN_URL = "https://www.privateinternetaccess.com/api/client/v2/token"
    private const val LIST_URL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
    private const val CA_RESOURCE = "/pia_ca_rsa_4096.crt"
    private const val TOKEN_REFRESH_MS = 20 * 3_600_000L
    private const val TRIES = 3

    private val json = Json { ignoreUnknownKeys = true; explicitNulls = false }
    private val tokens = ConcurrentHashMap<String, Token>()

    override val id = "pia"
    override fun limit(account: String) = Limit("connection", perTunnel = true, noFixedCap = true)
    override val name = "Private Internet Access"
    override val protection = Opt(PROTECT, "MACE", "Ads, trackers and malware")
    override val defaults = mapOf(PROTECT to "off")
    override fun blockingDns(opts: (String) -> String?) = "10.0.0.244"
    override val fields = listOf(
        Field("username", "Username", secret = false, hint = "p1234567"),
        Field("password", "Password", hint = "PIA password"),
    )

    override val help = "Your PIA login, not your email: a username like p1234567 and its password (PIA website → Account → Client Control Panel)."

    override fun signIn(input: Map<String, String>): String {
        val user = input["username"].orEmpty().trim()
        val pass = input["password"].orEmpty()
        require(user.isNotEmpty() && pass.isNotEmpty()) { "Enter your PIA username and password" }
        val keys = WgKeys.generate()
        val token = fetchToken(user, pass)
        val now = System.currentTimeMillis()
        tokens[user] = Token(token, now)
        return json.encodeToString(Account.serializer(), Account(user, pass, token, now, keys.private, keys.public))
    }

    fun account(blob: String) = Http.parsed("PIA") { json.decodeFromString(Account.serializer(), blob) }

    override fun countries(account: String): List<Country> = countries(regions())

    override fun connect(loc: Location, account: String): Link {
        val a = account(account)
        val targets = loc.pinned?.let { refreshed(loc, try { regions() } catch (e: Exception) { null }).let { listOf(Wg(it.ip, it.host) to it) } }
            ?: pick(regions(), loc).let { r -> r.servers.wg.take(TRIES).map { it to Server(r.name, it.cn, it.ip, "", 0, r.city) } }
        var failure: IOException? = null
        var renewals = 1 // for all of them together: a refusal of the server's own isn't cured by one token after another
        for ((sv, base) in targets) {
            try {
                val k = register(sv, a) { renewals-- > 0 }
                val server = base.copy(publicKey = k.serverKey)
                return WgLink(server, peer(server, k, a.privateKey))
            } catch (e: AuthException) {
                throw e
            } catch (e: IOException) {
                failure = e
            }
        }
        throw failure ?: IOException("PIA has no WireGuard server for this location")
    }

    private fun List<Region>.inPlace(loc: Location) = filter { r ->
        (loc.countryCode == null || r.country.equals(loc.countryCode, true)) &&
            (loc.region?.let { r.id == it } ?: (loc.city == null || r.city == loc.city))
    }

    /** The country sheet records the region's city on the server. */
    internal fun refreshed(loc: Location, listed: List<Region>?): Server {
        val pin = requireNotNull(loc.pinned)
        if (listed == null) return pin
        val matches = listed.inPlace(loc).filter { loc.region != null || pin.city.isBlank() || it.city == pin.city }
            .flatMap { it.servers.wg }.filter { it.cn == pin.host }.map { it.ip }.distinct()
        if (pin.ip in matches) return pin
        matches.singleOrNull()?.let { return pin.copy(ip = it) }
        // PIA lists only some servers. Keep a saved address when the name is absent altogether.
        if (pin.ip.isNotEmpty() && listed.none { r -> r.servers.wg.any { it.cn == pin.host } }) return pin
        throw Unsupported("PIA can't confirm ${pin.name} in this location. Pick the server again")
    }

    override fun servers(loc: Location, account: String, limit: Int): List<Server> {
        val rs = regions().inPlace(loc)
        return rs.sortedBy { it.geo }.flatMap { r -> r.servers.wg.map { Server(it.cn, it.cn, it.ip, "", 0, r.city) } }.take(limit)
    }

    private fun peer(sv: Server, k: AddKey, privateKey: String) = WgPeer(
        name = sv.name, privateKey = privateKey, address = listOf("${k.peerIp}/32"), publicKey = k.serverKey,
        endpoint = "${sv.ip}:${k.serverPort}", allowedIps = listOf("0.0.0.0/0"), dns = k.dns,
    )

    private fun regions(): List<Region> = parseRegions(Http.get(LIST_URL))

    private fun pick(list: List<Region>, loc: Location): Region {
        loc.region?.let { id -> return list.firstOrNull { it.id == id } ?: throw IOException("PIA region $id is no longer available") }
        val pool = loc.countryCode?.let { c -> list.filter { it.country.equals(c, true) } } ?: list
        return pool.sortedBy { it.geo }.firstOrNull() ?: throw IOException("PIA has no WireGuard server for ${loc.label}")
    }

    /**
     * The server list is one line of JSON, then a blank line and a signature (not checked here, as in PIA's scripts).
     * Servers at an address no server can have are left out.
     */
    internal fun parseRegions(body: String): List<Region> =
        Http.parsed("PIA") { json.decodeFromString(ServerList.serializer(), body.substringBefore('\n')).regions }
            .map { r -> r.copy(servers = Servers(r.servers.wg.filter { Addr.server(it.ip) })) }
            .filter { !it.offline && it.servers.wg.isNotEmpty() }

    internal fun countries(regions: List<Region>): List<Country> = regions.groupBy { it.country.uppercase() }.map { (code, rs) ->
        Country(
            id = code.fold(0) { n, c -> n * 256 + c.code },
            name = Locale("", code).getDisplayCountry(Locale.ENGLISH).ifBlank { code },
            code = code,
            serverCount = rs.sumOf { it.servers.wg.size },
            cities = rs.sortedBy { it.city }.map { r -> City(stableId(r.id), r.city, r.id) },
        )
    }.sortedBy { it.name }

    private fun fetchToken(user: String, pass: String): String {
        val body = Http.signingIn("PIA refused that username or password") { Http.postForm(TOKEN_URL, mapOf("username" to user, "password" to pass)) }
        val token = Http.parsed("PIA") { json.decodeFromString(TokenReply.serializer(), body) }.token
        return token?.takeIf { it.isNotBlank() } ?: throw AuthException("PIA refused that username or password")
    }

    /** A token younger than ~20 h (the blob's or the newest refreshed one), else a new one. PIA tokens last 24 h. */
    private fun token(a: Account, force: Boolean = false): String {
        val known = listOfNotNull(Token(a.token, a.tokenTime), tokens[a.username]).maxBy { it.at }
        if (!force && System.currentTimeMillis() - known.at < TOKEN_REFRESH_MS) return known.value
        return fetchToken(a.username, a.password).also { tokens[a.username] = Token(it, System.currentTimeMillis()) }
    }

    private class StaleToken : IOException("PIA refused the key")

    private fun register(sv: Wg, a: Account, mayRenew: () -> Boolean): AddKey = try {
        addKey(sv, token(a), a.publicKey)
    } catch (e: IOException) {
        if (!stale(e) || !mayRenew()) throw e
        addKey(sv, token(a, force = true), a.publicKey)
    }

    private fun stale(e: IOException) = e is AuthException || e is StaleToken || (e is Http.Status && (e.code == 400 || e.code == 403))

    /** `curl --connect-to cn::ip: --cacert ca.rsa.4096.crt https://cn:1337/addKey?pt=..&pubkey=..` */
    private fun addKey(sv: Wg, token: String, pubKey: String): AddKey {
        // Neither value is quoted: a server saved earlier, or a reply, could hold anything.
        if (!sv.cn.matches(Regex("[A-Za-z0-9._-]+"))) throw Addr.unexpected("PIA")
        if (!Addr.server(sv.ip)) throw Addr.refused("This PIA server")
        return parseAddKey(Http.get("https://${sv.ip}:1337/addKey?pt=${Http.enc(token)}&pubkey=${Http.enc(pubKey)}", tls = tls, verifyHost = sv.cn, signed = true))
    }

    internal fun parseAddKey(body: String): AddKey {
        val r = Http.parsed("PIA") { json.decodeFromString(AddKeyReply.serializer(), body) }
        if (r.status != "OK") throw if (r.message == "RATELIMIT") IOException("PIA refused the key") else StaleToken()
        val port = r.serverPort ?: throw IOException("PIA's reply has no server_port")
        val dns = r.dns.map(String::trim).filter(String::isNotEmpty)
        // Only the first resolver is ever asked (the compiler takes the tunnel's first): a later one that isn't an
        // address is harmless, but a port the engine's 16-bit field can't hold, or a first resolver it can't read,
        // would fail the whole config after connect has returned, so both are refused here and [connect] moves on.
        if (port !in 1..65535 || dns.firstOrNull()?.let { !isIp(it) } == true) throw IOException("PIA's reply has a server this phone can't use")
        return AddKey(
            (r.serverKey ?: throw IOException("PIA's reply has no server_key")).takeIf(::validWgKey) ?: throw Addr.unexpected("PIA"),
            port,
            Addr.assigned(r.peerIp ?: throw IOException("PIA's reply has no peer_ip")) ?: throw Addr.unexpected("PIA"),
            dns,
        )
    }

    /** A bare IPv4 or IPv6 address, with no mask and no port: what the engine reads as this route's resolver. */
    private fun isIp(s: String) = s == s.trim() && ('/' !in s && app.unbraid.vpn.Compiler.ipv4(s)?.second == 32 || WgConf.ipv6(s))

    /** TLS trust limited to PIA's own CA, as the scripts do with `--cacert`. */
    internal val tls: SSLSocketFactory by lazy {
        val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(caStore()) }.trustManagers
        SSLContext.getInstance("TLS").apply { init(null, tm, null) }.socketFactory
    }

    internal fun caStore(): KeyStore {
        val cert = Pia::class.java.getResourceAsStream(CA_RESOURCE)?.use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
            ?: throw IOException("PIA CA certificate is missing from the app")
        return KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("pia", cert) }
    }
}
