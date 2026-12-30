@file:OptIn(SavedSites::class, kotlinx.serialization.ExperimentalSerializationApi::class)

package app.unbraid.data

import app.unbraid.stats.Stats
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.nullable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.encoding.Decoder

const val DIRECT = "direct"
/**
 * In a route's place for an app or a website: nothing of it goes anywhere while the VPN is connected. No connection,
 * no lookup, on no route, Direct included. Never a default route.
 */
const val BLOCK = "block"
/** [id] is a choice that is no route: [DIRECT] or [BLOCK]. */
fun builtIn(id: String) = id == DIRECT || id == BLOCK

/** Where a route exits. Only [provider] set = that provider's fastest server anywhere. */
@Serializable
data class Location(
    val provider: String = "nord",
    val countryId: Int? = null,
    val countryCode: String? = null,
    val country: String? = null,
    val cityId: Int? = null,
    val city: String? = null,
    /** Provider-specific region/city id (e.g. Mullvad "se-got", PIA "de-frankfurt"). */
    val region: String? = null,
    val group: String? = null,
    /** One of its provider's [Provider.protocols] (NordVPN, AirVPN): null = the default, else openvpn_udp / openvpn_tcp or [AUTO_PROTOCOL] (AirVPN). NordVPN's Double VPN and Onion always use OpenVPN. */
    val protocol: String? = null,
    val pinned: Server? = null,
) {
    internal val isProton get() = provider == "proton" || provider == "proton-free"

    internal val automaticLabel get() = if (isProton && pinned == null &&
        country == null && countryCode == null && countryId == null && city == null && cityId == null && region == null) {
        if (group == PROTON_CATALOGUE || group == PROTON_DIRECT) "Automatic" else "Configured server"
    } else "Fastest"
    // Put the PIA city first on short lines.
    internal val pinCity get() = pinned?.city?.takeIf { provider == "pia" && it.isNotBlank() }
    internal val pinName get() = pinned?.let { s -> pinCity?.let { "$it · ${s.name}" } ?: s.name }
    val label get() = pinName ?: city?.let { "$country · $it" } ?: country ?: automaticLabel
    val code get() = countryCode ?: "··"
}

@Serializable
data class Server(val name: String, val host: String, val ip: String, val publicKey: String, val load: Int, val city: String = "", val country: String = "",
                  @kotlinx.serialization.Transient val spare: String? = null) {
    /**
     * For the server list only, never saved or compared: what the provider says about it ("Low packet loss", the
     * hosting company), and [flagged] when that is a problem, so it is listed after the others.
     */
    @kotlinx.serialization.Transient var note: String = ""
    @kotlinx.serialization.Transient var flagged: Boolean = false
}

/** A WireGuard peer, e.g. a FRITZ!Box export. */
@Serializable
data class WgPeer(
    val name: String,
    val privateKey: String,
    val address: List<String>,
    val publicKey: String,
    val presharedKey: String? = null,
    val endpoint: String,
    val allowedIps: List<String>,
    val dns: List<String> = emptyList(),
    val mtu: Int = 1420,
    /** Seconds between keepalives as an imported config asks (0 = none); null = unbraid's 25. */
    val keepalive: Int? = null,
    /** Carried inside V2Ray (VMess over TCP, dressed as web traffic) to this server, for networks that block VPNs. */
    val vmess: Vmess? = null,
    /** Carried inside a UDP Shadowsocks hop to this server; its peer address is 127.0.0.1 at the endpoint's port. */
    val ss: SsHop? = null,
    /** Random packets the engine sends before each handshake ([app.unbraid.data.JUNK_OPT]); 0 = none. */
    val junk: Int = 0,
    /** Imported [Interface] fields, with the spelling [WgConf] writes. Omitted from backups without keys. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val amnezia: Map<String, String> = emptyMap(),
    /** A restored server waiting for its AmneziaWG config has no [amnezia] fields yet. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val amneziaLabel: Boolean = false,
) {
    val transportPadding get() = amnezia["S4"]?.toIntOrNull() ?: 0
    internal val isAmnezia get() = amneziaLabel || amnezia.isNotEmpty()
    val protocol get() = if (isAmnezia) "AmneziaWG" else "WireGuard"
    val label get() = if (Manual.hasLink(name) || Manual.nameHolds(name, listOf(privateKey, presharedKey) + amnezia.values.filter { it.length >= 32 })) protocol else name
    /** The keys never print. */
    override fun toString() = protocol
}

/** A WireGuard server label a backup can share. It contains no client configuration. */
@Serializable
data class WgIdentity(
    val name: String, val endpoint: String, val publicKey: String,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val amnezia: Boolean = false,
) {
    fun waiting() = WgPeer(name, "", emptyList(), publicKey, endpoint = endpoint, allowedIps = emptyList(), amneziaLabel = amnezia)
}

/** A provider's V2Ray server for a disguised WireGuard tunnel: address, TCP port and the account-wide user id. */
@Serializable
data class Vmess(val server: String, val port: Int, val uuid: String)

/** AEAD methods only: the engine refuses the older, unauthenticated ones. */
val SS_HOP_METHODS = setOf("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305")

/** A provider's Shadowsocks hop for a disguised WireGuard tunnel: address, UDP port, AEAD method and password. */
@Serializable
data class SsHop(val server: String, val port: Int, val method: String, val password: String) {
    /** Whether this hop can be used: a server on the internet, a port, an AEAD method and a password. */
    fun valid() = Addr.server(server) && port in 1..65535 && method in SS_HOP_METHODS && password.isNotEmpty()
}

/** An imported OpenVPN profile (ExpressVPN, CyberGhost…): the raw .ovpn plus its login. */
@Serializable
data class OvpnProfile(val name: String, val config: String, val username: String = "", val password: String = "") {
    /** A login can sit in the config too: a line for the user name, one for the password. */
    val label get() = if (Manual.hasLink(name) || Manual.nameHolds(name, listOf(password, config.substringAfter("<auth-user-pass>", "").substringBefore("</auth-user-pass>")
            .lines().filter(String::isNotBlank).getOrNull(1)))) "OpenVPN" else name
}

/**
 * One of this phone's own choices at one moment ([Store.taildropChoice], [Store.inboundChoice]), never saved in a setup, backup or profile.
 * [generation] counts the revocations of this process: whatever captured an older one must not act on it.
 */
data class TaildropPermission(val choice: Boolean, val generation: Long)

/** What a Taildrop use may rely on: the saved choice, only while Reach your tailnet is on (an exit node alone never counts). */
data class TaildropSnapshot(val allowed: Boolean, val generation: Long)

internal val RELAY_KINDS = mapOf("vless" to "VLESS", "trojan" to "Trojan", "vmess" to "VMess", "hysteria2" to "Hysteria2", "anytls" to "AnyTLS", "tuic" to "TUIC")
private val FORMAT_17_LINKS = setOf("hysteria2", "anytls")

/** A server link. Its name and protocol are all a backup without keys keeps. */
@Serializable
data class RelayProfile(
    val name: String, val protocol: String, val server: String = "", val port: Int = 0,
    val credential: String = "", val options: Map<String, String> = emptyMap(),
    /** Hysteria2 port hopping. [port] is the first port in this list. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val ports: String? = null,
    /** Local first-packet setting. Server links carry the fingerprint but have no field for this. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val split: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val mux: String? = null,
) {
    val fingerprint get() = options["fp"] ?: if (protocol == "anytls") "unsafe" else "chrome"
    fun withFingerprint(fp: String) = when {
        fp == fingerprint -> this
        protocol == "anytls" && fp == "unsafe" -> copy(options = options - "fp")
        else -> copy(options = options + ("fp" to fp))
    }
    val kind get() = RELAY_KINDS[protocol] ?: "Server link"
    val code get() = when (protocol) { "trojan" -> "TR"; "vmess" -> "VM"; "hysteria2" -> "HY"; "anytls" -> "AT"; "tuic" -> "TU"; else -> "VL" }
    val portText get() = ports ?: port.toString()
    val quic get() = protocol == "hysteria2" || protocol == "tuic"
    internal val canMux get() = protocol == "vmess" || protocol == "trojan" || protocol == "vless" && options["flow"].isNullOrEmpty()
    internal val needs20 get() = protocol == "tuic" || split != null || mux != null
    val transport get() = if (quic) "QUIC" else when (options["type"]) {
        "http", "h2" -> "HTTP/2"
        "ws", "websocket" -> "WebSocket"
        "grpc" -> "gRPC"
        "httpupgrade" -> "HTTPUpgrade"
        else -> "TCP"
    }
    val security get() = (if (options["security"] == "reality") "REALITY" else "TLS") +
        when {
            options["flow"].orEmpty().startsWith("xtls-rprx-vision") -> " · Vision"
            options["obfs"] == "salamander" -> " · Salamander"
            options["obfs"] == "gecko" -> " · Gecko"
            else -> ""
        }
    /** For a link without a name: its kind, numbered once a server in [taken] has that name. */
    fun unnamed(taken: List<String>) = (sequenceOf(kind) + generateSequence(2) { it + 1 }.map { "$kind $it" }).first { it !in taken }
    /** A link or a credential typed into the name field never shows, or reaches a backup without keys. */
    val label get() = if (Manual.hasLink(name) || Manual.nameHolds(name, Manual.relaySecrets(credential, options))) kind else name
    fun withoutSecrets() = RelayProfile(label, protocol)
    override fun toString() = kind
}

@Serializable
data class ShadowTls(val host: String, val password: String, val fingerprint: String = "unsafe") {
    override fun toString() = "ShadowTLS v3"
}

/** A Shadowsocks server (e.g. an Outline access key). */
@Serializable
data class SsProfile(
    val name: String, val server: String, val port: Int, val method: String, val password: String,
    val plugin: String? = null, val pluginOpts: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val mux: String? = null,
    /** A keyless copy keeps the plugin name so its routes stay TCP-only. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val shadow: ShadowTls? = null,
) {
    internal val shadowTls get() = plugin == "shadow-tls"
    internal val needs20 get() = mux != null || shadowTls || shadow != null
    internal val linkFields get() = copy(mux = null, shadow = shadow?.copy(fingerprint = "unsafe"))
    val label get() = if (Manual.hasLink(name) || Manual.nameHolds(name, listOf(password, shadow?.password))) "Shadowsocks" else name
    val address get() = if (':' in server) "[$server]:$port" else "$server:$port"
}

/** A TCP proxy owned by a signed Android app on this phone. Trust in the local listener never transfers in a backup. */
@Serializable
data class Socks5Profile(
    val name: String, val host: String, val port: Int, val packageName: String, val identity: String,
    val username: String = "", val password: String = "",
    val needsConfirmation: Boolean = false, val authRequired: Boolean = username.isNotEmpty(),
    val allowUdp: Boolean = false,
) {
    val label get() = if (Manual.hasLink(name) || Manual.nameHolds(name, listOf(password))) "SOCKS5" else name
    /** Display-only renames leave active sockets on the same verified companion. */
    fun sameConnection(other: Socks5Profile?) = other != null && (this == other || copy(name = other.name) == other)

    override fun toString() = "Socks5Profile($host:$port, confirmation=$needsConfirmation)"

    fun checked(): Socks5Profile {
        require(name.isNotBlank() && name.length <= 256 && Manual.cleanName(name, 40) == name) { "Choose a short name for the proxy." }
        require(host == "127.0.0.1") { "The proxy must listen on 127.0.0.1 on this phone." }
        require(port in 1..65535) { "Choose a port from 1 to 65535." }
        require(packageName.length <= 255 && PACKAGE.matches(packageName)) { "Choose the installed proxy app." }
        require(identity.length <= 64 * 65 && identity.split(',').let { pins ->
            pins == pins.distinct().sorted() && pins.all(CERTIFICATE::matches)
        }) { "The proxy app has no valid signing identity." }
        val authenticated = username.isNotEmpty() && password.isNotEmpty()
        require((authenticated && authRequired || username.isEmpty() && password.isEmpty() && (!authRequired || needsConfirmation)) &&
            username.toByteArray(Charsets.UTF_8).size <= 255 && password.toByteArray(Charsets.UTF_8).size <= 255) {
            "Enter both a username and a password of up to 255 bytes each, or leave both empty."
        }
        return this
    }

    companion object {
        private val PACKAGE = Regex("""[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+""")
        private val CERTIFICATE = Regex("[0-9a-f]{64}")
    }
}

private val nodeName = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
private val dotted = Regex("[0-9.]+")

/**
 * What can be typed as a Tailscale exit node, and so what a backup may hold: a node name, or a Tailscale address
 * (100.64.0.0/10, so the second octet is 64 to 127) without extra zeros, which the engine wouldn't read as an address.
 */
internal fun validNode(s: String) = nodeName.matches(s) && (!dotted.matches(s) || s.split('.').mapNotNull { it.toIntOrNull()?.takeIf { n -> n in 0..255 } }.let { o ->
    o.size == 4 && s == o.joinToString(".") && o[0] == 100 && o[1] in 64..127
})

internal const val MAX_SPARES = 8

private fun routeName(raw: String) = Manual.cleanName(raw, 40).ifEmpty { null }

private object RouteNameSerializer : KSerializer<String?> by String.serializer().nullable {
    override fun deserialize(decoder: Decoder): String? = String.serializer().nullable.deserialize(decoder)?.let(::routeName)
}

/**
 * One exit. Exactly one source: a provider [loc], an imported [wg]/[ovpn]/[ss]/[relay]/[socks5] server, [tsExit] — a Tailscale
 * exit node (name or 100.x address) reached through the built-in Tailscale client — or [nbExit], a NetBird exit node.
 */
@Serializable
data class Route(
    val id: String,
    val loc: Location = Location(),
    val wg: WgPeer? = null,
    val ovpn: OvpnProfile? = null,
    val ss: SsProfile? = null,
    val tsExit: String? = null,
    /** Display name of the [tsExit] node; [tsExit] itself holds its tailnet IP so similarly named nodes can't be confused. */
    val tsName: String? = null,
    /** A NetBird exit node by its network ID, reached through the built-in NetBird client. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbExit: String? = null,
    /** Display name of the [nbExit] node (its routing peer). */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbName: String? = null,
    val hue: Int = 0,
    /**
     * The provider's own blocking (NordVPN Threat Protection Lite, IVPN AntiTracker…) for this route only: null follows
     * the provider's page ([Setup.protects]).
     */
    val filter: Boolean? = null,
    /** The saved [OwnServer] whose config [wg]/[ovpn]/[ss]/[relay]/[socks5] is a copy of, so renaming or removing it reaches this route. */
    val own: String? = null,
    /** Whether unbraid checks that this own server still reaches the internet; null follows the config. */
    val checkInternet: Boolean? = null,
    /** Restored from a backup saved without keys: blocked until its own server gets its config again ([OwnServer.keyless]). */
    val keyless: Boolean = false,
    /**
     * Another route this one's WireGuard tunnel goes through first ("Via"): the entry sees the phone's address, this
     * route's server only the entry's. Two hops at most; null = straight to its server.
     */
    val via: String? = null,
    /**
     * With [via]: one tunnel the provider forwards from the entry's server to this one (its own multi-hop, IVPN), instead
     * of two tunnels. The entry route then needs no tunnel of its own.
     */
    val viaNative: Boolean = false,
    /** Backup wire form only. [Backup.read] converts it to a blocked peer before restoring. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val wgIdentity: WgIdentity? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val socks5: Socks5Profile? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val relay: RelayProfile? = null,
    /** Keep the first spare in its format 16 field so a single spare still opens on older builds. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val spare: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val moreSpares: List<String> = emptyList(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val fastest: Boolean = false,
    @EncodeDefault(EncodeDefault.Mode.NEVER) @Serializable(with = RouteNameSerializer::class) val customName: String? = null,
) {
    internal val spares get() = listOfNotNull(spare) + moreSpares
    // A check through another route cannot measure this route's Via.
    internal val fastestFirst get() = fastest && via == null
    internal fun withSpares(ids: List<String>, fastest: Boolean = this.fastest) = copy(spare = ids.firstOrNull(), moreSpares = ids.drop(1), fastest = fastest && ids.isNotEmpty())

    internal val originalName get() = wg?.label ?: ovpn?.label ?: ss?.label ?: relay?.label ?: socks5?.label ?: tsName ?: tsExit ?: nbName ?: nbExit ?: loc.country ?: loc.automaticLabel
    internal val providerName get() = customName.takeUnless { imported }
    val name get() = providerName ?: originalName
    internal val locationChoiceName get() = loc.pinName ?: originalName
    internal val choiceName get() = providerName ?: locationChoiceName

    internal fun withoutCustomName() = if (customName == null) this else copy(customName = null)

    internal fun renamed(raw: String): Route {
        if (builtIn(id)) return this
        val n = routeName(raw)
        if (!imported) return copy(customName = n)
        if (n == null) return this
        return copy(wg = wg?.copy(name = n), ovpn = ovpn?.copy(name = n), ss = ss?.copy(name = n),
            relay = relay?.copy(name = n), socks5 = socks5?.copy(name = n), tsName = tsExit?.let { n }, nbName = nbExit?.let { n }, customName = null)
    }

    internal fun changingLocation(to: Location) = copy(loc = to, wg = null, ovpn = null, ss = null, relay = null, socks5 = null,
        tsExit = null, tsName = null, nbExit = null, nbName = null, own = null, spare = null, moreSpares = emptyList(), fastest = false,
        keyless = false, customName = providerName, filter = filter.takeIf { !imported && loc.provider == to.provider })
    val code get() = when { wg != null -> "WG"; ovpn != null -> "OV"; ss != null -> "SS"; relay != null -> relay.code; socks5 != null -> "S5"; tsExit != null -> "TS"; nbExit != null -> "NB"; else -> loc.code }
    /** Slashes on the route's chip: two when it goes through another route first, so a Via route reads at a glance. */
    val hops get() = if (via != null) 2 else 1
    /** Not tied to a provider account. */
    val imported get() = wg != null || ovpn != null || ss != null || relay != null || socks5 != null || tsExit != null || nbExit != null
    /** An exit node of the built-in Tailscale or NetBird client: no tunnel or keys of its own. */
    val meshExit get() = tsExit != null || nbExit != null
    val checksInternet: Boolean get() = when {
        meshExit || !imported -> false
        checkInternet != null -> checkInternet
        ss != null || relay != null || socks5 != null -> true
        wg != null -> wg.allowedIps.any { it == "0.0.0.0/0" || it == "::/0" } || WgConf.fullTunnel(wg) == true
        else -> ovpn?.config?.lineSequence()?.any { it.trim().startsWith("redirect-gateway", ignoreCase = true) } == true
    }
    /** Who carries this route: the provider, or the kind of own server. */
    val source get() = when { wg != null -> wg.protocol; ovpn != null -> "OpenVPN"; ss != null -> "Shadowsocks"; relay != null -> relay.kind; socks5 != null -> "SOCKS5"; tsExit != null -> "Tailscale"; nbExit != null -> "NetBird"; else -> Providers.short(loc.provider) }
}

@Serializable
data class Home(
    val tailscale: Boolean = false,
    val tsAuthKey: String? = null,
    /** Self-hosted coordination server (Headscale); null = Tailscale's. */
    val tsControlUrl: String? = null,
    /** LANs behind a Tailscale subnet router, e.g. 192.168.178.0/24. Reached through Tailscale even on other Wi-Fi. */
    val subnets: List<String> = emptyList(),
    val wg: WgPeer? = null,
    /** A Headscale server's DNS suffix the user allowed to answer every app's lookups under it; Tailscale's own needs none. */
    val tsSuffixAllowed: String? = null,
    /** The tailnet's own DNS rules as last read from a running Tailscale ([app.unbraid.vpn.TsDns]); null = none read yet. */
    val tsDns: TailnetDns? = null,
    /**
     * "Pause on trusted Wi-Fi": on the networks named in [trustedWifi], the ranges of [wg] go straight onto the local
     * network instead of through its tunnel. Off until the user turns it on.
     */
    val pauseOnWifi: Boolean = false,
    /**
     * The Wi-Fi networks where the pause applies, named as Android shows them, without quotes. This phone's own, like
     * the sign-in: never in a backup. Cleared when the home peer is removed or replaced.
     */
    val trustedWifi: List<String> = emptyList(),
    /** NetBird's peers and routed networks for every app; its exit nodes need sign-in only ([netbirdReady]). */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val netbird: Boolean = false,
    /** NetBird management server (https://), self-hosted or NetBird's own. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbManagementUrl: String? = null,
    /**
     * NetBird setup key: registers this device when its management server doesn't know it yet. Erased once NetBird ran
     * with it ([app.unbraid.vpn.UnbraidVpn]): from then on the device key alone signs in.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbSetupKey: String? = null,
    /** Only a setup key is saved so far: no server has taken this phone yet, so the server, key and name can still change. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbNew: Boolean = false,
    /**
     * This device's NetBird WireGuard key, made on the phone ([WgKeys]). Kept here, sealed with the rest of the setup and
     * never in a backup, so NetBird itself keeps nothing on disk.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbPrivateKey: String? = null,
    /** When this phone last signed in to NetBird with a browser (epoch seconds); null = with a setup key. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbBrowserSignIn: Long? = null,
    /** The host of the browser sign-in page the user has open now, which may be another than the server's own; null = no sign-in under way. Never saved: a sign-in ends with the process. */
    @kotlinx.serialization.Transient val nbSignInHost: String? = null,
    /** The browser that page is open in, when the user let it out directly until the sign-in ends: the page may send it on to any host. */
    @kotlinx.serialization.Transient val nbSignInApp: String? = null,
    /** The name this phone gives NetBird as it signs in; null = "unbraid". NetBird keeps the first one. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbHost: String? = null,
    /**
     * A self-hosted NetBird server's DNS domain that the user allowed to answer every app's lookups under it; NetBird's
     * own cloud needs none, as Tailscale's own needs no [tsSuffixAllowed]. Cleared with the server it belongs to.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbSuffixAllowed: String? = null,
    /** NetBird's own DNS rules as last read from a running NetBird ([app.unbraid.vpn.NbStatus.dnsRoutes]). */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbDns: List<TsDnsRoute> = emptyList(),
    /** Its server doesn't accept this phone any more: the names of [nbDns] are refused until NetBird runs again. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbRefused: Boolean = false,
    /** A private DNS filter reached through NetBird stays there even if its routing peer withdraws the network. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val nbFilter: String? = null,
) {
    /**
     * These settings with the pause kept only while [wg] is the same peer as in [old]: another peer (its public key
     * changed) can't be trusted where the old one was, while an edited endpoint or name keeps them.
     */
    fun trustFollowing(old: Home) = if (wg?.publicKey == old.wg?.publicKey) this else copy(pauseOnWifi = false, trustedWifi = emptyList())
    /** NetBird can start: a management server and this device's key are set (a setup key only until it is registered). */
    val netbirdReady get() = nbManagementUrl != null && nbPrivateKey != null
    /**
     * Before this phone is signed in: another management server gets neither the setup key nor the device key meant for
     * the last one, nor the domain the user let the last one answer under.
     */
    fun nbServer(url: String?) = if (url == nbManagementUrl) this else copy(nbManagementUrl = url, nbSetupKey = null, nbPrivateKey = null, nbNew = false, nbSuffixAllowed = null, nbRefused = false, nbFilter = null)
    /** What a browser sign-in under way lets out past an exit that is down: its page, and its browser. */
    val nbSignIn get() = nbSignInHost to nbSignInApp
    /** Signed out of NetBird: its server, keys and rules go. */
    fun withoutNetbird() = copy(netbird = false, nbManagementUrl = null, nbSetupKey = null, nbNew = false, nbPrivateKey = null, nbBrowserSignIn = null, nbSignInHost = null, nbSignInApp = null, nbHost = null, nbSuffixAllowed = null, nbDns = emptyList(), nbRefused = false, nbFilter = null)
    /** Which NetBird account (server and device) this is, without the key itself; null when signed out. */
    val nbAccount get() = if (!netbirdReady) null else java.security.MessageDigest.getInstance("SHA-256")
        .digest("$nbManagementUrl\n$nbPrivateKey".toByteArray()).take(12).joinToString("") { "%02x".format(it) }
}

/**
 * A tailnet's split DNS settings and whose they are: the control server, tailnet and user the engine reported them for.
 * This phone's own, like the sign-in: never in a backup. Cleared when Tailscale is signed out or its server changes.
 * [confirmed]: whether a Running Tailscale has reported these rules since the sign-in was last in doubt. A tailnet may
 * report no name and no user at all (Headscale often does), so whose they are can't be checked by name: rules that
 * aren't [confirmed] are refused rather than applied for a sign-in they may not belong to. Saved copies from before the
 * flag read as confirmed: they came from a Running report.
 */
@Serializable
data class TailnetDns(val controlUrl: String, val tailnet: String, val user: String, val routes: List<TsDnsRoute>,
                      val confirmed: Boolean = true)

/**
 * Names ending in [names] are answered by [servers], in the admin's order; none = Tailscale answers them itself. Not
 * [applies]: listed only, never applied (the root ".", a name a rule can never have, the MagicDNS suffix with resolvers).
 */
@Serializable
data class TsDnsRoute(val names: String, val servers: List<TsDnsServer>, val applies: Boolean = true)

/**
 * One resolver as the tailnet gives it: [addr] as written ("" = a damaged entry, which no lookup may use), whether the
 * engine reaches it through the tailnet, and whether the admin wants it used while an exit node is on.
 */
@Serializable
data class TsDnsServer(val addr: String, val tailnet: Boolean, val withExitNode: Boolean)

/**
 * One of the user's own DNS rules: names ending in [names] are answered by [server], through [via] ("ts" = Tailscale,
 * "nb" = NetBird, "wg" = home WireGuard). [DnsRules] says what a rule may hold.
 */
@Serializable
data class DnsRule(val names: String, val server: String, val via: String)

@Serializable
data class Prefs(
    /** Moved to NordVPN's page ([Setup.opts]); read only to carry an older choice over ([Setup.migrated]). */
    val threatProtection: Boolean = true, val customDns: List<String> = emptyList(), val lan: Boolean = true,
    /** Local statistics; off until the user agrees, and nothing is recorded while off. */
    val stats: Boolean = false,
    /** unbraid's own DNS filter and where it applies. [customDns] is read only to carry an older choice over. */
    val filter: Filter = Filter(),
    /**
     * An app on [BLOCK] is cut off from the local network too: while one is, the LAN stays inside the VPN instead of
     * bypassing it ([lan]), so that app can't reach the devices around it. Off: the LAN bypasses as usual, for every app.
     */
    val blockLan: Boolean = true,
    /** The user's own DNS rules: names ending in a rule's [DnsRule.names] are answered by its server, through its tunnel. */
    val dnsRules: List<DnsRule> = emptyList(),
    /** "Use your tailnet's rules": the tailnet's own DNS rules ([Home.tsDns]) apply too. On by default, as Tailscale does. */
    val tailnetDns: Boolean = true,
    /** "Use your NetBird network's rules": the same for NetBird's ([Home.nbDns]). */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val netbirdDns: Boolean = true,
    /**
     * "Ping over your normal connection": with Direct as the default, ping to the internet goes out on the phone's own
     * connection even while an app is on a VPN. Off, that ping is refused. Refused while an app is on [BLOCK] either way.
     */
    val directPing: Boolean = false,
    /** Wi-Fi Calling servers the user added by name ([CallingNames]): each gets its real address, as the ones unbraid recognises do. */
    val callingNames: List<String> = emptyList(),
)

/** One of the user's own servers, added in Settings and picked for any route (which keeps a copy of the config). */
@Serializable
data class OwnServer(
    val id: String, val wg: WgPeer? = null, val ovpn: OvpnProfile? = null, val ss: SsProfile? = null,
    /** Restored from a backup saved without keys ([withoutSecrets]): its routes are blocked until the config is added again. */
    val keyless: Boolean = false,
    /** The server's switch, kept even without keys. Only the running peer gets [WgPeer.junk]. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val junkPackets: Boolean = false,
    /** Backup wire form only, as on [Route.wgIdentity]. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val wgIdentity: WgIdentity? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val socks5: Socks5Profile? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val relay: RelayProfile? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val sub: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val panel: PanelLink? = null,
) {
    val name get() = wg?.label ?: ovpn?.label ?: ss?.label ?: relay?.label ?: socks5?.label.orEmpty()
    val kind get() = when { wg != null -> wg.protocol; ovpn != null -> "OpenVPN"; socks5 != null -> "SOCKS5"; relay != null -> relay.kind; ss?.shadowTls == true -> "Shadowsocks · ShadowTLS v3"; else -> "Shadowsocks" }
    val code get() = when { wg != null -> "WG"; ovpn != null -> "OVPN"; socks5 != null -> "S5"; relay != null -> relay.code; else -> "SS" }
    /** Only a complete historical WireGuard descriptor can identify a local config for automatic refill. */
    fun sameAs(o: OwnServer): Boolean {
        // Ask for the full server link when restoring a name and protocol.
        if (relay != null || o.relay != null || ss?.shadowTls == true || o.ss?.shadowTls == true) return this == o
        // Ask for a configuration when the Shadowsocks label is generic.
        if (ss != null && (ss.name != o.ss?.name || ss.label == "Shadowsocks")) return false
        // Two names replaced by "OpenVPN" aren't the same server.
        if (ovpn?.name != o.ovpn?.name) return false
        val peer = wg ?: return withoutSecrets() == o.withoutSecrets()
        val local = o.wg ?: return false
        return peer.address.isNotEmpty() && peer.allowedIps.isNotEmpty() &&
            copy(wg = peer.copy(privateKey = "", presharedKey = null), keyless = true) ==
            o.copy(wg = local.copy(privateKey = "", presharedKey = null), keyless = true, junkPackets = junkPackets)
    }
    /** AmneziaWG has its own packet settings, even though it also uses a WireGuard peer. */
    internal val plainWireGuard get() = kind == "WireGuard"
}

fun WgPeer.identity() = WgIdentity(label, endpoint, publicKey, isAmnezia)
fun WgPeer.withoutSecrets() = identity().waiting()
/** An OpenVPN profile holds its keys inside the config: only the name stays. */
fun OvpnProfile.withoutSecrets() = OvpnProfile(label, "")
fun SsProfile.withoutSecrets() = copy(name = label, password = "", pluginOpts = null, mux = null, shadow = null)
fun Socks5Profile.withoutSecrets() = copy(name = label, username = "", password = "", needsConfirmation = true)
fun OwnServer.withoutSecrets() = copy(wg = wg?.withoutSecrets(), ovpn = ovpn?.withoutSecrets(), ss = ss?.withoutSecrets(), relay = relay?.withoutSecrets(), socks5 = socks5?.withoutSecrets(), keyless = true)
fun Route.withoutSecrets() = if (!imported || meshExit) this else copy(wg = wg?.withoutSecrets(), ovpn = ovpn?.withoutSecrets(), ss = ss?.withoutSecrets(), relay = relay?.withoutSecrets(), socks5 = socks5?.withoutSecrets(), keyless = true)

/**
 * A saved setup: a default exit and the apps' chosen routes. An app with an entry in [apps] chose that route, also when it
 * is the default, and keeps it when the default changes; an app without one follows the default. Routes are shared by every profile. An empty profile has no
 * [defaultRoute] yet ("") and can't be used until it gets one.
 */
@Serializable
data class Profile(
    val name: String, val defaultRoute: String, val apps: Map<String, String> = emptyMap(),
    /** Routes added to this profile, which it lists even while no app uses them. */
    val added: List<String> = emptyList(),
    /** Websites with a route of their own ([Sites]): address → route id or [DIRECT]. A website's route beats its app's. */
    @SavedSites val sites: Map<String, String> = emptyMap(),
    /** SHA-256 of the Android signing certificate(s) when each app route was chosen. */
    val appSigners: Map<String, String> = emptyMap(),
    /** Local wait overrides only when profiles disagree about the same package and route. */
    val waitOverrides: Map<String, Long> = emptyMap(),
    /**
     * Its lists of names and addresses with a route of their own ([ListRule]), the first that matches wins. After the
     * websites, before the apps. Left out of a saved setup while empty, as [Setup.perWifi] is.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val rules: List<ListRule> = emptyList(),
) {
    val ready get() = defaultRoute.isNotEmpty()
    /** App [pkg] on route [routeId], its default included: a choice that stays when the default changes. Null = it follows the default. */
    fun assigned(pkg: String, routeId: String?, signer: String? = null) = copy(
        apps = if (routeId == null) apps - pkg else apps + (pkg to routeId),
        appSigners = if (routeId == null || routeId == BLOCK || signer == null) appSigners - pkg else appSigners + (pkg to signer),
    )
    /** The routes this profile lists: its default, those its apps, websites and rules use (a rule that is off too), and those added to it. */
    val own get() = setOf(defaultRoute) + apps.values + sites.values + rules.map { it.to } + added
}

/** The kinds of network a profile can be set to follow ([Setup.onNet]): Wi-Fi (a cable too) and mobile data. */
const val WIFI = "wifi"
const val MOBILE = "mobile"
val NET_KINDS = setOf(WIFI, MOBILE)

const val MAX_PROFILES = 20

/** The most Wi-Fi names one setup may set a profile for ([Setup.onWifi]). */
const val MAX_WIFI_RULES = 64

/** A Wi-Fi name's longest form: Android's own limit, in bytes of UTF-8. */
private const val WIFI_NAME_BYTES = 32

/**
 * A Wi-Fi name as a rule may hold it ([Setup.onWifi]), or null when it can't be one. Kept verbatim: case and spaces stay
 * as Android shows them and are never trimmed, so a rule matches that network and no other. Null when blank, when it is
 * the `<unknown ssid>` placeholder Android hands back for a name it can't read, when it holds a control character, or
 * when it is longer than the 32 bytes a Wi-Fi name can be. The one rule for reading a name, typing one and restoring one.
 */
fun wifiRuleName(raw: String): String? = raw.takeIf {
    it.isNotBlank() && it != "<unknown ssid>" && it.none(Char::isISOControl) && it.toByteArray(Charsets.UTF_8).size <= WIFI_NAME_BYTES
}

/** The profile a quick-settings tile saves a setup in no profile as before switching, as it can't ask (an older one is replaced). */
const val PREVIOUS = "Previous"
/** The profile a restore keeps the setup it replaces as: never [PREVIOUS], which a switch by network saves over. */
const val BEFORE_RESTORE = "Old setup"
/** A profile name's length in characters people see: an emoji or an accented letter counts once. */
const val PROFILE_NAME = 12

private fun chars(s: String) = java.text.BreakIterator.getCharacterInstance().apply { setText(s) }

/** Bidirectional controls and line separators, refused in profile names. */
private const val BIDI = "\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\u061C\u2028\u2029"

/** Characters people see in [s] ([PROFILE_NAME] counts these, not UTF-16 units). */
fun graphemes(s: String): Int = chars(s).let { b -> var n = 0; while (b.next() != java.text.BreakIterator.DONE) n++; n }

/** The first [n] characters people see of [s], never splitting one. */
fun String.takeGraphemes(n: Int): String = chars(this).let { b -> var end = 0; repeat(n) { b.next().takeIf { it != java.text.BreakIterator.DONE }?.let { end = it } }; take(end) }

/**
 * The newest [Setup.version]. 2: every value is written, defaults too (older files left out those equal to a default).
 * 3: website routes or blocked apps, which older builds would not honour; used if no newer format is needed ([Setup.stamped]).
 * 11: local name rules (own or the tailnet's), dropped the same way by a build from before them; only a setup that has one is saved as 11.
 * 12: profiles by Wi-Fi name ([Setup.perWifi], [Setup.onWifi]), which a build from before them would switch by without;
 * only a setup with the switch on or a named rule is saved as 12.
 * 13: NetBird, whose exit routes a build from before them would take for provider routes; only a setup that uses it is saved as 13.
 * 14: a server link, which older builds would take for a provider route.
 * 15: AmneziaWG, which older builds would connect to as plain WireGuard.
 * 16: a spare server, which older builds would drop.
 * 17: Hysteria2 and AnyTLS server links.
 * 18: a website rule for a single label ("com"), which older builds would call damaged.
 * 19: lists of names and addresses, whose rules older builds would drop.
 * 20: TUIC, ShadowTLS v3, server link settings, several spares or starting on the fastest.
 */
const val VERSION = 20

@Serializable
data class Setup(
    val routes: List<Route> = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))),
    val defaultRoute: String = "nl",
    val apps: Map<String, String> = emptyMap(),
    /** Starred countries, cities or pinned servers, shown first in the picker. */
    val favorites: List<Location> = listOf(
        Location("nord", 228, "US", "United States"),
        Location("nord", 106, "IT", "Italy"),
        Location("nord", 153, "NL", "Netherlands"),
    ),
    val home: Home = Home(),
    val prefs: Prefs = Prefs(),
    val servers: List<OwnServer> = emptyList(),
    /** Saved format: 1 = provider pages and unbraid's filter; 2 = defaults written. New setups start at the current one ([Store]). */
    val version: Int = 0,
    /** Each provider's page settings: provider id → [Opt.key] → value. Unset keys take [Provider.defaults]. */
    val opts: Map<String, Map<String, String>> = emptyMap(),
    val profiles: List<Profile> = emptyList(),
    /** The profile in use's [Profile.added], kept live like [defaultRoute] and [apps]. */
    val added: List<String> = emptyList(),
    /** The profile in use's [Profile.sites], kept live like [defaultRoute] and [apps]. */
    @SavedSites val sites: Map<String, String> = emptyMap(),
    /** The profile to switch to by itself on a kind of network ([app.unbraid.vpn.AutoSwitch]): "wifi" or "mobile" → its name. */
    val onNet: Map<String, String> = emptyMap(),
    /**
     * "Switch profiles by Wi-Fi name": on the Wi-Fi networks [onWifi] names, the setup switches to the profile set for
     * that network. Off until the user turns it on, and turning it off keeps [onWifi] for later. Left out of a saved
     * setup at its default, so a setup that doesn't use it writes the same file as before it existed.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val perWifi: Boolean = false,
    /**
     * Each Wi-Fi network's own profile ([perWifi]), whole-setup like [onNet] and never in a [Profile]: the exact Wi-Fi
     * name ([wifiRuleName]) → a profile's name. One profile can be set for several networks; a network has one profile.
     * Kept when the switch goes off. Left out of a saved setup while empty, as [perWifi] is.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val onWifi: Map<String, String> = emptyMap(),
    /** The profile in use; its saved copy follows every edit, as [defaultRoute] and [apps] hold it ([saved]). Null = none. */
    val profile: String? = null,
    /**
     * A new install's setup that no sign-in, import or edit has changed yet ([newSetup]): only then may a sign-in or an
     * import replace its placeholder route. A file without it (older versions) reads as false: set up by its user.
     */
    val pristine: Boolean = false,
    /** Signers of the live app choices. A saved profile holds its own bindings. */
    val appSigners: Map<String, String> = emptyMap(),
    /** Apps a restore brought that weren't on this phone yet: they keep their route until [waitingUntil] (epoch ms), to be installed. */
    val waiting: Set<String> = emptySet(),
    val waitingUntil: Long = 0,
    /** Choices of waiting apps a later restore kept ([restoredFrom]), app → route → deadline: each until its own instead of [waitingUntil]. */
    val waitingEach: Map<String, Map<String, Long>> = emptyMap(),
    val waitOverrides: Map<String, Long> = emptyMap(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val subscriptions: List<Subscription> = emptyList(),
    /** The lists of names and addresses rules can go by, shared by every profile. Left out of a saved setup while empty, as [perWifi] is. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val lists: List<RuleList> = emptyList(),
    /** The profile in use's [Profile.rules], kept live like [sites]. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val rules: List<ListRule> = emptyList(),
    /** Routes without apps connected only for a combined speed test; never saved. */
    @kotlinx.serialization.Transient val testing: Set<String> = emptySet(),
    /** A route nothing uses, connected only while a list is downloaded through it; never saved. */
    @kotlinx.serialization.Transient val fetching: String? = null,
) {
    fun route(id: String?) = routes.firstOrNull { it.id == id }

    /** User-written provider names belong to the interface, never the engine or its change checks. */
    internal fun routingSetup() = if (routes.none { it.customName != null }) this else copy(routes = routes.map(Route::withoutCustomName))

    /** Whether the two differ in nothing but what provider routes are called. */
    internal fun sameRouting(other: Setup?) = other != null && routingSetup() == other.routingSetup().copy(pristine = pristine)

    /** [profiles] as they stand: the one in use with the current default and exceptions. */
    val saved get() = profiles.map { if (it.name == profile) live else it }

    /** This setup routing as [p] does. */
    private fun routedAs(p: Profile) = copy(defaultRoute = p.defaultRoute, apps = p.apps, added = p.added, sites = p.sites, appSigners = p.appSigners, waitOverrides = p.waitOverrides, rules = p.rules)

    /** Discard identities whose app rule was removed, on every store change and before exporting. */
    internal fun tidyAppSigners(): Setup {
        if (appSigners.keys.all { it in apps && apps[it] != BLOCK } && profiles.all { p -> p.appSigners.keys.all { it in p.apps && p.apps[it] != BLOCK } }) return this
        fun pins(rules: Map<String, String>, signers: Map<String, String>) = signers.filterKeys { it in rules && rules[it] != BLOCK }
        return copy(appSigners = pins(apps, appSigners), profiles = profiles.map { it.copy(appSigners = pins(it.apps, it.appSigners)) })
    }

    /** The live setup as a profile: what is in use. */
    internal val live get() = Profile(profile.orEmpty(), defaultRoute, apps, added, sites, appSigners, waitOverrides, rules)

    /** No profile is in use and none holds the setup in use: switching to another would lose it, unless [use] keeps it. */
    val loose get() = profile == null && profiles.none { it.copy(name = "") == live.copy(name = "") }

    /**
     * Switches to profile [name] (not an empty one); the one in use keeps what it has now. With [keepAs], a [loose] setup
     * in use is first saved as that profile (replacing an older one of that name); unchanged if it can't be (no room, or
     * [keepAs] is [name] itself).
     */
    fun use(name: String, keepAs: String? = null): Setup {
        if (name == profile) return this
        val p = profiles.firstOrNull { it.name == name && it.ready } ?: return this
        val from = if (keepAs != null && loose) kept(keepAs, name) ?: return this else this
        return from.routedAs(p).copy(profiles = from.saved, profile = p.name)
    }

    /** The setup in use saved as profile [name], not in use, over an older one of that name (any case) but never over [target]; null without room. */
    private fun kept(name: String, target: String): Setup? {
        val i = profiles.indexOfFirst { it.name.equals(name, ignoreCase = true) }
        if (i >= 0 && profiles[i].name == target) return null
        // Over an older one, under the name it has: what names that profile ([onNet]) still does.
        val mine = live.copy(name = profiles.getOrNull(i)?.name ?: name)
        return if (i >= 0) copy(profiles = profiles.toMutableList().apply { set(i, mine) }) else if (profiles.size < MAX_PROFILES) copy(profiles = profiles + mine) else null
    }

    /** Saves the current setup as profile [name], now in use (nothing changes on the connection). */
    fun saveAs(name: String): Setup {
        // The first profile keeps every route shown until now; a later one, what the setup in use lists.
        val keep = if (profiles.isEmpty()) (added + (routes.map { it.id } - live.own)).distinct() else added
        return copy(profiles = saved + live.copy(name = name, added = keep), profile = name, added = keep)
    }

    /** Adds profile [name], not in use: a copy of the current setup, or [empty]. */
    fun add(name: String, empty: Boolean) = copy(profiles = saved + if (empty) Profile(name, "") else live.copy(name = name))

    /** The setup as profile [name] routes it (its default and exceptions), for showing it; itself for the one in use or null. */
    fun viewAs(name: String?) = profiles.firstOrNull { name != null && it.name == name && name != profile }?.let(::routedAs) ?: this

    /**
     * Routes a page leaves out when showing profile [name] (null = the setup in use): every route that profile doesn't
     * use or keep ([Profile.own]). With no profiles yet, none: every route shows.
     */
    fun hiddenRoutes(name: String?): Set<String> = if (profiles.isEmpty()) emptySet() else routes.map { it.id }.toSet() - viewAs(name).live.own

    /** The routes profile [name] (null = the setup in use) offers its apps: those it lists, never another profile's or one no profile uses. */
    fun offered(name: String?) = hiddenRoutes(name).let { h -> routes.filter { it.id !in h } }

    /** A route already exiting through saved server [s], to reuse rather than add another; one profile [name] shows comes first. */
    fun serverRoute(s: OwnServer, name: String?): String? {
        val rs = routes.filter { it.spare == null && it.own == s.id && it.wg == s.wg && it.ovpn == s.ovpn && it.ss == s.ss && it.relay == s.relay && it.socks5 == s.socks5 }
        val hidden = hiddenRoutes(name)
        return (rs.firstOrNull { it.id !in hidden } ?: rs.firstOrNull())?.id
    }

    private fun Route.through(s: OwnServer) = copy(own = s.id, spare = null, moreSpares = emptyList(), fastest = false, wg = s.wg, ovpn = s.ovpn, ss = s.ss, relay = s.relay)

    /** The same route over a spare. Its Via and any routes going through it must still work. */
    internal fun spareRoute(r: Route, id: String? = r.spare): Route? {
        if (id == null || id == r.own || r.own == null || !r.imported || r.socks5 != null || r.meshExit) return null
        val s = servers.firstOrNull { it.id == id && !it.keyless && it.socks5 == null } ?: return null
        if (s.ss?.let(Manual::ssModeProblem) != null || s.ovpn?.let(Manual::ovpnProblem) != null ||
            app.unbraid.vpn.Compiler.linkProblem(this, s.relay, s.ss) != null) return null
        val next = r.through(s)
        if (!next.imported || viaProblem(next) != null) return null
        // Checked last and beside the other routes' spares too, so it never takes a tunnel another route is on or may move to.
        val spares = activeRoutes.filter { it.id != r.id }.flatMap { o ->
            o.spares.mapIndexedNotNull { i, other ->
                servers.firstOrNull { it.id == other && !it.keyless }?.let { o.through(it).copy(id = "${o.id} spare $i") }
            }
        }
        val moved = copy(routes = routes.filterNot { it.id == r.id } + spares + next, testing = testing + r.id + spares.map { it.id })
        if (routes.any { it.via == r.id && viaProblem(it) == null && moved.viaProblem(it) != null }) return null
        return next.takeIf { app.unbraid.vpn.LinkPicker.fitsSpare(moved, it) }
    }

    /** Live details use the installed server. Edits and health checks still refer to the saved route. */
    internal fun runningRoute(r: Route, live: Map<String, Server>): Route {
        val id = live[r.id]?.spare ?: return r
        if (id !in r.spares) return r
        return servers.firstOrNull { it.id == id }?.let { r.through(it) } ?: r
    }

    /** Mark a spare sharing a history with its main or another spare so each keeps its own history. */
    internal fun onSpares(live: Map<String, Server>) = if (live.values.none { it.spare != null }) this
        else copy(routes = routes.map { r ->
            val active = runningRoute(r, live).takeUnless { it === r } ?: return@map r
            val key = Stats.idOf(active)
            val others = r.spares - active.own.orEmpty()
            if (key == Stats.idOf(r) || servers.any { it.id in others && Stats.idOf(r.through(it)) == key }) active.copy(spare = active.own) else active
        })

    /** Changes the default and exceptions of profile [name] with [f]: only its saved copy, unless it is the one in use (or null). */
    fun editing(name: String?, f: (Profile) -> Profile): Setup {
        if (name == null || name == profile || profiles.none { it.name == name }) return routedAs(f(live))
        return copy(profiles = profiles.map { if (it.name == name) f(it) else it })
    }

    fun rename(old: String, new: String) = copy(profiles = profiles.map { if (it.name == old) it.copy(name = new) else it }, profile = if (profile == old) new else profile,
        onNet = onNet.mapValues { if (it.value == old) new else it.value }, onWifi = onWifi.mapValues { if (it.value == old) new else it.value })

    /** Deletes profile [name]. The current routes stay as they are, even when it was the one in use. */
    fun forget(name: String) = copy(profiles = profiles.filter { it.name != name }, profile = profile.takeIf { it != name },
        onNet = onNet.filterValues { it != name }, onWifi = onWifi.filterValues { it != name })
        .withoutUnlisted(profiles.firstOrNull { it.name == name }?.own.orEmpty())

    /**
     * Of routes [ids], those no profile lists any more (not the setup in use, nor a saved one): with profiles, a page
     * shows only what a profile lists, so such a route is offered nowhere. Without profiles every route shows: none.
     * Nor is one a listed route goes through ([Route.via]).
     */
    fun unlisted(ids: Set<String>): Set<String> = if (profiles.isEmpty()) emptySet() else ids - withEntries(live.own + saved.flatMap { it.own })

    /** Routes [ids] and those they go through. */
    internal fun withEntries(ids: Set<String>) = ids + ids.mapNotNull { route(it)?.via }

    /** Routes [ids], and those only they went through, that no profile lists any more go with their last listing: none is a default, nor used by an app. */
    fun withoutUnlisted(ids: Set<String>) = unlisted(withEntries(ids)).let { g -> if (g.isEmpty()) this else copy(routes = routes.filter { it.id !in g }) }

    /**
     * Back to what [ran] (the setup the engine still runs after refusing a switch) uses: its profile when still saved, its
     * default and exceptions as far as their routes still exist. The refused profile keeps what it had.
     */
    fun back(ran: Setup): Setup {
        val ok = { id: String -> builtIn(id) || route(id) != null }
        // Its profile again only if still as it ran: one edited meanwhile keeps those edits, the routes run unprofiled.
        val previous = profiles.firstOrNull { it.name == ran.profile }
        val same = previous?.takeIf { it == ran.live }
        val pins = ran.appSigners.mapNotNull { (pkg, pin) ->
            val route = ran.apps[pkg] ?: return@mapNotNull null
            if (!ok(route) || route == BLOCK) return@mapNotNull null
            // A switch can fail after this profile observed a rotation. Keep its newer pin only for the same grant.
            val saved = when {
                previous == null || previous.appSigners[pkg] == pin -> pin
                previous.apps[pkg] == route -> previous.appSigners[pkg]
                else -> null
            }
            saved?.let { pkg to it }
        }.toMap()
        return copy(profiles = saved, profile = same?.name,
            defaultRoute = ran.defaultRoute.takeIf(ok) ?: defaultRoute, apps = ran.apps.filterValues(ok),
            appSigners = pins, added = ran.added.filter(ok), sites = ran.sites.filterValues(ok),
            rules = ran.rules.filter { r -> ok(r.to) && (r.list == UDP443 || lists.any { it.id == r.list }) }).rollbackWaits(this, ran)
    }

    /** Moves profile [name] [by] places (negative = earlier). */
    fun move(name: String, by: Int): Setup {
        val i = profiles.indexOfFirst { it.name == name }.takeIf { it >= 0 } ?: return this
        return copy(profiles = profiles.toMutableList().apply { add((i + by).coerceIn(0, lastIndex), removeAt(i)) })
    }

    /** [raw] trimmed, if it can name a profile: not blank, at most [PROFILE_NAME] characters, not taken (but by [except]). */
    fun profileName(raw: String, except: String? = null) = raw.trim().takeIf { n ->
        // No control or direction-override characters: a name shows in tiles and shortcuts, where they could disguise it.
        n.isNotEmpty() && graphemes(n) <= PROFILE_NAME && n.none { it.isISOControl() || it in BIDI } &&
            profiles.none { it.name != except && it.name.equals(n, ignoreCase = true) }
    }

    /**
     * After routes [gone] were removed: apps on them follow their default, websites on them their app and rules on them
     * go, here and in every saved profile, and the lists drop them. A default is never changed here: removing one is refused first ([refusesRemoving]). Only [gone] is
     * mended: a route missing since the settings were read stays named, for [defaultMissing] and [appsOnMissing] to report.
     */
    fun tidy(gone: Set<String>): Setup {
        val ok = { id: String -> id !in gone }
        val whole = { p: Profile -> p.apps.values.all(ok) && p.added.all(ok) && p.sites.values.all(ok) && p.rules.all { ok(it.to) } }
        if (gone.isEmpty()) return this
        val kept = if (subscriptions.none { it.via in gone } && lists.none { it.via in gone }) this else copy(subscriptions = subscriptions.map {
            if (it.via in gone) it.copy(via = null, auto = false) else it
        }, lists = lists.map { if (it.via in gone) it.copy(via = null) else it })
        if (whole(live) && profiles.all(whole)) return kept
        val mend = { p: Profile -> p.copy(apps = p.apps.filterValues(ok), added = p.added.filter(ok), sites = p.sites.filterValues(ok), rules = p.rules.filter { ok(it.to) }) }
        return kept.routedAs(mend(live)).copy(profiles = profiles.map(mend))
    }

    /** The default of the setup in use names no route (damaged or older settings): the engine refuses to connect until another is chosen. */
    val defaultMissing get() = defaultRoute != DIRECT && route(defaultRoute) == null
    /** Apps whose chosen route no longer exists: blocked until they get another route or follow the default. */
    val appsOnMissing get() = apps.filterValues { !builtIn(it) && route(it) == null }.keys
    /** Websites whose route no longer exists: blocked until they get another route or are removed. */
    val sitesOnMissing get() = sites.filterValues { !builtIn(it) && route(it) == null }.keys
    /** Saved profiles, not in use, whose default names no route: they need another default before they can be used. */
    val profilesMissingDefault get() = profiles.filter { it.name != profile && it.ready && it.defaultRoute != DIRECT && route(it.defaultRoute) == null }.map { it.name }

    /**
     * Why routes [gone] (what the user removes, named [name]) can't go: one is the default of the setup in use or of a
     * saved profile. Null when they may go. Nothing picks another default by itself.
     */
    fun refusesRemoving(gone: Set<String>, name: String): CarriesDefault? {
        val live = defaultRoute in gone
        val saved = profiles.filter { it.name != profile && it.defaultRoute in gone }.map { it.name }
        return if (live || saved.isNotEmpty()) CarriesDefault(name, live, saved) else null
    }

    /**
     * After signing in to [provider] ([before]: the providers signed in until then). A setup with no route gets one there,
     * and a new install's [untouched] placeholder is pointed at it unless its own provider can carry it. Any other setup
     * stays as it is: a sign-in never rewrites a route the user set up, nor the default.
     */
    fun signedIn(provider: String, before: Set<String>): Setup = signedIn(Location(provider), before)

    internal fun signedIn(location: Location, before: Set<String>): Setup = when {
        !untouched -> this
        routes.single().loc.provider !in before + location.provider -> copy(routes = routes.map { it.copy(loc = location) }, pristine = false)
        else -> copy(pristine = false) // in use from now on: a later sign-in elsewhere leaves it where it is
    }

    /** A new install's setup as it started ([pristine]): only the placeholder route, as the default, nothing chosen or saved. */
    val untouched get() = pristine && Setup().let { routes == it.routes && defaultRoute == it.defaultRoute } && apps.isEmpty() && sites.isEmpty() && profiles.isEmpty() && added.isEmpty() && lists.isEmpty() && rules.isEmpty()

    /** Nothing here for a restore to replace: [untouched], and no own server saved before a route was chosen. */
    val nothingToReplace get() = untouched && servers.isEmpty() && subscriptions.isEmpty()

    /**
     * This setup after a change from [old]: one that changes what the user sets up is no longer [pristine]. A saved
     * server alone routes nothing: an import saves it first, then gives it the route that replaces the placeholder.
     */
    fun after(old: Setup) = if (!pristine || (routes == old.routes && defaultRoute == old.defaultRoute && apps == old.apps && sites == old.sites && profiles == old.profiles &&
        added == old.added && profile == old.profile && home == old.home && lists == old.lists && rules == old.rules)) this else copy(pristine = false)

    /**
     * Route [r] (id [id], new or replacing one) given an imported source. With no provider signed in ([alone]) a new
     * install's placeholder goes and [r] is the default. Local proxies always keep the existing default.
     */
    fun imported(id: String, r: Route, alone: Boolean): Setup {
        val imported = r.withoutCustomName()
        val next = copy(routes = if (route(id) != null) routes.map { if (it.id == id) imported else it } else routes + imported)
        if (r.socks5 != null || !alone || !untouched) return next
        val gone = routes.map { it.id }.toSet() - id
        return next.copy(routes = next.routes.filter { it.id !in gone }, apps = next.apps.filterValues { it !in gone }, defaultRoute = id, pristine = false)
    }
    /**
     * The route an import of a server for [target] goes to (null: saved only, as from Settings). The first one into a new
     * install's [untouched] setup, with no provider signed in ([alone]), gets a new route that replaces the placeholder,
     * wherever it was imported from: a reset with the VPN running lands on Routes, not on the first-run list.
     */
    fun importFor(target: String?, alone: Boolean) = target ?: "".takeIf { alone && untouched }
    /** Importing the same WireGuard file again keeps the switch, even under another name. */
    internal fun importedServer(id: String, server: OwnServer): OwnServer {
        val previous = server.wg?.takeIf { server.plainWireGuard }?.let { new -> servers.lastOrNull { it.wg?.copy(name = new.name) == new } }
        return server.copy(id = id, junkPackets = previous?.junkPackets == true)
    }
    /** A proxy server carries something: Android's Block connections without VPN can't be used with it. */
    val usesProxy get() = activeRoutes.any { it.socks5 != null }
    /** With Block on, don't switch a working default to a proxy. An exception affects only its own apps. */
    internal fun blocksProxyDefault(next: Setup, lockdown: Boolean) =
        lockdown && route(defaultRoute)?.socks5 == null && next.route(next.defaultRoute)?.socks5 != null
    fun routeOf(pkg: String) = apps[pkg] ?: defaultRoute
    /** App [pkg] has no route of its own: it goes where the default goes. */
    fun follows(pkg: String) = pkg !in apps
    /**
     * App [pkg] chose Direct itself and doesn't pass through for the filter: Android leaves it outside unbraid (no filter,
     * no home network), unless lockdown keeps every app in. An app that only follows a Direct default passes through.
     */
    fun outside(pkg: String) = apps[pkg] == DIRECT && !prefs.filter.through(pkg)
    /** How many of [installed] follow the default: the apps a new default would move. */
    fun followers(installed: Collection<String>) = installed.count(::follows)
    /**
     * Routes in use: the default plus any with apps, saved websites or a rule that is on, those up for a speed test or a list's download,
     * and the entry routes of active two-tunnel Via routes.
     * A website counts whether its rule applies or not, so tunnels, clash order and route ownership never depend on what
     * answers a name; a route used only by a website that is "Not applied" keeps its tunnel open.
     */
    val activeRoutes get() = routes.filter { r -> r.id == defaultRoute || r.id in testing || r.id == fetching || apps.containsValue(r.id) || sites.containsValue(r.id) || rules.any { it.on && it.to == r.id } }
        .let { used -> val entries = used.filter { !it.viaNative }.mapNotNullTo(HashSet()) { it.via }; if (entries.isEmpty()) used else routes.filter { it in used || it.id in entries } }

    /**
     * Why [r]'s Via can't be used, or null when it can (or it has none): the entry must be another route that goes
     * straight to its server and isn't a Tailscale or NetBird exit, and [r] itself a WireGuard route.
     */
    fun viaProblem(r: Route): String? {
        val v = r.via ?: return null
        val e = route(v) ?: return "${r.name} goes through a route that no longer exists. Choose another in its Via"
        return when {
            e.id == r.id || e.via != null -> "${r.name} can go through a route that goes straight to its server only"
            e.relay != null -> "${r.name} can't go through a server link"
            e.socks5 != null -> "${r.name} can't go through a proxy server"
            e.tsExit != null -> "${r.name} can't go through a Tailscale exit node"
            e.nbExit != null -> "${r.name} can't go through a NetBird exit node"
            r.viaNative && (r.imported || e.imported || e.loc.provider != r.loc.provider || Providers.get(r.loc.provider)?.nativeHop != true) -> "One-tunnel multi-hop needs two routes of the same provider that offers it"
            r.viaNative && e.loc.countryCode != null && e.loc.countryCode == r.loc.countryCode -> "${r.name} and its entry must be in different countries for ${Providers.get(r.loc.provider)?.name}'s multi-hop"
            e.ss?.plugin != null -> "${r.name} can't go through a Shadowsocks server with a plugin"
            r.ovpn != null || r.ss != null || r.relay != null || r.socks5 != null || r.meshExit || r.loc.protocol?.startsWith("openvpn") == true -> "Via works for WireGuard routes only"
            // Its sign-up talks to the exit server itself, which would see the phone's address.
            !r.imported && Providers.get(r.loc.provider)?.viaUnsafe == true -> "${Providers.get(r.loc.provider)?.name} routes can't use Via: setting one up contacts its server directly"
            // A name would be looked up outside the entry, telling the local network where the tunnel goes.
            r.wg != null && app.unbraid.vpn.Compiler.ipv4(r.wg.endpoint.substringBeforeLast(':').removePrefix("[").removeSuffix("]")) == null && ':' !in r.wg.endpoint.substringBeforeLast(':') -> "${r.name} needs a server address, not a name, to go through another route"
            // The tunnel through the entry carries IPv4 only: an IPv6 server would never be reached.
            r.wg != null && ':' in r.wg.endpoint.substringBeforeLast(':') -> "${r.name} needs an IPv4 server address to go through another route"
            else -> null
        }
    }
    /** The Tailscale exit node in use, if any active route goes out through one (Tailscale allows one at a time). */
    val tsExit get() = activeRoutes.firstNotNullOfOrNull { it.tsExit }
    /** Tailscale runs for home access or for an exit-node route. */
    val tailscale get() = home.tailscale || tsExit != null
    /** The NetBird exit node in use, if any active route goes out through one (NetBird uses one at a time). */
    val nbExit get() = activeRoutes.firstNotNullOfOrNull { it.nbExit }
    /**
     * The network, if any, whose exit nodes a change from [old] would newly set against each other in a profile: Tailscale
     * and NetBird use one at a time. A clash already held stays editable (renamed, copied, narrowed); the engine blocks its
     * second node. An exit with a Via stays blocked until the Via is cleared, so it doesn't count.
     */
    internal fun newExitClash(old: Setup): String? = listOf<Pair<String, (Route) -> String?>>("Tailscale" to { it.tsExit }, "NetBird" to { it.nbExit })
        .firstOrNull { (_, node) ->
            if (routes.mapNotNull(node).distinct().size <= 1) return@firstOrNull false
            // A speed test or a list's download brings up extra routes only in the setup in use.
            fun Setup.exits(name: String?) = (if (name == profile) this else viewAs(name).copy(testing = emptySet(), fetching = null))
                .activeRoutes.filter { it.via == null }.mapNotNull(node).toSet()
            val before = (listOf(old.profile) + old.profiles.map { it.name }).distinct()
            (listOf(profile) + profiles.map { it.name }).distinct().any { name ->
                val mine = exits(name)
                // A renamed or copied profile has no namesake before: any earlier profile may vouch for it.
                mine.size > 1 && (if (name in before) listOf(name) else before).none { old.exits(it).containsAll(mine) }
            }
        }?.first
    /** NetBird runs for its peers and networks or for an exit-node route, once it can sign in. */
    val netbird get() = (home.netbird || nbExit != null) && home.netbirdReady
    /** Nothing goes through a VPN (Direct default, no app on a route, no home tunnel): running protects nothing. */
    val directOnly get() = directOnly(tsDown = false)

    /** As [directOnly], with Tailscale counting for nothing while it says it isn't signed in or is stopped ([tsDown]), and NetBird until its server takes this phone. */
    fun directOnly(tsDown: Boolean, homePaused: Boolean = false) = defaultRoute == DIRECT && (apps.values + Sites.applied(this).values + rules.filter { it.on }.map { it.to }).all { it == DIRECT } &&
        (home.wg == null || homePaused && app.unbraid.vpn.Compiler.pausesInFull(home.wg)) && (!home.tailscale || tsDown) && !(home.netbird && home.netbirdReady && !home.nbNew && !home.nbRefused)

    /** Website [site] (as [Sites.clean] gives it) on route [routeId], or with no route of its own (null), in profile [name] ([editing]). */
    fun site(name: String?, site: String, routeId: String?) = editing(name) { it.copy(sites = if (routeId == null) it.sites - site else it.sites + (site to routeId)) }

    /**
     * Format 20 with new server link settings, spare choices or subscriptions, 19 with a list of names and addresses or a rule for one, 18 with a website rule for a single label, 17 with a Hysteria2 or AnyTLS link, 16 with a spare server,
     * 15 with an AmneziaWG server, also one a backup
     * keeps only the label of, and 14 with another server link or an own server's Junk packets switch.
     * Format 13 with NetBird: an exit route, a local name rule through it, a key or the switch. Only what a build from
     * before it would misread counts: a server address left behind after signing out is like a Tailscale one, which an
     * older build reads as it always did.
     * Format 10 protects Disguise: Shadowsocks, which builds before it would run as plain WireGuard.
     * Format 9 protects a local proxy as a default, which builds before it refuse to load. Format 8 protects the UDP opt-in from older readers. Format 7 protects local proxy settings from being read as a provider route. Format 6 keeps restore deadlines.
     * Format 5 for signer-gated app choices, including legacy grants awaiting approval. Format 4 with a
     * Via somewhere, format 3 with a website route or a Block, so a setup without
     * them still opens in a build from before them. An older build would drop them: send a Via route straight to its
     * server, drop the websites, and take a blocked app for one on a route that is gone.
     */
    val stamped get() = copy(version = when {
        hasFormat20Links || hasFormat20Spares || subscriptions.isNotEmpty() -> 20
        hasLists -> 19
        hasWholeEnding -> 18
        hasHysteriaOrAnyTls -> 17
        routes.any { it.spare != null } -> 16
        anyPeer { it.isAmnezia } -> 15
        routes.any { it.relay != null } || servers.any { it.relay != null || it.junkPackets } -> 14
        // An exit route a build from before NetBird would take for a provider route, or NetBird signed in in a way it
        // would drop: its key, or the switch that runs it.
        routes.any { it.nbExit != null } || home.netbird || home.nbSetupKey != null || home.nbPrivateKey != null ||
            prefs.dnsRules.any { it.via == "nb" } -> 13
        perWifi || onWifi.isNotEmpty() -> 12
        prefs.dnsRules.isNotEmpty() || home.tsDns?.routes.orEmpty().isNotEmpty() -> 11
        opts.values.any { it[DISGUISE_OPT] == "shadowsocks" } -> 10
        routes.filter { it.socks5 != null }.any { r -> (profiles + live).any { it.defaultRoute == r.id } } -> 9
        routes.any { it.socks5?.allowUdp == true } || servers.any { it.socks5?.allowUdp == true } -> 8
        routes.any { it.socks5 != null } || servers.any { it.socks5 != null } -> 7
        waiting.isNotEmpty() -> 6 // earlier readers cannot enforce restoration deadlines
        (profiles + live).any { p -> p.apps.values.any { it != BLOCK } } -> 5
        routes.any { it.via != null } -> 4
        (profiles + live).all { it.sites.isEmpty() && BLOCK !in it.apps.values } -> minOf(version, 2)
        else -> 3
    })

    internal val hasLists get() = lists.isNotEmpty() || (profiles + live).any { it.rules.isNotEmpty() }

    internal val hasWholeEnding get() = (profiles + live).any { p -> p.sites.keys.any(Sites::wide) }

    internal val hasFormat20Spares get() = routes.any { it.moreSpares.isNotEmpty() || it.fastest }

    internal val hasFormat20Links get() = routes.any { it.relay?.needs20 == true || it.ss?.needs20 == true } ||
        servers.any { it.relay?.needs20 == true || it.ss?.needs20 == true }

    internal val hasHysteriaOrAnyTls get() = routes.any { it.relay != null && it.relay.protocol in FORMAT_17_LINKS } ||
        servers.any { it.relay != null && it.relay.protocol in FORMAT_17_LINKS }

    /** Whether [test] holds for any WireGuard peer in it. */
    internal fun anyPeer(test: (WgPeer) -> Boolean) = (listOf(home.wg) + routes.map { it.wg } + servers.map { it.wg }).any { it != null && test(it) }

    /** The profiles (null: none) whose default is a proxy that can't work there, its app ([packageName]) not on Direct without the filter. */
    fun stuckDefaults(): Map<String?, String> = (listOf(profile) + profiles.map { it.name }).distinct().mapNotNull { name ->
        val s = viewAs(name)
        s.route(s.defaultRoute)?.socks5?.packageName?.takeIf { !s.outside(it) }?.let { name to it }
    }.toMap()

    /** Local proxies carry apps and a default, never websites or lists, with no Via on either side. */
    fun supportsSocks5Assignments(): Boolean {
        if (routes.none { it.socks5 != null }) return true
        val proxies = routes.filter { it.socks5 != null }.mapTo(HashSet()) { it.id }
        return routes.none { it.via in proxies || it.socks5 != null && it.via != null } &&
            (saved + live).none { p -> p.sites.values.any(proxies::contains) || p.rules.any { it.to in proxies } }
    }

    /** [provider]'s page setting [key], or its default. */
    fun opt(provider: String, key: String) = opts[provider]?.get(key) ?: Providers.get(provider)?.defaults?.get(key) ?: app.unbraid.data.COMMON_DEFAULTS[key]

    /** Whether route [r] uses its provider's own blocking: its own choice, else the provider page's. */
    fun protects(r: Route) = !r.imported && (r.filter ?: (opt(r.loc.provider, PROTECT) == "on"))

    /** Route [id] uses its provider's own blocking ([on]) or not; a choice equal to its provider page's is dropped, so it follows the page. */
    fun blocking(id: String, on: Boolean) = copy(routes = routes.map { r -> if (r.id != id) r else r.copy(filter = on.takeIf { it != (opt(r.loc.provider, PROTECT) == "on") }) })

    /**
     * Older saves kept Threat Protection Lite in [Prefs] (it now lives on NordVPN's page) and a custom DNS server for every
     * route (now unbraid's filter set to that server, on VPN routes).
     */
    fun migrated(): Setup {
        val clean = if (routes.none { it.imported && it.customName != null }) this else
            copy(routes = routes.map { if (it.imported) it.withoutCustomName() else it })
        if (version >= VERSION) return clean
        var s = clean.copy(version = VERSION)
        if (version < 1) {
            // NordVPN routes had no blocking switch of their own: a flag one kept from another provider meant nothing then.
            s = s.copy(routes = s.routes.map { if (!it.imported && it.loc.provider == "nord") it.copy(filter = null) else it })
            if (!prefs.threatProtection) s = s.copy(opts = opts + ("nord" to (opts["nord"].orEmpty() + (PROTECT to "off"))), prefs = s.prefs.copy(threatProtection = true))
            prefs.customDns.firstOrNull()?.let { s = s.copy(prefs = s.prefs.copy(customDns = emptyList(), filter = s.prefs.filter.takeIf { it.id != null } ?: Filter(Filters.OWN, it, routes = true))) }
        }
        // 1 to 2: a value missing from an older file reads as the default it had then, and is written from now on. Every
        // stored app entry stays as it is, also one equal to its default (it is a choice now); an app without one follows
        // the default, as before. So no app's routing, DNS or home network changes with the update.
        return s
    }
}

/** The setup of a new install (or of a reset): the current format, and [Setup.pristine]. */
fun newSetup() = Setup(version = VERSION, pristine = true)

internal fun newServerId(taken: List<OwnServer>) = generateSequence { "s" + java.util.UUID.randomUUID().toString().take(8) }.first { id -> taken.none { it.id == id } }

/** Before saved servers existed, an imported config lived only in its route. Link each config once on startup or restore. */
internal fun Setup.withImportedServers(): Setup {
    var saved = servers
    val linked = routes.map { r ->
        if ((r.wg == null && r.ovpn == null && r.ss == null) || r.own != null) return@map r
        val server = saved.firstOrNull { it.wg == r.wg && it.ovpn == r.ovpn && it.ss == r.ss }
            ?: OwnServer(newServerId(saved), r.wg, r.ovpn, r.ss).also { saved = saved + it }
        r.copy(own = server.id)
    }
    return copy(routes = linked, servers = saved)
}

/** A removal refused: [name] carries the default route of the setup in use ([live]) or of the saved [profiles]. */
data class CarriesDefault(val name: String, val live: Boolean, val profiles: List<String>) {
    /** One sentence for the screen. */
    val text get() = if (live) "$name carries your default route. Choose another default route first."
        else "$name carries the default route of ${profiles.joinToString(", ")}. Choose another default route there first."
}

@Serializable
data class City(val id: Int, val name: String, val key: String? = null)

/**
 * What makes two locations the same place: Nord ids are Nord's own; other providers' ids are derived and changed once
 * (positions → [stableId]), so those compare by code, city and region instead. Pins compare by server name.
 */
fun Location.ident() = copy(
    countryId = countryId.takeIf { provider == "nord" }, cityId = cityId.takeIf { provider == "nord" },
    pinned = pinned?.let { Server(it.name, "", "", "", -1, if (provider == "pia") it.city else "", "") },
)

/** A Nord pin belongs to its server group. A country or city can be used across groups. */
private fun Location.favouriteGroup() = when {
    provider == "nord" && pinned != null -> group ?: "legacy_standard"
    isProton -> group
    else -> null
}

internal fun Location.asFavourite() = copy(group = favouriteGroup() ?: PROTON_CONFIGURED.takeIf { isProton }, protocol = null)

/** Keep unmarked favourites from older versions distinct from ones explicitly saved from the config. */
fun Location.favKey() = ident().copy(group = favouriteGroup(), protocol = null)

/** An id that stays the same when a provider adds or drops places, so saved routes and favourites keep matching. */
fun stableId(key: String) = key.lowercase().hashCode() and 0x7fffffff

@Serializable
data class Country(val id: Int, val name: String, val code: String, val serverCount: Int = 0, val cities: List<City> = emptyList())
