package app.unbraid.data

import app.unbraid.APP
import app.unbraid.BuildConfig
import app.unbraid.vpn.Compiler
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okio.BufferedSink
import java.io.IOException
import java.io.InterruptedIOException
import java.math.BigInteger
import java.net.InetAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.net.UnknownHostException
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.spec.NamedParameterSpec
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.CRC32
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import kotlin.random.Random

/** Curve25519 key pairs in WireGuard's base64 form, for providers that register our own public key. */
internal object WgKeys {
    class Keys(val private: String, val public: String)

    /** Android's Conscrypt registers the "X25519" alias only from Android 15; Android 13 and 14 have just "XDH". */
    private fun generator(): KeyPairGenerator = try {
        KeyPairGenerator.getInstance("X25519")
    } catch (e: NoSuchAlgorithmException) {
        xdh()
    }

    /** Conscrypt's XDH only does X25519 and rejects parameter specs (checked on Android 14); the JDK needs the spec. */
    fun xdh(): KeyPairGenerator = KeyPairGenerator.getInstance("XDH").apply { runCatching { initialize(NamedParameterSpec.X25519) } }

    fun generate(gen: KeyPairGenerator = generator()): Keys {
        val kp = gen.generateKeyPair()
        val priv = raw(kp.private.encoded)
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = ((priv[31].toInt() and 127) or 64).toByte()
        return Keys(b64(priv), b64(raw(kp.public.encoded)))
    }

    /**
     * The public key of a base64 WireGuard [private] key (X25519 with the base point, RFC 7748), or null when it isn't a
     * key. Done here because Android's providers can't build a key from raw bytes on every version.
     */
    fun publicOf(private: String): String? {
        val k = runCatching { Base64.getDecoder().decode(private.trim()) }.getOrNull()?.takeIf { it.size == 32 } ?: return null
        k[0] = (k[0].toInt() and 248).toByte(); k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val p = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
        val a24 = BigInteger.valueOf(121665)
        var x2 = BigInteger.ONE; var z2 = BigInteger.ZERO; var x3 = BigInteger.valueOf(9); var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val bit = (k[t / 8].toInt() shr (t % 8)) and 1
            if ((swap xor bit) == 1) { x2 = x3.also { x3 = x2 }; z2 = z3.also { z3 = z2 } }
            swap = bit
            val a = (x2 + z2).mod(p); val aa = (a * a).mod(p); val b = (x2 - z2).mod(p); val bb = (b * b).mod(p)
            val e = (aa - bb).mod(p); val c = (x3 + z3).mod(p); val d = (x3 - z3).mod(p)
            val da = (d * a).mod(p); val cb = (c * b).mod(p)
            x3 = (da + cb).pow(2).mod(p); z3 = (BigInteger.valueOf(9) * (da - cb).pow(2)).mod(p)
            x2 = (aa * bb).mod(p); z2 = (e * (aa + a24 * e)).mod(p)
        }
        if (swap == 1) { x2 = x3; z2 = z3 }
        val u = (x2 * z2.modPow(p - BigInteger.valueOf(2), p)).mod(p).toByteArray().reversedArray().copyOf(32)
        return b64(u)
    }

    /** PKCS#8 / X.509 wrappers both end with the 32 raw key bytes. */
    private fun raw(encoded: ByteArray) = encoded.copyOfRange(encoded.size - 32, encoded.size)
    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)
}

/**
 * POSTs JSON and returns status + body without throwing on 4xx: Mullvad and IVPN report why a sign-in failed in the
 * error body, which [Http] discards. The body is streamed with a fixed length, which stops HttpURLConnection from
 * silently replaying a registration whose reply was lost; any [IOException] therefore means no HTTP status was seen.
 */
internal fun postJsonRaw(url: String, body: String, headers: Map<String, String> = emptyMap()): Pair<Int, String> {
    val bytes = body.toByteArray()
    val c = Http.open(URL(url)) as HttpsURLConnection
    try {
        c.instanceFollowRedirects = false
        c.requestMethod = "POST"
        c.setFixedLengthStreamingMode(bytes.size)
        c.connectTimeout = 10_000
        c.readTimeout = 15_000
        c.doOutput = true
        c.setRequestProperty("Accept", "application/json")
        c.setRequestProperty("Content-Type", "application/json")
        headers.forEach(c::setRequestProperty)
        c.outputStream.use { it.write(bytes) }
        val code = c.responseCode
        val text = (if (code in 200..299) c.inputStream else c.errorStream)?.use { String(it.readNBytes(1 shl 20)) }.orEmpty()
        return code to text
    } finally {
        c.disconnect()
    }
}

/**
 * Mullvad over WireGuard. Account blob: account number, WireGuard private key, assigned tunnel address and device id.
 *
 * Sign-in follows mullvad-api (github.com/mullvad/mullvadvpn-app): `POST auth/v1/token {account_number}` gives an
 * `access_token`; `POST accounts/v1/devices {pubkey, hijack_dns}` with `Authorization: Bearer` returns 201 with the
 * device `id` and `ipv4_address`. One device (one of the account's 5) serves every relay.
 * Server list: `GET /public/relays/wireguard/v2`, or `GET /app/v1/relays` (the same shape, with the Shadowsocks ingress
 * ranges) for Disguise: Shadowsocks; port 51820 and DNS 10.64.0.1 as in Mullvad's own mullvad-wg.sh.
 * Every relay takes WireGuard on any port in the list's `port_ranges`; [PORTS] are the ones Automatic tries.
 * Blocking DNS is 100.64.0.N, N the sum of the categories (ads 1, trackers 2, malware 4, adult 8, gambling 16, social 32).
 * Sign-out frees the slot: `DELETE accounts/v1/devices/{id}` (204) with a fresh token. A device reply lost in transit
 * would orphan a slot, so a transport failure on the POST, or a 201 whose reply says nothing usable, is reconciled by
 * listing `GET accounts/v1/devices` and adopting the entry with our public key; a device that list can't give back is
 * released through the id the reply itself named.
 * INVALID_ACCOUNT / MAX_DEVICES_REACHED are matched on the response body, not the HTTP status.
 * Its page reads the paid-until date from `GET accounts/v1/accounts/me` and the device count from the device list.
 */
object Mullvad : Provider {
    @Serializable
    data class Account(val account: String, val privateKey: String, val ipv4Address: String, val deviceId: String, val device: String = "")

    @Serializable
    private class TokenReply(@SerialName("access_token") val accessToken: String)

    @Serializable
    internal class DeviceReply(val id: String, val pubkey: String = "", @SerialName("ipv4_address") val ipv4Address: String, val name: String = "")

    /** A device reply read for its id alone: the address beside it may be one the app can't use. */
    @Serializable
    private class IdReply(val id: String = "")

    @Serializable
    private class AccountReply(val expiry: String? = null)

    @Serializable
    internal data class Loc(val country: String, val city: String)

    @Serializable
    internal data class Relay(
        val hostname: String,
        val location: String,
        val active: Boolean = true,
        @SerialName("ipv4_addr_in") val ip: String,
        @SerialName("public_key") val publicKey: String,
        @SerialName("include_in_country") val inCountry: Boolean = true,
        val weight: Int = 0,
        val owned: Boolean = false,
        // Optional, read leniently: a malformed entry is dropped, never the whole list.
        @SerialName("shadowsocks_extra_addr_in") private val ssExtraJson: JsonElement? = null,
    ) {
        val ssExtra get() = (ssExtraJson as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }.orEmpty()
    }

    @Serializable
    internal data class Wireguard(
        val relays: List<Relay> = emptyList(),
        @SerialName("shadowsocks_port_ranges") private val ssRangesJson: JsonElement? = null,
    ) {
        /** Well-formed `[start, end]` integer pairs only. */
        val ssRanges get() = (ssRangesJson as? JsonArray)?.mapNotNull { r ->
            (r as? JsonArray)?.takeIf { it.size == 2 }?.map { (it as? JsonPrimitive)?.takeUnless(JsonPrimitive::isString)?.intOrNull ?: return@mapNotNull null }
        }.orEmpty()
    }

    internal data class SsIngress(val ip: String, val port: Int)

    /** The list's valid port ranges, sorted and merged where they overlap or touch. */
    private fun ssPortRanges(l: RelayList) = l.wireguard.ssRanges.filter { it[0] in 1..it[1] && it[1] <= 65535 }.sortedBy { it[0] }
        .fold(emptyList<IntRange>()) { acc, r -> acc.lastOrNull()?.takeIf { r[0] <= it.last + 1 }?.let { acc.dropLast(1) + listOf(it.first..maxOf(it.last, r[1])) } ?: (acc + listOf(r[0]..r[1])) }

    /** The relay's dedicated Shadowsocks IPv4 addresses: usable, deduplicated and never its primary address. */
    private fun dedicatedIngress(r: Relay) = r.ssExtra.filter { it != r.ip && ssAddress(it) }.distinct()

    /** Prefer the relay's dedicated Shadowsocks IPv4 addresses. Its primary address needs an advertised port. */
    internal fun ssIngress(r: Relay, l: RelayList): List<SsIngress> {
        val dedicated = dedicatedIngress(r)
        val ranges = ssPortRanges(l)
        val total = ranges.sumOf { it.last.toLong() - it.first + 1 }
        // Dedicated addresses accept any nonzero UDP port, including when no range is advertised.
        if (total == 0L) return dedicated.map { SsIngress(it, 443) }
        val addresses = dedicated.ifEmpty { listOf(r.ip).filter(::ssAddress) }
        var index = CRC32().apply { update(r.hostname.toByteArray()) }.value % total
        for (range in ranges) {
            val n = range.last - range.first + 1L
            if (index < n) return addresses.map { SsIngress(it, range.first + index.toInt()) }
            index -= n
        }
        return emptyList()
    }

    /** Sample the selected address tier in catalog order, varying the port as well when there is a choice. */
    private fun ssRetryCandidates(ingress: List<SsIngress>, l: RelayList, first: SsHop): List<SsHop> {
        // Retry through a larger but bounded set, so every default port choice fits while the cost stays capped.
        val limit = 8
        val ranges = ssPortRanges(l)
        val ports = if (ranges.isEmpty()) {
            // Only dedicated addresses reach here without ranges. They accept ports outside the advertised ranges.
            (listOf(first.port) + PORTS).distinct().take(limit)
        } else {
            val after = ranges.asSequence().flatMap { (maxOf(it.first, first.port + 1)..it.last).asSequence() }
            val before = ranges.asSequence().flatMap { (it.first until minOf(it.last + 1, first.port)).asSequence() }
            (sequenceOf(first.port) + after + before).take(limit).toList()
        }
        return List(minOf(limit, ingress.size * ports.size)) { attempt ->
            val address = attempt % ingress.size
            val round = attempt / ingress.size
            first.copy(server = ingress[address].ip, port = ports[(address + round) % ports.size])
        }
    }

    /**
     * Special-purpose IPv4 no Shadowsocks ingress is at. Addr.server already drops some of these; they are repeated
     * here, with the ranges it lets through (benchmarking, documentation, reserved), so this check stands on its own.
     */
    private val SS_NOT_INGRESS = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
        "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
    ).map { Compiler.ipv4(it)!! }

    /** Whether [ip] can be a Shadowsocks ingress: a server address, not in special-purpose space. */
    private fun ssAddress(ip: String): Boolean {
        // Android's digit classes also match non-ASCII digits, which the tunnel's address parser rejects.
        if (ip.any { it !in '0'..'9' && it != '.' } || !Addr.server(ip)) return false
        val (address, _) = Compiler.ipv4(ip) ?: return false
        return SS_NOT_INGRESS.none { (base, mask) -> (address xor base) shr (32 - mask) == 0L }
    }

    @Serializable
    internal data class RelayList(val locations: Map<String, Loc> = emptyMap(), val wireguard: Wireguard = Wireguard()) {
        /** Active relays whose location is known, at an address a server can have. */
        val usable get() = wireguard.relays.filter { it.active && it.location in locations && Addr.server(it.ip) }
    }

    private const val API_HOST = "api.mullvad.net"
    private const val API = "https://$API_HOST"
    private const val API_LIST_LIMIT = 8 shl 20
    // Mullvad's production API bootstrap address (mullvad-api-constants).
    private val bootstrapAddress = InetAddress.getByAddress(byteArrayOf(45, 83, 223.toByte(), 196.toByte()))
    // Each fallback uses the current proxy selector and fresh sockets, including after a network change.
    private fun bootstrapClientBuilder() = OkHttpClient.Builder()
        .dns { host -> if (host == API_HOST) listOf(bootstrapAddress) else Dns.SYSTEM.lookup(host) }
        .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
        .followRedirects(false)
        .retryOnConnectionFailure(false)
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .callTimeout(25, TimeUnit.SECONDS)

    /** Checks the public API through a socket bound to the network being tested. */
    internal fun bootstrapReachable(socketFactory: SocketFactory): Boolean {
        val url = "$API/app/v1/api-addrs"
        return try {
            val proxy = ProxySelector.getDefault()?.select(URI(url))?.firstOrNull() ?: Proxy.NO_PROXY
            // OkHttp opens SOCKS sockets itself, bypassing the network-bound factory.
            if (proxy.type() == Proxy.Type.SOCKS) return false
            val client = bootstrapClientBuilder().proxy(proxy).socketFactory(socketFactory).callTimeout(4, TimeUnit.SECONDS).build()
            val request = Request.Builder().url(url).build()
            client.newCall(request).execute().use { it.isSuccessful }
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    /** Kept injectable so tests can exercise fallback without reaching a real account or server. */
    internal var bootstrapRequest: (String, String, Map<String, String>, String?) -> Pair<Int, String> = ::requestBootstrap

    private fun requestBootstrap(method: String, url: String, headers: Map<String, String>, json: String?): Pair<Int, String> {
        // Keep the URL, TLS identity and proxy selection intact. Only direct DNS resolution of this host is overridden.
        val body = if (method == "GET") null else object : RequestBody() {
            private val bytes = json.orEmpty().toByteArray()
            override fun contentType() = json?.let { "application/json".toMediaType() }
            override fun contentLength() = bytes.size.toLong()
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) { sink.write(bytes) }
        }
        val request = Request.Builder().url(url).method(method, body).header("Accept", "application/json").apply {
            headers.forEach { (name, value) -> header(name, value) }
        }.build()
        return bootstrapClientBuilder().build().newCall(request).execute().use { response ->
            val text = when {
                method == "POST" -> String(response.body.byteStream().readNBytes(1 shl 20))
                method == "GET" && response.isSuccessful -> {
                    val bytes = response.body.byteStream().readNBytes(API_LIST_LIMIT + 1)
                    if (bytes.size > API_LIST_LIMIT) throw IOException("Response too large")
                    String(bytes)
                }
                else -> ""
            }
            response.code to text
        }
    }

    /** The failures the bootstrap transport can work around: resolving, connecting or the TLS setup, not the server's answer. */
    private fun transportFailure(e: IOException) =
        e is UnknownHostException || e is SocketException || e is SocketTimeoutException || e is SSLException

    /**
     * OkHttp's whole-call deadline, which only the bootstrap client sets: a call that hits it ends with an
     * [InterruptedIOException] whose message is "timeout", and that is not the socket's own [SocketTimeoutException].
     * A cancelled call is no such failure, and is left to the caller.
     */
    private fun callTimeout(e: IOException) =
        e is InterruptedIOException && e !is SocketTimeoutException && e.message == "timeout"

    /** A GET over the bootstrap transport, classified as any other operation: the body is returned, never kept. */
    private fun bootstrapGet(url: String, headers: Map<String, String> = emptyMap()): String {
        val (code, body) = bootstrapRequest("GET", url, headers, null)
        if (code == 401 && headers.isNotEmpty()) throw Http.Refused()
        if (code !in 200..299) throw Http.Status(code, "HTTP $code")
        return body
    }

    /** Android's current app default network, and the clock the hint ages by; kept injectable for tests. */
    @Volatile internal var catalogNetwork: () -> Long? = { null }
    @Volatile internal var catalogClock: () -> Long = System::nanoTime

    /** The active network used to scope recently failed pinned hops. */
    @Volatile internal var pinNetwork: () -> Long? = { null }

    private data class FailedHop(val network: Long, val device: String, val host: String, val publicKey: String, val hop: SsHop)
    private val failedHops = LinkedHashMap<FailedHop, Long>()
    private val failedHopAge = TimeUnit.MINUTES.toNanos(10)

    private val apiHintAge = TimeUnit.MINUTES.toNanos(5)

    private data class ApiNetwork(val handle: Long, val selector: ProxySelector?)

    private data class ApiHint(val network: ApiNetwork, val observed: Long)

    /** The last bootstrap read that worked for any API operation: which network it was, and when. It holds no reply. */
    private val apiHint = AtomicReference<ApiHint?>()

    /** The network a direct read of [url] would use, or null when it is unknown or would go through a proxy. */
    private fun directApiNetwork(url: String): ApiNetwork? = try {
        val handle = catalogNetwork()
        val selector = ProxySelector.getDefault()
        if (handle == null || (selector != null && selector.select(URI(url)) != listOf(Proxy.NO_PROXY))) {
            null
        } else {
            ApiNetwork(handle, selector)
        }
    } catch (_: RuntimeException) {
        null
    }

    /**
     * One API read, whichever operation it belongs to. Within five minutes of a bootstrap read that worked on this
     * network and proxy, the bootstrap transport is tried first; only a transport failure falls back to the system
     * path. Only a fallback from the system path that [succeeded] starts the window, and a cached read that works
     * does not extend it. The value comes with the transport it was read on: true for the bootstrap transport.
     */
    private fun <T> readApi(
        url: String,
        system: () -> T,
        bootstrap: () -> T,
        succeeded: (T) -> Boolean = { true },
    ): Pair<T, Boolean> {
        // Captured first: a newer observation read later could look younger than this read and then be erased.
        val previous = apiHint.get()
        val scope = directApiNetwork(url)
        val now = catalogClock()
        val cached = scope != null && previous != null && previous.network == scope &&
            now - previous.observed in 0 until apiHintAge
        if (cached) {
            try {
                return bootstrap() to true
            } catch (e: IOException) {
                if (!transportFailure(e) && !callTimeout(e)) throw e
                // The cached hint was wrong about this network: it goes before the system path runs.
                apiHint.compareAndSet(previous, null)
                return system() to false
            }
        }
        // Stale or from another network: gone before the system path runs, so a hint read meanwhile isn't overwritten.
        if (previous != null) apiHint.compareAndSet(previous, null)
        val baseline = apiHint.get()
        try {
            return system() to false
        } catch (e: IOException) {
            if (!transportFailure(e) && !callTimeout(e)) throw e
            val value = bootstrap()
            // Only a read that worked, on the same network and proxy, speaks for the next operation.
            if (succeeded(value) && scope != null && scope == directApiNetwork(url)) {
                apiHint.compareAndSet(baseline, ApiHint(scope, catalogClock()))
            }
            return value to true
        }
    }

    /** A relay catalogue read: the same parse policy on both transports, and no auth headers forwarded. */
    private fun catalog(path: String): RelayList {
        val url = "$API/$path"
        return readApi(url, { parse(Http.get(url)) }, { parse(bootstrapGet(url)) }).first
    }

    /** One API operation. A successful fallback also supplies the path for its subsequent device requests. */
    private class Api {
        private var onBootstrap = false
        /** Set once this operation's first read picked a path; later reads of the operation keep it. */
        private var readStarted = false

        // The token can be requested again. Creating or removing a device uses the selected path only once.
        fun tokenReply(account: String): Pair<Int, String> {
            val url = "$API/auth/v1/token"
            val body = """{"account_number":"$account"}"""
            // A token POST reads only, so it may take the cross-operation hint; a refusal is no hint.
            return read(url, { postJsonRaw(url, body) }, { bootstrapRequest("POST", url, emptyMap(), body) }) { (code, _) -> code in 200..299 }
        }

        fun accessToken(account: String) = token(tokenReply(account))

        fun register(body: String, headers: Map<String, String>): Pair<Int, String> {
            val url = "$API/accounts/v1/devices"
            return if (onBootstrap) bootstrapRequest("POST", url, headers, body) else postJsonRaw(url, body, headers)
        }

        fun get(path: String, headers: Map<String, String> = emptyMap()): String {
            val url = "$API/$path"
            return read(url, { Http.get(url, headers) }, { bootstrapGet(url, headers) })
        }

        fun deleteDevice(id: String, headers: Map<String, String>) {
            val url = "$API/accounts/v1/devices/${Http.enc(id)}"
            if (onBootstrap) {
                val (code, _) = bootstrapRequest("DELETE", url, headers, null)
                if (code == 401) throw Http.Refused()
                if (code !in 200..299) throw Http.Status(code, "HTTP $code")
            } else {
                Http.delete(url, headers)
            }
        }

        private fun <T> read(url: String, system: () -> T, bootstrap: () -> T, succeeded: (T) -> Boolean = { true }): T {
            if (!readStarted) {
                val (value, usedBootstrap) = readApi(url, system, bootstrap, succeeded)
                onBootstrap = usedBootstrap
                readStarted = true
                return value
            }
            if (onBootstrap) {
                // A safe read: after a lost registration reply the new network's system transport may be needed to reconcile.
                val hint = apiHint.get()?.takeIf { it.network == directApiNetwork(url) }
                try {
                    return bootstrap()
                } catch (e: IOException) {
                    if (!transportFailure(e) && !callTimeout(e)) throw e
                    if (hint != null) apiHint.compareAndSet(hint, null)
                    return system().also { onBootstrap = false }
                }
            }
            return try {
                system()
            } catch (e: IOException) {
                if (!transportFailure(e) && !callTimeout(e)) throw e
                bootstrap().also { onBootstrap = true }
            }
        }
    }

    private const val DNS = "10.64.0.1"
    private const val PORT = 51820
    /** Mullvad's Shadowsocks cipher and password, from mullvadvpn-app `tunnel-obfuscation/src/shadowsocks.rs`. */
    private const val SS_METHOD = "aes-256-gcm"
    private const val SS_PASSWORD = "mullvad"
    /** Automatic's order: the standard port, then ones restrictive networks tend to leave open. All inside Mullvad's ranges. */
    private val PORTS = listOf(PORT, 53, 123, 4500)
    internal const val OWNED = "owned"
    /** Categories added to the base ads, trackers and malware (7), with their bit in the blocking address. */
    private val EXTRA = listOf(Triple("adult", 8, "Adult content"), Triple("gambling", 16, "Gambling"), Triple("social", 32, "Social media"))
    private const val SLOTS = 5
    private const val DEVICES = "https://mullvad.net/account/devices"

    override val id = "mullvad"
    override val name = "Mullvad"
    override val protection = Opt(PROTECT, "DNS content blocking", "Ads, trackers and malware")
    override val defaults = mapOf(PROTECT to "off", PORT_OPT to AUTO, OWNED to "off", DISGUISE_OPT to "off") + EXTRA.associate { it.first to "off" }
    override fun blockingDns(opts: (String) -> String?) = "100.64.0.${7 + EXTRA.sumOf { (k, bit) -> if (opts(k) == "on") bit else 0 }}"
    override fun options(account: String) = EXTRA.map { (k, _, label) -> Opt(k, label, "Also blocked while Mullvad blocking is on") } + listOf(
        Opt(OWNED, "Mullvad-owned servers only", "Leaves out servers Mullvad rents. Servers you pinned stay"),
        Opt(PORT_OPT, "Port", "Automatic tries 51820 first, then other ports when a network blocks it", listOf(AUTO to "Automatic") + PORTS.map { "$it" to "UDP $it" }, advanced = true),
        Opt(DISGUISE_OPT, "Disguise", "Shadowsocks wraps the tunnel for networks that block VPNs. Needs UDP. A little slower. Applies to all Mullvad routes. Change it while disconnected",
            listOf("off" to "Off", "shadowsocks" to "Shadowsocks")),
    )
    /** Five device slots per account; unbraid registers one. */
    override fun limit(account: String) = Limit("device", perTunnel = false, SLOTS)
    override val fields = listOf(Field("account", "Account number", hint = "16 digits"))
    override val help = "Your 16-digit account number: shown when you created the account, and at mullvad.net/account after logging in. Each account has 5 device slots; $APP uses one."

    override fun signIn(input: Map<String, String>): String {
        val n = input["account"].orEmpty().filterNot { it.isWhitespace() || it == '-' }
        require(n.matches(Regex("\\d{16}"))) { "A Mullvad account number has 16 digits" }
        val api = Api()
        val token = Http.signingIn("Mullvad doesn't recognise that account number") { api.accessToken(n) }
        val keys = WgKeys.generate()
        val reply = try {
            api.register("""{"pubkey":"${keys.public}","hijack_dns":false}""", bearer(token))
        } catch (e: IOException) {
            return adopted(api, token, n, keys) ?: throw e
        }
        // The registration went through, so the slot is taken by this key: a reply that says nothing the app can use
        // is reconciled as a reply that never arrived, and the id it did give releases the device when the list can't
        // hand it back, so a slot is given up rather than lost and only a device that stays is said to be left taken.
        return try { device(reply, n, keys.private) } catch (e: app.unbraid.vpn.Fail) {
            adopted(api, token, n, keys) ?: run {
                if (release(api, token, made(reply))) throw e
                throw DeviceLeftTaken(
                    "Mullvad took this device but its reply couldn't be used, so $APP couldn't find the device this " +
                        "sign-in made. Remove it in the Mullvad account page, then try again later")
            }
        }
    }

    override fun signOut(account: String): Boolean = account(account).let { a ->
        val api = Api()
        released({ api.tokenReply(a.account) }) { token -> api.deleteDevice(a.deviceId, bearer(token)) }
    }

    /**
     * Released when the device is deleted, already gone (404), or the account number is no longer valid: its devices went
     * with it. Any other failure, a refused token among them, is not.
     */
    internal fun released(tokenReply: () -> Pair<Int, String>, delete: (token: String) -> Unit): Boolean = try {
        val reply = tokenReply()
        if (reply.first == 400 && "INVALID_ACCOUNT" in reply.second) true
        // Only the device deletion's 404 means gone: the token request's own 404 says nothing about the device.
        else { val token = token(reply); try { delete(token) } catch (e: Http.Status) { if (e.code != 404) throw e }; true }
    } catch (e: IOException) {
        false
    }

    override fun deviceName(account: String) = runCatching { account(account).device }.getOrNull()?.takeIf { it.isNotBlank() }
        ?.split(' ')?.joinToString(" ") { it.replaceFirstChar(Char::uppercase) }

    override fun otherDevice(old: String, current: String) =
        account(old).deviceId.let { it.isNotBlank() && it != account(current).deviceId }

    override fun revoked(account: String): Boolean {
        val a = try { account(account) } catch (e: IOException) { return false }
        val api = Api()
        return revoked({ api.tokenReply(a.account) }) { token ->
            api.get("accounts/v1/devices/${Http.enc(a.deviceId)}", bearer(token))
        }
    }

    /**
     * Gone only when Mullvad says so: the account number is no longer valid, or the device lookup answers 404. Any
     * other refusal (a 401 means the request wasn't authorised, not that the device was removed) or failure is not proof.
     */
    internal fun revoked(tokenReply: () -> Pair<Int, String>, lookup: (token: String) -> Unit): Boolean {
        // The token request's own failures, a 404 among them, say nothing about the device.
        val token = try {
            val reply = tokenReply()
            if (reply.first == 400 && "INVALID_ACCOUNT" in reply.second) return true
            token(reply)
        } catch (e: IOException) { return false }
        return try { lookup(token); false } catch (e: Http.Status) { e.code == 404 } catch (e: IOException) { false }
    }

    /** This phone's device and how many of the slots are taken (the page's device count); offline, the name saved at sign-in. */
    override fun device(account: String): Device {
        val a = account(account)
        val api = Api()
        val list = try { devices(api.get("accounts/v1/devices", bearer(api.accessToken(a.account)))) } catch (e: IOException) { null }
        return deviceLine(a, list)
    }

    internal fun devices(body: String) = Http.parsed("Mullvad") { NordApi.json.decodeFromString(ListSerializer(DeviceReply.serializer()), body) }

    internal fun deviceLine(a: Account, list: List<DeviceReply>?): Device {
        val name = (list?.firstOrNull { it.id == a.deviceId }?.name ?: a.device).split(' ').joinToString(" ") { it.replaceFirstChar(Char::uppercase) }
        return Device("Its own device${if (name.isNotBlank()) ", $name" else ""}, removed when you sign out", DEVICES, list?.size)
    }

    override fun plan(account: String): String? {
        val api = Api()
        return expiry(api.get("accounts/v1/accounts/me", bearer(api.accessToken(account(account).account))))?.let(Plans::line)
    }

    /** The paid-until time (epoch seconds) from an `accounts/me` reply, e.g. "2026-11-22T12:00:00+00:00". */
    internal fun expiry(body: String) = Http.parsed("Mullvad") { NordApi.json.decodeFromString(AccountReply.serializer(), body) }
        .expiry?.let { runCatching { java.time.OffsetDateTime.parse(it).toEpochSecond() }.getOrNull() }

    private fun bearer(token: String) = mapOf("Authorization" to "Bearer $token")

    /** The device Mullvad registered for [keys] although its reply never arrived, if the account lists one. */
    private fun adopted(api: Api, token: String, account: String, keys: WgKeys.Keys): String? = try {
        adopt(api.get("accounts/v1/devices", bearer(token)), account, keys)
    } catch (e: IOException) {
        null
    }

    internal fun adopt(list: String, account: String, keys: WgKeys.Keys): String? =
        devices(list).firstOrNull { it.pubkey == keys.public }?.let { blob(account, keys.private, it) }

    /** The id of the device a registration reply names, read without its address: the address may be one the app can't use. */
    private fun made(reply: Pair<Int, String>): String? = if (reply.first != 201) null else runCatching {
        NordApi.json.decodeFromString(IdReply.serializer(), reply.second).id
    }.getOrNull()?.takeIf { it.isNotBlank() }

    /** Deletes a device this sign-in made and can't use: true once Mullvad freed its slot or it was gone already. */
    private fun release(api: Api, token: String, id: String?): Boolean = id != null && try {
        api.deleteDevice(id, bearer(token))
        true
    } catch (e: Http.Status) {
        // A 404 means the device is gone, so its slot is free: as sign-out's release reads the deletion.
        e.code == 404
    } catch (e: IOException) {
        false
    }

    internal fun token(reply: Pair<Int, String>): String {
        val (code, body) = reply
        if (code == 400 && "INVALID_ACCOUNT" in body || code == 401 || code == 403) throw AuthException("Mullvad doesn't recognise that account number")
        if (code !in 200..299) throw Http.Status(code, "Mullvad API $code")
        return Http.parsed("Mullvad") { NordApi.json.decodeFromString(TokenReply.serializer(), body) }.accessToken
    }

    internal fun device(reply: Pair<Int, String>, account: String, privateKey: String): String {
        val (code, body) = reply
        if ("MAX_DEVICES_REACHED" in body) throw AuthException(Limits.full(name, SLOTS, "device"), DEVICES)
        if (code == 401 || code == 403) throw AuthException("Mullvad refused the device registration")
        if (code != 201) throw Http.Status(code, "Mullvad API $code")
        return blob(account, privateKey, Http.parsed("Mullvad") { NordApi.json.decodeFromString(DeviceReply.serializer(), body) })
    }

    private fun blob(account: String, privateKey: String, d: DeviceReply): String {
        Addr.assigned(d.ipv4Address) ?: throw Addr.unexpected("Mullvad")
        return NordApi.json.encodeToString(Account.serializer(), Account(account, privateKey, d.ipv4Address, d.id, d.name))
    }

    fun account(blob: String) = Http.parsed("Mullvad") { NordApi.json.decodeFromString(Account.serializer(), blob) }

    override fun countries(account: String) = countries(fetch())

    private fun ownedOnly() = Providers.opt(id, OWNED) == "on"

    private fun disguised() = Providers.opt(id, DISGUISE_OPT) == "shadowsocks"

    /** The relays Mullvad owns (host name, address, key), as the last list read said; null until one is read. */
    @Volatile internal var ownedRelays: Set<Triple<String, String, String>>? = null
    @Volatile private var inactiveRelays = emptySet<String>()

    /** With Mullvad-owned only, a server suits only as the last list confirmed a relay Mullvad owns: name, address and key. */
    override fun suits(server: Server) = !ownedOnly() || ownedRelays?.contains(Triple(server.host, server.ip, server.publicKey)) == true

    /** A fresh list can change a pin's IP or key. On a failed read only a plain pin not known to be offline can use its saved values. */
    override fun connect(loc: Location, account: String): Link = connect(loc, account, emptySet())

    /** Updates a pin's failure history with the result of a current health check. */
    internal fun notePinnedHop(network: Long, accountBlob: String, link: WgLink, failed: Boolean) {
        val device = runCatching { account(accountBlob).deviceId }.getOrNull()?.takeIf { it.isNotBlank() } ?: return
        val hop = link.ss ?: return
        if (network == 0L || link.hopEntry != null || link.ssCandidates.size < 2 || hop !in link.ssCandidates) return
        val key = FailedHop(network, device, link.server.host, link.server.publicKey, hop)
        synchronized(failedHops) {
            val now = catalogClock()
            failedHops.entries.removeAll { (_, seen) -> now - seen !in 0 until failedHopAge }
            failedHops.remove(key)
            if (failed) {
                failedHops[key] = now
                if (failedHops.size > 64) failedHops.remove(failedHops.keys.first())
            }
        }
    }

    private fun preferUnfailedHop(link: WgLink, network: Long, device: String): WgLink {
        if (network == 0L || device.isBlank() || link.ssCandidates.size < 2) return link
        val original = link.ss ?: return link
        val alternate = synchronized(failedHops) {
            val now = catalogClock()
            failedHops.entries.removeAll { (_, seen) -> now - seen !in 0 until failedHopAge }
            fun key(hop: SsHop) = FailedHop(network, device, link.server.host, link.server.publicKey, hop)
            if (key(original) !in failedHops) null else link.ssCandidates.firstOrNull { key(it) !in failedHops }
        }
        return if (alternate == null) link else link.copy(ss = alternate, ssRetryPending = true)
    }

    /** As the two-argument [connect], avoiding the primary addresses in [avoidIps] for an unpinned relay when it can. */
    internal fun connect(loc: Location, account: String, avoidIps: Set<String>): Link {
        // Use the same mode to choose the catalogue and interpret its reply, even if settings change during the request.
        val disguise = disguised()
        val network = if (disguise) pinNetwork() else null
        val pin = loc.pinned
        var list = try { fetch(disguise) } catch (e: IOException) {
            // An outage cannot make the saved peer or the picker's cached tunnel usable again.
            if (pin != null && pin.host in inactiveRelays) throw offline(pin)
            // A disguised pin can use the picker's cache, but a failed optional alternate must leave the working relay in place.
            if (pin != null && !disguise) null else throw e
        }
        // A list that leaves the pinned relay out is read once more: one glitch there would otherwise block the pin,
        // which the running VPN remembers for the rest of its session. Only a second read that came back without the
        // relay confirms it is gone; one that fails says nothing, so its failure stands as when the list can't be read.
        if (list != null && pin != null && current(list, pin) == null) list = fetch(disguise)
        val signedIn = account(account)
        val chosen = link(list, loc, signedIn, disguise = disguise, avoidIps = avoidIps)
        // A fresh negative cannot use the saved disguised link. A list we couldn't read says nothing about that hop.
        if (disguise && list != null && pin != null && chosen.ss == null) {
            throw Unsupported("${chosen.server.name} can't be reached through Shadowsocks right now. Pick another server, or turn Disguise off on the Mullvad page")
        }
        return if (network != null && network == pinNetwork()) preferUnfailedHop(chosen, network, signedIn.deviceId) else chosen
    }

    override fun servers(loc: Location, account: String, limit: Int): List<Server> {
        val disguise = disguised()
        val l = fetch(disguise)
        return l.disguiseCandidates(l.match(loc, ownedOnly()), disguise)
            .sortedWith(compareByDescending<Relay> { it.weight }.thenBy { it.hostname }).take(limit).map { server(it, l) }
    }

    private fun RelayList.disguiseCandidates(relays: List<Relay>, disguise: Boolean) =
        if (disguise) relays.filter { ssIngress(it, this).isNotEmpty() } else relays

    private fun fetch(disguise: Boolean = disguised()): RelayList {
        val at = System.nanoTime()
        val list = try {
            catalog(if (disguise) "app/v1/relays" else "public/relays/wireguard/v2")
        } finally {
            if (BuildConfig.DEBUG) android.util.Log.d("Unbraid", "Mullvad catalogue: ${TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - at)} ms")
        }
        return list.also { l ->
            val owned = l.usable.filter { it.owned }.mapTo(HashSet()) { Triple(it.hostname, it.ip, it.publicKey) }
            val inactive = l.wireguard.relays.filterNot { it.active }.mapTo(HashSet()) { it.hostname }
            // Compared and published as one, so two reads finishing together can't hide a change from each other.
            val changed = synchronized(this) {
                inactiveRelays = inactive
                (owned != ownedRelays).also { ownedRelays = owned; if (it) listVersion++ }
            }
            if (changed) listChanged?.invoke()
        }
    }

    /** Counts changes of [ownedRelays]: a start that read it before can tell one came meanwhile. */
    @Volatile var listVersion = 0L
        private set

    /** Told when a list read changes which relays Mullvad owns, wherever it was read: the VPN checks its routes again. */
    @Volatile var listChanged: (() -> Unit)? = null

    /** Nulls [listChanged] only where it still is [hook] (the same lambda object): a newer owner's stays. */
    internal fun clearListChanged(hook: (() -> Unit)?) {
        if (listChanged === hook) listChanged = null
    }

    internal fun parse(body: String) = Http.parsed("Mullvad") { NordApi.json.decodeFromString(RelayList.serializer(), body) }

    internal fun countries(l: RelayList, ownedOnly: Boolean = ownedOnly()): List<Country> {
        val groups = l.usable.filter { it.owned || !ownedOnly }.groupBy { it.location.substringBefore('-') }.toList().sortedBy { (_, rs) -> l.locations.getValue(rs.first().location).country }
        return groups.map { (cc, rs) ->
            val cities = rs.map { it.location }.distinct().map { it to l.locations.getValue(it).city }.sortedBy { it.second }
            Country(stableId(cc), l.locations.getValue(rs.first().location).country, cc.uppercase(), rs.size, cities.map { (code, city) -> City(stableId(code), city, code) })
        }
    }

    /** Relays for [loc]: a city if [Location.region] is set, else its country; `include_in_country = false` relays only by city. */
    internal fun RelayList.match(loc: Location, ownedOnly: Boolean = false) = usable.filter { r ->
        (r.owned || !ownedOnly) && when {
            loc.region != null -> r.location == loc.region
            loc.countryCode != null -> r.inCountry && r.location.substringBefore('-').equals(loc.countryCode, true)
            loc.country != null -> r.inCountry && locations[r.location]?.country == loc.country
            else -> r.inCountry
        }
    }

    internal fun link(l: RelayList?, loc: Location, a: Account, rnd: Random = Random, ownedOnly: Boolean = ownedOnly(), disguise: Boolean = disguised(), avoidIps: Set<String> = emptySet()): WgLink {
        val pinned = loc.pinned
        val r: Relay?
        val sv: Server
        if (pinned != null) {
            if (l == null) {
                r = null
                sv = pinned
            } else {
                r = current(l, pinned) ?: throw NoLongerOffered(pinned)
                sv = server(r, l)
            }
        } else {
            val list = l!!
            val rs = list.match(loc, ownedOnly)
            if (rs.isEmpty()) throw IOException("No active ${if (ownedOnly) "Mullvad-owned" else "Mullvad"} server for ${loc.label}")
            val eligible = list.disguiseCandidates(rs, disguise)
            if (eligible.isEmpty()) throw Unsupported("No Mullvad server for ${loc.label} can be reached through Shadowsocks right now")
            // Spread routes across different relays when possible, then prefer dedicated ingress.
            val unused = if (disguise && avoidIps.isNotEmpty()) eligible.filter { it.ip !in avoidIps }.ifEmpty { eligible } else eligible
            val preferred = if (disguise) unused.filter { dedicatedIngress(it).isNotEmpty() }.ifEmpty { unused } else unused
            r = pick(preferred, rnd)
            sv = server(r, list)
        }
        Addr.usable(sv)
        val ingress = if (r != null && l != null && disguise) ssIngress(r, l) else emptyList()
        val hop = ingress.firstOrNull()?.let { SsHop(it.ip, it.port, SS_METHOD, SS_PASSWORD) }
        val candidates = if (l != null && hop != null) ssRetryCandidates(ingress, l, hop) else emptyList()
        return WgLink(
            sv,
            WgPeer(
                name = sv.name, privateKey = a.privateKey, address = listOf(a.ipv4Address.substringBefore('/') + "/32"),
                publicKey = sv.publicKey, endpoint = "${sv.ip}:$PORT", allowedIps = listOf("0.0.0.0/0"), dns = listOf(DNS),
            ),
            PORTS,
            ss = hop,
            ssCandidates = candidates,
        )
    }

    /** An offline relay can come back. Match it by hostname. */
    private fun current(l: RelayList, p: Server): Relay? {
        l.usable.firstOrNull { it.hostname == p.host }?.let { return it }
        if (l.wireguard.relays.any { it.hostname == p.host && !it.active }) throw offline(p)
        return null
    }

    private fun offline(p: Server) = Unsupported("${p.name} is offline. Trying again soon")

    /** Mullvad's `weight` is a selection weight (higher = preferred), not a load; the app picks weighted at random. */
    private fun pick(rs: List<Relay>, rnd: Random): Relay {
        val total = rs.sumOf { it.weight.toLong() }
        if (total <= 0) return rs.random(rnd)
        var t = rnd.nextLong(total)
        return rs.first { t -= it.weight; t < 0 }
    }

    private fun server(r: Relay, l: RelayList) = Server(r.hostname, r.hostname, r.ip, r.publicKey, 0, l.locations[r.location]?.city.orEmpty())
}
