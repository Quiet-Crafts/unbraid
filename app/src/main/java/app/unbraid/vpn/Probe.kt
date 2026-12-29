package app.unbraid.vpn

import app.unbraid.data.Link
import app.unbraid.data.Manual
import app.unbraid.data.OvpnLink
import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.RelayLink
import app.unbraid.data.Setup
import app.unbraid.data.SsLink
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import java.io.BufferedInputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The app's own connections out through one chosen exit ([Compiler.PROBE]): an HTTP CONNECT to the engine's loopback
 * proxy, whose user name picks the tunnel, then TLS with the system's certificate and host-name checks.
 */
object Probe {
    private const val PARALLEL = 4

    /** A running server follows its route's latest check, including one that comes in while the list is open. */
    internal class ServerCheck(val text: String, val route: String? = null, /** Null when it wasn't tried. */ val passed: Boolean? = null) {
        fun latest(vpn: VpnState, net: Long?, running: Setup?): ServerCheck {
            val r = running?.route(route) ?: return this
            val p = vpn.passed?.takeIf { vpn.phase == VpnState.Phase.On && it.engine == vpn.engine && it.net == net && net != 0L }
            return when {
                !Health.eligible(r) -> ServerCheck("In use, checks off")
                p == null -> this
                // The route's own check: this saved server wasn't tried separately.
                Health.answered(p, r) -> ServerCheck("Last route check passed", passed = true)
                Health.failed(p, r) -> ServerCheck("Last route check failed", passed = false)
                else -> this
            }
        }
    }

    /** A second session would take the first one's place, even at another address of the same peer. */
    private fun WgPeer.sameKeys(other: WgPeer?) = other != null && privateKey == other.privateKey && publicKey == other.publicKey

    private fun OvpnProfile.checkEndpoint() = runCatching { Manual.ovpnEndpoint(Compiler.CHECK, this) }.getOrNull()

    /** The same config can have been imported again under another name. */
    private fun OwnServer.matches(l: Link) = when (l) {
        is WgLink -> wg?.let { it.copy(name = l.peer.name, mtu = minOf(it.mtu, app.unbraid.data.MTU_MIN),
            junk = if (junkPackets && plainWireGuard) app.unbraid.data.JUNK_COUNT else it.junk) } == l.peer
        is OvpnLink -> ovpn?.checkEndpoint()?.let { it == l.profile.checkEndpoint() } == true
        is SsLink -> ss?.copy(name = l.profile.name) == l.profile
        is RelayLink -> relay?.copy(name = l.profile.name) == l.profile
        else -> false
    }

    internal fun inUse(s: OwnServer, input: Compiler.Input): ServerCheck? {
        val setup = input.setup
        val routes = setup.activeRoutes.filter { r -> input.links[r.id]?.let { (it.server.spare ?: r.own) == s.id || s.matches(it) } == true }
        val used = routes.firstOrNull(Health::eligible) ?: routes.firstOrNull()
        if (used != null) return ServerCheck("In use, no check yet", used.id)
        if (s.wg != null && (s.wg.sameKeys(setup.home.wg) || input.links.values.any { it is WgLink && s.wg.sameKeys(it.peer) }))
            return ServerCheck("WireGuard key in use")
        for (r in setup.routes) {
            if (r.via == null) continue
            val copy = s.wg != null && (s.wg.sameKeys(r.wg) || setup.servers.any { it.id in r.spares && s.wg.sameKeys(it.wg) })
            if (r.own == s.id || s.id in r.spares || copy) return ServerCheck("Not checked: needs Via")
        }
        val filter = setup.prefs.filter
        val dns = filter.server()
        if (filter.routes && dns != null && (Compiler.homeVia(setup, dns, input.tsSuffix, nb = Compiler.nbHome(setup, input.nbNets)) != null ||
                Compiler.filterRule(setup, dns, input.tsSuffix) != null)) return ServerCheck("Not checked: needs the DNS filter")
        return null
    }

    /** Two copies of a WireGuard peer or OpenVPN profile must never connect at the same time. */
    private fun session(s: OwnServer): Any = s.wg?.let { it.privateKey to it.publicKey } ?: s.ovpn?.checkEndpoint() ?: s.id

    /** Time a shared server once. A slow check can't take the answers already in when the deadline expires. */
    internal suspend fun fastest(
        input: Compiler.Input, choices: Map<String, Map<String, Link>>,
        check: suspend (OwnServer, String?) -> Long?,
    ): Map<String, Link> {
        val times = java.util.concurrent.ConcurrentHashMap<String, Long>()
        withTimeoutOrNull(4_000) {
            val gate = Semaphore(PARALLEL)
            // Give each route its first candidate before starting the second round.
            val order = choices.values.map { it.keys.toList() }
            val wanted = linkedSetOf<String>()
            for (i in 0 until (order.maxOfOrNull { it.size } ?: 0))
                for (ids in order) ids.getOrNull(i)?.let { wanted += it }
            val servers = input.setup.servers.associateBy { it.id }
            wanted.mapNotNull(servers::get).groupBy(::session).values.forEach { group ->
                launch {
                    for (s in group) gate.withPermit {
                        ensureActive()
                        val used = inUse(s, input)
                        // A key already in use, a Via or a DNS filter can rule out a separate test tunnel.
                        if (used != null && used.route == null) return@withPermit
                        try { check(s, used?.route)?.let { times[s.id] = it } }
                        catch (e: CancellationException) { throw e }
                        catch (_: Exception) { /* No answer. */ }
                    }
                }
            }
        }
        // Equal times, or no answers at all, keep the saved order.
        return choices.mapValues { (_, servers) -> servers.entries.minBy { times[it.key] ?: Long.MAX_VALUE }.value }
    }

    internal suspend fun checkServers(
        servers: List<OwnServer>, input: Compiler.Input, check: suspend (OwnServer) -> Long?,
        report: suspend (String, ServerCheck) -> Unit,
    ) = coroutineScope {
        val gate = Semaphore(PARALLEL)
        val waiting = servers.filter { !it.keyless && it.socks5 == null }.filter { s ->
            val used = inUse(s, input)
            if (used != null) report(s.id, used)
            used == null
        }
        waiting.groupBy(::session).values.forEach { group ->
            launch {
                for (s in group) gate.withPermit {
                    val result = try {
                        val problem = s.ss?.let(Manual::ssModeProblem) ?: s.ovpn?.let(Manual::ovpnProblem)
                            ?: Compiler.linkProblem(input.setup, s.relay, s.ss)
                        if (problem != null) ServerCheck(problem)
                        else withTimeoutOrNull(Health.BUDGET) { check(s) }?.let { ServerCheck("Passed · $it ms", passed = true) } ?: ServerCheck("No answer", passed = false)
                    } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { ServerCheck("Couldn't start ${s.kind}") }
                    report(s.id, result)
                }
            }
        }
    }

    /** The HTTPS part of a route check. The STUN command would go to the running VPN instead. */
    internal suspend fun responseMs(tag: String, credentials: Pair<Int, String>, waitForOpenVpn: Boolean = false): Long? =
        responseMs(waitForOpenVpn, android.os.SystemClock::elapsedRealtime) { site ->
            runCatching { cancellable { raw -> open(tag, site, timeoutMs = 5_000, raw = raw, credentials = credentials).close(); true } }.getOrDefault(false)
        }

    internal suspend fun responseMs(waitForOpenVpn: Boolean, now: () -> Long, answers: suspend (String) -> Boolean): Long? {
        var site: String?
        do {
            site = Health.respondingSite(udp = false, stun = { false }, https = answers)
        } while (site == null && waitForOpenVpn)
        if (site == null) return null
        // Time only a fresh handshake with the site that answered, without a second fallback delay.
        val start = now()
        return if (answers(site)) now() - start else null
    }

    /** The most a whole head may take, however slowly it trickles in. */
    private const val HEAD_MS = 10_000

    class Conn(val socket: SSLSocket) {
        val input: InputStream = BufferedInputStream(socket.inputStream, 1 shl 16)
        val output = socket.outputStream
        fun close() = runCatching { socket.close() }.let {}
    }

    /**
     * A TLS connection to [host] through the tunnel [tag]; throws if the VPN isn't on or the exit doesn't answer.
     * Closing [raw] from another thread ends a blocked attempt at once.
     */
    fun open(tag: String, host: String, port: Int = 443, timeoutMs: Int = 10_000, raw: Socket = Socket(), credentials: Pair<Int, String>? = UnbraidVpn.probe): Conn {
        val (proxyPort, password) = credentials ?: error("Connect first")
        try {
            raw.connect(InetSocketAddress("127.0.0.1", proxyPort), timeoutMs)
            raw.soTimeout = timeoutMs
            val auth = Base64.getEncoder().encodeToString("$tag:$password".toByteArray())
            raw.outputStream.write("CONNECT $host:$port HTTP/1.1\r\nHost: $host:$port\r\nProxy-Authorization: Basic $auth\r\n\r\n".toByteArray())
            val status = head(raw.inputStream, timeoutMs, raw).firstOrNull().orEmpty()
            if (status.split(' ').getOrNull(1) != "200") error("The exit didn't connect")
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, host, port, true) as SSLSocket
            tls.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, tls.session)) { tls.close(); error("Certificate doesn't match $host") }
            return Conn(tls)
        } catch (e: Exception) { runCatching { raw.close() }; throw e }
    }

    /**
     * Runs the blocking [f] on a fresh socket, off the caller's thread; cancelling closes that socket, so [f] ends at
     * once instead of after its timeouts.
     */
    suspend fun <T> cancellable(f: (Socket) -> T): T = suspendCancellableCoroutine { c ->
        val raw = Socket()
        c.invokeOnCancellation { runCatching { raw.close() } }
        Dispatchers.IO.asExecutor().execute { c.resumeWith(runCatching { f(raw) }) }
    }

    /** A small HTTPS GET through [tag]; the body as text, at most [max] bytes (the server is trusted no further). */
    fun get(tag: String, host: String, path: String, max: Int = 256 * 1024, accept: String = "application/json", raw: Socket = Socket(), credentials: Pair<Int, String>? = UnbraidVpn.probe): String {
        // A control character in the path would end the request line and start a header of its own.
        require(path.none(Char::isISOControl)) { "Bad request path" }
        val c = open(tag, host, raw = raw, credentials = credentials)
        try {
            c.output.write("GET $path HTTP/1.0\r\nHost: $host\r\nUser-Agent: unbraid\r\nAccept: $accept\r\n\r\n".toByteArray())
            val status = head(c.input, HEAD_MS, c.socket).firstOrNull().orEmpty()
            if (status.split(' ').getOrNull(1) != "200") error("HTTP ${status.substringAfter(' ')}")
            val body = c.input.readNBytes(max + 1)
            if (body.size > max) throw java.io.IOException("Response too large")
            return body.decodeToString()
        } finally { c.close() }
    }

    /**
     * One TCP handshake with [host] through [tag], in ms: the engine's SOCKS5 side answers only once its own connection
     * to the server is up, so the wait is one round trip through the tunnel (Ookla's "ping"). No data, no TLS.
     * Closing [raw] from another thread ends a blocked attempt at once.
     */
    fun handshakeMs(tag: String, host: String, port: Int = 443, raw: Socket = Socket(), credentials: Pair<Int, String>? = UnbraidVpn.probe): Long {
        // The request carries the host name's length in one byte: a longer name would wrap and send a request for
        // another name entirely, so it is refused here instead.
        val h = host.toByteArray()
        raw.use { s ->
            require(h.size in 1..255) { "That server's name is too long to ask the proxy for" }
            val (proxyPort, password) = credentials ?: error("Connect first")
            s.tcpNoDelay = true
            s.connect(InetSocketAddress("127.0.0.1", proxyPort), 5_000); s.soTimeout = 5_000
            val o = s.outputStream; val i = java.io.DataInputStream(s.inputStream)
            o.write(byteArrayOf(5, 1, 2)) // SOCKS5, user name and password (RFC 1929)
            if (i.readUnsignedByte() != 5 || i.readUnsignedByte() != 2) error("Proxy refused")
            val u = tag.toByteArray(); val p = password.toByteArray()
            o.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p)
            if (i.readUnsignedByte() != 1 || i.readUnsignedByte() != 0) error("Proxy refused")
            val start = System.nanoTime()
            o.write(byteArrayOf(5, 1, 0, 3, h.size.toByte()) + h + byteArrayOf((port shr 8).toByte(), port.toByte()))
            i.readUnsignedByte()
            if (i.readUnsignedByte() != 0) error("The server didn't answer")
            return (System.nanoTime() - start + 500_000) / 1_000_000
        }
    }

    /**
     * Reads an HTTP head byte by byte (never past it), as its lines. [millis] caps the whole read: a socket's read
     * timeout starts again with every byte, so a server sending one byte at a time would keep it waiting for good. The
     * socket the bytes come from ([socket]) has its timeout narrowed to what is left of the cap before every read, so a
     * read already in progress can't outlast it either; its own timeout is put back after the head, which is all this
     * bounds. A head that ends early — cut off, timed out, too long, past the cap — is no head at all: none of its lines
     * come back, so a reply cut off after "200" is never read as a success.
     */
    fun head(input: InputStream, millis: Int = HEAD_MS, socket: Socket? = null): List<String> {
        val end = System.nanoTime() + millis * 1_000_000L
        val before = socket?.soTimeout
        val sb = StringBuilder()
        try {
            while (!sb.endsWith("\r\n\r\n")) {
                val left = (end - System.nanoTime()) / 1_000_000
                if (left <= 0) return emptyList()
                if (socket != null) socket.soTimeout = left.toInt()
                val b = input.read()
                if (b < 0 || sb.length > 16_384) return emptyList()
                sb.append(b.toChar())
            }
        } catch (_: java.io.InterruptedIOException) { return emptyList() } // its read timeout: the head is incomplete
        finally { if (socket != null && before != null) runCatching { socket.soTimeout = before } }
        return sb.split("\r\n").filter { it.isNotEmpty() }
    }
}
