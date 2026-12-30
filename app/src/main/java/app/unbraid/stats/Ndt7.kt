package app.unbraid.stats

import android.os.SystemClock
import app.unbraid.BuildConfig
import app.unbraid.data.NordApi
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Probe
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.DataInputStream
import java.io.OutputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import kotlin.random.Random

/**
 * M-Lab's ndt7 speed test (measurementlab.net; protocol: github.com/m-lab/ndt-server, spec/ndt7-protocol.md) through
 * one exit: locate a server, measure [ping], then ten seconds of download and ten of upload over a WebSocket.
 */
object Ndt7 {
    /** [others]: Locate's other candidates, tried in turn when this one turns the test away. */
    data class Server(val machine: String, val city: String, val country: String, val download: String, val upload: String, val others: List<Server> = emptyList())

    /** Locate answered 204 or 429: M-Lab limits tests per address, and this exit's (often a VPN server's, shared) is used up. */
    class Limited : Exception()

    /** The test server turned the WebSocket away; another of Locate's candidates may not. */
    class Refused : java.io.IOException("The test server refused the test")

    /** A cancel reached this step before it dialled: the run is cleared, and nothing of it goes out through the tunnel. */
    class Cancelled : Exception("Cancelled")

    /**
     * One test's own cancel and its own sockets: a cancel clears the run it was given for, so a newer test's start never
     * lets a cancelled run's workers dial again.
     */
    class Run internal constructor() {
        @Volatile private var cancelled = false
        /** The connections a test is reading or writing, so a cancel ends a blocked read or write at once. */
        private val live = java.util.concurrent.ConcurrentHashMap.newKeySet<Probe.Conn>()
        /** The sockets a lookup or a handshake is opening: they have no [Probe.Conn] yet, and a cancel closes them all the same. */
        private val dialling = java.util.concurrent.ConcurrentHashMap.newKeySet<java.net.Socket>()
        /** Guards registering a socket against a cancel: a cancel either sees the socket, or the registration refuses it. */
        private val gate = Any()

        @Volatile private var tailscaleProbe: (() -> Pair<Int, String>)? = null

        internal fun bindTailscale(probe: () -> Pair<Int, String>) { tailscaleProbe = probe }

        internal fun proxy(tag: String): Pair<Int, String>? = if (tag.substringBefore('/') == Compiler.TS_TAG)
            checkNotNull(tailscaleProbe) { "Tailscale connection changed" }.invoke()
        else UnbraidVpn.probe

        fun cancelled() = cancelled

        /** Throws [Cancelled] once this run's cancel has landed: no step of it dials after that. */
        fun check() { if (cancelled) throw Cancelled() }

        /** Ends what this run is doing on the network now, and nothing of it dials after. */
        fun abort() {
            val all = synchronized(gate) { cancelled = true; live.toList() to dialling.toList() }
            all.first.forEach { it.close() }
            all.second.forEach { runCatching { it.close() } }
        }

        /** A socket for this run to dial on, registered *before* it connects: a cancel either closes it or refuses it. */
        internal fun socket(): java.net.Socket = synchronized(gate) {
            check()
            java.net.Socket().also { dialling += it }
        }

        /** [c], opened on [s]: from here a cancel closes the connection, not the socket under it. */
        internal fun opened(s: java.net.Socket, c: Probe.Conn) {
            synchronized(gate) {
                dialling -= s
                if (cancelled) { c.close(); throw Cancelled() }
                live += c
            }
        }

        internal fun forget(c: Probe.Conn) { live -= c }

        internal fun forget(s: java.net.Socket) { dialling -= s; runCatching { s.close() } }
    }

    internal const val SECONDS = 10
    private const val LOCATE = "locate.measurementlab.net"

    /** The status code in an "HTTP 500 ..." failure message, or null. */
    internal fun status(message: String?) = message?.takeIf { it.startsWith("HTTP ") }?.split(' ')?.getOrNull(1)?.toIntOrNull()

    /** [c] as the request may carry it: a two-letter country code, upper-cased, else none (a saved code is never put in a URL unchecked). */
    internal fun code(c: String?) = c?.uppercase()?.takeIf { Regex("[A-Z]{2}").matches(it) }

    /**
     * The M-Lab server nearest the exit's own address, inside [wanted]'s country when given ([code]); null if M-Lab has
     * none there (it answers HTTP 500 for a country without servers). Not [strict]: the one nearest that country, also
     * outside it (an exit's address alone can place it far away: an IVPN Vienna address got Doha).
     * Throws [Limited] when M-Lab is rate-limiting the exit's address.
     */
    fun locate(run: Run, tag: String, wanted: String?, strict: Boolean = true): Server? {
        // Refused after a cancel, and registered before it dials: a cancel during the lookup closes it.
        val raw = run.socket()
        val country = code(wanted)
        val q = CLIENT + (country?.let { "&country=$it" + if (strict) "&strict=true" else "" } ?: "")
        val body = try { Probe.get(tag, LOCATE, "/v2/nearest/ndt/ndt7?$q", raw = raw, credentials = run.proxy(tag)) }
        catch (e: IllegalStateException) {
            when (status(e.message)) { 204, 429 -> throw Limited(); 500 -> if (country != null && strict) return null }
            throw e
        } finally { run.forget(raw) }
        val all = NordApi.json.parseToJsonElement(body).jsonObject["results"]?.jsonArray?.map { it.jsonObject }.orEmpty().map { r ->
            val loc = r["location"]?.jsonObject
            val urls = r.getValue("urls").jsonObject
            Server(r.str("machine"), loc?.str("city").orEmpty(), loc?.str("country").orEmpty(), urls.str("wss:///ndt/v7/download"), urls.str("wss:///ndt/v7/upload"))
        }
        return all.firstOrNull()?.copy(others = all.drop(1))
    }

    /** Who is testing, kept by the server with the result; a combined run adds how many exits shared the line. */
    private val CLIENT = "client_name=unbraid&client_version=${BuildConfig.VERSION_NAME}"

    /** Ping in ms: the median of five, and the lowest and highest. */
    data class Ping(val median: Int, val low: Int, val high: Int)

    /**
     * Ookla-style ping: five TCP handshakes with the test server through the exit, after one untimed connection that
     * resolves its name. Measured by the phone: many M-Lab sites sit behind a cloud proxy, so the server's own
     * round-trip figure only sees the proxy next to it. The median shrugs off one slow handshake, unlike the mean.
     */
    fun ping(run: Run, tag: String, server: Server): Ping {
        val host = URI(server.download).host
        run.check()
        handshake(run, tag, host)
        // Each handshake is a dial through the tunnel: a cancel closes it, and stops the ones after it.
        val ms = List(5) { run.check(); handshake(run, tag, host).toInt().coerceAtLeast(1) }.sorted()
        return Ping(ms[2], ms.first(), ms.last())
    }

    /**
     * One handshake on a socket this run registered before it connects: a cancel that lands during it closes the
     * socket, so the wait ends at once instead of after the proxy's timeout.
     */
    private fun handshake(run: Run, tag: String, host: String): Long {
        val raw = run.socket()
        return try { Probe.handshakeMs(tag, host, raw = raw, credentials = run.proxy(tag)) } finally { run.forget(raw) }
    }

    private fun JsonObject.str(k: String) = get(k)?.jsonPrimitive?.content.orEmpty()

    internal class Stalled : Exception()

    /** Reports count towards the rate, but only a piece of the download itself shows it's moving. */
    internal class DownloadProgress(private val network: AutoSwitch.State) {
        private var last = -1L

        fun received(op: Int, bytes: Long, ms: Long) {
            if ((op == 2 || op == 0) && bytes > 0) last = ms
        }

        /** Three quiet seconds at the end, excluding the extra time allowed for the server to close. */
        fun stalled(ms: Long, stopped: Boolean, now: AutoSwitch.State) =
            !stopped && network.here != null && network.here.id == now.here?.id && network.left == now.left &&
                last >= 0 && minOf(ms, SECONDS * 1000L) - last >= 3000
    }

    /**
     * Receives until the server ends the test; [rate] gets bits/s every quarter second. [sample] gets the time
     * (elapsedRealtime ms) and running count at most every 20 ms and at the end ([extra] URL parameters tag a combined run).
     * [firstData] runs once, when the first data arrives from the server (a throw from it ends the test).
     */
    fun download(run: Run, tag: String, url: String, stop: () -> Boolean, extra: String = "", sample: (Long, Long) -> Unit = { _, _ -> }, firstData: () -> Unit = {}, rate: (Long) -> Unit): Long {
        val progress = DownloadProgress(AutoSwitch.model.value)
        val engine = UnbraidVpn.state.value.engine
        val c = socket(run, tag, url, extra)
        val input = DataInputStream(c.input)
        val scratch = ByteArray(1 shl 16)
        val start = SystemClock.elapsedRealtime()
        var got = 0L; var told = start; var noted = start
        fun count(n: Long, op: Int) {
            if (got == 0L && n > 0) firstData()
            got += n
            val now = SystemClock.elapsedRealtime()
            progress.received(op, n, now - start)
            if (now - noted >= 20) { noted = now; sample(now, got) }
        }
        fun checkProgress() {
            val vpn = UnbraidVpn.state.value
            if (vpn.phase == VpnState.Phase.On && vpn.engine == engine &&
                progress.stalled(SystemClock.elapsedRealtime() - start, stop(), AutoSwitch.model.value)) throw Stalled()
        }
        sample(start, 0)
        try {
            var data = false
            var close = 0L
            while (!stop() && SystemClock.elapsedRealtime() - start < (SECONDS + 3) * 1000) {
                val (op, len) = header(input) ?: break
                when (op) {
                    8 -> { close = len; break }
                    1 -> textReport(input, len) { count(it, op) }
                    9 -> { val p = ByteArray(len.toInt()).also(input::readFully); frame(c.output, 10, p, p.size) }
                    else -> {
                        downloadBody(input, len, scratch, stop) { count(it, op) }
                        if (len > 0 && (op == 2 || op == 0)) data = true
                    }
                }
                val now = SystemClock.elapsedRealtime()
                if (now - told >= 250) { told = now; rate(got * 8000 / (now - start).coerceAtLeast(1)) }
            }
            checkProgress()
            if (!stop()) downloadEnd(input, close, data, SystemClock.elapsedRealtime() - start)
            sample(SystemClock.elapsedRealtime(), got)
            return got * 8000 / (SystemClock.elapsedRealtime() - start).coerceAtLeast(1)
        } catch (e: java.io.IOException) {
            checkProgress()
            throw e
        } finally { c.close(); run.forget(c) }
    }

    /**
     * Sends for ten seconds; the rate is what the server says it received (its TCPInfo), not what left the phone's
     * buffers. The live figure falls back to bytes sent until the server's first report. [sample] gets the server's
     * received count as each report arrives, timed by the server's own clock from the connection's start.
     */
    fun upload(run: Run, tag: String, url: String, stop: () -> Boolean, extra: String = "", sample: (Long, Long) -> Unit = { _, _ -> }, rate: (Long) -> Unit): Long {
        val c = socket(run, tag, url, extra)
        val opened = SystemClock.elapsedRealtime()
        sample(opened, 0)
        val input = DataInputStream(c.input)
        val server = java.util.concurrent.atomic.AtomicLong(-1)
        // Only the sending loop writes: the reader leaves the server's pings here for it, so neither ever waits on the other.
        val pong = java.util.concurrent.atomic.AtomicReference<ByteArray?>(null)
        // The server reports what it has received a few times a second, as text messages; read them alongside.
        val reader = Thread {
            runCatching {
                while (true) {
                    val (op, len) = header(input) ?: break
                    if (op == 0 || op == 2) { input.skipBytes(len.toInt()); continue } // data isn't expected while uploading: never buffered
                    val p = ByteArray(len.toInt()).also(input::readFully)
                    when (op) {
                        8 -> break
                        9 -> pong.set(p)
                        1 -> p.decodeToString().substringAfter("\"TCPInfo\"", "").let { t ->
                            val got = BYTES_RECEIVED.find(t)?.groupValues?.get(1)?.toLong(); val us = ELAPSED.find(t)?.groupValues?.get(1)?.toLong()
                            if (got != null && us != null && us > 0) { server.set(got * 8_000_000 / us); sample(opened + us / 1000, got) }
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }
        // Random bytes need no masking work: masking random data with any key leaves it just as random.
        val data = Random.nextBytes(1 shl 20)
        val start = SystemClock.elapsedRealtime()
        var size = 1 shl 13; var sent = 0L; var told = start
        try {
            while (!stop() && SystemClock.elapsedRealtime() - start < SECONDS * 1000) {
                pong.getAndSet(null)?.let { frame(c.output, 10, it, it.size) }
                frame(c.output, 2, data, size)
                sent += size
                if (size < data.size && size < sent / 16) size *= 2 // the spec's message scaling
                val now = SystemClock.elapsedRealtime()
                if (now - told >= 250) { told = now; rate(server.get().takeIf { it > 0 } ?: (sent * 8000 / (now - start).coerceAtLeast(1))) }
            }
            runCatching { frame(c.output, 8, data, 0) }
            reader.join(1500)
            // What left the phone may still sit in buffers: without the server's own count there is no honest result.
            return server.get().takeIf { it > 0 } ?: throw java.io.IOException("The test server didn't report the upload")
        } finally { c.close(); run.forget(c) }
    }

    private val BYTES_RECEIVED = Regex("\"BytesReceived\":(\\d+)")
    private val ELAPSED = Regex("\"ElapsedTime\":(\\d+)")

    /** Opens the test's WebSocket (RFC 6455) through the exit and checks the server accepted it. */
    private fun socket(run: Run, tag: String, url: String, extra: String): Probe.Conn {
        val u = URI(url)
        // The run's own socket, registered before it connects: a cancel during the handshake closes it.
        val raw = run.socket()
        val c = try { Probe.open(tag, u.host, if (u.port > 0) u.port else 443, 15_000, raw = raw, credentials = run.proxy(tag)) }
        catch (e: Exception) { run.forget(raw); throw e }
        try {
            // From here a cancel closes the connection, under the same gate that hands sockets out.
            run.opened(raw, c)
            val key = Base64.getEncoder().encodeToString(Random.nextBytes(16))
            c.output.write(("GET ${u.rawPath}?${listOfNotNull(u.rawQuery, CLIENT, extra.ifEmpty { null }).joinToString("&")} HTTP/1.1\r\nHost: ${u.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: net.measurementlab.ndt.v7\r\nUser-Agent: unbraid/${BuildConfig.VERSION_NAME}\r\n\r\n").toByteArray())
            val head = Probe.head(c.input, 15_000, c.socket)
            val accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()))
            if (head.firstOrNull()?.split(' ')?.getOrNull(1) != "101" || head.none { it.startsWith("Sec-WebSocket-Accept:", true) && it.substringAfter(':').trim() == accept })
                throw Refused()
            return c
        } catch (e: Exception) { c.close(); run.forget(c); throw e }
    }

    /**
     * A frame's opcode and length (servers never mask theirs); null at the end of the stream. The length comes from the
     * server, so it is bounded: data frames are streamed past, but text and control frames are read into memory.
     */
    internal fun header(i: DataInputStream): Pair<Int, Long>? {
        val b0 = i.read(); if (b0 < 0) return null
        val b1 = i.readUnsignedByte()
        val len = when (val l = b1 and 0x7f) { 126 -> i.readUnsignedShort().toLong(); 127 -> i.readLong(); else -> l.toLong() }
        if (b1 and 0x80 != 0) i.skipBytes(4)
        val op = b0 and 0x0f
        if (len < 0 || len > (if (op == 2 || op == 0) MAX_DATA else MAX_MESSAGE)) throw java.io.IOException("Bad frame from the test server")
        return op to len
    }

    private const val MAX_MESSAGE = 1L shl 20 // measurement messages are a few hundred bytes
    private const val MAX_DATA = 1L shl 25    // the parser accepts data frames up to 32 MiB

    /** One final client frame, masked as the spec requires; the key is random, the payload sent as it is (see upload). */
    internal fun frame(o: OutputStream, op: Int, payload: ByteArray, len: Int) {
        val h = java.io.ByteArrayOutputStream(14)
        h.write(0x80 or op)
        when {
            len < 126 -> h.write(0x80 or len)
            len < 65536 -> { h.write(0x80 or 126); h.write(len shr 8); h.write(len and 0xff) }
            else -> { h.write(0x80 or 127); for (s in 56 downTo 0 step 8) h.write(((len.toLong() shr s) and 0xff).toInt()) }
        }
        val mask = Random.nextBytes(4)
        h.write(mask)
        o.write(h.toByteArray())
        if (op == 2) o.write(payload, 0, len)
        else o.write(ByteArray(len) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }) // pongs echo real bytes
        o.flush()
    }
}

/** A fresh run for one speed test: its own cancel and its own sockets, which no newer test's start clears. */
internal fun ndt7Run() = Ndt7.Run()

/**
 * One text report from the test server and its body: the body is the measurement, so it is counted once it is here. A
 * connection that ends between the two has measured nothing, and must not use up one of the day's tests.
 */
internal fun textReport(input: DataInputStream, len: Long, count: (Long) -> Unit) {
    val body = ByteArray(len.toInt())
    input.readFully(body)
    count(body.size.toLong())
}

/** Count bytes as they arrive, even when the frame ends early and the test fails. */
internal fun downloadBody(input: DataInputStream, len: Long, scratch: ByteArray, stop: () -> Boolean, count: (Long) -> Unit) {
    var left = len
    while (left > 0 && !stop()) {
        val n = input.read(scratch, 0, minOf(left, scratch.size.toLong()).toInt())
        if (n < 0) throw java.io.EOFException()
        left -= n
        count(n.toLong())
    }
}

/** Reports alone aren't a download. A close with a status must say it ended normally. */
internal fun downloadEnd(input: DataInputStream, close: Long, data: Boolean, elapsedMs: Long = Long.MAX_VALUE) {
    if (!data) throw java.io.IOException("No download data from the test server")
    if (close == 0L && elapsedMs >= Ndt7.SECONDS * 800L) return
    if (close !in 2L..125L || input.readUnsignedShort() != 1000) throw java.io.IOException("The test server stopped the download")
    input.readFully(ByteArray(close.toInt() - 2))
}
