package app.unbraid.vpn

import app.unbraid.data.DIRECT
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.Socket
import java.net.URI
import kotlinx.coroutines.withTimeoutOrNull

/** A list travels through an installed tunnel, including the lookup of its host. */
internal object ListFetch {
    private const val LIMIT = 4 * 1024 * 1024
    private const val INCOMPLETE = "The list didn't arrive in full. Try again."
    private const val SMALLER = "Choose a list of at most 4 MiB."
    private const val CONNECT = "Connect the chosen route or choose another running route."
    private val validator = Regex("(?:W/)?\"[!#-~]*\"")

    /** A null body means the saved copy still matches. */
    class Download(val body: ByteArray?, val etag: String?, val title: String? = null, val userInfo: String? = null)

    private fun tag(route: String): String? {
        val state = UnbraidVpn.state.value
        if (state.phase != VpnState.Phase.On || route in state.blocked) return null
        val setup = UnbraidVpn.running ?: return null
        val r = setup.copy(testing = emptySet()).activeRoutes.firstOrNull { it.id == route } ?: return null
        if (r.socks5 != null) return null
        return UnbraidVpn.tags[route]?.takeUnless { it == DIRECT || it == Compiler.CHECK }
    }

    /** Routes sharing a tunnel also share the first route's probe resolver. */
    fun resolver(route: String): String? = tag(route)?.let { UnbraidVpn.tunnelDns[it] }

    suspend fun get(route: String, url: String, etag: String? = null, limit: Int = LIMIT): Download {
        val request = Request(url, etag, limit.coerceAtMost(LIMIT))
        return withTimeoutOrNull(30_000) {
            Probe.cancellable { raw ->
                // Read the tag and credentials from the same engine. Release the lock before connecting.
                val (tunnel, credentials) = UnbraidVpn.underLock {
                    val current = tag(route) ?: error(CONNECT)
                    current to (UnbraidVpn.probe ?: error(CONNECT))
                } ?: error(CONNECT)
                request.fetch(tunnel, credentials, raw)
            }
        } ?: error("The download took over 30 seconds. Try another route.")
    }

    internal class Request(url: String, private val etag: String?, private val limit: Int = LIMIT) {
        private val host: String
        private val port: Int
        val text: String

        init {
            val uri = if (url.length <= 8192 && url.all { it in '!'..'~' }) runCatching { URI(url) }.getOrNull() else null
            require(uri != null && uri.scheme.equals("https", true) &&
                !uri.host.isNullOrEmpty() && uri.rawUserInfo == null && uri.rawFragment == null && !uri.rawAuthority.orEmpty().endsWith(':') &&
                (uri.port == -1 || uri.port in 1..65535)) { "Check the HTTPS address of the list." }
            require(etag == null || validator.matches(etag)) { "Download the list again without the saved ETag." }
            host = requireNotNull(uri.host)
            port = if (uri.port == -1) 443 else uri.port
            val path = uri.rawPath.orEmpty().ifEmpty { "/" } + (uri.rawQuery?.let { "?$it" } ?: "")
            text = buildString {
                append("GET $path HTTP/1.1\r\nHost: ${uri.rawAuthority}\r\nUser-Agent: unbraid\r\n")
                if (etag != null) append("If-None-Match: $etag\r\n")
                append("Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
            }
        }

        fun fetch(tag: String, credentials: Pair<Int, String>, raw: Socket): Download {
            val c = Probe.open(tag, host, port, raw = raw, credentials = credentials)
            try {
                c.output.write(text.toByteArray())
                return read(c.input)
            } finally { c.close() }
        }

        fun read(input: InputStream): Download {
            val head = Probe.head(input)
            val status = head.firstOrNull()?.split(' ', limit = 3) ?: incomplete()
            if (status.first() !in listOf("HTTP/1.0", "HTTP/1.1")) incomplete()
            val code = status.getOrNull(1)?.takeIf { it.length == 3 }?.toIntOrNull() ?: incomplete()
            val headers = head.drop(1)
            if (headers.any { ':' !in it || it.substringBefore(':').any(Char::isWhitespace) }) incomplete()
            val fields = headers.groupBy({ it.substringBefore(':').lowercase() }, { it.substringAfter(':').trim() })
            fun field(name: String): String? = fields[name]?.let { it.singleOrNull() ?: incomplete() }
            val next = field("etag")?.takeIf(validator::matches)
            if (code == 304) {
                if (etag == null) incomplete()
                return Download(null, next ?: etag)
            }
            if (code in 300..399) throw IOException("Use the final HTTPS address of the list.")
            if (code != 200) throw IOException("The list server returned HTTP $code. Check the address or try again.")
            val length = field("content-length")
            val transfer = field("transfer-encoding")
            if (field("content-encoding")?.equals("identity", true) == false) incomplete()
            val body = when {
                transfer.equals("chunked", true) && length == null -> chunks(input, limit)
                transfer == null && length != null && length.all { it in '0'..'9' } -> {
                    val n = length.toLongOrNull() ?: incomplete()
                    if (n > limit) throw IOException(SMALLER)
                    input.readNBytes(n.toInt()).also { if (it.size != n.toInt()) incomplete() }
                }
                else -> incomplete()
            }
            return Download(body, next, fields["profile-title"]?.singleOrNull(), fields["subscription-userinfo"]?.singleOrNull())
        }
    }

    /** Only the empty line after the last chunk's trailers completes a chunked body. */
    private fun chunks(input: InputStream, limit: Int): ByteArray {
        val body = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val digits = line(input).substringBefore(';').trimEnd()
            if (digits.any { it !in "0123456789abcdefABCDEF" }) incomplete()
            var left = digits.toLongOrNull(16) ?: incomplete()
            if (left > limit - body.size()) throw IOException(SMALLER)
            if (left == 0L) {
                var trailers = 0
                while (true) {
                    val trailer = line(input)
                    if (trailer.isEmpty()) return body.toByteArray()
                    trailers += trailer.length + 2
                    if (trailers > 16_384 || ':' !in trailer) incomplete()
                }
            }
            while (left > 0) {
                val n = input.read(buffer, 0, minOf(left.toInt(), buffer.size))
                if (n <= 0) incomplete()
                body.write(buffer, 0, n)
                left -= n
            }
            if (input.read() != 13 || input.read() != 10) incomplete()
        }
    }

    private fun line(input: InputStream): String {
        val text = StringBuilder()
        while (text.length <= 8192) {
            when (val b = input.read()) {
                -1, 10 -> incomplete()
                13 -> if (input.read() == 10) return text.toString() else incomplete()
                else -> text.append(b.toChar())
            }
        }
        incomplete()
    }

    private fun incomplete(): Nothing = throw IOException(INCOMPLETE)
}
