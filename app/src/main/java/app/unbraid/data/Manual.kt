package app.unbraid.data

import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Fail
import app.unbraid.vpn.ListFetch
import app.unbraid.vpn.Redact
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.net.URI
import java.nio.ByteBuffer
import java.util.Base64
import java.util.zip.DataFormatException
import java.util.zip.Inflater
import javax.net.ssl.HttpsURLConnection

/** Manually configured servers: config files, server links and local SOCKS5 proxies. */
object Manual {
    private const val MAX_OVPN = 256 * 1024
    private val DEFAULT_CIPHERS = listOf("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305")
    private val CIPHERS = Regex("AES-(128|192|256)-(CBC|GCM)|CHACHA20-POLY1305|(CAMELLIA|ARIA)-(128|192|256)-CBC")
    private val DIGESTS = setOf("SHA1", "SHA224", "SHA256", "SHA384", "SHA512")
    private val TLS_VERSIONS = setOf("1.0", "1.1", "1.2", "1.3")
    private val PROFILES = setOf("legacy", "preferred", "insecure", "suiteb")
    private const val MAX_LINK = 8 * 1024
    // An Xray server answers the plain mode on the same service when a panel turns multi mode on.
    private val GRPC_MODES = listOf(null, "gun", "multi", "multigun")
    private const val MAX_LINKS = 50
    private const val MAX_SUBSCRIPTION = 200
    internal const val MAX_LIST = 2 * MAX_LINKS * MAX_LINK
    private const val MAX_SS_USERINFO = 1024
    private const val MAX_SS_NAME = 128
    private const val MAX_HOST = 253
    private const val BIDI = "\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\u061C\u2028\u2029"

    /** [raw] without control or direction-override characters (they could disguise a name or break it over two lines), trimmed. */
    private fun plain(raw: String) = raw.filterNot { it.isISOControl() || it in BIDI }.trim()

    /** [plain], cut to at most [max] characters people see, never in the middle of one. */
    fun cleanName(raw: String, max: Int): String = fitName(raw, 256).takeGraphemes(max).trimEnd()

    /**
     * [plain] [raw] cut to at most [max] UTF-16 characters, the measure a saved name is held to, and never in the middle
     * of one people see. The same measure on both sides is what lets a name an import shortened be read back by the
     * backup check: cut by characters people see, a name of emoji would be twice as long there as a name may be.
     */
    private fun fitName(raw: String, max: Int): String {
        val s = plain(raw)
        if (s.length <= max) return s
        val b = java.text.BreakIterator.getCharacterInstance().apply { setText(s) }
        var end = b.first()
        while (true) {
            val next = b.next()
            if (next == java.text.BreakIterator.DONE || next > max) return s.take(end)
            end = next
        }
    }

    /** The TLS 1.2 suites sing-openvpn's `tls.cipher` accepts, by OpenSSL and by IANA name. */
    private val TLS_CIPHERS = (
        "RC4-SHA DES-CBC3-SHA AES128-SHA AES256-SHA AES128-SHA256 AES128-GCM-SHA256 AES256-GCM-SHA384 " +
            "ECDHE-ECDSA-AES128-SHA ECDHE-ECDSA-AES256-SHA ECDHE-ECDSA-RC4-SHA ECDHE-RSA-RC4-SHA ECDHE-RSA-DES-CBC3-SHA " +
            "ECDHE-RSA-AES128-SHA ECDHE-RSA-AES256-SHA ECDHE-ECDSA-AES128-SHA256 ECDHE-RSA-AES128-SHA256 " +
            "ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 " +
            "ECDHE-ECDSA-CHACHA20-POLY1305 ECDHE-RSA-CHACHA20-POLY1305 " +
            "TLS_RSA_WITH_RC4_128_SHA TLS_RSA_WITH_3DES_EDE_CBC_SHA TLS_RSA_WITH_AES_128_CBC_SHA TLS_RSA_WITH_AES_256_CBC_SHA " +
            "TLS_RSA_WITH_AES_128_CBC_SHA256 TLS_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_256_GCM_SHA384 " +
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_RC4_128_SHA " +
            "TLS_ECDHE_RSA_WITH_RC4_128_SHA TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA " +
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 " +
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 " +
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        ).split(' ').toSet()

    private val TLS13_SUITES = setOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")
    private val TLS_CIPHER_RULES = setOf("!aNULL", "!eNULL", "!NULL", "!EXP", "!LOW", "@SECLEVEL=0", "@SECLEVEL=1")
    private val TLS_CIPHER_NAME = Regex("[A-Z][A-Z0-9]*([-_][A-Za-z0-9]+)+")

    private val USED = setOf(
        "client", "tls-client", "pull", "remote", "remote-random", "port", "rport", "proto", "dev", "dev-type", "ca", "cert", "key",
        "tls-auth", "tls-crypt", "tls-crypt-v2", "key-direction", "auth-user-pass", "auth-retry", "cipher", "data-ciphers", "ncp-ciphers",
        "data-ciphers-fallback", "ncp-disable", "auth", "remote-cert-tls", "remote-cert-eku", "remote-cert-ku", "ns-cert-type", "x509-username-field",
        "verify-x509-name", "tls-version-min", "tls-version-max", "tls-cert-profile", "comp-lzo", "compress", "allow-compression",
        "mssfix", "fragment", "tun-mtu", "reneg-sec", "reneg-bytes", "reneg-pkts", "ping", "ping-restart", "keepalive", "tls-timeout",
        "hand-window", "explicit-exit-notify", "replay-window", "peer-fingerprint", "key-method", "tls-cipher", "pull-filter", "compat-mode",
        "dhcp-option", "dns", "route-nopull",
    )

    /** Directives that only affect the host OS, routing, logging or scripts; sing-box decides routing itself, scripts never run. */
    private val IGNORED = setOf(
        "nobind", "persist-key", "persist-tun", "persist-local-ip", "persist-remote-ip", "resolv-retry", "verb", "mute", "mute-replay-warnings",
        "connect-retry", "connect-retry-max", "connect-timeout", "server-poll-timeout", "auth-nocache", "fast-io", "float", "sndbuf", "rcvbuf",
        "socket-flags", "tcp-nodelay", "tcp-queue-limit", "txqueuelen", "user", "group", "daemon", "log", "log-append", "syslog", "status",
        "suppress-timestamps", "script-security", "up", "down", "up-restart", "down-pre", "route-up", "route-pre-down", "ipchange", "setenv",
        "setenv-safe", "route", "route-ipv6", "route-gateway", "route-metric", "route-delay", "route-method", "route-noexec",
        "redirect-gateway", "redirect-private", "block-outside-dns", "dhcp-renew", "dhcp-release", "register-dns",
        "ifconfig-noexec", "ifconfig-nowarn", "push-peer-info", "disable-occ", "ignore-unknown-option", "remote-random-hostname",
        "tls-exit", "ping-exit", "ping-timer-rem", "inactive", "lport", "local", "bind", "topology",
        "tun-ipv6", "mlock", "mtu-disc", "mtu-test", "link-mtu", "tun-mtu-extra", "dev-node", "ip-win32", "win-sys", "keysize",
        "opt-verify", "allow-pull-fqdn", "tran-window", "auth-token", "show-ciphers",
        "windows-driver", "disable-dco", "max-routes", "route-ipv6-gateway", "comp-noadapt", "mark", "nice", "passtos",
        "http-proxy-retry", "socks-proxy-retry", "writepid", "status-version", "up-delay", "echo", "allow-recursive-routing",
        "allow-nonadmin", "cd", "chroot", "tmp-dir", "machine-readable-output", "errors-to-stderr", "show-net-up", "hash-size",
        "bcast-buffers", "setcon", "preresolve",
    )

    /** Options OpenVPN knows and unbraid can't follow, refused even where the file says to ignore what isn't known. */
    private val NEVER_IGNORED = setOf(
        "verify-hash", "tls-verify", "tls-groups", "ecdh-curve", "x509-track", "proto-force", "no-replay", "client-nat",
        "ifconfig-ipv6", "bind-dev", "remap-usr1", "tun-mtu-max", "key-derivation", "force-tls-key-material-export",
        "session-timeout", "http-proxy-override", "ip-remote-hint", "protocol-flags", "max-packet-size", "engine", "providers",
        "pkcs11-id", "pkcs11-providers", "config",
    )

    private val REJECTED = mapOf(
        "pkcs12" to "PKCS#12 bundles aren't supported; use a .ovpn with inline <ca>, <cert> and <key> blocks",
        "secret" to "Static-key (secret) profiles aren't supported",
        "mode" to "Only client profiles are supported",
        "tls-server" to "Only client profiles are supported",
        "server" to "Only client profiles are supported",
        "http-proxy" to "OpenVPN over an HTTP proxy isn't supported",
        "socks-proxy" to "OpenVPN over a SOCKS proxy isn't supported",
        "plugin" to "OpenVPN plugins aren't supported",
        "crl-verify" to "crl-verify isn't supported",
        "static-challenge" to "Interactive (2FA) logins aren't supported",
        "auth-user-pass-verify" to "Only client profiles are supported",
        "ifconfig" to "Static tunnel addresses aren't supported",
        "connection" to "<connection> blocks aren't supported",
        "askpass" to "Encrypted private keys aren't supported",
        "capath" to "capath isn't supported; embed the CA in a <ca> block",
        "cryptoapicert" to "Windows certificate store isn't supported",
        "management" to "Management interface isn't supported",
        "tls-ciphersuites" to "tls-ciphersuites (a TLS 1.3 cipher restriction) can't be enforced; remove it from the profile",
    )

    private val BLOCKS = setOf("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "dh", "extra-certs", "auth-user-pass", "peer-fingerprint")

    private val PULL_ACTIONS = setOf("accept", "ignore", "reject")
    private val SERVER_EKU = setOf("serverauth", "tls web server authentication", "1.3.6.1.5.5.7.3.1")
    private val CLIENT_EKU = setOf("clientauth", "tls web client authentication", "1.3.6.1.5.5.7.3.2")

    /** [seq] keeps every directive in file order, for options where a later one overrides an earlier one of another name. */
    private class Cfg(val d: Map<String, List<List<String>>>, val blocks: Map<String, String>, val seq: List<Pair<String, List<String>>>, val line: Map<String, Int>) {
        fun has(k: String) = k in d
        fun arg(k: String, i: Int = 0) = d[k]?.last()?.getOrNull(i)
        fun last(vararg k: String) = seq.lastOrNull { it.first in k }
    }

    private fun tokens(line: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var active = false
        var i = 0
        while (i < line.length) {
            val c = line[i++]
            when {
                quote != null -> if (c == quote) quote = null else if (c == '\\' && i < line.length) cur.append(line[i++]) else cur.append(c)
                c == '"' || c == '\'' -> { quote = c; active = true }
                c.isWhitespace() -> if (active) { out += cur.toString(); cur.clear(); active = false }
                !active && (c == '#' || c == ';') -> return out
                c == '\\' && i < line.length -> { cur.append(line[i++]); active = true }
                else -> { cur.append(c); active = true }
            }
        }
        if (active) out += cur.toString()
        return out
    }

    private fun read(text: String): Cfg {
        val d = LinkedHashMap<String, MutableList<List<String>>>()
        val blocks = HashMap<String, String>()
        val seq = mutableListOf<Pair<String, List<String>>>()
        val at = HashMap<String, Int>() // the line each directive or block first appears on
        val servers = mutableListOf<List<String>>()
        var open: String? = null
        var openedAt = 0
        val buf = StringBuilder()
        for ((n, raw) in text.removePrefix("\uFEFF").lineSequence().withIndex()) {
            val line = raw.trim()
            if (open != null) {
                if (line.startsWith("</$open>")) {
                    if (open == "connection") servers += connectionServer(buf.toString(), Cfg(d, blocks, seq, at))
                    else blocks[open] = buf.toString()
                    buf.clear(); open = null
                } else buf.append(if (open == "auth-user-pass") raw else line).append('\n')
                continue
            }
            val t = tokens(line)
            if (t.isEmpty()) continue
            if (t.size == 1 && t[0].startsWith("<") && t[0].endsWith(">") && !t[0].startsWith("</")) {
                open = t[0].substring(1, t[0].length - 1); openedAt = n + 1; at.putIfAbsent("<$open>", n + 1); continue
            }
            val name = t[0].removePrefix("--")
            at.putIfAbsent(name, n + 1)
            d.getOrPut(name) { mutableListOf() } += t.drop(1)
            seq += name to t.drop(1)
        }
        require(open == null) { "Unterminated block at line $openedAt" }
        if (servers.isNotEmpty()) d["remote"] = servers
        return Cfg(d, blocks, seq, at)
    }

    private val CONNECTION_KEYS = setOf("remote", "proto", "port", "rport")

    /** The server a <connection> block names, as a remote entry; its port and protocol are its own or those before it. */
    private fun connectionServer(block: String, c: Cfg): List<String> {
        val b = read(block)
        for (k in b.d.keys) {
            REJECTED[k]?.let { throw IllegalArgumentException(it) }
            require(k in CONNECTION_KEYS || k in IGNORED) { "A <connection> block with other options than remote, port and proto isn't supported" }
        }
        require(b.blocks.isEmpty()) { "Invalid <connection> block" }
        val remotes = b.d["remote"].orEmpty()
        require(remotes.size == 1) { "Invalid <connection> block" }
        val a = remotes[0]
        val host = a.firstOrNull() ?: throw IllegalArgumentException("Invalid <connection> block")
        val port = a.getOrNull(1) ?: (b.last("port", "rport") ?: c.last("port", "rport"))?.second?.firstOrNull() ?: "1194"
        val net = a.getOrNull(2) ?: b.arg("proto") ?: c.arg("proto") ?: "udp"
        return listOf(host, port, net)
    }

    private const val DASHES = "-----"
    private const val BEGIN = "-----BEGIN "
    private const val END = "-----END "
    private const val TLS_CRYPT_V2_LABEL = "OpenVPN tls-crypt-v2 client key"

    /** The label at [at] (letters, digits and spaces), or [exact], when five dashes follow it; and where those dashes end; else null. */
    private fun label(s: String, at: Int, exact: String? = null): Pair<String, Int>? {
        if (exact != null) {
            return if (s.startsWith(exact, at) && s.startsWith(DASHES, at + exact.length)) exact to at + exact.length + DASHES.length else null
        }
        var i = at
        while (i < s.length && (s[i] in 'A'..'Z' || s[i] in 'a'..'z' || s[i] in '0'..'9' || s[i] == ' ')) i++
        return if (i > at && s.startsWith(DASHES, i)) s.substring(at, i) to i + DASHES.length else null
    }

    /**
     * Every BEGIN..END pair of one label (the first END after the BEGIN), none overlapping. Each END is looked up once and each
     * BEGIN scans forward only, so a hostile block of thousands of unmatched BEGIN lines costs no more than a normal one.
     */
    internal fun pemBlocks(block: String, tlsCryptV2: Boolean = false): List<String> {
        val exact = if (tlsCryptV2) TLS_CRYPT_V2_LABEL else null
        val ends = HashMap<String, ArrayDeque<Int>>() // label -> where each of its END markers starts, in order
        var i = block.indexOf(END)
        while (i >= 0) {
            label(block, i + END.length, exact)?.let { (l, _) -> ends.getOrPut(l) { ArrayDeque() }.addLast(i) }
            i = block.indexOf(END, i + 1)
        }
        val out = mutableListOf<String>()
        i = block.indexOf(BEGIN)
        while (i >= 0) {
            val (l, bodyAt) = label(block, i + BEGIN.length, exact) ?: (null to 0)
            // BEGINs come in file order, so an END before this body is before every later one too.
            val q = l?.let { ends[it] }
            while (q != null && q.isNotEmpty() && q.first() < bodyAt) q.removeFirst()
            val e = q?.firstOrNull()
            if (l != null && e != null) {
                val stop = e + END.length + l.length + DASHES.length
                out += block.substring(i, stop)
                i = block.indexOf(BEGIN, stop)
            } else i = block.indexOf(BEGIN, i + 1)
        }
        return out
    }

    private fun pems(name: String, block: String): String {
        require(!Regex("ENCRYPTED|Proc-Type").containsMatchIn(block)) { "Encrypted private keys aren't supported" }
        val found = pemBlocks(block, name == "tls-crypt-v2").map { it.lines().joinToString("\n") { l -> l.trim() } }
        require(found.isNotEmpty()) { "The <$name> block is empty or malformed" }
        return found.joinToString("\n")
    }

    /**
     * Where an unsupported line is, by its number: the line itself is never quoted, since a stray line of a key or
     * a password can look just like an option name.
     */
    private fun Cfg.where(name: String) = line[name]?.let { " at line $it" }.orEmpty()

    /** The server fingerprints a file names; a block of them may hold comments. */
    private fun fingerprints(c: Cfg): List<String> =
        c.d["peer-fingerprint"].orEmpty().mapNotNull { it.firstOrNull() } +
            c.blocks["peer-fingerprint"].orEmpty().lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }

    private fun network(s: String): String {
        val n = s.lowercase().removeSuffix("-client")
        require(n in setOf("udp", "udp4", "udp6", "tcp", "tcp4", "tcp6")) { "Unsupported protocol (use udp or tcp)" }
        return n
    }

    private fun seconds(k: String, v: String?): String {
        val n = v?.toIntOrNull()
        require(n != null && n >= 0) { "Invalid $k value" }
        return "${n}s"
    }

    private fun ciphers(k: String, v: String): List<String> = v.uppercase().split(':').filter { it.isNotEmpty() }.onEach {
        require(CIPHERS.matches(it)) { "Unsupported cipher in $k (use AES-GCM, ChaCha20 or an AES/Camellia/ARIA CBC cipher)" }
    }

    // Older versions saved these profiles. Keep them readable in backups and check them when picking a route.
    private fun Cfg.problem() = "The mtu option on a fragment line isn't supported.".takeIf { arg("fragment", 1) == "mtu" }

    internal fun ovpnProblem(p: OvpnProfile) = read(p.config).problem()

    private fun JsonObjectBuilder.put(key: String, v: List<String>) = putJsonArray(key) { v.forEach { add(it) } }

    /** Validates a .ovpn and keeps it with its login. Throws IllegalArgumentException with a readable reason. */
    fun parseOvpn(text: String, name: String, username: String, password: String): OvpnProfile =
        OvpnProfile(name, text, username, password).also { build("check", it, importing = true) }

    private const val RISK = " Someone between you and this server may be able to read or change your traffic. Import it only if the server can't be updated."

    /** What weakens [p]'s encryption, or null. Old servers can need it, so the user is warned and may import anyway. */
    fun weakness(p: OvpnProfile): String? {
        val c = read(p.config)
        val issues = listOfNotNull(
            "allows TLS 1.0 or 1.1".takeIf { c.arg("tls-version-min") in setOf("1.0", "1.1") },
            "allows the broken RC4 or 3DES ciphers".takeIf { c.arg("tls-cipher").orEmpty().split(':').any { "RC4" in it || "3DES" in it || "DES-CBC3" in it } },
            "accepts weak server certificates (tls-cert-profile insecure)".takeIf { c.arg("tls-cert-profile") == "insecure" },
            "doesn't check that it reaches the right server (no remote-cert-tls server, verify-x509-name or peer-fingerprint)".takeIf { !checksServer(c) },
        )
        return if (issues.isEmpty()) null else "This config ${issues.joinToString(", ")}.$RISK"
    }

    /**
     * Whether the server's certificate must be a server's (by its key usage, the last of remote-cert-tls and
     * remote-cert-eku deciding) or this one by name or fingerprint. The CA alone also signs every customer's certificate.
     */
    private fun checksServer(c: Cfg): Boolean {
        val role = c.last("remote-cert-eku", "remote-cert-tls")?.let { (k, a) -> a.singleOrNull()?.lowercase()?.let { if (k == "remote-cert-tls") it == "server" else it in SERVER_EKU } } == true
        return role || c.arg("ns-cert-type") == "server" || !c.arg("verify-x509-name").isNullOrEmpty() || fingerprints(c).isNotEmpty()
    }

    /** Stream ciphers have no integrity check (see [weakness] for OpenVPN). */
    fun weakness(p: SsProfile): String? =
        if ("gcm" in p.method || "poly1305" in p.method) null else "${p.method} has no integrity check.$RISK"

    /** A sing-box `openvpn-client` endpoint for [p]. */
    fun ovpnEndpoint(tag: String, p: OvpnProfile): JsonObject = build(tag, p, importing = false)

    /** The host of every `remote` line of [p], as the engine is given them; empty when it won't read. */
    fun ovpnHosts(p: OvpnProfile): List<String> = runCatching { read(p.config).d["remote"].orEmpty().map { it.getOrNull(0).orEmpty() } }.getOrDefault(emptyList())

    internal class OvpnDns(val fallback: String?, val noPull: Boolean)

    /** The tunnel has room for one plain IPv4 fallback. Numbered servers take precedence in priority order. */
    internal fun ovpnDns(p: OvpnProfile): OvpnDns {
        val c = read(p.config)
        fun ipv4(s: String) = '/' !in s && s == s.trim() && app.unbraid.vpn.Compiler.ipv4(s) != null
        val servers = c.d["dns"].orEmpty().filter { it.size >= 4 && it[0] == "server" && it[1].toIntOrNull() != null }
            .groupBy { it[1].toInt() }.toSortedMap()
        val fallback = servers.values.firstNotNullOfOrNull { group ->
            // Only general, plain UDP groups that don't require validation can serve as the fallback.
            val plain = group.all { when (it[2]) {
                "address" -> true
                "transport" -> it.size == 4 && it[3] == "plain"
                "dnssec" -> it.size == 4 && it[3].lowercase() in listOf("no", "optional")
                else -> false
            } }
            if (!plain) null
            else group.filter { it[2] == "address" }.flatMap { it.drop(3) }.map { it.removeSuffix(":53") }.firstOrNull(::ipv4)
        } ?: c.d["dhcp-option"].orEmpty().firstNotNullOfOrNull { if (it.firstOrNull() == "DNS") it.getOrNull(1)?.takeIf(::ipv4) else null }
        return OvpnDns(fallback, c.has("route-nopull"))
    }

    /** Where a profile connects: its remotes plus the default port and protocol, as parsed (inline blocks never count). */
    fun ovpnServers(p: OvpnProfile): List<String> = runCatching {
        read(p.config).let { c -> c.d["remote"].orEmpty().map { it.joinToString(" ") } + listOfNotNull(c.last("port", "rport")?.second?.firstOrNull(), c.arg("proto")) }
    }.getOrDefault(emptyList())

    /** The login to use: what was typed wins; otherwise the profile's inline `<auth-user-pass>` block (username line, password line). */
    private fun login(p: OvpnProfile, inline: String?): Pair<String, String> {
        val lines = inline.orEmpty().lines().filter { it.isNotBlank() }
        // The file may hold the username alone; its password goes only with its own username.
        val user = if (p.username.isNotBlank()) p.username else lines.firstOrNull()?.trim().orEmpty()
        val pass = if (p.password.isEmpty() && lines.size >= 2 && user == lines[0].trim()) lines[1] else p.password
        return user to pass
    }

    private fun build(tag: String, p: OvpnProfile, importing: Boolean): JsonObject {
        require(p.config.length <= MAX_OVPN) { "That file is too large for an OpenVPN config" }
        val c = read(p.config)
        val skipped = c.d["ignore-unknown-option"].orEmpty().flatten().map { if (it.startsWith("--")) it.drop(2) else it }.toSet() - NEVER_IGNORED
        for (k in c.d.keys) {
            if (k == "tls-ciphersuites" && c.arg(k)?.split(':')?.let { TLS13_SUITES.all { s -> s in it } } == true) continue
            REJECTED[k]?.let { throw IllegalArgumentException(it) }
            require(k in USED || k in IGNORED || k in skipped) { "Unsupported OpenVPN option${c.where(k)}" }
        }
        for (k in c.blocks.keys) {
            REJECTED[k]?.let { throw IllegalArgumentException(it) }
            require(k in BLOCKS || k in skipped) { "Unsupported OpenVPN block${c.where("<$k>")}" }
        }
        require(c.has("client") || (c.has("tls-client") && c.has("pull"))) { "Not a client profile (no 'client' line)" }
        val dev = c.arg("dev")
        val devType = c.arg("dev-type")
        require(if (devType != null) devType == "tun" else dev?.startsWith("tun") == true) { "Only tun (layer 3) profiles are supported" }
        require(c.arg("key-method") in listOf(null, "2")) { "Unsupported key-method" }

        val defaultPort = c.last("port", "rport")?.second?.firstOrNull()?.let { it.toIntOrNull() ?: throw IllegalArgumentException("Invalid port") } ?: 1194
        val defaultNet = network(c.arg("proto") ?: "udp")
        val remotes = c.d["remote"].orEmpty().map { a ->
            val host = a.getOrNull(0).orEmpty()
            require(host.isNotBlank()) { "Empty remote host" }
            // An older saved profile must still build alongside the other routes.
            if (importing) require(!host.equals("YOUR_SERVER_IP", ignoreCase = true)) {
                "Replace YOUR_SERVER_IP in the file with your NAS address or DDNS name"
            }
            val port = a.getOrNull(1)?.let { it.toIntOrNull() ?: throw IllegalArgumentException("Invalid remote port") } ?: defaultPort
            require(port in 1..65535) { "Remote port out of range" }
            Triple(host, port, a.getOrNull(2)?.let(::network) ?: defaultNet)
        }
        require(remotes.isNotEmpty()) { "The profile has no 'remote' server" }

        require(!c.has("ca") || "ca" in c.blocks) { "The CA must be inline (<ca> block), not a file path" }
        for (k in listOf("cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2")) {
            require(!c.has(k) || k in c.blocks) { "$k must be inline (<$k> block), not a file path" }
        }
        val pins = fingerprints(c)
        require("ca" in c.blocks || pins.isNotEmpty()) { "The profile has no <ca> block" }
        require(("cert" in c.blocks) == ("key" in c.blocks)) { "The profile needs both <cert> and <key>, or neither" }
        val wraps = listOf("tls-auth", "tls-crypt", "tls-crypt-v2").filter { it in c.blocks }
        require(wraps.size <= 1) { "Use only one of tls-auth, tls-crypt and tls-crypt-v2" }

        require("extra-certs" !in c.blocks || "cert" in c.blocks) { "<extra-certs> needs a <cert> block" }

        val needsLogin = c.has("auth-user-pass") || "auth-user-pass" in c.blocks
        val (user, pass) = login(p, c.blocks["auth-user-pass"])
        require(!needsLogin || (user.isNotBlank() && pass.isNotEmpty())) { "This profile needs a username and password" }

        val compat = c.arg("compat-mode")?.let { v ->
            Regex("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})").matchEntire(v)?.destructured?.let { (a, b, p) -> a.toInt() * 10000 + b.toInt() * 100 + p.toInt() }
                ?: throw IllegalArgumentException("Invalid compat-mode")
        } ?: 0
        val before24 = compat in 1 until 20400
        val before25 = compat in 1 until 20500
        fun single(k: String, a: List<String>) = ciphers(k, a.firstOrNull().orEmpty()).singleOrNull() ?: throw IllegalArgumentException("Invalid $k value")
        // OpenVPN stores `cipher` and `data-ciphers-fallback` in one slot, so whichever comes last names the cipher.
        // OpenVPN 2.6 doesn't use a lone `cipher` at all, so one the engine doesn't have refuses the file only where it would.
        val cipherCounts = before25 || c.has("data-ciphers-fallback") || c.has("ncp-disable")
        var named: String? = null
        for ((k, a) in c.seq) if (k == "cipher" || k == "data-ciphers-fallback") {
            named = if (cipherCounts) single(k, a) else runCatching { single(k, a) }.getOrNull()
        }
        val explicit = (c.arg("data-ciphers") ?: c.arg("ncp-ciphers"))?.let { ciphers("data-ciphers", it) }
        if (importing) c.problem()?.let { throw IllegalArgumentException(it) }
        val pinned = if (c.has("ncp-disable")) listOf(requireNotNull(c.arg("cipher")?.let { single("cipher", listOf(it)) }) { "ncp-disable needs a cipher line" }) else null
        require(!before24 || named != null) { "compat-mode below 2.4.0 needs a cipher line (the old BF-CBC default isn't supported)" }
        // OpenVPN 2.6 negotiates only from data-ciphers; a lone `cipher` is the fallback only for compat-mode < 2.4.0 or data-ciphers-fallback.
        val fallback = if (pinned != null) pinned[0] else named.takeIf { c.has("data-ciphers-fallback") || before24 }
        val base = explicit ?: DEFAULT_CIPHERS
        val dataCiphers = pinned ?: (if (before25 && named != null && named !in base) base + named else base).takeIf { explicit != null || it != DEFAULT_CIPHERS }
        // The list is what the client offers, in order: one the engine doesn't have is left out, as OpenSSL does.
        // "DEFAULT" names no list of its own, and a level of 0 or 1 only asks for less than the engine does anyway.
        val tlsCipher = c.arg("tls-cipher")?.let { v ->
            val names = v.split(':').filterNot { it in TLS_CIPHER_RULES }
            when {
                names == listOf("DEFAULT") -> null
                !names.all { TLS_CIPHER_NAME.matches(it) } -> ""
                else -> names.map { if (it.startsWith("TLS-") && "-WITH-" in it) it.replace('-', '_') else it }
                    .filter { it in TLS_CIPHERS }.joinToString(":")
            }
        }
        require(tlsCipher != "") { "Unsupported tls-cipher (only the TLS 1.2 suites sing-box implements, by OpenSSL or IANA name)" }
        val auth = c.arg("auth")?.uppercase()?.also { require(it in DIGESTS) { "Unsupported auth digest" } }

        var lzo = if (c.has("comp-lzo")) {
            val v = (c.arg("comp-lzo") ?: "adaptive").lowercase()
            require(v in setOf("yes", "no", "adaptive", "asym")) { "Unsupported comp-lzo value" }
            if (v == "adaptive" && c.last("comp-lzo", "comp-noadapt")?.first == "comp-noadapt") "yes" else v
        } else null
        val compress = if (c.has("compress")) {
            val v = (c.arg("compress") ?: "stub").lowercase()
            require(v in setOf("stub", "stub-v2", "lz4", "lz4-v2", "lzo", "migrate")) { "Unsupported compression" }
            if (v == "lzo") { lzo = "yes"; null } else v
        } else null
        val compressing = (lzo != null && lzo != "no") || compress?.startsWith("lz4") == true
        val allow = c.arg("allow-compression")?.also { require(it in setOf("no", "asym", "yes")) { "Invalid allow-compression" } }
        require(!compressing || allow != "no") { "allow-compression no conflicts with the compression in this profile" }

        val tcp = remotes.any { it.third.startsWith("tcp") }
        val fragment = c.arg("fragment")?.let { f -> f.toIntOrNull()?.takeIf { it >= 68 } ?: throw IllegalArgumentException("Invalid fragment value") }
        require(fragment == null || !tcp) { "fragment only works over UDP" }
        val mtu = c.arg("tun-mtu")?.let { m -> m.toIntOrNull()?.takeIf { it in 576..9000 } ?: throw IllegalArgumentException("Invalid tun-mtu value") }

        return buildJsonObject {
            put("type", "openvpn-client")
            put("tag", tag)
            if (remotes.size == 1) {
                put("server", remotes[0].first); put("server_port", remotes[0].second); put("network", remotes[0].third)
            } else {
                putJsonArray("servers") {
                    remotes.forEach { (h, port, net) -> add(buildJsonObject { put("server", h); put("server_port", port); put("network", net) }) }
                }
                if (c.has("remote-random")) put("remote_random", true)
            }
            if (needsLogin) { put("username", user); put("password", pass) }
            c.arg("auth-retry")?.let { retry ->
                require(retry in setOf("none", "nointeract", "interact")) { "Invalid auth-retry" }
                // There is no prompt for a replacement login during a connection.
                put("auth_retry", if (retry == "interact") "none" else retry)
            }
            putJsonObject("tls") {
                c.d["verify-x509-name"]?.last()?.let { a ->
                    require(!a.firstOrNull().isNullOrEmpty()) { "verify-x509-name needs a name" }
                    put("server_name", a[0])
                    val type = (a.getOrNull(1) ?: "subject").also { require(it in setOf("subject", "name", "name-prefix")) { "Invalid verify-x509-name type" } }
                    put("server_name_type", type)
                    // The engine compares a name with the certificate's CN only: a profile asking for another field would
                    // pass certificates it means to refuse.
                    c.d["x509-username-field"]?.last()?.let { f ->
                        require(type == "subject" || f.singleOrNull()?.equals("CN", true) == true) { "verify-x509-name with this x509-username-field isn't supported: only the certificate's CN can be checked" }
                    }
                }
                c.blocks["ca"]?.let { put("certificate", pems("ca", it)) }
                // A client certificate chain is the leaf followed by its intermediates, which is how <extra-certs> is meant.
                c.blocks["cert"]?.let { put("client_certificate", listOfNotNull(pems("cert", it), c.blocks["extra-certs"]?.let { x -> pems("extra-certs", x) }).joinToString("\n")) }
                c.blocks["key"]?.let { put("client_key", pems("key", it)) }
                if (pins.isNotEmpty()) put("peer_fingerprint", pins.map { f ->
                    f.replace(":", "").lowercase().also { require(Regex("[0-9a-f]{64}").matches(it)) { "Invalid peer-fingerprint" } }
                })
                val ku = c.d["remote-cert-ku"]?.last()
                ku?.takeIf { it.isNotEmpty() }?.let { put("remote_certificate_ku", it.onEach { v -> require(Regex("(0x)?[0-9a-fA-F]+").matches(v)) { "Invalid remote-cert-ku value" } }) }
                // The last of remote-cert-tls / remote-cert-eku sets the EKU; remote-cert-tls and a bare remote-cert-ku also require a KU extension.
                c.last("remote-cert-eku", "remote-cert-tls")?.let { (k, a) ->
                    val v = a.singleOrNull() ?: throw IllegalArgumentException("Invalid $k")
                    val needsKu = (ku != null && ku.isEmpty()) || c.has("remote-cert-tls")
                    val shorthand = if (k == "remote-cert-tls") v else when (v.lowercase()) {
                        in SERVER_EKU -> "server".takeIf { needsKu && ku.isNullOrEmpty() }
                        in CLIENT_EKU -> "client".takeIf { needsKu && ku.isNullOrEmpty() }
                        else -> null
                    }
                    when {
                        shorthand != null -> put("remote_certificate_tls", shorthand.also { require(it == "server" || it == "client") { "Invalid remote-cert-tls" } })
                        needsKu && ku.isNullOrEmpty() -> throw IllegalArgumentException(
                            "This remote-cert-eku can't be combined with remote-cert-tls or a bare remote-cert-ku (which require a key-usage extension); list the key usages (remote-cert-ku a0 88) or drop one",
                        )
                        else -> put("remote_certificate_eku", v)
                    }
                }
                // Alone, a bare remote-cert-ku only demands that a key-usage extension exist: no engine field says that.
                if (ku != null && ku.isEmpty() && c.last("remote-cert-eku", "remote-cert-tls") == null) throw IllegalArgumentException(
                    "A bare remote-cert-ku isn't supported on its own; list the key usages (remote-cert-ku a0 88) or add remote-cert-tls server",
                )
                c.arg("ns-cert-type")?.let { put("ns_certificate_type", it.also { v -> require(v == "server" || v == "client") { "Invalid ns-cert-type" } }) }
                c.arg("tls-version-min")?.let { put("version_min", it.also { v -> require(v in TLS_VERSIONS) { "Invalid tls-version-min" } }) }
                c.arg("tls-version-max")?.let { put("version_max", it.also { v -> require(v in TLS_VERSIONS) { "Invalid tls-version-max" } }) }
                tlsCipher?.let { put("cipher", it) }
                c.arg("tls-cert-profile")?.let { put("certificate_profile", it.also { v -> require(v in PROFILES) { "Unsupported tls-cert-profile" } }) }
                wraps.singleOrNull()?.let { w ->
                    putJsonObject("control_wrap") {
                        put("type", w.replace('-', '_'))
                        put("key", pems(w, c.blocks.getValue(w)))
                        if (w == "tls-auth") (c.arg("tls-auth", 1)?.takeIf { it != "[inline]" } ?: c.arg("key-direction"))?.let {
                            put("direction", when (it) { "0" -> "server"; "1" -> "client"; else -> throw IllegalArgumentException("Invalid key-direction") })
                        }
                    }
                }
            }
            dataCiphers?.let { put("data_ciphers", it) }
            fallback?.let { put("data_ciphers_fallback", it) }
            auth?.let { put("auth", it) }
            lzo?.let { put("compression_lzo", it) }
            compress?.let { put("compression", it) }
            if (compressing || allow == "yes" || allow == "asym") put("allow_compression", "asym")
            c.d["mssfix"]?.last()?.let { a ->
                val n = a.getOrNull(0)?.let { v -> v.toIntOrNull()?.takeIf { it >= 0 } ?: throw IllegalArgumentException("Invalid mssfix value") }
                if (n == 0) put("mss_fix_disabled", true)
                else if (n != null) {
                    put("mss_fix", n)
                    a.getOrNull(1)?.let { put("mss_fix_mode", it.also { m -> require(m == "mtu" || m == "fixed") { "Invalid mssfix mode" } }) }
                }
            }
            fragment?.let { put("fragment", it) }
            mtu?.let { put("mtu", it) }
            c.arg("reneg-sec")?.let { if (it.toIntOrNull() == 0) put("renegotiate_disabled", true) else put("renegotiate_interval", seconds("reneg-sec", it)) }
            c.arg("reneg-bytes")?.let { put("renegotiate_bytes", it.toLongOrNull()?.takeIf { n -> n >= 0 } ?: throw IllegalArgumentException("Invalid reneg-bytes")) }
            c.arg("reneg-pkts")?.let { put("renegotiate_packets", it.toLongOrNull()?.takeIf { n -> n >= 0 } ?: throw IllegalArgumentException("Invalid reneg-pkts")) }
            val ka = c.d["keepalive"]?.last()
            (c.arg("ping") ?: ka?.getOrNull(0))?.takeIf { it != "0" }?.let { put("ping_interval", seconds("ping", it)) }
            (c.arg("ping-restart") ?: ka?.getOrNull(1))?.let {
                if (it.toIntOrNull() == 0) put("ping_restart_disabled", true) else put("ping_restart", seconds("ping-restart", it))
            }
            c.arg("tls-timeout")?.let { put("tls_timeout", seconds("tls-timeout", it)) }
            c.arg("hand-window")?.let { put("handshake_window", seconds("hand-window", it)) }
            if (c.has("explicit-exit-notify")) put("explicit_exit_notify", (c.arg("explicit-exit-notify") ?: "1").toIntOrNull()?.takeIf { it >= 0 } ?: throw IllegalArgumentException("Invalid explicit-exit-notify"))
            c.arg("replay-window")?.let { w ->
                put("replay_window", w.toIntOrNull()?.takeIf { it in 1..65536 } ?: throw IllegalArgumentException("Invalid replay-window"))
                c.arg("replay-window", 1)?.let { put("replay_window_time", seconds("replay-window", it)) }
            }
            c.d["pull-filter"]?.takeIf { it.isNotEmpty() }?.let { filters ->
                putJsonArray("pull_filters") {
                    filters.forEach { a ->
                        require(a.size == 2 && a[0] in PULL_ACTIONS && a[1].isNotEmpty()) { "Invalid pull-filter: expected accept, ignore or reject and one text" }
                        add(buildJsonObject { put("action", a[0]); put("text", a[1]) })
                    }
                }
            }
            put("route_no_pull", true)
        }
    }

    private val SS_METHODS = setOf(
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20",
    )
    private val SS_OTHER_NAMES = mapOf(
        "chacha20-poly1305" to "chacha20-ietf-poly1305", "aead_chacha20_poly1305" to "chacha20-ietf-poly1305",
        "xchacha20-poly1305" to "xchacha20-ietf-poly1305", "aead_xchacha20_poly1305" to "xchacha20-ietf-poly1305",
        "aead_aes_128_gcm" to "aes-128-gcm", "aead_aes_256_gcm" to "aes-256-gcm",
    )
    private val SS_PLUGINS = mapOf("obfs-local" to "obfs-local", "simple-obfs" to "obfs-local", "v2ray-plugin" to "v2ray-plugin")

    private fun unpercent(s: String): String =
        runCatching { java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrElse { throw IllegalArgumentException("The link has a malformed %-escape") }

    internal class LocalSocks(val port: Int, val username: String = "", val password: String = "") {
        override fun toString() = "LocalSocks"
    }

    /** A link can fill the fields, never choose the app or change where we connect. */
    internal fun parseLocalSocks(link: String?): LocalSocks {
        val copy = "Copy one SOCKS5 link first."
        val login = "Check the username and password in the link."
        require(link != null && link.length <= MAX_LINK && link.toByteArray().size <= MAX_LINK) { copy }
        val s = link.trim()
        val scheme = "socks5://"
        require(s.take(scheme.length).lowercase() == scheme && s.none { it.isWhitespace() || it.isISOControl() }) { copy }
        val body = s.drop(scheme.length).removeSuffix("/")
        require(body.none { it == '/' || it == '?' || it == '#' }) { "This link has extra settings. Enter the port and login instead." }
        require(body.count { it == '@' } <= 1) { login }
        val address = body.substringAfter('@')
        require(address.substringBefore(':') == "127.0.0.1") { "Use the proxy on this phone at 127.0.0.1." }
        val digits = address.substringAfter(':', "")
        val port = digits.takeIf { it.length in 1..5 && it.all { c -> c in '0'..'9' } }?.toInt()
        require(port != null && port in 1..65535) { "Enter a port from 1 to 65535." }
        if ('@' !in body) return LocalSocks(port)

        // Split before decoding: an escaped colon may be part of the username.
        val info = body.substringBefore('@')
        require(':' in info && !Regex("%(?![0-9a-fA-F]{2})").containsMatchIn(info)) { login }
        fun field(raw: String): String {
            val value = unpercent(raw)
            require(value.toByteArray().size in 1..255 && value.none { it.isISOControl() || it == '\uFFFD' || it in BIDI }) { login }
            return value
        }
        return LocalSocks(port, field(info.substringBefore(':')), field(info.substringAfter(':')))
    }

    private fun b64(s: String): String? = runCatching {
        String(Base64.getUrlDecoder().decode(s.replace('+', '-').replace('/', '_').trimEnd('=')), Charsets.UTF_8)
    }.getOrNull()

    /** Parses a SIP002 (`ss://base64(method:password)@host:port/?plugin=…#name`, or with plain userinfo) or legacy `ss://base64(method:password@host:port)#name` link. */
    fun parseSs(link: String, name: String = ""): SsProfile = readSs(link.removePrefix("\uFEFF"), name).let { p ->
        (ssModeProblem(p) ?: ssOptionProblem(p))?.let { throw IllegalArgumentException(it) }
        val q = p.copy(password = ssKey(p.method, p.password))
        require(q.method.length + 1 + q.password.length <= MAX_SS_USERINFO) { "The link's credentials are too long" }
        // The form a shared link can carry: "münchen.example" is xn--mnchen-3ya.example.
        val host = if (q.server.all { it.code < 128 }) q.server else runCatching { java.net.IDN.toASCII(q.server) }.getOrDefault(q.server)
        require(Addr.linkServer(host)) { Addr.LINK_SERVER }
        q.copy(server = host)
    }

    /** A 2022 method's password is one or more Base64 keys of a fixed size, joined by ":". The engine needs the padding. */
    private fun ssKey(method: String, password: String): String {
        if (!method.startsWith("2022-")) return password
        val size = if (method == "2022-blake3-aes-128-gcm") 16 else 32
        val keys = password.split(':').map { k ->
            if (k.length % 4 == 0) k else k + "=".repeat(4 - k.length % 4)
        }
        require(keys.all { k -> runCatching { Base64.getDecoder().decode(k).size == size }.getOrDefault(false) }) {
            "The key in this link isn't a valid $method key"
        }
        require(keys.size == 1 || method != "2022-blake3-chacha20-poly1305") { "$method takes one key only" }
        return keys.joinToString(":")
    }

    private fun percentOk(s: String): Boolean = runCatching { unpercent(s) }.isSuccess

    private fun validCertificate(raw: String): Boolean {
        val bytes = runCatching { Base64.getMimeDecoder().decode(raw) }.getOrNull() ?: return false
        return runCatching {
            java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(java.io.ByteArrayInputStream(bytes))
        }.isSuccess
    }

    /** Plugin options the engine refuses, which would stop it from starting. */
    private fun ssOptionProblem(p: SsProfile): String? {
        val opts = p.pluginOpts ?: return null
        val parts = mutableListOf<Pair<String, String?>>()
        var key: String? = null
        val part = StringBuilder()
        var escaped = false
        for (c in opts) {
            when {
                escaped -> { part.append(c); escaped = false }
                c == '\\' -> escaped = true
                c == '=' && key == null -> { key = part.toString(); part.clear() }
                c == ';' -> {
                    parts += (key ?: part.toString()) to (if (key == null) null else part.toString())
                    key = null; part.clear()
                }
                else -> part.append(c)
            }
        }
        val bad = "The link's plugin options can't be read"
        if (key != null || part.isNotEmpty()) parts += (key ?: part.toString()) to (if (key == null) null else part.toString())
        if (escaped || parts.any { it.first.isEmpty() }) return bad
        fun first(k: String): String? = parts.firstOrNull { it.first == k }?.let { it.second ?: "1" }
        if (p.plugin == "obfs-local") {
            val v = first("obfs")
            if (v != null && v != "http" && v != "tls") return "Unsupported obfs mode (use http or tls)"
        }
        if (p.plugin != "v2ray-plugin") return null
        first("mux")?.let { if (it.toIntOrNull() == null) return bad }
        first("path")?.let { if (!percentOk(it)) return bad }
        first("certRaw")?.let { if (!validCertificate(it)) return "The link's certRaw= isn't a certificate" }
        return null
    }

    private val LINK = Regex("(?i)(?<!https?)://")

    /** One Shadowsocks link on its own, which has a prompt of its own. */
    internal fun isSsLink(text: String) = text.removePrefix("\uFEFF").trim().let { it.startsWith("ss://", ignoreCase = true) && '\n' !in it && '\r' !in it }

    /** Distinguish a server link in [s] from a web address. */
    internal fun hasLink(s: String) = LINK.containsMatchIn(s)

    /**
     * Whether a server's [name] repeats one of its [secrets], or is one cut short to fit. Up to three characters count only
     * as a word of their own: REALITY's short id can be two, and "ab" is no reason to refuse "Abby".
     */
    internal fun nameHolds(name: String, secrets: List<String?>) = secrets.any { s ->
        when {
            s.isNullOrBlank() -> false
            s.length < 4 -> Regex("(?<![\\p{L}\\p{N}])${Regex.escape(s)}(?![\\p{L}\\p{N}])", RegexOption.IGNORE_CASE).containsMatchIn(name)
            else -> name.contains(s, true) || name.windowed(24).any { s.contains(it, true) } ||
                UUID.matches(s) && name.replace("-", "").contains(s.replace("-", ""), true)
        }
    }

    /** A TUIC UUID is a credential too, even without its password. */
    internal fun relaySecrets(credential: String, options: Map<String, String>) =
        listOf(credential, linkPassword(credential), credential.substringBefore(':', "").takeIf(UUID::matches), options["pbk"], options["sid"], options["obfs-password"])

    private fun fieldCount(text: String): Int {
        // A flat object has one colon outside strings per field. JsonObject alone keeps the last value of a repeated key.
        var quoted = false
        var escape = false
        var fields = 0
        for (c in text) when {
            escape -> escape = false
            c == '\\' -> escape = true
            c == '"' -> quoted = !quoted
            !quoted && c == ':' -> fields++
        }
        return fields
    }

    /** Shadowrocket puts the second login in a Base64 JSON query field. Never quote it in an error. */
    private fun shadowTls(encoded: String): ShadowTls {
        val text = requireNotNull(b64(encoded)) { "Can't decode the ShadowTLS settings" }
        val obj = runCatching { Json.parseToJsonElement(text) as? JsonObject }.getOrNull()
        require(obj != null && obj.keys == setOf("version", "host", "password") && fieldCount(text) == 3) {
            "Use a ShadowTLS link with version, host and password"
        }
        require((obj["version"] as? JsonPrimitive)?.content == "3") { "Use ShadowTLS version 3" }
        fun field(key: String) = (obj[key] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
        val host = field("host")
        val password = field("password")
        require(WgConf.hostname(host) && Compiler.ipv4(host) == null) { "Use a server name for the ShadowTLS host" }
        require(validPassword(password)) { "Check the ShadowTLS password" }
        return ShadowTls(host, password)
    }

    // Older backups may contain modes the picker has to block. Keep those servers readable.
    internal fun readSs(link: String, name: String): SsProfile {
        require(link.length <= MAX_LINK) { "That link is too long to be a Shadowsocks key" }
        val s = link.trim()
        require(!s.startsWith("ssconf://", ignoreCase = true)) { "Dynamic ssconf:// keys aren't supported; use the ss:// key" }
        require(s.startsWith("ss://", ignoreCase = true)) { "Not a Shadowsocks link (expected ss://…)" }
        val rest = s.substring(5)
        val rawTag = rest.substringAfter('#', "")
        val tag = plain(runCatching { unpercent(rawTag) }.getOrDefault(rawTag))
        require(!hasLink(rest) && !hasLink(tag)) { "Paste one Shadowsocks link at a time" }
        val noFrag = rest.substringBefore('#')
        val query = noFrag.substringAfter('?', "")
        val body = noFrag.substringBefore('?').trimEnd('/')

        val userinfo: String
        val hostPort: String
        if ('@' in body) {
            userinfo = unpercent(body.substringBeforeLast('@')).let { if (':' in it) it else b64(it) ?: throw IllegalArgumentException("Can't decode the link's credentials") }
            hostPort = body.substringAfterLast('@')
        } else {
            val decoded = b64(unpercent(body)) ?: throw IllegalArgumentException("Can't decode the link")
            require('@' in decoded) { "The link has no server address" }
            userinfo = decoded.substringBeforeLast('@')
            hostPort = decoded.substringAfterLast('@')
        }
        require(userinfo.length <= MAX_SS_USERINFO) { "The link's credentials are too long" }
        require(':' in userinfo) { "The link has no method or password" }
        val written = userinfo.substringBefore(':').lowercase()
        val method = SS_OTHER_NAMES[written] ?: written
        val password = userinfo.substringAfter(':')
        require(method in SS_METHODS) { "Unsupported Shadowsocks cipher" }
        require(password.isNotEmpty()) { "The link has an empty password" }

        val host = if (hostPort.startsWith("[")) hostPort.substringAfter('[').substringBefore(']') else hostPort.substringBeforeLast(':')
        val port = hostPort.substringAfterLast(':', "").toIntOrNull()
        require(host.isNotBlank()) { "The link has no server host" }
        // Control and direction characters have no place in a host name and would carry into the name shown for it.
        require(host.none { it.isWhitespace() || it == '/' || it.isISOControl() || it in BIDI }) { "The link has an invalid server host" }
        require(host.length <= MAX_HOST) { "The link's server host is too long" }
        require(port != null && port in 1..65535) { "The link has an invalid port" }

        val seen = mutableSetOf<String>()
        val params = query.split('&').filter { it.isNotEmpty() }.associate {
            val key = unpercent(it.substringBefore('='))
            require(seen.add(key.lowercase())) { "A setting is repeated in the link" }
            val value = unpercent(it.substringAfter('=', ""))
            when (key.lowercase()) {
                "type" -> require(value.lowercase() in listOf("", "tcp", "raw")) { "Unsupported Shadowsocks transport type. Use TCP or raw" }
                "security" -> require(value.lowercase() in listOf("", "none")) { "This Shadowsocks security setting isn't supported" }
                "uot" -> require(value.lowercase() in listOf("false", "0", "off", "no")) { "UDP over TCP (uot) isn't supported for Shadowsocks links" }
            }
            (if (key.equals("shadow-tls", true)) "shadow-tls" else key) to value
        }
        require("prefix" !in params) { "Outline connection prefixes aren't supported" }
        val spec = params["plugin"]?.takeIf { it.isNotBlank() }
        val pluginName = spec?.substringBefore(';')?.let { SS_PLUGINS[it] ?: throw IllegalArgumentException("Unsupported Shadowsocks plugin (only obfs-local and v2ray-plugin)") }
        // A name given for the server is refused when it is too long, as before, unless it is only the host itself: a
        // server saved under its own long host name is what a backup of it holds, and restoring that must read it back.
        val given = plain(name)
        require(given.length <= MAX_SS_NAME || given == host) { "The server name is too long (at most $MAX_SS_NAME characters)" }
        // A fragment longer than a name may be is shortened instead, so a link carrying one still imports (the prompt
        // applies the name it was given after this), cut by the measure the backup check holds a saved name to, then
        // trimmed: the check reads a saved name back trimmed, so a name left ending in the space the cut fell after
        // wouldn't read back and the backup holding it would fail. Shortened to nothing, it falls back as an empty one.
        val named = given.ifBlank { tag }.ifBlank { host }
        val label = if (named == host) named else fitName(named, MAX_SS_NAME).trim().ifBlank { tag.ifBlank { host } }
        params["shadow-tls"]?.let {
            require(params.size == 1) { "Use a Shadowsocks link with only the shadow-tls option" }
            return SsProfile(label, host, port, method, password, "shadow-tls", shadow = shadowTls(it))
        }
        val opts = spec?.substringAfter(';', "")?.ifEmpty { null }
        // v2ray-plugin's cert= names a file on the phone, which the engine would read: only an inline certificate is taken.
        // SIP003 escapes with backslashes; they're dropped first so "c\ert=" can't slip past.
        require(opts?.replace("\\", "")?.split(';')?.none { it.substringBefore('=').trim().lowercase() == "cert" } != false) { "The plugin's cert= option reads a file on this phone; paste the certificate as certRaw= instead" }
        return SsProfile(label, host, port, method, password, pluginName, opts)
    }

    /** SIP003 takes the first mode and treats a backslash as quoting the next character. */
    internal fun ssModeProblem(p: SsProfile): String? {
        if (p.plugin != "v2ray-plugin" || p.pluginOpts == null) return null
        val part = StringBuilder()
        var key: String? = null
        var escaped = false
        for (c in p.pluginOpts + ";") when {
            escaped -> { part.append(c); escaped = false }
            c == '\\' -> escaped = true
            c == '=' && key == null -> { key = part.toString(); part.clear() }
            c == ';' -> {
                if ((key ?: part.toString()) == "mode") {
                    return if (key != null && part.toString() == "websocket") null else "Use WebSocket mode for v2ray-plugin"
                }
                key = null
                part.clear()
            }
            else -> part.append(c)
        }
        return null
    }

    private fun percent(s: String) = Http.enc(s).replace("+", "%20").replace("*", "%2A").replace("%7E", "~")
    private fun linkHost(host: String) = if (':' in host) "[$host]" else host

    /** Keep the backup check's escaping: the encoded length counts towards its limit. */
    fun ssLink(p: SsProfile): String {
        if (!p.shadowTls) return "ss://${esc("${p.method}:${p.password}")}@${ssAddress(p)}"
        val shadow = requireNotNull(p.shadow) { "Add the ShadowTLS link again" }
        val json = buildJsonObject { put("version", "3"); put("host", shadow.host); put("password", shadow.password) }
        val user = "${p.method}:${p.password}@${p.address}"
        fun encode(text: String) = Base64.getEncoder().encodeToString(text.toByteArray())
        return "ss://${encode(user)}?shadow-tls=${encode(json.toString())}"
    }

    private fun esc(v: String) = v.toByteArray().joinToString("") { b -> val c = b.toInt() and 0xff; if (c < 128 && c.toChar().isLetterOrDigit()) "${c.toChar()}" else "%%%02X".format(c) }

    private fun ssAddress(p: SsProfile): String {
        val plugin = p.plugin?.let { "/?plugin=" + esc(it + (p.pluginOpts?.let { o -> ";$o" } ?: "")) }.orEmpty()
        return "${linkHost(p.server)}:${p.port}$plugin"
    }

    internal val MUXES = listOf("h2mux", "smux", "yamux")

    private fun JsonObjectBuilder.multiplex(mux: String?) {
        if (mux == null) return
        require(mux in MUXES) { "Choose h2mux, smux or yamux for multiplex" }
        putJsonObject("multiplex") { put("enabled", true); put("protocol", mux) }
    }

    /** A sing-box `shadowsocks` outbound for [p]. */
    fun ssOutbound(tag: String, p: SsProfile): JsonObject = buildJsonObject {
        put("type", "shadowsocks")
        put("tag", tag)
        put("server", p.server)
        put("server_port", p.port)
        put("method", p.method)
        put("password", p.password)
        if (p.shadowTls) {
            put("detour", "shadow-$tag")
            put("network", "tcp")
        } else {
            p.plugin?.let { put("plugin", it) }
            p.pluginOpts?.let { put("plugin_opts", it) }
        }
        multiplex(p.mux)
    }

    /** Only the outer connection dials the server. Shadowsocks still carries the destination. */
    internal fun shadowOutbound(tag: String, p: SsProfile): JsonObject = buildJsonObject {
        val shadow = requireNotNull(p.shadow) { "Add the ShadowTLS link again" }
        require(shadow.fingerprint in SHADOW_FINGERPRINTS) { "Choose another fingerprint for ShadowTLS v3" }
        put("type", "shadowtls")
        put("tag", "shadow-$tag")
        put("server", p.server)
        put("server_port", p.port)
        put("version", 3)
        put("password", shadow.password)
        putJsonObject("tls") {
            put("enabled", true)
            put("server_name", shadow.host)
            if (shadow.fingerprint != "unsafe") putJsonObject("utls") {
                put("enabled", true)
                put("fingerprint", shadow.fingerprint)
            }
        }
    }

    private val UUID = Regex("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    // The domain part of Android's Patterns.DOMAIN_NAME for hosts already checked by WgConf.
    private val TLS_DOMAIN = Regex("(?:[a-zA-Z0-9](?:[\\w-]*[a-zA-Z0-9])?\\.)+(?:[a-zA-Z]{2,63}|xn--[\\w-]*\\w)")
    private val FINGERPRINTS = setOf("chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized")

    // Strict ShadowTLS v3 needs a TLS 1.3 handshake.
    internal val SHADOW_FINGERPRINTS = (FINGERPRINTS - "360" - "android" + "unsafe").toList()

    /** Use the same restrictions as import, including ALPN, REALITY, ECH and explicit cipher suites. */
    internal fun fingerprints(p: RelayProfile) = if (p.quic) emptyList() else
        (FINGERPRINTS + "unsafe").filter { fp -> runCatching { checkFingerprint(p.withFingerprint(fp)) }.isSuccess }

    // The pinned 360 preset has no key share. Keep older backups readable so the user can change it.
    private fun checkFingerprint(p: RelayProfile) {
        require(p.options["security"] != "reality" || p.fingerprint != "360") { "Choose another fp for REALITY" }
        relayOutbound("check", p)
    }

    internal fun canSplit(p: RelayProfile) = runCatching { relayOutbound("", p.copy(split = "fragment")) }.isSuccess

    // The engine splits at the SNI extension. A literal IP sends none.
    private fun JsonObjectBuilder.splitHello(p: RelayProfile, sni: String) {
        val split = p.split ?: return
        require(split == "fragment" || split == "record_fragment") { "Choose TLS records or TCP packets" }
        require(!p.quic && p.options["security"] != "reality" && ':' !in sni && Compiler.ipv4(sni) == null) {
            "To split the first packet, use ordinary TLS with a server name"
        }
        put(split, true)
    }

    // sing-box accepts the names in Go's tls.CipherSuites().
    private val TLS_SUITE = Regex("TLS_(AES_128_GCM_SHA256|AES_256_GCM_SHA384|CHACHA20_POLY1305_SHA256|" +
        "ECDHE_(ECDSA|RSA)_WITH_(AES_(128|256)_CBC_SHA|AES_128_GCM_SHA256|AES_256_GCM_SHA384|CHACHA20_POLY1305_SHA256))")

    // Use known parameter names in query errors.
    private fun parameter(key: String, vararg secrets: String?) =
        key.takeIf { it.matches(Regex("[a-zA-Z][a-zA-Z0-9_.-]{0,39}")) && secrets.none { s -> !s.isNullOrEmpty() && key.contains(s, true) } } ?: "parameter"

    private val EMPTY_FIELDS = setOf("sni", "host", "alpn", "fp", "headerType", "path", "flow", "sid",
        "serviceName", "authority", "pqv", "spx", "spiderX", "ech", "pcs", "vcn", "cs", "pinSHA256")

    private const val BAD_AMNEZIA_KEY = "Invalid Amnezia key"
    private const val MAX_AMNEZIA = 64 * 1024
    private val WG_CONTAINERS = mapOf("amnezia-awg" to "awg", "amnezia-awg2" to "awg", "amnezia-wireguard" to "wireguard")

    // Qt's qCompress puts the uncompressed length before the zlib stream. Check both lengths.
    private fun unpackAmnezia(key: String): String {
        require(key.length <= MAX_AMNEZIA) { "That Amnezia key is too long" }
        val bytes = runCatching { Base64.getUrlDecoder().decode(key.substringAfter("://")) }.getOrNull()
        require(bytes != null && bytes.size > 4) { BAD_AMNEZIA_KEY }
        // 3x-ui puts the .conf text in the key as it is.
        bytes.toString(Charsets.UTF_8).let { if (hasInterface(it)) return it }
        val size = ByteBuffer.wrap(bytes).getInt()
        require(size in 1..MAX_AMNEZIA) { BAD_AMNEZIA_KEY }
        val out = ByteArray(size + 1)
        val z = Inflater()
        try {
            z.setInput(bytes, 4, bytes.size - 4)
            var n = 0
            while (!z.finished() && n <= size) {
                val count = z.inflate(out, n, out.size - n)
                if (count == 0) break
                n += count
            }
            require(n == size && z.finished() && z.remaining == 0) { BAD_AMNEZIA_KEY }
        } catch (_: DataFormatException) {
            throw IllegalArgumentException(BAD_AMNEZIA_KEY)
        } finally { z.end() }
        return String(out, 0, size, Charsets.UTF_8)
    }

    // JSON errors can quote the key. Only the native client config goes on to the WireGuard parser.
    private fun amneziaJson(text: String): JsonObject {
        val obj = runCatching { Json.parseToJsonElement(text) as? JsonObject }.getOrNull()
        require(obj != null && '\uFFFD' !in text) { BAD_AMNEZIA_KEY }
        return obj
    }

    private fun JsonObject.string(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()

    private fun amneziaConfig(key: String): String {
        val content = unpackAmnezia(key)
        if (hasInterface(content)) return content
        val root = amneziaJson(content)
        require("Servers/serversList" !in root) { "This is an Amnezia backup. Export a key for one connection." }
        val version = (root["config_version"] as? JsonPrimitive)?.content
        require(version != "1" && version != "2" && listOf("api_key", "auth_data", "api_config", "api_endpoint").none { it in root }) {
            "Amnezia Free and Premium API keys aren't supported. Use a key for one connection."
        }
        val all = (root["containers"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val default = root.string("defaultContainer")
        val candidates = all.filter {
            val kind = it.string("container")
            if (default.isEmpty()) kind in WG_CONTAINERS else kind == default
        }
        val selected = candidates.singleOrNull() ?: all.singleOrNull()?.takeIf { default.isEmpty() }
        val kind = selected?.string("container") ?: default
        val protocol = WG_CONTAINERS[kind]?.let { selected?.get(it) as? JsonObject }
        val last = protocol?.string("last_config").orEmpty()
        val config = if (last.isBlank()) "" else amneziaJson(last).string("config")
        if (config.isBlank() && listOf("userName", "password", "server_priv_key").any { root.string(it).isNotBlank() }) {
            throw IllegalArgumentException("This key gives access to the server. Export a key for one connection instead.")
        }
        require(candidates.size <= 1) { "This key has several connections. Export a key for one connection." }
        val unsupported = when (kind) {
            in WG_CONTAINERS -> null
            "amnezia-openvpn" -> "OpenVPN"
            "amnezia-openvpn-cloak" -> "OpenVPN over Cloak"
            "amnezia-xray", "amnezia-ssxray" -> "Xray"
            "amnezia-ipsec" -> "IPsec"
            "amnezia-shadowsocks" -> "Shadowsocks"
            else -> throw IllegalArgumentException("This key needs a WireGuard or AmneziaWG connection.")
        }
        require(unsupported == null) { "Amnezia keys for $unsupported aren't supported." }
        require(config.isNotBlank()) { "This Amnezia key has no client config. Export a key for one connection." }
        var text = config
        for ((token, field) in listOf("\$PRIMARY_DNS" to "dns1", "\$SECONDARY_DNS" to "dns2")) {
            if (token !in text) continue
            val dns = root.string(field)
            require(Filters.IPV4.matches(dns)) { "Invalid $field in the Amnezia key" }
            text = text.replace(token, dns)
        }
        return text
    }

    /** One key, not a list of links that starts with one. */
    internal fun isAmneziaKey(text: String) = text.removePrefix("\uFEFF").trimStart().startsWith("vpn://", ignoreCase = true) &&
        text.indexOf("://") == text.lastIndexOf("://")

    private fun hasInterface(text: String) = text.removePrefix("\uFEFF").lineSequence().any { it.trimStart().startsWith("[Interface]", ignoreCase = true) }

    internal fun isWgConfig(text: String) = isAmneziaKey(text) || hasInterface(text)

    internal fun parseWg(text: String, name: String): WgPeer {
        val config = if (isAmneziaKey(text)) amneziaConfig(text.trim()) else text
        return WgConf.parse(config, name).also(WgConf::requireFullTunnel)
    }

    // Amnezia's QR series starts each part with the big-endian qint16 1984.
    internal fun isAmneziaQr(text: String): Boolean {
        val header = runCatching { Base64.getUrlDecoder().decode(text.trimStart().take(4)) }.getOrNull()
        return header != null && header.size >= 2 && ByteBuffer.wrap(header).getShort().toInt() == 1984
    }

    /** A paste, text file or QR code from the server prompt. */
    internal fun parseServer(text: String): OwnServer {
        if (isWgConfig(text)) return OwnServer("", wg = parseWg(text, ""))
        require(!isAmneziaQr(text)) {
            "This is part of an Amnezia QR code. Copy the key as text or export the .conf file."
        }
        return OwnServer("", relay = parseRelay(text))
    }

    internal class ServerLine(val number: Int, val server: OwnServer?, val problem: String? = null, val panelName: String = server?.name.orEmpty())

    internal fun relayKeys(saved: List<OwnServer>) = saved.mapNotNullTo(mutableSetOf()) { if (it.keyless) null else linkKey(it) }

    /** The same for two links to one server under different names. */
    internal fun linkKey(s: OwnServer): Any? = s.relay?.let(Compiler::relayKey) ?: s.ss?.copy(name = "")

    /** A cipher that needs a warning first is imported on its own, where the prompt shows it. */
    private fun parseLine(line: String): OwnServer = if (!isSsLink(line)) OwnServer("", relay = parseRelay(line))
        else OwnServer("", ss = parseSs(line).also { require(weakness(it) == null) { "Import this Shadowsocks link on its own" } })

    /** A single address gets its own preview. Never follow an address in a list. */
    internal fun subscription(text: String): URI? {
        val s = text.removePrefix("\uFEFF").trim()
        if (!s.startsWith("https://", true) || '\n' in s || '\r' in s) return null
        require(s.length <= MAX_LINK) { "That subscription address is too long." }
        val uri = runCatching { URI(s) }.getOrNull()
        require(uri != null && !uri.host.isNullOrEmpty() && uri.rawUserInfo == null && !uri.rawAuthority.endsWith(':') &&
            (uri.port == -1 || uri.port in 1..65535)) { "Check the HTTPS subscription address." }
        return uri
    }

    /** One request, without the provider client's retry. Closing the prompt stops a blocked read too. */
    private suspend fun readSubscription(address: URI) = suspendCancellableCoroutine<ListFetch.Download> { reply ->
        val io = Dispatchers.IO.asExecutor()
        io.execute {
            reply.resumeWith(runCatching {
                val c = Http.open(address.toURL()) as HttpsURLConnection
                try {
                    c.instanceFollowRedirects = false
                    c.useCaches = false
                    c.connectTimeout = 10_000
                    c.readTimeout = 15_000
                    c.setRequestProperty("User-Agent", "unbraid")
                    c.setRequestProperty("Accept", "text/plain")
                    reply.invokeOnCancellation { io.execute { runCatching { c.disconnect() } } }
                    reply.context.ensureActive()
                    val code = c.responseCode
                    if (code != 200) throw Http.Status(code, "HTTP $code")
                    val bytes = c.inputStream.use { it.readNBytes(MAX_LIST + 1) }
                    require(c.contentLengthLong < 0 || bytes.size.toLong() == c.contentLengthLong)
                    ListFetch.Download(bytes, null, c.getHeaderField("profile-title"), c.getHeaderField("subscription-userinfo"))
                } finally { c.disconnect() }
            })
        }
    }

    /** [limit] is for the whole reply: a server that keeps sending a little never runs into the read timeout. */
    internal suspend fun fetchSubscription(address: URI, saved: List<OwnServer>, limit: Long = 30_000, via: String? = null): Subscriptions.ListRead {
        val reply = try {
            withTimeoutOrNull(limit) {
                if (via == null) readSubscription(address) else ListFetch.get(via, address.toASCIIString().substringBefore('#'), limit = MAX_LIST)
            } ?: error("too slow")
        } catch (e: CancellationException) { throw e } catch (e: Http.Status) {
            throw Fail(if (e.code in 300..399) "This address redirects. Use the final HTTPS address."
                else "Couldn't get the server list (error ${e.code}).")
        } catch (e: Fail) { throw e } catch (_: Exception) { throw Fail("Check the address and connection.") }
        val bytes = reply.body ?: throw Fail("Check the subscription address.")
        require(bytes.size <= MAX_LIST) { "The server list is too large." }
        val text = runCatching { bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
            ?: throw Fail("Check that the subscription supplies a list of links.")
        val lines = parseServers(text, saved, subscription = true)
        return Subscriptions.ListRead(lines, Subscriptions.title(reply.title), Subscriptions.usage(reply.userInfo), System.currentTimeMillis())
    }

    /** The links in [text], which may be one Base64 text. */
    internal fun listText(text: String): String {
        val raw = text.removePrefix("\uFEFF")
        return if (':' in raw) raw else b64(raw.filterNot(Char::isWhitespace))?.takeIf { "://" in it } ?: raw
    }

    /** One config or link keeps its own preview. For a list, keep the line numbers but never quote a bad line. */
    internal fun parseServers(text: String, saved: List<OwnServer>, subscription: Boolean = false): List<ServerLine> {
        require(text.length <= MAX_LIST) { "The server list is too large." }
        if (!subscription && isWgConfig(text)) return listOf(ServerLine(1, parseServer(text)))
        ServerImport.read(text)?.let { servers ->
            require(servers.isNotEmpty()) { "This config has no servers." }
            return distinct(servers, saved, subscription, "server")
        }
        val most = if (subscription) MAX_SUBSCRIPTION else MAX_LINKS
        val input = listText(text)
        // Panels put notes about the list on lines of their own.
        val lines = input.removePrefix("\uFEFF").lineSequence().withIndex().filterNot { (_, line) ->
            line.isBlank() || subscription && line.trimStart().let { it.startsWith("#") || it.startsWith("//") }
        }.take(most + 1).toList()
        require(lines.size <= most) { if (subscription) "The server list has more than $most links." else "You can import up to $most server links at a time." }
        val link = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://")
        if (subscription) {
            require(lines.isNotEmpty()) { "The server list is empty." }
            require(lines.none { it.value.trimStart().startsWith('<') } && lines.any { link.containsMatchIn(it.value.trimStart()) }) {
                "Expected a list of server links, one per line or in Base64."
            }
        } else if (lines.size <= 1) return listOf(ServerLine(1, parseServer(input)))

        return distinct(lines.map { (index, line) ->
            try { ServerLine(index + 1, parseLine(line)) }
            catch (e: IllegalArgumentException) {
                val trimmed = line.trim()
                val body = trimmed.substringBefore('#')
                val embedded = body.startsWith("vmess://", true) && '@' !in body
                val label = if (subscription && !embedded && link.containsMatchIn(trimmed)) {
                    runCatching { Backup.label(unpercent(trimmed.substringAfter('#', "").substringBefore("?serverDescription=")), "", 256) }
                        .getOrDefault("").takeUnless { "://" in it }.orEmpty()
                } else ""
                ServerLine(index + 1, null, Redact.message(e, "Couldn't read that server link"), label)
            }
        }, saved, subscription, "line")
    }

    /** Names a repeated or saved server, by its [place] in what was pasted, and gives each other one a name of its own. */
    private fun distinct(read: List<ServerLine>, saved: List<OwnServer>, subscription: Boolean, place: String): List<ServerLine> {
        fun identity(s: OwnServer) = linkKey(s) ?: s.wg?.copy(name = "")
        fun OwnServer.named(name: String) = copy(relay = relay?.copy(name = name), ss = ss?.copy(name = name), wg = wg?.copy(name = name))
        val keys = saved.mapNotNullTo(HashSet()) { if (it.keyless) null else identity(it) }
        val seen = mutableMapOf<Any, Int>()
        val names = saved.mapTo(mutableSetOf()) { it.name }
        return read.map { line ->
            val number = line.number
            val raw = line.server ?: return@map line
            // Removing invisible characters can reveal a credential. Use the profile's label check again.
            val s = if (subscription) raw.named(Backup.label(raw.name, raw.ss?.server ?: raw.kind, 256)) else raw
            val label = s.name
            if (subscription && "://" in label) return@map ServerLine(number, null, "Use a server name without a link.")
            val key = identity(s)!!
            val previous = seen.putIfAbsent(key, number)
            val problem = when {
                // A subscription follows its servers by their links.
                subscription && s.wg != null -> "Import this WireGuard server's config on its own"
                s.relay?.options?.get("sni") == "fake_ip_for_sub_link" -> "Hiddify's note about your plan, not a server"
                key in keys -> "Already saved"
                previous != null -> "Same as $place $previous"
                else -> null
            }
            val name = if (problem == null) serverName(label, names) else label
            ServerLine(number, s.named(name), problem, label)
        }
    }

    internal fun serverName(label: String, names: MutableSet<String>): String {
        var name = label
        var n = 2
        while (!names.add(name)) {
            val suffix = " ${n++}"
            name = fitName(label, 256 - suffix.length).takeGraphemes(40 - suffix.length).trimEnd() + suffix
        }
        return name
    }

    /** One server per link. Show the suggested name before saving it. */
    fun parseRelay(link: String): RelayProfile {
        val text = link.removePrefix("\uFEFF").trim()
        require(!text.startsWith("http://", true)) { "Subscription addresses need HTTPS." }
        require(!text.startsWith("https://", true)) { "Enter a subscription address on its own." }
        require(text.length <= MAX_LINK) { "That server link is too long" }
        require(text.none { it.isISOControl() || it in BIDI || it == '\uFFFD' }) { "Enter one server link" }
        val scheme = text.substringBefore("://").lowercase()
        val protocol = if (scheme == "hy2") "hysteria2" else scheme
        val body = text.substringAfter("://", "").substringBefore('#')
        require(protocol in RELAY_KINDS) {
            when (protocol) {
                "ss" -> "Import this Shadowsocks link on its own"
                "vpn" -> "Import this Amnezia key on its own"
                "wireguard", "wg" -> "Import this server's .conf file"
                else -> "Expected a VLESS, Trojan, VMess, Hysteria2, TUIC v5 or AnyTLS link"
            }
        }
        val p = if (protocol == "vmess" && '@' !in body) vmessLink(body) else serverUri(protocol, body, text.substringAfter('#', ""))
        checkFingerprint(p)
        return p
    }

    private fun linkPassword(credential: String) = credential.substringAfter(':').ifEmpty { credential }

    private fun serverUri(protocol: String, body: String, fragment: String): RelayProfile {
        val address = body.substringBefore('?').removeSuffix("/")
        require(address.count { it == '@' } == 1) { "The link needs credentials and a server address" }
        val tlsLink = protocol == "hysteria2" || protocol == "anytls"
        var endpoint = address.substringAfter('@')
        require(!tlsLink || '/' !in endpoint) { "Unsupported path in the server link" }
        if (tlsLink && (':' !in endpoint || endpoint.endsWith(']'))) endpoint += ":443"
        val portText = endpoint.substringAfter(']').substringAfter(':')
        var ports = portText.takeIf { protocol == "hysteria2" && (',' in it || '-' in it || ':' in it) }
        if (ports != null) endpoint = endpoint.removeSuffix(ports) + ports.takeWhile { it.isDigit() }
        WgConf.checkEndpoint(endpoint)
        val server = endpoint.substringBeforeLast(':').removeSurrounding("[", "]")
        val port = endpoint.substringAfterLast(':').toInt()
        val credential = unpercent(address.substringBefore('@'))
        val secret = if (tlsLink || protocol == "tuic") linkPassword(credential) else credential
        val uuid = credential.substringBefore(':').takeIf { protocol == "tuic" }
        val opts = mutableMapOf<String, String>()
        for (pair in body.substringAfter('?', "").split('&')) {
            if (pair.isEmpty()) continue
            val key = unpercent(pair.substringBefore('='))
            require('=' in pair) {
                if (protocol == "tuic") "Invalid ${parameter(key, secret, uuid)} in the server link"
                else "Invalid query in the server link"
            }
            require(key !in opts) { "Repeated ${parameter(key, secret, uuid, opts["obfs-password"])} in the link" }
            // Panels write a space as "+", but a password or Base64 holds a "+" of its own.
            opts[key] = unpercent(pair.substringAfter('=').let { if (key == "obfs-password" || key == "ech") it else it.replace('+', ' ') })
        }
        val fallback = RELAY_KINDS.getValue(protocol)
        if (protocol == "tuic") {
            for (key in listOf("insecure", "allowInsecure", "allow_insecure", "disable_sni", "zero_rtt_handshake", "udp_over_stream")) {
                if (opts[key] == "0" || opts[key] == "false") opts.remove(key)
            }
            val name = relayName(unpercent(fragment), credential, fallback, opts)
            return RelayProfile(name, protocol, server, port, credential, opts)
        }
        if (tlsLink) {
            opts.values.removeAll { it.isEmpty() }
            opts.remove("security", "tls")
            opts.remove("hiddify", "1")
            opts.remove("fp", "unsafe") // Xray's name for standard TLS.
            opts.remove("udp", "1")
            opts.remove("udp", "true")
            for (key in listOf("insecure", "allowInsecure", "allow_insecure", "disable_sni", "fastopen")) {
                if (opts[key] == "0" || opts[key] == "false") opts.remove(key)
            }
            val name = relayName(unpercent(fragment.substringBefore("?serverDescription=")), credential, fallback, opts)
            if (protocol == "anytls") {
                opts.remove("type", "tcp")
                opts.remove("headerType", "none")
                return RelayProfile(name, protocol, server, port, credential, opts)
            }
            // QUIC uses HTTP/3. TCP Fast Open and TCP browser fingerprints don't apply.
            opts.remove("alpn", "h3")
            opts.remove("fastopen", "1")
            opts.remove("fp")?.let {
                require(it in FINGERPRINTS || it in setOf("randomizednoalpn", "hellofirefox_148", "hellochrome_131",
                    "hellochrome_133", "hellochrome_155", "hellosafari_26_3")) { "Unsupported fp (TLS fingerprint)" }
            }
            opts.remove("fm")?.let { checkHysteriaMask(it, opts) }
            var field = ""
            for (key in listOf("mport", "mports")) {
                val list = opts.remove(key) ?: continue
                require(ports == null) { "Repeated Hysteria2 ports ($key)" }
                ports = list
                field = " ($key)"
            }
            val list = ports?.replace(':', '-') ?: return RelayProfile(name, protocol, server, port, credential, opts)
            val ranges = portRanges(list, field)
            val firstRange = ranges.first()
            val hopping = ranges.size > 1 || firstRange.first != firstRange.last
            return RelayProfile(name, protocol, server, firstRange.first, credential, opts, list.takeIf { hopping })
        }
        if (protocol == "vmess") {
            require("scy" !in opts) { "Use encryption instead of scy in a VMess URI" }
            opts.remove("encryption")?.let { opts["scy"] = it }
        } else opts.remove("hiddify", "1")
        if (protocol == "vless") opts.remove("packetEncoding", "xudp") // sing-box's VLESS default
        val name = relayName(unpercent(fragment), credential, fallback, opts)
        return RelayProfile(name, protocol, server, port, credential, relayOptions(opts))
    }

    /** The Base64 JSON form. No raw JSON, even in a parse error: it holds the user's id. */
    private fun vmessLink(body: String): RelayProfile {
        val text = runCatching {
            String(Base64.getUrlDecoder().decode(body.replace('+', '-').replace('/', '_')), Charsets.UTF_8)
        }.getOrNull()
        require(text != null && '\uFFFD' !in text) { "Can't decode the VMess link" }
        val obj = runCatching { Json.parseToJsonElement(text) as? JsonObject }.getOrNull()
        require(obj != null) { "Invalid VMess JSON" }
        // Panels include nested transport settings for XHTTP.
        (obj["net"] as? JsonPrimitive)?.content?.let { checkTransport(it) }
        require("fm" !in obj) { "Unsupported VMess FinalMask (fm)" }
        require(fieldCount(text) == obj.size) { "Repeated or nested VMess field" }
        // In VMess JSON type is the header, even when the transport is omitted.
        val values = relayOptions(obj.mapValuesTo(mutableMapOf("net" to "tcp")) { (key, value) ->
            require(value is JsonPrimitive && (value.isString || key in setOf("v", "port", "aid", "heartbeatPeriod") && value.content.all(Char::isDigit) ||
                key in setOf("allowInsecure", "insecure") && value.content in setOf("false", "true", "0", "1"))) {
                "Invalid VMess ${parameter(key, (obj["id"] as? JsonPrimitive)?.content.orEmpty())}"
            }
            value.content
        }).toMutableMap()
        val name = values.remove("ps").orEmpty()
        require(values.remove("v") in listOf(null, "2")) { "Unsupported VMess version (v)" }
        require(values.remove("aid") in listOf(null, "", "0")) { "Only VMess aid 0 is supported" }
        val server = values.remove("add").orEmpty().removeSurrounding("[", "]")
        require(WgConf.hostname(server) || WgConf.ipv6(server)) { "Invalid VMess address (add)" }
        val port = values.remove("port")?.takeIf { it.all(Char::isDigit) }?.toIntOrNull()
        require(port != null && port in 1..65535) { "Invalid VMess port" }
        val id = values.remove("id").orEmpty()
        val net = checkNotNull(values.remove("net"))
        val opts = mutableMapOf("type" to net, "security" to values.remove("tls").orEmpty())
        fun take(key: String, asKey: String = key) {
            values.remove(key)?.takeIf { it.isNotEmpty() }?.let { opts[asKey] = it }
        }
        for (key in listOf("host", "sni", "fp", "alpn", "scy", "ech", "cs")) take(key)
        if (opts["security"] == "reality") {
            take("pbk")
            take("sid")
        }
        if (net == "grpc") {
            require(values.remove("mode") in GRPC_MODES) { "Unsupported gRPC mode" }
            take("authority")
        }
        take("path", if (net == "grpc") "serviceName" else "path")
        val type = values.remove("type")
        if (!type.isNullOrEmpty() && type != "none") opts[if (net == "grpc") "mode" else "headerType"] = type
        require(values.isEmpty()) { "Unsupported ${parameter(values.keys.first(), id)} in the VMess link" }
        return RelayProfile(relayName(name, id, "VMess", opts), "vmess", server, port, id, opts)
    }

    /** Round-trip every link field. Local connection options travel in a backup with keys. */
    internal fun serverLink(s: OwnServer): String {
        require(!s.keyless) { "Add this server's config again first" }
        s.ss?.linkFields?.let { p ->
            require(WgConf.hostname(p.server) || WgConf.ipv6(p.server)) { "Can't share this Shadowsocks server address" }
            require(!hasLink(p.name)) { "Choose another server name before sharing" }
            val body = if (p.shadowTls) ssLink(p) else {
                // SIP002 requires plain userinfo for AEAD-2022.
                val user = if (p.method.startsWith("2022-")) "${percent(p.method)}:${percent(p.password)}"
                    else Base64.getUrlEncoder().withoutPadding().encodeToString("${p.method}:${p.password}".toByteArray())
                "ss://$user@${ssAddress(p)}"
            }
            val link = "$body#${percent(p.name)}"
            val read = parseSs(link)
            require(read.name == p.name) { "Choose another server name before sharing" }
            require(read.password == p.password) { "Can't share this Shadowsocks password" }
            require(read == p) { "Can't share these Shadowsocks plugin settings" }
            return link
        }
        val p = requireNotNull(s.relay) { "This server has no link" }.copy(split = null, mux = null)
        checkFingerprint(p)
        val link = when {
            // VMess JSON always reads back with a transport and drops headerType=none. Keep those URI settings in a URI.
            p.protocol == "vmess" && "type" in p.options && "headerType" !in p.options -> {
                val json = buildJsonObject {
                    put("v", "2")
                    put("ps", p.name)
                    put("add", p.server)
                    put("port", p.port.toString())
                    put("id", p.credential)
                    put("aid", "0")
                    for ((k, v) in p.options) put(when (k) {
                        "type" -> "net"
                        "security" -> "tls"
                        "serviceName" -> "path"
                        "mode" -> "type"
                        else -> k
                    }, v)
                }
                "vmess://" + Base64.getEncoder().encodeToString(json.toString().toByteArray())
            }
            else -> {
                val query = p.options.entries.joinToString("&") { (k, v) ->
                    val key = if (k == "scy") "encryption" else k
                    "$key=${percent(v)}"
                }
                val login = if (p.protocol == "tuic") p.credential.substringBefore(':') + ":" + percent(p.credential.substringAfter(':'))
                    else percent(p.credential)
                "${p.protocol}://$login@${linkHost(p.server)}:${p.portText}" +
                    (if (query.isEmpty()) "" else "?$query") + "#${percent(p.name)}"
            }
        }
        val read = parseRelay(link)
        require(read.name == p.name) { "Choose another server name before sharing" }
        for ((key, value) in p.options) require(read.options[key] == value) { "Can't share ${parameter(key, p.credential)} in a server link" }
        require(read == p) { "Can't share this server's credentials" }
        return link
    }

    private fun relayName(raw: String, credential: String, fallback: String, options: Map<String, String>): String {
        val name = plain(raw)
        if ("://" in name || nameHolds(name, relaySecrets(credential, options))) return fallback
        return cleanName(name.replace("\uFFFD", ""), 40).ifEmpty { fallback } // a letter in another encoding: not shareable
    }

    // Drop panel defaults only after checking for repeated keys.
    private fun relayOptions(opts: Map<String, String>) = opts.filterNot { (key, value) ->
        when {
            value.isEmpty() && key in EMPTY_FIELDS -> true
            key == "allowInsecure" || key == "insecure" -> value == "0" || value == "false"
            key == "comment" || key == "remark" || key == "remarks" -> true
            key == "heartbeatPeriod" -> true // Optional WebSocket pings.
            // TCP without a request header never uses the panel's HTTP or gRPC defaults.
            (key == "host" || key == "path" || key == "serviceName") &&
                (opts["net"] ?: opts["type"]) in listOf(null, "tcp", "raw") -> true
            key == "spx" || key == "spiderX" -> true // Xray's crawler only.
            opts["security"] != "reality" -> false
            // These uTLS fingerprints already send a hybrid key share.
            key == "support-x25519mlkem768" -> value == "true" && opts["fp"].orEmpty() in listOf("", "chrome", "firefox", "safari")
            else -> false
        }
    }

    private fun checkTransport(type: String) {
        val xray = when (type.lowercase()) {
            "xhttp" -> "XHTTP"
            "splithttp" -> "SplitHTTP"
            "mkcp", "kcp" -> "mKCP"
            "quic" -> "QUIC"
            else -> null
        }
        require(xray == null) { "For $xray, use a separate proxy app through Proxy server." }
    }

    // Remnawave and PasarGuard repeat the link settings in fm. Accept only an exact copy.
    private fun checkHysteriaMask(fm: String, opts: Map<String, String>) {
        fun mask(interval: JsonPrimitive?) = buildJsonObject {
            if (opts["obfs"] == "salamander") putJsonArray("udp") {
                add(buildJsonObject {
                    put("type", "salamander")
                    putJsonObject("settings") { put("password", opts["obfs-password"]) }
                })
            }
            opts["mports"]?.let { ports ->
                putJsonObject("quicParams") {
                    putJsonObject("udpHop") {
                        put("ports", ports)
                        if (interval != null) put("interval", interval)
                    }
                }
            }
        }
        require(listOf(null, JsonPrimitive("30"), JsonPrimitive(30)).any { fm == mask(it).toString() }) {
            "Unsupported Hysteria2 FinalMask (fm)"
        }
    }

    // A link lists 443,5000-6000. sing-box takes inclusive ranges, including 443:443 for one port.
    private fun portRanges(ports: String, field: String = ""): List<IntRange> {
        val error = "Invalid Hysteria2 ports$field"
        require(ports.length <= MAX_LINK) { error }
        var count = 0
        return ports.split(',').map { range ->
            val start = range.substringBefore('-').toIntOrNull()
            val end = range.substringAfter('-').toIntOrNull()
            require(range.all { it in '0'..'9' || it == '-' } && start != null && end != null && start in 1..65535 && end in start..65535) { error }
            // sing-quic expands the ranges into a list.
            count += end - start + 1
            require(count <= 65535) { "Too many Hysteria2 ports$field" }
            start..end
        }
    }

    private fun validPassword(value: String) = value.length in 1..1024 && value.none { it.isISOControl() || it == '\uFFFD' }

    /** Consume only settings the engine gets. The same check applies to a server coming from a backup. */
    fun relayOutbound(tag: String, p: RelayProfile): JsonObject = buildJsonObject {
        val trojan = p.protocol == "trojan"
        val vmess = p.protocol == "vmess"
        val tuic = p.protocol == "tuic"
        val hysteria = p.protocol == "hysteria2"
        require(p.protocol in RELAY_KINDS) { "Unsupported server link" }
        require(p.ports == null || hysteria) { "Only Hysteria2 supports port hopping" }
        WgConf.checkEndpoint(if (':' in p.server) "[${p.server}]:${p.port}" else "${p.server}:${p.port}")
        require(Addr.linkServer(p.server)) { Addr.LINK_SERVER }
        val opts = p.options.toMutableMap()
        require(opts.entries.sumOf { it.key.length + it.value.length } <= MAX_LINK) { "That server link is too long" }
        put("type", p.protocol)
        put("tag", tag)
        put("server", p.server)
        if (p.ports == null) put("server_port", p.port)
        else putJsonArray("server_ports") {
            val ranges = portRanges(p.ports)
            require(ranges.first().first == p.port) { "Invalid Hysteria2 ports" }
            ranges.forEach { add("${it.first}:${it.last}") }
        }
        require(p.mux == null || p.canMux) { "Turn off multiplex for this server link" }
        multiplex(p.mux)
        if (p.quic || p.protocol == "anytls") {
            for (key in listOf("allowInsecure", "allow_insecure", "insecure")) {
                require(key !in opts) { "$key isn't supported. Use a link with certificate checks." }
            }
            if (tuic) {
                val id = p.credential.substringBefore(':')
                val password = p.credential.substringAfter(':', "")
                require(UUID.matches(id) && validPassword(password)) { "Use a TUIC v5 link with a UUID and password" }
                put("uuid", id.lowercase())
                put("password", password)
                opts.remove("congestion_control")?.let {
                    require(it in setOf("cubic", "new_reno", "bbr")) { "Choose cubic, new_reno or bbr for congestion_control" }
                    if (it != "cubic") put("congestion_control", it)
                }
                opts.remove("udp_over_stream")?.let {
                    require(it == "1" || it == "true") { "Invalid udp_over_stream" }
                    require("udp_relay_mode" !in opts) { "Choose either udp_relay_mode or udp_over_stream" }
                    put("udp_over_stream", true)
                }
                opts.remove("udp_relay_mode")?.let {
                    require(it == "native" || it == "quic") { "Choose native or quic for udp_relay_mode" }
                    if (it == "quic") put("udp_relay_mode", it)
                }
                opts.putIfAbsent("alpn", "h3")
            } else {
                require(validPassword(p.credential)) { "Invalid ${p.kind} password" }
                put("password", p.credential)
            }
            require("pinSHA256" !in opts) { "Unsupported certificate pin (pinSHA256)" }
            val sni = opts.remove("sni") ?: p.server
            require(WgConf.hostname(sni) || WgConf.ipv6(sni)) { "Invalid or missing sni" }
            putJsonObject("tls") {
                put("enabled", true)
                put("server_name", sni)
                splitHello(p, sni)
                if (!hysteria) {
                    if (!tuic) opts.remove("fp")?.let { fp ->
                        require(fp in FINGERPRINTS) { "Unsupported fp (TLS fingerprint)" }
                        require(fp !in setOf("android", "randomized") || "alpn" !in opts) { "This fp can't be used with alpn" }
                        putJsonObject("utls") { put("enabled", true); put("fingerprint", fp) }
                    }
                    opts.remove("alpn")?.let {
                        val protocols = it.split(',')
                        require(protocols.all { a -> a.length in 1..255 && a.all { c -> c in '!'..'~' } }) { "Invalid alpn" }
                        putJsonArray("alpn") { protocols.forEach { a -> add(a) } }
                    }
                }
            }
            if (hysteria) for (key in listOf("up", "down")) {
                val value = opts.remove("${key}mbps") ?: continue
                val rate = value.toIntOrNull()
                require(rate != null && rate >= 0) { "Invalid ${key}mbps" }
                if (rate > 0) put("${key}_mbps", rate)
            }
            if (hysteria && "obfs" in opts) {
                val obfs = opts.remove("obfs")
                require(obfs == "salamander" || obfs == "gecko") { "Unsupported obfs. Use salamander or gecko." }
                val secret = opts.remove("obfs-password").orEmpty()
                require(validPassword(secret)) { "Invalid or missing obfs-password" }
                putJsonObject("obfs") {
                    put("type", obfs)
                    put("password", secret)
                    if (obfs == "gecko") {
                        val min = (opts.remove("minPacketSize") ?: "512").toIntOrNull()
                        val max = (opts.remove("maxPacketSize") ?: "1200").toIntOrNull()
                        require(min != null && max != null && min in 1..2048 && max in min..2048) { "Invalid minPacketSize or maxPacketSize" }
                        put("min_packet_size", min)
                        put("max_packet_size", max)
                    }
                }
            }
            require("obfs-password" !in opts) { "Unsupported obfs-password in the server link" }
            require(opts.isEmpty()) {
                val key = parameter(opts.keys.first(), linkPassword(p.credential), p.options["obfs-password"], p.credential.substringBefore(':').takeIf { tuic })
                "Unsupported $key in the server link"
            }
            return@buildJsonObject
        }
        val type = when (val network = opts.remove("type")) {
            null -> "tcp"
            "h2" -> "http"
            "websocket" -> "ws"
            else -> network
        }
        checkTransport(type)
        require(type in setOf("tcp", "raw", "ws", "grpc", "httpupgrade", "http")) {
            if (vmess) "Unsupported VMess transport (net)" else "Unsupported transport type"
        }
        require(opts.remove("headerType") in listOf(null, "none")) { "Unsupported headerType" }
        for (key in listOf("allowInsecure", "insecure")) {
            require(key !in opts) { "$key isn't supported. Use a link with certificate checks." }
        }
        val security = opts.remove("security")
        val reality = security == "reality"
        require(reality || security == "tls" || trojan && security == null) {
            if (vmess) "VMess security (tls) must be TLS or REALITY" else "${p.kind} security must be TLS or REALITY"
        }
        val tcp = type == "tcp" || type == "raw"
        val http2 = type == "grpc" || type == "http"
        require(!reality || tcp || type == "grpc") { "REALITY needs TCP or gRPC" }
        if (trojan) {
            require(validPassword(p.credential)) { "Invalid Trojan password" }
            put("password", p.credential)
        } else {
            require(UUID.matches(p.credential)) { if (vmess) "Invalid VMess UUID (id)" else "Invalid VLESS UUID" }
            put("uuid", p.credential.lowercase())
            if (vmess) {
                val cipher = opts.remove("scy") ?: "auto"
                require(cipher in setOf("auto", "aes-128-gcm", "chacha20-poly1305")) { "Unsupported VMess encryption (scy)" }
                // With TLS, sing-box turns auto into zero, which Xray refuses.
                put("security", if (cipher == "auto") "aes-128-gcm" else cipher)
            } else {
                require(opts.remove("encryption") in listOf(null, "none")) { "Only VLESS encryption=none is supported" }
                // In Xray the suffix only lets the client send UDP 443.
                val flow = opts.remove("flow").orEmpty().removeSuffix("-udp443")
                require(flow.isEmpty() || flow == "xtls-rprx-vision" && tcp) { "Unsupported flow. Vision needs TCP." }
                if (flow.isNotEmpty()) put("flow", flow)
            }
        }
        val host = if (!tcp && type != "grpc") opts.remove("host") else null
        val hosts = if (type == "http") host?.split(',') else null
        val hostName = if (type == "ws" && host != null && ':' in host) {
            require(runCatching { WgConf.checkEndpoint(host) }.isSuccess) { "Invalid host" }
            host.substringBeforeLast(':').removeSurrounding("[", "]")
        } else {
            require(host == null || (hosts ?: listOf(host)).all(WgConf::hostname)) { "Invalid host" }
            host
        }
        val sni = opts.remove("sni") ?: when {
            reality -> p.server
            hostName != null && TLS_DOMAIN.matches(hostName) -> hostName
            hosts != null -> p.server
            TLS_DOMAIN.matches(p.server) -> p.server
            else -> hostName ?: p.server
        }
        putJsonObject("tls") {
            put("enabled", true)
            require(if (reality) WgConf.hostname(sni) && sni.any(Char::isLetter) else WgConf.hostname(sni) || WgConf.ipv6(sni)) { "Invalid or missing sni" }
            put("server_name", sni)
            splitHello(p, sni)
            val fp = opts.remove("fp") ?: "chrome"
            // Xray calls standard TLS without a browser fingerprint "unsafe". Certificate checks stay on.
            if (fp == "unsafe") {
                require(!reality) { "REALITY needs a browser fp" }
                opts.remove("cs")?.let { cs ->
                    val suites = cs.split(':').map { it.trim() }
                    require(suites.all(TLS_SUITE::matches)) { "Unsupported TLS cipher suite (cs)" }
                    putJsonArray("cipher_suites") { suites.forEach { add(it) } }
                }
            } else {
                require(fp in FINGERPRINTS) { "Unsupported fp (TLS fingerprint)" }
                require(fp != "android" || !reality) { "This fp can't be used with REALITY" }
                require(fp !in setOf("android", "randomized") || !http2 && "alpn" !in opts) { "This fp can't be used with HTTP/2, gRPC or alpn" }
                putJsonObject("utls") { put("enabled", true); put("fingerprint", fp) }
            }
            // These REALITY presets already advertise the panel's default list.
            if (reality && fp in listOf("chrome", "firefox", "safari")) opts.remove("alpn", "h2,http/1.1")
            opts.remove("alpn")?.let {
                val protocols = it.split(',')
                // Panels advertise the server's list. Offer only protocols this transport can speak.
                val required = if (http2) "h2" else "http/1.1"
                require(!reality && protocols.all { a -> a == "h2" || a == "http/1.1" } &&
                    (tcp || required in protocols)) { "Unsupported alpn for this transport" }
                putJsonArray("alpn") { if (tcp) protocols.forEach { a -> add(a) } else add(required) }
            }
            opts.remove("ech")?.let { encoded ->
                // Xray's inline ECHConfigList is the payload of sing-box's PEM block.
                val data = runCatching { Base64.getDecoder().decode(encoded) }.getOrNull()
                require(!reality && data != null && data.size > 6 &&
                    (data[0].toUByte().toInt() * 256 + data[1].toUByte().toInt()) == data.size - 2) {
                    "Use an inline ech configuration with TLS"
                }
                require(fp in listOf("chrome", "firefox", "unsafe")) { "Use standard TLS or a Chrome or Firefox fp for ech" }
                putJsonObject("ech") {
                    put("enabled", true)
                    put("config", "-----BEGIN ECH CONFIGS-----\n${Base64.getEncoder().encodeToString(data)}\n-----END ECH CONFIGS-----")
                }
            }
            if (reality) {
                val key = opts.remove("pbk").orEmpty()
                val sid = opts.remove("sid").orEmpty()
                require(key.length == 43 && runCatching { Base64.getUrlDecoder().decode(key).size == 32 }.getOrDefault(false)) { "Invalid or missing REALITY pbk" }
                require(sid.matches(Regex("([0-9a-fA-F]{2}){0,8}"))) { "Invalid REALITY sid" }
                putJsonObject("reality") { put("enabled", true); put("public_key", key); put("short_id", sid) }
            }
        }
        if (!tcp) putJsonObject("transport") {
            put("type", type)
            if (type == "grpc") {
                require(opts.remove("mode") in GRPC_MODES) { "Unsupported gRPC mode" }
                // The built-in gRPC client always sends the TLS name and port. Marzban writes the name alone.
                val authority = if (':' in sni) "[$sni]:${p.port}" else "$sni:${p.port}"
                require(opts.remove("authority") in listOf(null, authority, sni)) { "Unsupported gRPC authority" }
                if (vmess) require(opts.remove("host") in listOf(null, authority, sni)) { "Unsupported gRPC host (authority)" }
                val service = opts.remove("serviceName").orEmpty()
                require(service.matches(Regex("[A-Za-z0-9_.-]*"))) { "Unsupported gRPC serviceName" }
                put("service_name", service)
            } else {
                var path = opts.remove("path") ?: "/"
                if (type == "ws" && "?ed=" in path) {
                    val ed = path.substringAfter("?ed=")
                    val size = ed.toLongOrNull()
                    require(ed.all { it in '0'..'9' } && size != null && size in 0..UInt.MAX_VALUE.toLong()) { "Unsupported WebSocket path (ed)" }
                    path = path.substringBefore("?ed=")
                    if (size > 0) {
                        put("max_early_data", size)
                        put("early_data_header_name", "Sec-WebSocket-Protocol")
                    }
                }
                if ((type == "ws" || type == "httpupgrade") && !path.startsWith('/')) path = "/$path"
                // Xray takes the HTTPUpgrade path literally. sing-box expects an escaped path.
                if (type == "httpupgrade") path = path.replace("%", "%25")
                require(path.startsWith('/') && path.none { it.isISOControl() || it in "?#" || it == '\uFFFD' } &&
                    runCatching { unpercent(path) }.isSuccess) { "Unsupported path" }
                put("path", path)
                if (type == "ws") putJsonObject("headers") { put("Host", host ?: if (':' in sni) "[$sni]" else sni) }
                else if (hosts != null) putJsonArray("host") { hosts.forEach { add(it) } }
                else if (host != null) put("host", host)
            }
        }
        require(opts.isEmpty()) { "Unsupported ${parameter(opts.keys.first(), p.credential)} in the server link" }
    }
}
