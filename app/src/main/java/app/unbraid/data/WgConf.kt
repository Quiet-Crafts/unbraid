package app.unbraid.data

/** Parses a wg-quick style .conf (one peer). Throws IllegalArgumentException with a readable reason. */
object WgConf {
    private val KEY = Regex("[A-Za-z0-9+/]{43}=")
    private val RANGE = listOf("ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts")
    private val AMNEZIA = listOf("Jc", "Jmin", "Jmax", "I1", "I2", "I3", "I4", "I5",
        "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "HeaderProtectionKey", "RandomTrailers", "DisableCookies") + RANGE
    private val UNSUPPORTED = listOf("AdvancedSecurity", "RelayKey", "RelayPath", "Itime")
    private val FIELDS = (AMNEZIA + UNSUPPORTED).associateBy { it.lowercase() }
    private val EXTRA = Regex("[ishj][0-9]{1,3}")
    private val INTERVAL = Regex("[0-9]+(-[0-9]+)?")
    private val TAG = Regex("""<(?:b (?:0x)?([0-9a-fA-F]+)|r[cd]? ([0-9]+)|t)>[ \t]*""")

    /** Only the five signature tags that make a packet by themselves. Check its size before allocating any bytes. */
    private fun signature(s: String): Boolean {
        var pos = 0
        var size = 0
        while (pos < s.length) {
            val tag = TAG.matchAt(s, pos) ?: return false
            val hex = tag.groupValues[1]
            if (hex.length % 2 != 0) return false
            size += when {
                hex.isNotEmpty() -> hex.length / 2
                tag.groupValues[2].isNotEmpty() -> tag.groupValues[2].toIntOrNull()?.takeIf { it in 1..1400 } ?: return false
                else -> 4
            }
            if (size > 1400) return false
            pos = tag.range.last + 1
        }
        return size > 0
    }

    internal fun checkAmnezia(fields: Map<String, String>) {
        if (fields.isEmpty()) return
        fun number(k: String, max: Int): Int {
            val v = fields[k] ?: return 0
            require(v.all { it in '0'..'9' } && v.toIntOrNull() in 0..max) { "Invalid AmneziaWG $k" }
            return v.toInt()
        }
        val count = number("Jc", 128)
        val min = number("Jmin", 1400)
        val max = number("Jmax", 1400)
        require(count == 0 || min > 0) { "AmneziaWG needs Jmin with Jc" }
        require(min <= max) { "AmneziaWG Jmax must be at least Jmin" }
        // The handshake, response and cookie must each fit in 1400 bytes. S4 comes off the tunnel MTU.
        number("S1", 1400 - 148)
        number("S2", 1400 - 92)
        number("S3", 1400 - 64)
        number("S4", 256)
        fun interval(k: String, v: String, bounds: LongRange): LongRange {
            val lo = v.substringBefore('-').toLongOrNull()
            val hi = v.substringAfter('-').toLongOrNull()
            require(INTERVAL.matches(v) && lo != null && hi != null && lo <= hi && lo in bounds && hi in bounds) { "Invalid AmneziaWG $k" }
            return lo..hi
        }
        val headers = (1..4).map { i -> interval("H$i", fields["H$i"] ?: i.toString(), 0L..0xffffffffL) }
        for (i in headers.indices) for (j in 0 until i) {
            require(headers[i].first !in headers[j] && headers[j].first !in headers[i]) { "AmneziaWG H${j + 1} and H${i + 1} overlap" }
        }
        for ((k, v) in fields) {
            require(k !in UNSUPPORTED) { "AmneziaWG $k isn't supported" }
            require(k in AMNEZIA || k == "PersistentKeepalive") { "Unknown AmneziaWG setting" }
            when (k) {
                "HeaderProtectionKey" -> {
                    require(validWgKey(v) && java.util.Base64.getDecoder().decode(v).any { it.toInt() != 0 }) { "Invalid AmneziaWG $k" }
                    for (i in 1..4) require((fields["S$i"]?.toIntOrNull() ?: 0) >= 12) { "AmneziaWG $k needs S$i of at least 12" }
                }
                "RandomTrailers", "DisableCookies" -> require(v.lowercase() in listOf("on", "off", "true", "false", "1", "0")) { "Invalid AmneziaWG $k" }
                "ContentPaddingAddition" -> interval(k, v, 0L..65535L)
                "PersistentKeepalive", in RANGE -> interval(k, v, 1L..65535L)
                else -> if (k.startsWith("I")) require(signature(v)) { "Invalid AmneziaWG $k" }
            }
        }
    }

    /** Provider sign-in keeps the account keys and builds its own peers. It cannot keep an imported disguise. */
    internal fun provider(text: String, name: String) = parse(text, name).also {
        require(it.amnezia.isEmpty()) { "Use Import a config file for AmneziaWG" }
    }

    private const val BAD_RANGE = "Invalid AllowedIPs range in the config"
    private val LABEL = Regex("[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")

    /**
     * Throws unless [endpoint] is `host:port` with a DNS name or an IPv4 address, or `[IPv6]:port`: what the engine
     * reads as an address or a name to look up. Neither part is quoted in the error. Nothing is looked up here.
     */
    internal fun checkEndpoint(endpoint: String) {
        val (host, port) = if (endpoint.startsWith("[")) {
            val close = endpoint.indexOf(']')
            require(close > 0 && endpoint.startsWith("]:", close)) { "Endpoint needs a host and a port" }
            require(ipv6(endpoint.substring(1, close))) { "Endpoint has an invalid host" }
            "" to endpoint.substring(close + 2)
        } else {
            require(':' in endpoint) { "Endpoint needs a host and a port" }
            endpoint.substringBeforeLast(':') to endpoint.substringAfterLast(':')
        }
        require(port.isNotEmpty() && port.all { it in '0'..'9' } && port.toIntOrNull() in 1..65535) { "Endpoint needs a host and a port" }
        require(endpoint.startsWith("[") || hostname(host)) { "Endpoint has an invalid host" }
    }

    /** A dotted IPv4 address, or a DNS name (an all-numeric one is no name, so it must be a valid address). */
    internal fun hostname(h: String): Boolean = when {
        h.isEmpty() || h.length > 253 -> false
        h.all { it in '0'..'9' || it == '.' } -> app.unbraid.vpn.Compiler.ipv4(h) != null
        else -> h.removeSuffix(".").split('.').all(LABEL::matches)
    }

    /** An IPv6 address in text form, with or without `::` and a dotted IPv4 tail; no zone. */
    internal fun ipv6(h: String): Boolean {
        val colon = h.lastIndexOf(':')
        if (colon < 0 || h.length > 45) return false
        val tail = h.substring(colon + 1)
        val s = if ('.' in tail) {
            if (tail.any { it !in '0'..'9' && it != '.' } || app.unbraid.vpn.Compiler.ipv4(tail) == null) return false
            h.substring(0, colon + 1) + "0:0"
        } else h
        val halves = s.split("::")
        if (halves.size > 2) return false
        val groups = halves.flatMap { if (it.isEmpty()) emptyList() else it.split(':') }
        if (groups.any { g -> g.length !in 1..4 || g.any { it !in '0'..'9' && it.lowercaseChar() !in 'a'..'f' } }) return false
        return if (halves.size == 2) groups.size <= 7 else groups.size == 8
    }

    fun parse(raw: String, name: String): WgPeer {
        val text = raw.removePrefix("\uFEFF") // a byte-order mark some editors write first
        require(text.length <= 16_384) { "That file is too large for a WireGuard config" }
        require(Regex("(?im)^\\s*\\[peer]").findAll(text).count() == 1) { "Config must have exactly one [Peer]" }
        val kv = mutableMapOf<String, String>()
        val awg = mutableMapOf<String, String>()
        var section = ""
        for (l in text.lineSequence()) {
            val line = l.substringBefore('#').trim()
            if (line.startsWith("[")) { section = line.lowercase(); continue }
            val k = line.substringBefore('=', line.takeWhile { !it.isWhitespace() }).filterNot(Char::isWhitespace).lowercase()
            if (k.isEmpty()) continue
            val v = line.substringAfter('=').trim()
            val field = FIELDS[k.replace("_", "").replace("-", "")]
            if (field == null && EXTRA.matches(k)) throw IllegalArgumentException("AmneziaWG ${k.uppercase()} isn't supported")
            if (field != null) {
                require('=' in line) { "Invalid AmneziaWG $field" }
                require(field in AMNEZIA) { "AmneziaWG $field isn't supported" }
                require(section == "[interface]") { "AmneziaWG $field belongs in [Interface]" }
                // Older Amnezia exports leave unused signature lines empty.
                if (field.startsWith("I") && v.isEmpty()) continue
                require(awg.put(field, v) == null) { "More than one AmneziaWG $field" }
                continue
            }
            if ('=' !in line) continue
            val key = "$section.$k"
            kv[key] = kv[key]?.let { "$it,$v" } ?: v
        }
        // A disabled timing range uses the device default. Keep numeric padding for backup round trips.
        for (k in RANGE) {
            val v = awg[k]?.lowercase() ?: continue
            if (v == "(off)" || v == "off" || k != "ContentPaddingAddition" && (v == "0" || v == "0-0")) awg.remove(k)
        }
        val keepalive = kv["[peer].persistentkeepalive"]?.let { v ->
            when {
                v.lowercase() in listOf("off", "(off)", "0-0") -> 0
                '-' in v -> {
                    awg["PersistentKeepalive"] = v
                    null
                }
                else -> v.toIntOrNull()?.takeIf { it in 0..65535 } ?: throw IllegalArgumentException("Invalid PersistentKeepalive in the config")
            }
        }
        checkAmnezia(awg)
        fun need(k: String) = kv[k] ?: throw IllegalArgumentException("Missing ${k.substringAfter('.')} in the config")
        fun list(k: String) = kv[k].orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        // wg-quick splits both address and DNS at spaces too ("10.0.0.2/32 10.0.0.4/32").
        fun spaced(k: String) = list(k).flatMap { it.split(Regex("\\s+")).filter(String::isNotEmpty) }
        // A bad key is named by its field and never quoted.
        fun key(k: String, field: String) = need(k).also { require(KEY.matches(it) && validWgKey(it)) { "Invalid $field in the config" } }
        val endpoint = need("[peer].endpoint")
        checkEndpoint(endpoint)
        val address = spaced("[interface].address").filter { ':' !in it }.map { if ('/' in it) it else "$it/32" }
        // The engine refuses a whole setup over one bad address, so each is checked here (IPv4 only: IPv6 is dropped).
        require(address.all { app.unbraid.vpn.Compiler.ipv4(it) != null }) { "Invalid Address in the config" }
        val allowed = list("[peer].allowedips").filter { ':' !in it }
        // The range is not quoted: what was pasted into the wrong line could be a key or a password.
        allowed.forEach { require(app.unbraid.vpn.Compiler.ipv4(it) != null) { BAD_RANGE } }
        return WgPeer(
            name = name,
            amnezia = awg,
            privateKey = key("[interface].privatekey", "PrivateKey"),
            // A bare "10.0.0.2" is a host address; the engine needs the prefix.
            address = address
                .ifEmpty { throw IllegalArgumentException("Config has no IPv4 address") },
            publicKey = key("[peer].publickey", "PublicKey"),
            presharedKey = kv["[peer].presharedkey"]?.also { require(KEY.matches(it) && validWgKey(it)) { "Invalid PresharedKey in the config" } },
            endpoint = endpoint,
            allowedIps = allowed.ifEmpty { throw IllegalArgumentException("Config has no IPv4 AllowedIPs") },
            dns = spaced("[interface].dns").filter { app.unbraid.vpn.Compiler.ipv4(it)?.second == 32 && '/' !in it },
            mtu = kv["[interface].mtu"]?.toIntOrNull()?.coerceIn(1280, 1500) ?: 1420,
            keepalive = keepalive,
        )
    }

    /** [p] as a wg-quick config that [parse] reads back to [p] (its name aside). */
    fun text(p: WgPeer) = buildString {
        append("[Interface]\nPrivateKey = ${p.privateKey}\nAddress = ${p.address.joinToString(", ")}\n")
        if (p.dns.isNotEmpty()) append("DNS = ${p.dns.joinToString(", ")}\n")
        checkAmnezia(p.amnezia)
        for ((k, v) in p.amnezia) if (k != "PersistentKeepalive") append("$k = $v\n")
        append("MTU = ${p.mtu}\n[Peer]\nPublicKey = ${p.publicKey}\n")
        p.presharedKey?.let { append("PresharedKey = $it\n") }
        append("Endpoint = ${p.endpoint}\nAllowedIPs = ${p.allowedIps.joinToString(", ")}\n")
        (p.amnezia["PersistentKeepalive"] ?: p.keepalive)?.let { append("PersistentKeepalive = $it\n") }
    }

    /** Whether the ranges together cover IPv4. Null means a malformed range. */
    internal fun fullTunnel(p: WgPeer): Boolean? {
        var covered = 0L // every address below this is in some range
        p.allowedIps.map {
            val (a, len) = app.unbraid.vpn.Compiler.ipv4(it) ?: return null
            val start = a and (0xFFFFFFFFL shl (32 - len) and 0xFFFFFFFFL)
            start to start + (1L shl (32 - len))
        }.sortedBy { it.first }.forEach { (start, end) -> if (start <= covered) covered = maxOf(covered, end) }
        return covered >= 1L shl 32
    }

    /**
     * Throws unless [p] sends all IPv4 traffic through its peer, as a route (an app's exit) must: 0.0.0.0/0, or ranges
     * that together cover every address (0.0.0.0/1 and 128.0.0.0/1). Subnet-only profiles belong under Home.
     */
    fun requireFullTunnel(p: WgPeer) {
        require(fullTunnel(p) ?: throw IllegalArgumentException(BAD_RANGE)) {
            if (p.allowedIps.any { it.startsWith("0.0.0.0/") || it.startsWith("1.0.0.0/") }) "This config leaves out some addresses (private ranges, for example). Use a config whose AllowedIPs is 0.0.0.0/0 for an app's exit"
            else "This config only reaches ${p.allowedIps.joinToString(", ")}; import it under Settings → Local & home access → Home WireGuard tunnel instead"
        }
    }
}

private val WG_KEY = Regex("[A-Za-z0-9+/]{43}=")

/** A WireGuard key as the engine reads it: 32 bytes in padded standard Base64 (it refuses one without the final `=`). */
internal fun validWgKey(k: String) = WG_KEY.matches(k) && runCatching { java.util.Base64.getDecoder().decode(k).size == 32 }.getOrDefault(false)
