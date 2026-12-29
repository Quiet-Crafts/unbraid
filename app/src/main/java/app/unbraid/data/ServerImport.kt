package app.unbraid.data

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private typealias Fields = MutableMap<String, JsonElement>
private typealias Options = MutableMap<String, String>

/** Read individual servers only. Never apply the rest of a client's config to this phone. */
internal object ServerImport {
    private const val JSON = "Check the server list in the JSON file."
    private const val YAML = "Use a proxies list with simple YAML maps and lists, without anchors."
    private const val CHECK = "Check the server address, sign-in details and connection settings."
    private const val TLS = "Use a server with TLS and certificate checks or REALITY."
    private const val TRANSPORT = "Use TCP, WebSocket, gRPC, HTTP/2 or HTTPUpgrade."
    private const val PLUGIN = "Use a supported Shadowsocks plugin and check its settings."
    private const val LIMIT = "Import up to 200 servers at a time."
    private val skip = setOf("selector", "urltest", "url-test", "direct", "freedom", "block", "blackhole", "dns", "reject")

    private class Problem(message: String) : IllegalArgumentException(message)
    private fun refuse(message: String = CHECK): Nothing = throw Problem(message)

    fun read(text: String): List<Manual.ServerLine>? {
        require(text.length <= Manual.MAX_LIST && text.toByteArray().size <= Manual.MAX_LIST) {
            "Choose a server list of at most 800 KiB."
        }
        val s = text.removePrefix("\uFEFF").trim()
        val rows = mutableListOf<Manual.ServerLine>()
        fun add(parse: () -> OwnServer) {
            require(rows.size < 200) { LIMIT }
            val n = rows.size + 1
            rows += try {
                Manual.ServerLine(n, parse())
            } catch (e: IllegalArgumentException) {
                // A library error may quote keys, passwords or even the entire input.
                Manual.ServerLine(n, null, if (e is Problem) e.message else CHECK)
            }
        }
        fun clash(proxies: JsonArray) {
            for (item in proxies) if (item.kind("type") !in skip) add { proxy(item.fields(), true) }
        }
        if (!s.startsWith('{') && !s.startsWith('[')) {
            clash(Yaml(s).proxies() ?: return null)
            return rows
        }
        if (s.startsWith("[Interface]", true) || s.startsWith("[Peer]", true)) return null
        val root = json(s)
        val configs = root as? JsonArray
        val single = root as? JsonObject
        when {
            configs != null -> {
                if (configs.none { it is JsonObject && "outbounds" in it }) return null
                for (cfg in configs) {
                    val out = (cfg as? JsonObject)?.get("outbounds") as? JsonArray
                    val candidates = out?.filterNot { it.kind("protocol") in skip }
                    if (candidates?.isEmpty() == true) continue
                    add {
                        val server = candidates?.singleOrNull() ?: refuse("Export one server per Xray config.")
                        xray(server.fields(), cfg.kind("remarks"))
                    }
                }
            }
            single == null -> return null
            "outbounds" in single || "endpoints" in single -> {
                for (item in single.array("outbounds")) {
                    if (item.kind("protocol") in skip || item.kind("type") in skip) continue
                    add {
                        if (item is JsonObject && "protocol" in item) xray(item.fields(), single.kind("remarks"))
                        else proxy(item.fields(), false)
                    }
                }
                for (item in single.array("endpoints")) if (item.kind("type") == "wireguard") add { wireGuard(item.fields()) }
            }
            "proxies" in single -> clash(single.array("proxies"))
            single["servers"] is JsonArray && ("version" in single || single.array("servers").any { it is JsonObject && "method" in it }) -> {
                require(single.kind("version") in listOf("", "1")) { "Use a version 1 SIP008 server list." }
                for (item in single.array("servers")) add {
                    val f = item.fields()
                    val ss = shadowsocks(f, f.take("remarks"), f.take("server"), checkedPort(f.take("server_port")), false, null)
                    f.finish("id")
                    ss
                }
            }
            else -> return null
        }
        return rows
    }

    /** JsonObject keeps only the last copy of a key. Don't lose a security setting this way. */
    private fun json(s: String): JsonElement {
        var depth = 0
        var fields = 0
        var quoted = false
        var escaped = false
        for (c in s) {
            if (escaped) escaped = false
            else if (quoted && c == '\\') escaped = true
            else if (c == '"') quoted = !quoted
            else if (!quoted) when (c) {
                '{', '[' -> require(++depth <= 32) { JSON }
                '}', ']' -> require(--depth >= 0) { JSON }
                ':' -> fields++
            }
        }
        val value = try { Json.parseToJsonElement(s) } catch (_: IllegalArgumentException) { throw IllegalArgumentException(JSON) }
        fun count(e: JsonElement): Int = when (e) {
            is JsonObject -> e.size + e.values.sumOf { count(it) }
            is JsonArray -> e.sumOf { count(it) }
            else -> 0
        }
        require(count(value) == fields) { "Use each setting only once in the JSON file." }
        return value
    }

    private fun JsonObject.array(key: String) = if (key in this) this[key] as? JsonArray ?: refuse(JSON) else JsonArray(emptyList())
    private fun JsonElement.kind(key: String) = ((this as? JsonObject)?.get(key) as? JsonPrimitive)?.content.orEmpty()
    private fun JsonElement.fields() = (this as? JsonObject)?.toMutableMap() ?: refuse()
    private fun JsonElement.scalar() = if (this is JsonPrimitive && this != JsonNull) content else refuse()
    private fun Fields.take(key: String) = remove(key)?.scalar().orEmpty()
    private fun Fields.obj(key: String): Fields = remove(key)?.fields() ?: mutableMapOf()
    private fun Fields.one(key: String) = (remove(key) as? JsonArray)?.singleOrNull()?.fields()
        ?: refuse("Use one server and one account per entry.")
    private fun Fields.list(key: String): List<String> = when (val v = remove(key)) {
        null -> emptyList()
        is JsonArray -> v.map { it.scalar() }
        else -> listOf(v.scalar())
    }
    private fun Fields.flag(key: String, default: Boolean = false): Boolean = when (remove(key)?.scalar()) {
        null -> default
        "true", "1" -> true
        "false", "0" -> false
        else -> refuse()
    }

    // Consume every connection setting. Only the named display, test and tuning fields may remain.
    private fun Fields.finish(vararg ignored: String) {
        for (key in keys) if (key !in ignored) refuse(when (key) {
            "detour", "dialer-proxy", "dialerProxy", "proxySettings" -> "Choose a server that connects without another proxy."
            "fingerprint", "pinSHA256", "certificate", "certificate_public_key_sha256", "pinnedPeerCertificateChainSha256",
            "pinnedPeerCertificatePublicKeySha256" -> "This app can't keep the certificate pin. Use the original client."
            "insecure", "allowInsecure", "skip-cert-verify", "security", "tls" -> TLS
            "transport", "flow", "network" -> TRANSPORT
            "plugin", "plugin_opts", "plugin-opts" -> PLUGIN
            else -> "This server has settings the app can't keep. Use the original client."
        })
    }

    private fun Options.option(key: String, value: String) {
        if (value.isNotEmpty() && put(key, value) != null) refuse("Use each server setting only once.")
    }

    private fun host(value: String): String {
        val h = value.removeSurrounding("[", "]")
        return when {
            WgConf.hostname(h) -> h
            WgConf.ipv6(h) -> "[$h]"
            else -> refuse()
        }
    }

    private fun encode(value: String) = Http.enc(value).replace("+", "%20")

    // A leading zero can mean octal in the original config. Check each end of a port range too.
    private fun checkedPort(value: String): String {
        if (value.split(',', ':', '-').any { it.length > 1 && it.startsWith('0') }) refuse()
        return value
    }

    /** Use the link reader for validation, defaults, name redaction and port ranges. */
    private fun relay(type: String, name: String, server: String, port: String, login: String, q: Options, mux: String? = null): OwnServer {
        if (port.isEmpty() || port.any { it !in '0'..'9' && (type != "hysteria2" || it !in ",:-") }) refuse()
        if (q["flow"] !in listOf(null, "xtls-rprx-vision", "xtls-rprx-vision-udp443")) refuse("Use VLESS with Vision or no flow.")
        val query = q.entries.joinToString("&") { (k, v) -> "$k=${encode(v)}" }
        val p = Manual.parseRelay("$type://${encode(login)}@${host(server)}:$port?$query#${encode(name)}")
        if (mux != null && !p.canMux) refuse("Turn off multiplex for this server.")
        return OwnServer("", relay = p.copy(mux = mux))
    }

    private fun proxy(f: Fields, clash: Boolean): OwnServer {
        val type = f.take("type")
        val name = f.take(if (clash) "name" else "tag")
        val server = f.take("server")
        var port = checkedPort(f.take(if (clash) "port" else "server_port"))
        if (!f.flag("udp", true)) refuse("Choose a server that also carries UDP.")
        val m = f.obj(if (clash) "smux" else "multiplex")
        val mux = if (m.flag("enabled")) {
            val protocol = m.take("protocol")
            if (clash || protocol !in Manual.MUXES || m.flag("padding")) refuse("Use sing-box multiplex with h2mux, smux or yamux.")
            m.finish("max_connections", "min_streams", "max_streams")
            protocol
        } else null
        if (type == "ss" || type == "shadowsocks") {
            val ss = shadowsocks(f, name, server, port, clash, mux)
            f.finish("icon", "url", "test-url", "tfo", "tcp_fast_open")
            return ss
        }
        if (type !in RELAY_KINDS) refuse("Choose a supported server type.")
        val q = mutableMapOf<String, String>()
        val stream = type in listOf("vless", "vmess", "trojan")
        val tls = if (clash) f else f.obj("tls")
        var standardTls = false
        if (clash) {
            if (!f.flag("tls", type != "vless" && type != "vmess") || f.flag("skip-cert-verify") || f.flag("disable-sni")) refuse(TLS)
            q.option("sni", f.take("servername"))
            q.option("sni", f.take("sni"))
            q.option("fp", f.take("client-fingerprint"))
        } else {
            if (!tls.flag("enabled") || tls.flag("insecure") || tls.flag("disable_sni")) refuse(TLS)
            q.option("sni", tls.take("server_name"))
            val utls = tls.obj("utls")
            if (utls.flag("enabled")) {
                q.option("fp", utls.take("fingerprint"))
                utls.finish()
            } else standardTls = true
        }
        q.option("alpn", tls.list("alpn").joinToString(","))
        if (stream) {
            val reality = tls.obj(if (clash) "reality-opts" else "reality")
            val enabled = if (clash) reality.isNotEmpty() else reality.flag("enabled")
            if (enabled) {
                q["security"] = "reality"
                q.option("pbk", reality.take(if (clash) "public-key" else "public_key"))
                q.option("sid", reality.take(if (clash) "short-id" else "short_id"))
                reality.finish()
            } else {
                q["security"] = "tls"
                if (standardTls) q["fp"] = "unsafe" // Link spelling of standard TLS with certificate checks.
            }
            val network = if (clash) f.take("network") else ""
            val opts = if (clash) f.obj("$network-opts") else f.obj("transport")
            // In a sing-box path this is literal. Only an explicit max_early_data may add the link marker.
            if (!clash && opts["type"] == JsonPrimitive("ws") && opts["path"]?.scalar()?.contains("?ed=") == true) refuse(TRANSPORT)
            transport(q, if (clash) network else opts.take("type"), opts, clash)
            // Manual escapes every percent sign in an HTTPUpgrade link. A sing-box path is already escaped.
            if (!clash && q["type"] == "httpupgrade") q["path"]?.let { path ->
                val literal = path.replace("%25", "%")
                if (literal.replace("%", "%25") != path) refuse("Use an HTTPUpgrade link with a literal path.")
                q["path"] = literal
            }
            if (!clash || type == "trojan" || network != "ws") q.verifyServer(server)
        }
        if (!clash) tls.finish()
        val login = when (type) {
            "vless" -> {
                q.option("flow", f.take("flow"))
                if (clash) q.option("encryption", f.take("encryption"))
                if (f.take(if (clash) "packet-encoding" else "packet_encoding") !in listOf("", "xudp")) refuse()
                f.take("uuid")
            }
            "vmess" -> {
                if (f.take(if (clash) "alterId" else "alter_id") !in listOf("", "0")) refuse("Use VMess with an alter ID of zero.")
                q.option("encryption", f.take(if (clash) "cipher" else "security"))
                f.take("uuid")
            }
            "tuic" -> {
                if (f.flag(if (clash) "reduce-rtt" else "zero_rtt_handshake") || "token" in f) refuse("Use TUIC v5 without 0-RTT.")
                q.option("congestion_control", f.take(if (clash) "congestion-controller" else "congestion_control"))
                q.option("udp_relay_mode", f.take(if (clash) "udp-relay-mode" else "udp_relay_mode"))
                if (!clash && f.flag("udp_over_stream")) q["udp_over_stream"] = "true"
                val uuid = f.take("uuid")
                if (':' in uuid) refuse()
                "$uuid:${f.take("password")}"
            }
            "hysteria2" -> {
                val ports = f.list(if (clash) "ports" else "server_ports")
                if (ports.isNotEmpty()) port = checkedPort(ports.joinToString(","))
                if (f.take(if (clash) "hop-interval" else "hop_interval") !in listOf("", "30", "30s")) refuse()
                for (key in listOf("up", "down")) {
                    val rate = f.take(if (clash) key else "${key}_mbps")
                    q.option("${key}mbps", rate.removeSuffix("Mbps").trim())
                }
                if (clash) {
                    q.option("obfs", f.take("obfs"))
                    q.option("obfs-password", f.take("obfs-password"))
                } else {
                    val obfs = f.obj("obfs")
                    q.option("obfs", obfs.take("type"))
                    q.option("obfs-password", obfs.take("password"))
                    q.option("minPacketSize", obfs.take("min_packet_size"))
                    q.option("maxPacketSize", obfs.take("max_packet_size"))
                    obfs.finish()
                }
                f.take("password")
            }
            else -> f.take("password")
        }
        f.finish("icon", "url", "test-url", "tfo", "tcp_fast_open", "heartbeat", "heartbeat-interval",
            "idle_session_check_interval", "idle_session_timeout", "min_idle_session",
            "idle-session-check-interval", "idle-session-timeout", "min-idle-session")
        return relay(type, name, server, port, login, q, mux)
    }

    // Links infer the TLS name from Host. sing-box and Xray verify the server address by default.
    private fun Options.verifyServer(server: String) {
        if (this["security"] == "tls" && "host" in this && this["host"] != server && "sni" !in this) {
            this["sni"] = server.removeSurrounding("[", "]")
        }
    }

    private fun transport(q: Options, type: String, t: Fields, clash: Boolean = false) {
        q.option("type", type)
        when (type) {
            "", "tcp", "raw" -> {
                val header = t.obj("header")
                if (header.take("type") !in listOf("", "none")) refuse(TRANSPORT)
                header.finish()
            }
            "grpc" -> {
                for (key in listOf("service_name", "serviceName", "grpc-service-name")) q.option("serviceName", t.take(key))
                q.option("authority", t.take("authority"))
                if (t.flag("multiMode")) q["mode"] = "multi"
            }
            "ws", "httpupgrade", "http", "h2" -> {
                // In Clash "http" is a TCP disguise. Its HTTP/2 transport is called "h2".
                if (clash && type == "http") refuse(TRANSPORT)
                val headers = t.obj("headers")
                for (key in listOf("Host", "host")) q.option("host", headers.list(key).joinToString(","))
                headers.finish()
                q.option("host", t.list("host").joinToString(","))
                var path = t.take("path")
                if (type == "ws") {
                    if (clash && t.flag("v2ray-http-upgrade")) q["type"] = "httpupgrade"
                    val early = t.take(if (clash) "max-early-data" else "max_early_data")
                    if (early !in listOf("", "0")) {
                        val header = t.take(if (clash) "early-data-header-name" else "early_data_header_name")
                        if (header != "Sec-WebSocket-Protocol" || q["type"] != "ws" || '?' in path) refuse(TRANSPORT)
                        path = path.ifEmpty { "/" } + "?ed=$early"
                    }
                }
                q.option("path", path)
            }
            else -> refuse(TRANSPORT)
        }
        t.finish("heartbeatPeriod", "idle_timeout", "ping_timeout", "permit_without_stream")
    }

    private fun xray(f: Fields, remarks: String): OwnServer {
        val type = f.take("protocol")
        if (type !in listOf("vless", "vmess", "trojan", "shadowsocks")) refuse("Choose a supported Xray server type.")
        val tag = f.take("tag")
        val label = f.take("remarks")
        val name = remarks.ifBlank { label.ifBlank { tag } }
        val s = f.obj("settings")
        val stream = f.obj("streamSettings")
        if (f.obj("mux").flag("enabled")) refuse("Use an Xray server without multiplex.")
        f.finish("icon", "url", "test-url", "tfo")
        stream.obj("sockopt").finish("tcpFastOpen", "tcpNoDelay", "tcpKeepAliveInterval", "tcpKeepAliveIdle")
        val uuid = type == "vless" || type == "vmess"
        val key = if (uuid) "vnext" else "servers"
        // Xray's current single-server form puts address and credentials directly in settings.
        val target = if (key in s) s.one(key).also { s.finish() } else s
        val server = target.take("address")
        val port = checkedPort(target.take("port"))
        val account = if (uuid && "users" in target) target.one("users").also { target.finish() } else target
        val network = stream.take("network")
        val security = stream.take("security")
        if (type == "shadowsocks") {
            if (network !in listOf("", "tcp", "raw") || security !in listOf("", "none")) refuse()
            stream.finish()
            val ss = shadowsocks(account, name, server, port, false, null)
            account.finish("email", "level")
            return ss
        }
        val q = mutableMapOf<String, String>()
        val login = if (uuid) account.take("id") else account.take("password")
        if (type == "vmess") {
            if (account.take("alterId") !in listOf("", "0")) refuse("Use VMess with an alter ID of zero.")
            q.option("encryption", account.take("security"))
        } else if (type == "vless") {
            q.option("encryption", account.take("encryption"))
            q.option("flow", account.take("flow"))
        }
        account.finish("email", "level")
        if (security != "tls" && security != "reality") refuse(TLS)
        q["security"] = security
        val tls = stream.obj("${security}Settings")
        if (tls.flag("allowInsecure")) refuse(TLS)
        q.option("sni", tls.take("serverName"))
        q.option("fp", tls.take("fingerprint"))
        q.option("alpn", tls.list("alpn").joinToString(","))
        if (security == "reality") {
            q.option("pbk", tls.take("publicKey"))
            q.option("pbk", tls.take("password"))
            q.option("sid", tls.take("shortId"))
            tls.finish("spiderX", "show")
        } else {
            q.option("cs", tls.take("cipherSuites"))
            tls.finish()
        }
        val settings = when (network) {
            "h2" -> "httpSettings"
            "raw", "tcp", "" -> if ("rawSettings" in stream) "rawSettings" else "tcpSettings"
            else -> "${network}Settings"
        }
        transport(q, network, stream.obj(settings))
        q.verifyServer(server)
        stream.finish()
        return relay(type, name, server, port, login, q)
    }

    private fun shadowsocks(f: Fields, name: String, server: String, port: String, clash: Boolean, mux: String?): OwnServer {
        val method = f.take(if (clash) "cipher" else "method")
        val password = f.take("password")
        if (':' in method || method.length + password.length > 1024 || port.any { it !in '0'..'9' }) refuse()
        if (f.flag(if (clash) "udp-over-tcp" else "udp_over_tcp")) refuse("Choose Shadowsocks without UDP over TCP.")
        val plugin = f.take("plugin").ifEmpty { null }
        val p = SsProfile("", host(server).removeSurrounding("[", "]"), port.toInt(), method, password, plugin)
        val profile = when {
            clash && plugin != null -> {
                val opts = f.obj("plugin-opts")
                val mode = opts.take("mode")
                val h = opts.take("host")
                val path = opts.take("path")
                if (listOf(mode, h, path).any { ';' in it || '\\' in it } || opts.flag("skip-cert-verify")) refuse(PLUGIN)
                val ss = when (plugin) {
                    "obfs" -> {
                        if (mode !in listOf("http", "tls") || path.isNotEmpty()) refuse(PLUGIN)
                        p.copy(plugin = "obfs-local", pluginOpts = "obfs=$mode" + if (h.isEmpty()) "" else ";obfs-host=$h")
                    }
                    "v2ray-plugin" -> p.copy(pluginOpts = buildList {
                        if (mode.isNotEmpty()) add("mode=$mode")
                        if (opts.flag("tls")) add("tls")
                        if (h.isNotEmpty()) add("host=$h")
                        if (path.isNotEmpty()) add("path=$path")
                        if (!opts.flag("mux", true)) add("mux=0")
                    }.joinToString(";").ifEmpty { null })
                    "shadow-tls" -> {
                        if (opts.take("version") != "3" || mode.isNotEmpty() || path.isNotEmpty()) refuse(PLUGIN)
                        p.copy(shadow = ShadowTls(h, opts.take("password")))
                    }
                    else -> refuse(PLUGIN)
                }
                opts.finish()
                ss
            }
            else -> {
                val opts = f.take("plugin_opts").ifEmpty { null }
                val known = when (plugin) {
                    null -> emptyList()
                    "obfs-local", "simple-obfs" -> listOf("obfs", "obfs-host")
                    "v2ray-plugin" -> listOf("mode", "host", "path", "tls", "certRaw", "mux")
                    else -> refuse(PLUGIN)
                }
                if (opts != null) {
                    if (plugin == null || opts.length > 8192) refuse(PLUGIN)
                    for (part in opts.split(';')) {
                        if (part.isNotEmpty() && part.substringBefore('=') !in known) refuse(PLUGIN)
                        if (part.substringBefore('=') == "obfs" && part !in listOf("obfs=http", "obfs=tls")) refuse(PLUGIN)
                    }
                }
                p.copy(pluginOpts = opts)
            }
        }
        if (profile.pluginOpts.orEmpty().length > 8192) refuse(PLUGIN)
        val read = Manual.parseSs(Manual.ssLink(profile) + "#${encode(name)}")
        if (read.password != password || read.shadow != profile.shadow) refuse()
        if (Manual.weakness(read) != null) refuse("Import this Shadowsocks key on its own to review the cipher.")
        if (clash && read.shadow != null) {
            val fp = f.take("client-fingerprint").ifEmpty { "unsafe" }
            if (fp !in Manual.SHADOW_FINGERPRINTS) refuse(PLUGIN)
            return OwnServer("", ss = read.copy(shadow = read.shadow.copy(fingerprint = fp)))
        }
        return OwnServer("", ss = read.copy(mux = mux))
    }

    /** WgConf drops IPv6 and clamps the MTU. Only take an endpoint that survives the round trip. */
    private fun wireGuard(f: Fields): OwnServer {
        val peer = f.one("peers")
        val wg = WgPeer(
            name = Manual.cleanName(f.take("tag"), 40).ifEmpty { "WireGuard" },
            privateKey = f.take("private_key"),
            address = f.list("address"),
            publicKey = peer.take("public_key"),
            presharedKey = peer.take("pre_shared_key").ifEmpty { null },
            endpoint = "${host(peer.take("address"))}:${checkedPort(peer.take("port"))}",
            allowedIps = peer.list("allowed_ips"),
            mtu = f.take("mtu").ifEmpty { "1408" }.toInt(),
            keepalive = peer.take("persistent_keepalive_interval").ifEmpty { "0" }.toInt(),
        )
        if (f.flag("system") || f.take("listen_port") !in listOf("", "0")) refuse()
        f.finish("type")
        peer.finish()
        if (Manual.parseWg(WgConf.text(wg), wg.name) != wg) refuse("Use a WireGuard config with one full IPv4 tunnel.")
        return OwnServer("", wg = wg)
    }

    /** Clash's proxies section only. No tags, references, merge keys or multiline scalars. */
    private class Yaml(private val s: String) {
        private var i = 0
        private var start = 0
        private val c get() = s.getOrNull(i) ?: '\u0000'
        private val column get() = if (i == s.length) -1 else i - start
        private fun dash() = c == '-' && s.getOrNull(i + 1)?.isWhitespace() == true

        fun proxies(): JsonArray? {
            val header = Regex("""(?m)^(?:proxies|"proxies"|'proxies') *:""")
            val match = header.find(s) ?: return null
            require(match.next() == null) { YAML }
            i = match.range.last + 1
            start = match.range.first
            val nextLine = space()
            val list = when {
                c == '[' -> value(0, false).also { endLine() }
                nextLine && dash() -> block(0)
                else -> refuse(YAML)
            }
            require(column <= 0 && !dash()) { YAML }
            return list as? JsonArray ?: refuse(YAML)
        }

        private fun space(): Boolean {
            val before = start
            while (i < s.length) when (c) {
                ' ', '\r' -> i++
                '\n' -> start = ++i
                '#' -> while (i < s.length && c != '\n') i++
                else -> break
            }
            return start != before
        }

        private fun endLine() = require(space() || i == s.length) { YAML }

        private fun block(depth: Int): JsonElement {
            require(depth <= 16) { YAML }
            if (c == '{' || c == '[') return value(depth, false).also { endLine() }
            val indent = column
            if (dash()) {
                val list = mutableListOf<JsonElement>()
                while (column == indent && dash()) {
                    i++
                    space()
                    require(column > indent) { YAML }
                    list += if (depth == 0) block(depth + 1) else value(depth + 1, false).also { endLine() }
                }
                return JsonArray(list)
            }
            val map = mutableMapOf<String, JsonElement>()
            while (column == indent && !dash()) {
                val key = key()
                val v = if (space()) {
                    require(column > indent || column == indent && dash()) { YAML }
                    block(depth + 1)
                } else value(depth + 1, false).also { endLine() }
                require(map.put(key, v) == null) { YAML }
            }
            return JsonObject(map)
        }

        private fun value(depth: Int, flow: Boolean): JsonElement {
            require(depth <= 16) { YAML }
            if (c != '[' && c != '{') return JsonPrimitive(word(if (flow) ",]}" else ""))
            val close = if (c == '[') ']' else '}'
            i++
            space()
            val map = mutableMapOf<String, JsonElement>()
            val list = mutableListOf<JsonElement>()
            while (c != close) {
                if (close == ']') list += value(depth + 1, true)
                else {
                    val key = key()
                    space()
                    require(map.put(key, value(depth + 1, true)) == null) { YAML }
                }
                space()
                if (c != ',') break
                i++
                space()
            }
            require(c == close) { YAML }
            i++
            return if (close == ']') JsonArray(list) else JsonObject(map)
        }

        private fun key(): String {
            val name = word(":")
            while (c == ' ') i++
            require(name != "<<" && c == ':') { YAML }
            i++
            return name
        }

        private fun word(stop: String): String {
            val from = i
            val quote = c
            if (quote == '"' || quote == '\'') {
                i++
                while (i < s.length && c != '\n') {
                    if (c == quote) {
                        i++
                        if (quote == '"') return try {
                            // Decode the JSON-compatible spans separately so a YAML \U0000005C stays a literal backslash.
                            val raw = s.substring(from + 1, i - 1)
                            buildString {
                                var start = 0
                                fun span(end: Int) = (Json.parseToJsonElement("\"${raw.substring(start, end)}\"") as JsonPrimitive).content
                                for (m in Regex("""\\\\|\\U([0-9A-Fa-f]{8})""").findAll(raw)) {
                                    if (m.groupValues[1].isEmpty()) continue
                                    append(span(m.range.first))
                                    appendCodePoint(m.groupValues[1].toInt(16))
                                    start = m.range.last + 1
                                }
                                append(span(raw.length))
                            }
                        } catch (_: IllegalArgumentException) { refuse(YAML) }
                        if (c != '\'') return s.substring(from + 1, i - 1).replace("''", "'")
                    } else if (quote == '"' && c == '\\') i++
                    i++
                }
                refuse(YAML)
            }
            require(c !in "&*!|>\t#") { YAML }
            while (i < s.length && c != '\n' && c !in stop) {
                if (c == '#' && s[i - 1].isWhitespace()) break
                i++
            }
            return s.substring(from, i).trimEnd().ifEmpty { refuse(YAML) }
        }
    }
}
