package app.unbraid

import app.unbraid.data.Nord
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.WgLink
import app.unbraid.vpn.Compiler
import java.io.File
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Where a compiled config sends one app's lookups of a name and its connection to it, read the way the engine reads its
 * rules (first match wins; the fields of one rule must all match, a name matches its `domain` or `domain_suffix`). An
 * address lookup answered with a stand-in address gives a connection that carries the name; one answered by another
 * resolver gives a plain address (the tailnet's, the local network's or a public one) and no name.
 * A rule for a list of names or addresses is read with what the list's file holds in it, as the engine reads that file.
 * A rule with a field this reader doesn't know fails the test, so a new kind of rule can't be skipped by mistake.
 */
object RoutingProbe {
    private const val KEY = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="

    /** One line per app and name: "app name A=... TXT=... go=...". [blocked]: routes without a tunnel. */
    fun outcomes(s: Setup, tsSuffix: String?, names: List<String>, apps: List<String>, blocked: Set<String> = emptySet(), links: Map<String, app.unbraid.data.Link>? = null, trustedWifi: Boolean = false): List<String> {
        val (dns, route) = compiled(s, tsSuffix, blocked, links)
        return apps.flatMap { app -> names.map { name -> "$app $name A=${lookup(dns, app, name, "A", trustedWifi = trustedWifi)} TXT=${lookup(dns, app, name, "TXT", trustedWifi = trustedWifi)} go=${connect(route, dns, app, name, trustedWifi = trustedWifi)}" } }
    }

    /** The DNS and route sections of [s] compiled with the tailnet domain [tsSuffix], every exit a rule names checked to have its tunnel. [lists]: where the lists' files are. */
    fun compiled(s: Setup, tsSuffix: String?, blocked: Set<String> = emptySet(), given: Map<String, app.unbraid.data.Link>? = null, lists: app.unbraid.data.ListFiles? = null): Pair<JsonObject, JsonObject> {
        val links = given ?: s.routes.filter { it.tsExit == null }.associate { r -> Server("${r.id} #1", "${r.id}.nordvpn.com", "10.9.0.${r.id.hashCode() and 0x7f}", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10).let { r.id to WgLink(it, Nord.peer(it, KEY)) } }
        val c = Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", tsSuffix, blocked = blocked, listDir = lists?.path.orEmpty()))).jsonObject
        val dns = c["dns"]!!.jsonObject
        val route = c["route"]!!.jsonObject
        // Every exit a rule names has its tunnel: the engine would refuse to start otherwise.
        val tags = listOf("endpoints", "outbounds").flatMap { k -> c[k]?.jsonArray.orEmpty().map { it.jsonObject.text("tag")!! } }.toSet()
        val named = route["rules"]!!.jsonArray.flatMap { r -> listOfNotNull(r.jsonObject.text("outbound")) + r.jsonObject["rules"]?.jsonArray.orEmpty().mapNotNull { it.jsonObject.text("outbound") } } + route.text("final")!!
        check(tags.containsAll(named)) { "Rules name exits without a tunnel: ${named - tags}" }
        val sets = route["rule_set"]?.jsonArray.orEmpty().map { it.jsonObject }.associate { set ->
            val from = if (set.text("type") == "inline") set else Json.parseToJsonElement(File(set.text("path")!!).readText()).jsonObject
            set.text("tag")!! to from["rules"]!!.jsonArray.single().jsonObject
        }
        fun read(c: JsonObject) = JsonObject(c + ("rules" to spelled(c["rules"]!!, sets)))
        return read(dns) to read(route)
    }

    /** Rules [e] with what a set of [sets] holds in place of its tag. */
    private fun spelled(e: JsonElement, sets: Map<String, JsonObject>): JsonElement = when (e) {
        is JsonArray -> JsonArray(e.map { spelled(it, sets) })
        is JsonObject -> JsonObject(e.mapValues { spelled(it.value, sets) }).let { r ->
            val held = r.list("rule_set")?.let { sets.getValue(it.single()) } ?: return@let r
            check(r.keys.none { it in held }) { "A rule with a set and names or addresses of its own: $e" } // the engine takes either
            JsonObject(r - "rule_set" + held)
        }
        else -> e
    }

    private fun JsonObject.list(k: String) = this[k]?.jsonArray?.map { it.jsonPrimitive.content }
    private fun JsonObject.text(k: String) = this[k]?.jsonPrimitive?.content

    private fun named(r: JsonObject, name: String?): Boolean? {
        val exact = r.list("domain"); val suffix = r.list("domain_suffix"); val regex = r.list("domain_regex"); val keyword = r.list("domain_keyword")
        if (exact == null && suffix == null && regex == null && keyword == null) return null
        if (name == null) return false
        return exact.orEmpty().any { it == name } || keyword.orEmpty().any { it in name } || regex.orEmpty().any { Regex(it).containsMatchIn(name) } || suffix.orEmpty().any { if (it.startsWith(".")) name.endsWith(it) else name == it || name.endsWith(".$it") }
    }

    /**
     * What a rule's DNS server answered an `evaluate` probe with: an address (NOERROR), no such name (NXDOMAIN, no
     * addresses), the name without this record (NOERROR, no addresses), or no answer (timeout/down).
     */
    enum class Answer { Address, Nxdomain, Empty, Timeout }

    /**
     * The resolver or action that answers [app]'s lookup of [name] for record [type], asked from [inbound]; an empty app
     * means Android didn't name an owner. [answer] supplies the simulated reply of a rule's server on `evaluate`.
     */
    fun lookup(
        dns: JsonObject,
        app: String,
        name: String,
        type: String,
        inbound: String = "tun",
        trustedWifi: Boolean = false,
        answer: (server: String, name: String, type: String) -> Answer = { _, _, _ -> Answer.Address },
    ): String {
        var evaluated: Answer? = null
        var server: String? = null
        fun match(r: JsonObject): Boolean {
            if (r.text("type") == "logical") {
                val all = r["rules"]!!.jsonArray.map { match(it.jsonObject) }
                return (if (r.text("mode") == "and") all.all { it } else all.any { it }) != (r.text("invert") == "true")
            }
            val unknown = r.keys - setOf("domain", "domain_suffix", "domain_regex", "domain_keyword", "package_name", "package_name_regex", "invert", "inbound", "query_type",
                "wifi_ssid", "server", "action", "rcode", "rewrite_ttl", "match_response", "ip_accept_any", "ip_cidr", "disable_cache", "disable_optimistic_cache")
            check(unknown.isEmpty()) { "DNS rule field the probe can't read: $unknown" }
            if (r.text("match_response") == "true" && (evaluated == null || evaluated == Answer.Timeout)) return r.text("invert") == "true"
            // As in sing-box, a rule's names and its address condition are one group: either matching is enough.
            val any = if (r.text("ip_accept_any") == "true") evaluated == Answer.Address else null
            val inside = r.list("ip_cidr")?.let { ranges -> evaluated == Answer.Address && ranges.any { inCidr(address(server!!, name), it) } }
            val checks = listOfNotNull(
                listOfNotNull(named(r, name), any, inside).takeIf { it.isNotEmpty() }?.any { it },
                r.list("package_name")?.contains(app),
                r.list("query_type")?.contains(type),
                r.list("package_name_regex")?.any { Regex(it).containsMatchIn(app) },
                r.list("inbound")?.contains(inbound),
                r.list("wifi_ssid")?.let { trustedWifi && Compiler.TRUSTED_WIFI in it },
            )
            return checks.all { it } != (r.text("invert") == "true")
        }
        for (r in dns["rules"]!!.jsonArray.map { it.jsonObject }) {
            if (!match(r)) continue
            when (r.text("action")) {
                "evaluate" -> { val tag = r.text("server")!!; server = tag; evaluated = answer(tag, name, type); continue }
                "respond" -> return when (evaluated) {
                    Answer.Nxdomain -> "nxdomain"
                    Answer.Empty -> "empty"
                    // A rule's name is the rule's to answer: an app must never get a real address for one.
                    Answer.Address -> server?.takeIf { it == "dns-tailnet" || it == "dns-netbird" } ?: error("respond with an address answer for $name: a rule's name never gets one")
                    null, Answer.Timeout -> error("respond with no evaluated response")
                }
                null, "route" -> return r.text("server")!!
                "predefined" -> return "empty"
                else -> return r.text("action")!!
            }
        }
        return dns.text("final")!!
    }

    private fun ipv4(a: String) = a.split('.').fold(0L) { n, o -> n shl 8 or o.toLong() }
    private fun inCidr(ip: String, cidr: String): Boolean {
        if (':' in cidr) return false // the probe's addresses are IPv4
        val (net, len) = cidr.split('/').let { it[0] to it[1].toInt() }
        return len == 0 || (ipv4(ip) xor ipv4(net)) shr (32 - len) == 0L
    }
    /**
     * The address a resolver gives for [name]: the tailnet's, a rule's own server's (a rule stands in the local network
     * it answers for), the local network's, or a public one.
     */
    private fun address(server: String, name: String) = when {
        server == "dns-tailnet" -> "100.100.1.1"
        server == "dns-netbird" -> "100.101.0.7"
        server.startsWith("dns-rule-") -> "192.168.1.20"
        server == "local" && listOf("lan", "local", "home.arpa", "fritz.box", "internal").any { name == it || name.endsWith(".$it") } -> "192.168.1.20"
        else -> "93.184.215.14"
    }

    /**
     * Where [app]'s TCP connection to port 443 of [name] goes: an outbound tag, "reject", or "none" when the lookup was
     * refused. [kept]: the app kept an address from before instead of looking the name up: a stand-in address ("fake",
     * the domain table outlives a reload, so it still carries the name) or a plain one a resolver gave (its server's tag).
     * [down]: servers that answer nothing (a rule's tunnel down): the connection fails, as the engine refuses it.
     */
    fun connect(route: JsonObject, dns: JsonObject, app: String, name: String, kept: String? = null, down: Set<String> = emptySet(), trustedWifi: Boolean = false): String =
        dial(route, dns, app, name, kept, down = down, trustedWifi = trustedWifi).first

    /**
     * [connect] and the addresses that connection dials. [answer]: what the engine's own lookup of [name] gives instead
     * of one address, such as a local and a public one. [resolved]: filled with the servers the route asked, in order.
     * [trustedWifi]: whether the phone is on a trusted Wi-Fi (matches `wifi_ssid` rules carrying [Compiler.TRUSTED_WIFI]).
     * A rule chosen by addresses dials only those it covers, as the engine is patched to
     * (tools/sing-box-address-rule-dials-its-addresses.patch): its own `ip_cidr`, or that of the only part of a rule of
     * rules that has one; other rules dial all.
     * [name] can also be an IPv4 address the app dials without a lookup. [network] and [port]: of the connection. [uid]: its
     * Android user id, for the one a rule asks for (Android's own resolver, which has no app).
     */
    fun dial(route: JsonObject, dns: JsonObject, app: String, name: String, kept: String? = null, answer: List<String>? = null,
        resolved: MutableList<String>? = null, down: Set<String> = emptySet(), trustedWifi: Boolean = false,
        network: String = "tcp", port: Int = 443, uid: Int? = null): Pair<String, List<String>> {
        val dialled = name.takeIf { Compiler.ipv4(it) != null }
        val a = dialled ?: kept ?: lookup(dns, app, name, "A", trustedWifi = trustedWifi)
        if (a == "reject" || a == "empty" || a == "nxdomain") return "none" to emptyList()
        // A stand-in address carries the name; any other answer is a plain address.
        var domain: String? = if (a == "fake") name else null
        var ips = listOf(dialled ?: if (a == "fake") "198.18.0.5" else address(a, name))
        var real = domain == null // the engine takes a stand-in for its name: no address yet
        fun match(r: JsonObject): Boolean {
            if (r.text("type") == "logical") {
                val all = r["rules"]!!.jsonArray.map { match(it.jsonObject) }
                return (if (r.text("mode") == "and") all.all { it } else all.any { it }) != (r["invert"]?.jsonPrimitive?.content == "true")
            }
            val unknown = r.keys - setOf("domain", "domain_suffix", "domain_regex", "domain_keyword", "package_name", "package_name_regex", "invert", "inbound", "auth_user", "user_id", "protocol", "port", "network", "ip_cidr", "wifi_ssid", "outbound", "action", "server", "no_drop", "strategy", "disable_optimistic_cache")
            check(unknown.isEmpty()) { "Route rule field the probe can't read: $unknown" }
            val checks = listOfNotNull(
                named(r, domain),
                r.list("package_name")?.contains(app),
                r.list("package_name_regex")?.let { re -> app.isNotEmpty() && re.any { Regex(it).containsMatchIn(app) } },
                r.text("user_id")?.let { it == "$uid" }, // Android's own resolver, never an app
                r.list("inbound")?.contains("tun"),
                r["auth_user"]?.let { false },
                r["protocol"]?.let { false }, // TLS, not DNS
                r.text("port")?.let { it == "$port" },
                r["network"]?.let { if (it is JsonArray) r.list("network")!!.contains(network) else r.text("network") == network },
                r.list("ip_cidr")?.let { c -> real && ips.any { ip -> c.any { inCidr(ip, it) } } },
                r.list("wifi_ssid")?.let { trustedWifi && Compiler.TRUSTED_WIFI in it },
            )
            return checks.all { it } != (r.text("invert") == "true")
        }
        fun covers(r: JsonObject): List<String>? = when {
            domain == null || r.text("invert") == "true" -> null
            r.text("type") == "logical" -> r["rules"]!!.jsonArray.mapNotNull { covers(it.jsonObject) }.singleOrNull()?.takeIf { r.text("mode") == "and" }
            else -> r.list("ip_cidr")?.takeIf { named(r, domain) != true }
        }
        for (r in route["rules"]!!.jsonArray.map { it.jsonObject }) {
            if (!match(r)) continue
            when (r.text("action")) {
                null, "route" -> return r.text("outbound")!! to (covers(r)?.let { cidr -> ips.filter { ip -> cidr.any { inCidr(ip, it) } } } ?: ips)
                "reject" -> return "reject" to emptyList()
                "resolve" -> if (domain != null) {
                    val server = r.text("server")!!
                    resolved?.add(server)
                    // A server that answers nothing (its tunnel is down) fails the connection: no rule below decides it.
                    if (server in down) return "reject" to emptyList()
                    ips = answer ?: listOf(address(server, domain))
                    real = true
                }
                else -> error("Route action the probe can't follow: ${r.text("action")}")
            }
        }
        return route.text("final")!! to ips
    }
}
