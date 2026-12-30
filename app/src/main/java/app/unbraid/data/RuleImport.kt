package app.unbraid.data

import app.unbraid.vpn.Compiler
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URLDecoder
import java.util.Base64

/**
 * [suffix] includes the name itself, [under] starts one label below it. [dropped] counts repeats. [noResolve]: the
 * addresses count only where an app opens one itself ([ListText.noResolve]).
 */
data class Terms(
    val exact: Set<String> = emptySet(),
    val suffix: Set<String> = emptySet(),
    val under: Set<String> = emptySet(),
    val keyword: Set<String> = emptySet(),
    val regex: Set<String> = emptySet(),
    val ip: Set<String> = emptySet(),
    val ip6: Int = 0,
    val dropped: Int = 0,
    val noResolve: Boolean = false,
) {
    fun wide(): Set<String> = (suffix.asSequence() + under.asSequence()).filter(Sites::wide).toSet()

    /** Separate sources because only the names can choose a resolver. */
    fun ruleSet(): String? = source(buildJsonObject {
        if (exact.isNotEmpty()) put("domain", JsonArray(exact.map(::JsonPrimitive)))
        if (suffix.isNotEmpty() || under.isNotEmpty()) {
            put("domain_suffix", JsonArray(suffix.map(::JsonPrimitive) + under.map { JsonPrimitive(".$it") }))
        }
        if (keyword.isNotEmpty()) put("domain_keyword", JsonArray(keyword.map(::JsonPrimitive)))
        if (regex.isNotEmpty()) put("domain_regex", JsonArray(regex.map(::JsonPrimitive)))
    })

    fun ipSet(): String? = source(buildJsonObject {
        if (ip.isNotEmpty()) put("ip_cidr", JsonArray(ip.map(::JsonPrimitive)))
    })

    private fun source(rule: JsonObject): String? = if (rule.isEmpty()) null else buildJsonObject {
        put("version", 2)
        put("rules", JsonArray(listOf(rule)))
    }.toString()
}

enum class Act { PROXY, DIRECT, BLOCK }

data class Ref(val kind: Kind, val name: String, val url: String? = null) {
    enum class Kind { SITE, IP, URL }
}

/** [on] is the original switch. A row with a [problem] has no usable selector, even when it was on. */
data class Row(
    val name: String,
    val act: Act,
    val tag: String? = null,
    val terms: Terms = Terms(),
    val refs: List<Ref> = emptyList(),
    val udp443: Boolean = false,
    val on: Boolean = true,
    val lan: Boolean = false,
    val problem: String? = null,
)

data class Policy(
    val format: String,
    val name: String?,
    val rows: List<Row>,
    val final: Act?,
    val finalTag: String?,
    val notes: List<String>,
)

/** Read for preview only. A reference is a request to choose a list, never permission to fetch one. */
object RuleImport {
    private const val TERMS = 250_000
    private const val TOO_MANY = "Choose a smaller list with at most 250,000 entries."
    private const val EMPTY = "No routing rules found. Paste a rule or open a list."
    private const val JSON = "The routing JSON is incomplete or invalid. Export the rules again."
    private const val OMITTED = "Only routing rules were read. DNS settings, servers and commands were left out."

    /** A bad condition rules out its whole row. Size limits always stop the whole import. */
    private class Unsupported(override val message: String) : IllegalArgumentException(message)

    private fun unsupported(reason: String): Nothing = throw Unsupported(reason)

    private fun input(text: String, limitMiB: Int = 4): String {
        val bytes = limitMiB * 1024 * 1024
        require(text.length <= bytes && (text.length <= bytes / 3 || text.toByteArray().size <= bytes)) {
            "Choose a smaller file. Routing text can be up to $limitMiB MiB."
        }
        require(text.none { it < ' ' && it !in "\r\n\t" || it == '\uFFFD' }) {
            "This looks like binary data or damaged text. Choose a UTF-8 text or JSON file."
        }
        return text.removePrefix("\uFEFF").trim().also { require(it.isNotEmpty()) { EMPTY } }
    }

    /** Bound recursion and large arrays before the JSON reader allocates a tree. */
    private fun json(text: String): JsonElement {
        val commas = IntArray(33)
        var depth = 0
        var quoted = false
        var escaped = false
        for (c in text) {
            if (escaped) escaped = false
            else if (quoted && c == '\\') escaped = true
            else if (c == '"') quoted = !quoted
            else if (!quoted) when (c) {
                '[', '{' -> {
                    require(++depth < commas.size) { "The rules are nested too deeply. Use at most 32 levels." }
                    commas[depth] = 0
                }
                ']', '}' -> require(--depth >= 0) { JSON }
                ',' -> require(++commas[depth] < TERMS) { TOO_MANY }
            }
        }
        return try {
            Json.parseToJsonElement(text)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException(JSON)
        }
    }

    private fun JsonElement.obj() = this as? JsonObject ?: throw IllegalArgumentException(JSON)
    private fun JsonElement.array() = this as? JsonArray ?: throw IllegalArgumentException(JSON)
    private fun JsonElement.value() = (this as? JsonPrimitive)?.takeUnless { it is JsonNull }?.content
        ?: unsupported("A rule value is missing. Check the exported fields.")

    private fun JsonObject.text(key: String) = get(key)?.takeUnless { it is JsonNull }?.value()?.takeIf { it.isNotBlank() }

    private fun JsonObject.flag(key: String, default: Boolean) = text(key)?.lowercase()?.toBooleanStrictOrNull()
        ?: if (key !in this) default else throw IllegalArgumentException("A switch must say true or false. Check the exported rules.")

    private fun JsonObject.values(key: String): Sequence<String> = when (val v = get(key)) {
        null, JsonNull -> emptySequence<JsonElement>()
        is JsonArray -> v.asSequence()
        else -> sequenceOf(v).filter { it != JsonPrimitive("") }
    }.map {
        if (it !is JsonPrimitive || !it.isString && key != "port") unsupported("A rule entry must be text. Check the exported list.")
        it.value()
    }

    internal class Limits {
        private var entries = 0
        private var patterns = 0

        fun entry() = require(++entries <= TERMS) { TOO_MANY }

        fun pattern(value: String) {
            require(++patterns <= 256) { "Choose a list with at most 256 regular expressions." }
            require(value.length <= 1024 && value.toByteArray().size <= 1024) {
                "A regular expression is too long. Use at most 1 KiB per expression."
            }
        }

        fun keyword(value: String) {
            require(value.length <= 1024 && value.toByteArray().size <= 1024) {
                "A keyword is too long. Use at most 1 KiB per keyword."
            }
        }
    }

    private fun domain(value: String): String {
        val name = if (value.length <= Sites.PASTE) DnsRules.canonical(value) else null
        return name?.takeUnless { it.substringAfterLast('.').all { c -> c in '0'..'9' } }
            ?: unsupported("A website name is invalid. Use a name such as example.org.")
    }

    internal class Match(val limits: Limits) {
        private val exact = linkedSetOf<String>()
        private val suffix = linkedSetOf<String>()
        private val under = linkedSetOf<String>()
        private val keyword = linkedSetOf<String>()
        private val regex = linkedSetOf<String>()
        private val ip = linkedSetOf<String>()
        var ip6 = 0
            private set
        private var dropped = 0
        val refs = mutableListOf<Ref>()
        var lan = false
        var udp443 = false
        var all = false
        var noResolve = false

        fun terms() = Terms(exact, suffix, under, keyword, regex, ip, ip6, dropped, noResolve)

        private fun noDestinations() = exact.isEmpty() && suffix.isEmpty() && under.isEmpty() &&
            keyword.isEmpty() && regex.isEmpty() && ip.isEmpty()

        fun empty() = noDestinations() && ip6 == 0

        private fun add(set: MutableSet<String>, value: String) {
            limits.entry()
            if (value.isBlank()) unsupported("A match is empty. Supply a name or pattern.")
            if (!set.add(value)) dropped++
        }

        fun exact(value: String) = add(exact, domain(value))
        fun suffix(value: String) = add(suffix, domain(value))
        fun under(value: String) = add(under, domain(value))
        fun keyword(value: String) {
            val term = value.lowercase()
            limits.keyword(term)
            add(keyword, term)
        }

        fun pattern(value: String) {
            limits.pattern(value)
            add(regex, value)
        }

        fun address(value: String, dialled: Boolean = false) {
            if (':' !in value) {
                val range = Compiler.canonical(value) ?: unsupported("Check the IPv4 address or prefix, such as 203.0.113.0/24.")
                if (ip.isNotEmpty() && dialled != noResolve) unsupported("Some addresses here say no-resolve and others don't. Keep them in two lists.")
                noResolve = dialled
                add(ip, range)
                return
            }
            val bits = value.substringAfter('/', "128")
            if (!WgConf.ipv6(value.substringBefore('/')) || bits.toIntOrNull()?.takeIf { it in 0..128 }?.toString() != bits) {
                unsupported("Check the IPv6 address or prefix, such as 2001:db8::/32.")
            }
            ipv6()
        }

        fun ipv6() {
            limits.entry()
            ip6++
        }

        fun ref(kind: Ref.Kind, name: String, url: String? = null) {
            limits.entry()
            if (name.isBlank() || name.startsWith('!')) unsupported("Choose a named list without exclusions.")
            if (kind != Ref.Kind.URL && '@' in name &&
                (kind != Ref.Kind.SITE || name.startsWith('@') || name.endsWith('@') || name.count { it == '@' } > 1)) {
                unsupported("Choose a site category with just one attribute.")
            }
            refs += Ref(kind, name, url)
        }

        fun ports(ports: List<String>, networks: List<String>) {
            if (ports.isEmpty() && networks.isEmpty()) return
            if (empty() && refs.isEmpty() && !lan) {
                if (networks == listOf("udp") && ports == listOf("443")) {
                    udp443 = true
                    return
                }
                if (networks.isEmpty() && ports.singleOrNull() in setOf("0-65535", "1-65535", "0:65535", "1:65535")) {
                    all = true
                    return
                }
            }
            unsupported("Only a separate rule for UDP port 443 can use a port or network.")
        }

        fun check(act: Act) {
            if (udp443 && act != Act.BLOCK) unsupported("Only a block can use UDP port 443.")
            if (all || udp443) return
            val local = refs.count { it.kind != Ref.Kind.URL && it.name.equals("private", true) }
            if (lan || local > 0) {
                if (!empty() || local != refs.size) unsupported("Keep the local network in a separate rule.")
                lan = true
            } else if (refs.isEmpty() && noDestinations()) {
                if (ip6 > 0) unsupported("This rule has only IPv6 addresses. Choose an IPv4 list.")
                unsupported("This rule has no destinations. Choose a list or add names or addresses.")
            }
        }
    }

    private fun action(tag: String?) = when (tag) {
        "direct" -> Act.DIRECT
        "block" -> Act.BLOCK
        else -> Act.PROXY
    }

    private class Rules {
        private val limits = Limits()
        private val rows = mutableListOf<Row>()
        private var catchAll = -1
        val notes = linkedSetOf<String>()

        fun row(name: String?, tag: String?, on: Boolean = true, act: Act = action(tag), read: Match.() -> Unit) {
            require(rows.size < TERMS) { TOO_MANY }
            val label = name ?: "Rule ${rows.size + 1}"
            val target = tag.takeIf { act == Act.PROXY }
            val match = Match(limits)
            rows += try {
                match.read()
                if (act == Act.PROXY && tag.isNullOrBlank()) unsupported("No route was named. Choose a destination for this rule.")
                match.check(act)
                if (match.all) {
                    if (!on) unsupported("A disabled rule cannot set the default route.")
                    if (catchAll < 0) catchAll = rows.size
                }
                Row(label, act, target, match.terms(), match.refs, match.udp443, on, match.lan)
            } catch (e: Unsupported) {
                Row(label, act, target, Terms(ip6 = match.ip6), on = on, problem = e.message)
            }
        }

        fun policy(format: String, name: String? = null, fallback: String? = null, act: Act? = fallback?.let(::action)): Policy {
            val first = if (catchAll >= 0) rows.removeAt(catchAll) else null
            if (first != null) for (i in catchAll until rows.size) {
                val r = rows[i]
                rows[i] = Row(r.name, r.act, r.tag, on = r.on, problem = "An earlier rule already covers all traffic.")
            }
            val final = first?.act ?: act
            require(rows.isNotEmpty() || final != null) { EMPTY }
            return Policy(format, name, rows, final, (first?.tag ?: fallback).takeIf { final == Act.PROXY }, notes.toList())
        }
    }

    private fun JsonObject.only(keys: Set<String>) {
        for ((key, value) in this) {
            if (key in keys || value == JsonNull || value is JsonArray && value.isEmpty() || value == JsonPrimitive("")) continue
            val condition = when {
                key.startsWith("source") -> "source address or port"
                key.startsWith("process") || key.startsWith("package") -> "app or process"
                key.startsWith("inbound") -> "incoming connection"
                key == "protocol" -> "protocol"
                key == "balancertag" -> "load balancer"
                key == "proxy_filter" -> "proxy name filter"
                key == "invert" -> "inverted match"
                key == "rules" || key == "mode" -> "nested rule"
                else -> "extra condition (${key.take(40)})"
            }
            unsupported("This rule uses a condition unbraid cannot match ($condition). Choose a simpler rule.")
        }
    }

    /** v2rayN exports both C# and JSON spellings. Never let a second spelling change a decision. */
    private fun JsonObject.keysBy(rename: (String) -> String): JsonObject {
        val fields = mutableMapOf<String, JsonElement>()
        for ((key, value) in this) {
            val previous = fields.put(rename(key), value)
            require(previous == null || value == previous) { "Two fields give different values for the same setting. Check the rules." }
        }
        return JsonObject(fields)
    }

    private fun Match.site(value: String, xray: Boolean) {
        val term = value.substringAfter(':')
        when {
            value.startsWith("full:") -> exact(term)
            value.startsWith("domain:") -> suffix(term)
            value.startsWith("keyword:") -> keyword(term)
            // Names under a name, written as a pattern: taken as that, so they don't use up the limit on patterns.
            value.startsWith("regexp:") -> underPattern.matchEntire(term)?.groupValues?.get(1)?.replace("\\.", ".")?.takeIf { DnsRules.canonical(it) == it }?.let { under(it) } ?: pattern(term)
            value.startsWith("geosite:") && xray -> ref(Ref.Kind.SITE, term)
            value.startsWith("include:") -> unsupported("This list includes other files. Choose a list with the includes expanded.")
            value.startsWith("ext:") -> unsupported("This rule needs an external file. Choose a list with the names included.")
            ':' in value || value.startsWith('!') -> unsupported("This name uses an unsupported prefix. Use full:, domain:, keyword: or regexp:.")
            xray -> keyword(value)
            else -> suffix(value)
        }
    }

    private fun Match.xrayIp(value: String) {
        when {
            value.startsWith("geoip:") -> ref(Ref.Kind.IP, value.substringAfter(':'))
            value.startsWith("ext:") -> unsupported("This rule needs an external file. Choose a list with the addresses included.")
            else -> address(value)
        }
    }

    private val xrayKeys = setOf("id", "remarks", "ruletag", "type", "ruletype", "enabled", "locked", "outboundtag",
        "domain", "ip", "network", "port")

    private fun xray(items: JsonArray, format: String, wrapper: JsonObject? = null, outbounds: JsonArray? = null): Policy {
        val rules = Rules()
        if (wrapper != null) rules.notes += OMITTED
        val targets = outbounds.orEmpty().associate { it.obj().text("tag") to it.obj() }
        for (item in items) {
            val r = item.obj().keysBy { if (it.equals("domains", true)) "domain" else it.lowercase() }
            val tag = r.text("outboundtag")
            val target = tag?.let { targets[it] }
            val act = when (target?.text("protocol")) {
                "freedom", "direct" -> Act.DIRECT
                "blackhole", "block" -> Act.BLOCK
                null -> action(tag)
                else -> Act.PROXY
            }
            rules.row(r.text("remarks") ?: r.text("ruletag"), tag, r.flag("enabled", true), act) {
                r.only(xrayKeys)
                if (act == Act.DIRECT && target != null) {
                    val settings = target["settings"] as? JsonObject
                    if (settings?.get("fragment") != null) unsupported("This rule needs Direct with fragmentation. Choose a different rule.")
                    if (settings?.text("redirect") != null) unsupported("This rule redirects traffic to another destination. Choose a different rule.")
                    val sockopt = (target["streamSettings"] as? JsonObject)?.get("sockopt") as? JsonObject
                    if (sockopt?.text("dialerProxy") != null || (target["proxySettings"] as? JsonObject)?.text("tag") != null) {
                        unsupported("This rule needs another proxy to connect. Choose a different rule.")
                    }
                }
                if (r.text("type")?.let { it != "field" } == true) unsupported("This is not a field rule. Choose a simple destination rule.")
                if (r.text("ruletype")?.lowercase() !in setOf(null, "all", "routing", "0", "1")) {
                    unsupported("This rule is for DNS. Choose a routing rule.")
                }
                val domains = r.values("domain").filterNot { format != "Xray" && it.startsWith('#') }
                val addresses = r.values("ip")
                if (domains.any() && addresses.any()) unsupported("This rule needs both a name and an IP match. Choose a rule with just one.")
                domains.forEach { site(it, true) }
                addresses.forEach { xrayIp(it) }
                ports(r.values("port").toList(), r.values("network").toList())
            }
        }
        return rules.policy(format, wrapper?.text("remarks"), wrapper?.text("finaloutboundtag"))
    }

    private val fields = setOf("domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr")
    private val headless = fields + setOf("type", "invert")
    private val routeKeys = headless + setOf("action", "outbound", "rule_set", "ip_is_private", "network", "port", "port_range")

    private fun Match.destinations(r: JsonObject) {
        r.values("domain").forEach { exact(it) }
        r.values("domain_suffix").forEach { if (it.startsWith('.')) under(it.drop(1)) else suffix(it) }
        r.values("domain_keyword").forEach { keyword(it) }
        r.values("domain_regex").forEach(::pattern)
        r.values("ip_cidr").forEach { address(it) }
    }

    private fun JsonObject.simple(keys: Set<String>) {
        if (text("type")?.let { it != "default" } == true || flag("invert", false)) {
            unsupported("This rule combines or inverts conditions. Choose a list of destinations.")
        }
        only(keys)
    }

    private fun Match.source(items: JsonArray) {
        if (items.isEmpty()) unsupported(EMPTY)
        for (item in items) {
            val r = item.obj()
            r.simple(headless)
            if (fields.none { r.values(it).any() }) unsupported("A list rule is empty. Choose a list of names or addresses.")
            destinations(r)
        }
    }

    private fun Match.remote(name: String, url: String?) {
        if (url == null || !url.startsWith("https://") || url.length <= 8) {
            unsupported("This list has no HTTPS link. Choose a list file or its HTTPS address.")
        }
        ref(Ref.Kind.URL, name, url)
    }

    private fun directProblem(outbound: JsonObject?): String? {
        if (outbound == null || outbound.text("type") != "direct") return null
        if (outbound.text("detour") != null) return "This rule needs another proxy to connect. Choose a different rule."
        if (outbound.text("override_address") != null || outbound.text("override_port") != null) {
            return "This rule redirects traffic to another destination. Choose a different rule."
        }
        if (outbound.text("proxy_protocol") != null) return "This rule needs the proxy protocol. Choose a different rule."
        return null
    }

    private fun sing(route: JsonObject, outbounds: JsonArray?, endpoints: JsonArray?): Policy {
        val rules = Rules()
        rules.notes += OMITTED
        val definitions = mutableMapOf<String, JsonObject>()
        for (item in route["rule_set"]?.array().orEmpty()) {
            val set = item.obj()
            val name = set.text("tag") ?: throw IllegalArgumentException("A list needs a tag. Check the rule sets.")
            require(definitions.put(name, set) == null) { "Two lists share a tag. Give each list a different name." }
        }
        // A legacy outbound named "block" can be a regular proxy. Only an explicit reject or a known type blocks.
        val targets = (endpoints.orEmpty() + outbounds.orEmpty()).associate { it.obj().text("tag") to it.obj() }
        fun target(tag: String?) = when (tag?.let { targets[it]?.text("type") }) {
            "direct" -> Act.DIRECT
            "block" -> Act.BLOCK
            null -> if (tag == "direct") Act.DIRECT else Act.PROXY
            else -> Act.PROXY
        }
        for (item in route["rules"]?.array().orEmpty()) {
            val r = item.obj()
            val tag = r.text("outbound")
            val action = r.text("action") ?: "route"
            val act = if (action == "reject") Act.BLOCK else target(tag)
            rules.row(null, tag, act = act) {
                r.simple(routeKeys)
                if (action != "route" && action != "reject" || action == "reject" && tag != null) {
                    unsupported("Choose a rule that routes or rejects traffic.")
                }
                if (act == Act.DIRECT && tag != null) directProblem(targets[tag])?.let { unsupported(it) }
                destinations(r)
                lan = r.flag("ip_is_private", false)
                val mixed = !empty() || lan
                r.values("rule_set").forEach { key ->
                    val set = definitions[key] ?: unsupported("This rule refers to a missing list. Include its definition.")
                    if (mixed && ((set.text("type") ?: "inline") != "inline" || set["rules"]?.array()?.size != 1)) {
                        unsupported("The way this list combines with other destinations depends on its contents. Choose a separate list rule.")
                    }
                    when (set.text("type") ?: "inline") {
                        "remote" -> remote(key, set.text("url")?.replace("{tag}", key))
                        "inline" -> source(set["rules"]?.array() ?: unsupported(EMPTY))
                        else -> unsupported("This rule needs a local file. Choose the list separately.")
                    }
                }
                ports((r.values("port") + r.values("port_range")).toList(), r.values("network").toList())
            }
        }
        val fallback = route.text("final")
        val fallbackAct = fallback?.let { if (directProblem(targets[it]) != null) Act.PROXY else target(it) }
        return rules.policy("sing-box", fallback = fallback, act = fallbackAct)
    }

    fun read(text: String): Policy {
        val s = input(text)
        if (s.startsWith("routing:", true) || s.startsWith("happ:") || s.startsWith("hiddify:")) return link(s)
        if (s.first() !in "[{") return clashRules(s)
        val root = json(s)
        if (root is JsonArray) return xray(root, "v2rayNG / v2rayN")
        val o = root.obj()
        if ("GlobalProxy" in o || groups.keys.any { it in o }) return happ(o)
        if ("1" in o) return hiddify(o)
        o["route-rule"]?.let { return hiddify(it.obj()) }
        o["route"]?.let { return sing(it.obj(), o["outbounds"]?.array(), o["endpoints"]?.array()) }
        o["routing"]?.let {
            val routing = it.obj()
            return xray(routing["rules"]?.array() ?: throw IllegalArgumentException(EMPTY), "Xray", routing, o["outbounds"]?.array())
        }
        val lower = o.keysBy { it.lowercase() }
        lower["ruleset"]?.let {
            return xray((if (it is JsonPrimitive) json(it.value()) else it).array(), "v2rayN", lower)
        }
        if ("outboundtag" in lower || "balancertag" in lower) return xray(JsonArray(listOf(o)), "Xray")
        val items = o["rules"]?.array() ?: throw IllegalArgumentException(EMPTY)
        if ("version" in o) throw IllegalArgumentException("This is a destination list. Open it as a list and choose a route.")
        // A single Hiddify proxy rule can omit both zero-valued fields (outbound and list_order).
        val hasTag = items.any { item -> item.obj().keys.any { it.equals("outboundTag", true) || it.equals("balancerTag", true) } }
        return if (hasTag) xray(items, "Xray", o) else hiddify(o)
    }

    fun list(text: String): Terms {
        val s = input(text)
        return if (s.first() !in "[{") plain(s) else sourceList(s)
    }

    /** JSON expanded by Libbox.readRuleList has the decoder's 16 MiB limit. */
    fun decodedSrs(text: String): Terms = sourceList(input(text, 16))

    private fun sourceList(s: String): Terms {
        val match = Match(Limits())
        val o = json(s).obj()
        o.only(setOf("version", "rules"))
        require(o.text("version") in setOf("1", "2", "3", "4", "5")) { "Choose a sing-box source list with a supported version." }
        match.source(o["rules"]?.array() ?: throw IllegalArgumentException(EMPTY))
        return match.terms()
    }

    private fun uncomment(line: String): String {
        val hash = line.indexOf('#')
        return if (hash == 0 || hash > 0 && line[hash - 1].isWhitespace()) line.take(hash).trimEnd() else line.trimEnd()
    }

    /** Only flat YAML strings. A provider and a routing policy can both be called .txt. */
    private fun lines(text: String, section: String): Sequence<String> {
        val lines = text.lineSequence().map(::uncomment).filter { it.isNotBlank() }
        val yaml = lines.any { it == section }
        val body = if (yaml) lines.dropWhile { it != section }.drop(1)
            .takeWhile { it.first().isWhitespace() || it.startsWith("- ") || ':' !in it } else lines
        return body.map {
            val line = it.trim()
            require(!yaml || line.startsWith("- ")) { "Choose a flat list with one rule per line." }
            val value = line.removePrefix("- ").trim()
            when {
                value.startsWith('"') -> json(value).value()
                value.startsWith('\'') && value.endsWith('\'') && value.length >= 2 -> value.drop(1).dropLast(1).replace("''", "'")
                else -> value
            }
        }
    }

    private fun Match.clash(type: String, value: String, policy: Boolean, dialled: Boolean) {
        when (type) {
            "DOMAIN" -> exact(value)
            "DOMAIN-SUFFIX" -> suffix(value)
            "DOMAIN-KEYWORD" -> keyword(value)
            "DOMAIN-REGEX" -> pattern(if (value.isBlank()) value else "(?i)$value")
            "IP-CIDR", "IP-CIDR6" -> address(value, dialled)
            "GEOSITE", "GEOIP" -> {
                if (!policy) unsupported("This provider refers to another list. Choose a list of names or addresses.")
                ref(if (type == "GEOSITE") Ref.Kind.SITE else Ref.Kind.IP, value)
                noResolve = dialled
            }
            "RULE-SET" -> unsupported("This rule needs a named provider. Choose its list separately.")
            "DST-PORT", "NETWORK" -> unsupported("A port or network alone cannot match just UDP port 443.")
            "PROCESS-NAME", "PROCESS-PATH" -> unsupported("This rule matches a process. Choose an app in unbraid instead.")
            else -> unsupported("This Clash condition (${type.take(40)}) cannot be matched. Choose a destination rule.")
        }
    }

    private fun clashRules(text: String): Policy {
        val rules = Rules()
        rules.notes += OMITTED
        for (line in lines(text, "rules:")) {
            val parts = line.split(',', limit = 5).map { it.trim() }
            val type = parts.first().uppercase()
            val last = if (type == "MATCH") 1 else 2
            val tag = parts.getOrNull(last)
            require(!tag.isNullOrEmpty() && tag != "no-resolve") { "A Clash rule needs a target. Open a file without targets as a list." }
            val act = when (tag) {
                "DIRECT" -> Act.DIRECT
                "REJECT" -> Act.BLOCK
                else -> Act.PROXY
            }
            rules.row(null, tag, act = act) {
                if (tag == "REJECT-DROP" || tag == "PASS") unsupported("This Clash action is unavailable. Choose a route or a regular reject.")
                val dialled = parts.size == 4 && parts.last() == "no-resolve" && type in ipConditions
                if (parts.size != last + 1 && !dialled) {
                    unsupported("This rule has additional conditions. Choose a simple destination rule.")
                }
                if (type in ipConditions && !dialled) {
                    rules.notes += "Clash looks names up at IP rules without no-resolve. Here all rules by name come first. Then a website goes by the addresses its app's route found."
                }
                if (type == "MATCH") all = true else clash(type, parts[1], true, dialled)
            }
        }
        return rules.policy("Clash")
    }

    private val ipConditions = setOf("IP-CIDR", "IP-CIDR6", "GEOIP")
    private val dlc = setOf("regexp", "keyword", "full", "domain")
    private val sinks = setOf("0.0.0.0", "127.0.0.1", "::", "::1")
    private val space = Regex("\\s+")
    private val underPattern = Regex("""\\\.((?:[a-z0-9_-]+\\\.)*[a-z][a-z0-9_-]*)\$""")

    private fun Match.line(line: String, provider: Boolean) {
        when {
            !provider && line.startsWith("include:") -> unsupported("This list includes other files. Choose a list with the includes expanded.")
            !provider && " @" in line -> unsupported("This list uses attributes. Choose a list without attribute filters.")
            !provider && ':' in line && line.substringBefore(':') in dlc -> site(line, false)
            !provider && ',' !in line && line.any { it.isWhitespace() } -> {
                val parts = line.splitToSequence(space)
                if (parts.first() !in sinks) unsupported("Use a blocking hosts address or put one name on each line.")
                parts.drop(1).forEach { exact(it) }
            }
            ',' in line -> {
                val parts = line.split(',', limit = 4).map { it.trim() }
                val type = parts.first().uppercase()
                val dialled = parts.size == 3 && parts.last() == "no-resolve" && type in ipConditions
                if (parts.size != 2 && !dialled) unsupported("This looks like a routing rule with a target. Open it as a policy.")
                clash(type, parts[1], false, dialled)
            }
            line.startsWith("+.") -> suffix(line.drop(2))
            line.startsWith('.') -> under(line.drop(1))
            // A Clash star consumes exactly one label, unlike a leading dot.
            line.startsWith("*.") -> pattern("^[^.]+\\." + domain(line.drop(2)).replace(".", "\\.") + "$")
            '/' in line || ':' in line || line.all { it in '0'..'9' || it == '.' } -> address(line)
            provider -> exact(line)
            else -> site(line, false)
        }
    }

    private fun plain(text: String): Terms {
        val match = Match(Limits())
        val entries = lines(text, "payload:")
        val provider = text.lineSequence().any { uncomment(it) == "payload:" } ||
            entries.any { it.startsWith("+.") || it.startsWith("*.") || it.startsWith('.') }
        for (entry in entries) match.line(entry, provider)
        require(!match.empty()) { EMPTY }
        return match.terms()
    }

    private fun decoded(value: String): JsonElement {
        val text = try {
            // A literal + belongs to ordinary Base64, even in a query.
            val encoded = URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
            Base64.getUrlDecoder().decode(encoded.replace('+', '-').replace('/', '_')).toString(Charsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("The routing link is incomplete. Copy the full link again.")
        }
        return json(input(text))
    }

    private fun link(text: String): Policy {
        if (text.startsWith("hiddify:")) {
            val url = text.substringBefore('?')
            require(url == "hiddify:///settings/routing-options") { "Choose a Hiddify routing options link." }
            val value = text.substringAfter('?', "").substringBefore('#').splitToSequence('&')
                .singleOrNull { it.startsWith("routeRule=") } ?: throw IllegalArgumentException("Choose a link with one Hiddify rule list.")
            val data = decoded(value.substringAfter('='))
            // Link exports have an extra layer of JSON quoting. File exports do not.
            return hiddify((if (data is JsonPrimitive) json(data.value()) else data).obj())
        }
        val url = if (text.startsWith("routing:", true)) text.substringAfter(':').trim() else text
        require(url.startsWith("happ://routing/add/") || url.startsWith("happ://routing/onadd/")) {
            "This is a command, not a rule list. Choose a Happ add or onadd link."
        }
        return happ(decoded(url.substringAfter("routing/").substringAfter('/')).obj())
    }

    private val groups = mapOf("DirectSites" to "direct", "DirectIp" to "direct", "ProxySites" to "proxy",
        "ProxyIp" to "proxy", "BlockSites" to "block", "BlockIp" to "block")

    private fun happ(o: JsonObject): Policy {
        val rules = Rules()
        rules.notes += OMITTED
        val fallback = if ("GlobalProxy" in o) {
            if (o.flag("GlobalProxy", false)) "proxy" else "direct"
        } else null
        val order = o.text("RouteOrder")?.split('-')?.map { it.trim().lowercase() }
        val keys = if (order == null) o.keys else o.keys.sortedBy {
            order.indexOf(groups[it].orEmpty()).let { i -> if (i < 0) order.size else i }
        }
        for (key in keys) {
            val tag = groups[key] ?: continue
            val entries = o.values(key)
            if (entries.any()) rules.row(key, tag) {
                entries.forEach { if (key.endsWith("Ip")) xrayIp(it) else site(it, true) }
            }
        }
        if (order == null) rules.notes += "Happ groups are shown in file order. Check which rule comes first when groups overlap."
        return rules.policy("Happ", o.text("Name"), fallback)
    }

    // RouteRule.writeToJson uses field numbers. Options files use the schema's JSON names.
    private val hiddifyFields = listOf("list_order", "enabled", "name", "outbound", "rule_set", "package_name",
        "process_name", "process_path", "network", "port_range", "source_port_range", "protocol", "ip_cidr",
        "source_ip_cidr", "domain", "domain_suffix", "domain_keyword", "domain_regex", "proxy_filter")
    private val hiddifyKeys = fields + setOf("list_order", "enabled", "name", "outbound", "rule_set", "network", "port_range")

    private fun hiddify(o: JsonObject): Policy {
        val rules = Rules()
        rules.notes += OMITTED
        val items = o["1"] ?: o["rules"] ?: throw IllegalArgumentException(EMPTY)
        val rows = items.array().map { item ->
            item.obj().keysBy { key ->
                val index = key.toIntOrNull()
                if (index != null && index in 1..hiddifyFields.size) hiddifyFields[index - 1] else key
            }
        }
        for (r in rows.sortedBy { it.text("list_order")?.toLongOrNull() ?: 0L }) {
            val name = r.text("name")
            val tag = when (val value = r.text("outbound")) {
                null, "0" -> "proxy"
                "1" -> "direct"
                "2" -> "direct_with_fragment"
                "3" -> "block"
                else -> value
            }
            rules.row(name, tag, r.flag("enabled", false)) {
                if (tag == "direct_with_fragment") unsupported("This rule needs Direct with fragmentation. Choose a different rule.")
                if (tag !in setOf("direct", "block", "proxy")) unsupported("This Hiddify route is unknown. Choose a different rule.")
                r.only(hiddifyKeys)
                destinations(r)
                val mixed = !empty()
                r.values("rule_set").forEach { url ->
                    if (mixed) unsupported("This rule mixes a remote list with other destinations. Choose a separate list rule.")
                    // The name is kept and shown where the address isn't, and any part of a private one may be its key.
                    remote(if (Lists.shared(url)) url.substringAfterLast('/') else hostOf(url), url)
                }
                val network = when (val net = r.text("network").orEmpty()) {
                    "", "0", "all" -> emptyList()
                    "2" -> listOf("udp")
                    else -> listOf(net)
                }
                ports(r.values("port_range").toList(), network)
                if (name?.startsWith("builtin:") == true && refs.isEmpty() && empty() && !udp443 && !all) {
                    unsupported("Only the name of this built-in rule was exported. Choose a file with its destinations.")
                }
                if (all) unsupported("A port range alone cannot set the default route in Hiddify.")
            }
        }
        return rules.policy("Hiddify")
    }
}
