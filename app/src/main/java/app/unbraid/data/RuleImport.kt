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

/** [suffix] includes the name itself, [under] starts one label below it. [dropped] counts repeats. */
data class Terms(
    val exact: Set<String> = emptySet(),
    val suffix: Set<String> = emptySet(),
    val under: Set<String> = emptySet(),
    val keyword: Set<String> = emptySet(),
    val regex: Set<String> = emptySet(),
    val ip: Set<String> = emptySet(),
    val ip6: Int = 0,
    val dropped: Int = 0,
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
    private const val BYTES = 4 * 1024 * 1024
    private const val TERMS = 250_000
    private const val TOO_MANY = "Choose a smaller list with at most 250,000 entries."
    private const val EMPTY = "No routing rules found. Paste a rule or open a list."
    private const val JSON = "The routing JSON is incomplete or invalid. Export the rules again."
    private const val OMITTED = "Only routing rules were read. DNS settings, downloads, servers and commands were left out."

    /** A bad condition rules out its whole row. Size limits always stop the whole import. */
    private class Unsupported(override val message: String) : IllegalArgumentException(message)

    private fun unsupported(reason: String): Nothing = throw Unsupported(reason)

    private fun input(text: String): String {
        require(text.length <= BYTES && (text.length <= BYTES / 3 || text.toByteArray().size <= BYTES)) {
            "Choose a smaller file. Routing text can be up to 4 MiB."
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
        null, JsonNull -> emptySequence()
        is JsonArray -> v.asSequence().map { it.value() }
        else -> sequenceOf(v.value()).filter { it.isNotEmpty() }
    }

    private class Limits {
        private var entries = 0
        private var patterns = 0

        fun entry() = require(++entries <= TERMS) { TOO_MANY }

        fun pattern(value: String) {
            require(++patterns <= 256) { "Choose a list with at most 256 regular expressions." }
            require(value.length <= 1024 && value.toByteArray().size <= 1024) {
                "A regular expression is too long. Use at most 1 KiB per expression."
            }
        }
    }

    private fun domain(value: String): String {
        val name = if (value.length <= Sites.PASTE) DnsRules.canonical(value) else null
        return name?.takeUnless { it.substringAfterLast('.').all { c -> c in '0'..'9' } }
            ?: unsupported("A website name is invalid. Use a name such as example.org.")
    }

    private class Match(val limits: Limits) {
        private val exact = linkedSetOf<String>()
        private val suffix = linkedSetOf<String>()
        private val under = linkedSetOf<String>()
        private val keyword = linkedSetOf<String>()
        private val regex = linkedSetOf<String>()
        private val ip = linkedSetOf<String>()
        private var ip6 = 0
        private var dropped = 0
        val refs = mutableListOf<Ref>()
        var lan = false
        var udp443 = false
        var all = false

        fun terms() = Terms(exact, suffix, under, keyword, regex, ip, ip6, dropped)

        fun empty() = exact.isEmpty() && suffix.isEmpty() && under.isEmpty() && keyword.isEmpty() &&
            regex.isEmpty() && ip.isEmpty() && ip6 == 0

        private fun add(set: MutableSet<String>, value: String) {
            limits.entry()
            if (value.isBlank()) unsupported("A match is empty. Supply a name or pattern.")
            if (!set.add(value)) dropped++
        }

        fun exact(value: String) = add(exact, domain(value))
        fun suffix(value: String) = add(suffix, domain(value))
        fun under(value: String) = add(under, domain(value))
        fun keyword(value: String) = add(keyword, value)

        fun pattern(value: String) {
            limits.pattern(value)
            add(regex, value)
        }

        fun address(value: String) {
            if (':' !in value) {
                add(ip, Compiler.canonical(value) ?: unsupported("Check the IPv4 address or prefix, such as 203.0.113.0/24."))
                return
            }
            val bits = value.substringAfter('/', "128")
            if (!WgConf.ipv6(value.substringBefore('/')) || bits.toIntOrNull()?.takeIf { it in 0..128 }?.toString() != bits) {
                unsupported("Check the IPv6 address or prefix, such as 2001:db8::/32.")
            }
            limits.entry()
            ip6++
        }

        fun ref(kind: Ref.Kind, name: String, url: String? = null) {
            limits.entry()
            if (name.isBlank() || name.startsWith('!')) unsupported("Choose a named list without exclusions.")
            if (kind != Ref.Kind.URL && '@' in name) unsupported("This category filters entries by attribute. Choose an expanded list.")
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
            val private = refs.count { it.kind != Ref.Kind.URL && it.name.equals("private", true) }
            if (lan || private > 0) {
                if (!empty() || private != refs.size) unsupported("Keep the local network in a separate rule.")
                lan = true
            } else if (refs.isEmpty() && empty()) unsupported("This rule has no destinations. Choose a list or add names or addresses.")
            else if (ip6 > 0 && refs.isEmpty() && exact.isEmpty() && suffix.isEmpty() && under.isEmpty() &&
                keyword.isEmpty() && regex.isEmpty() && ip.isEmpty()) unsupported("This rule has only IPv6 addresses. Choose an IPv4 list.")
        }
    }

    private fun action(tag: String?) = when (tag?.lowercase()) {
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
                    catchAll = rows.size
                    unsupported("A rule for all traffic must come last. Check the order.")
                }
                Row(label, act, target, match.terms(), match.refs, match.udp443, on, match.lan)
            } catch (e: Unsupported) {
                Row(label, act, target, on = on, problem = e.message)
            }
        }

        fun policy(format: String, name: String? = null, fallback: String? = null, act: Act? = fallback?.let(::action)): Policy {
            val last = if (catchAll >= 0 && catchAll == rows.lastIndex && rows.last().on) rows.removeAt(catchAll) else null
            val final = last?.act ?: act
            require(rows.isNotEmpty() || final != null) { EMPTY }
            return Policy(format, name, rows, final, (last?.tag ?: fallback).takeIf { final == Act.PROXY }, notes.toList())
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
            value.startsWith("regexp:") -> pattern(term)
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

    private fun xray(items: JsonArray, format: String, wrapper: JsonObject? = null): Policy {
        val rules = Rules()
        if (wrapper != null) rules.notes += OMITTED
        for (item in items) {
            val r = item.obj().keysBy { if (it.equals("domains", true)) "domain" else it.lowercase() }
            val tag = r.text("outboundtag")
            rules.row(r.text("remarks") ?: r.text("ruletag"), tag, r.flag("enabled", true)) {
                r.only(xrayKeys)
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
        r.values("domain").forEach(::exact)
        r.values("domain_suffix").forEach { if (it.startsWith('.')) under(it.drop(1)) else suffix(it) }
        r.values("domain_keyword").forEach(::keyword)
        r.values("domain_regex").forEach(::pattern)
        r.values("ip_cidr").forEach(::address)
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

    private fun sing(route: JsonObject, outbounds: JsonArray?): Policy {
        val rules = Rules()
        rules.notes += OMITTED
        val definitions = mutableMapOf<String, JsonObject>()
        for (item in route["rule_set"]?.array().orEmpty()) {
            val set = item.obj()
            val name = set.text("tag") ?: throw IllegalArgumentException("A list needs a tag. Check the rule sets.")
            require(definitions.put(name, set) == null) { "Two lists share a tag. Give each list a different name." }
        }
        // A legacy outbound named "block" can be a regular proxy. Only an explicit reject or a known type blocks.
        val types = outbounds.orEmpty().associate { it.obj().text("tag") to it.obj().text("type") }
        fun target(tag: String?) = when (types[tag]) {
            "direct" -> Act.DIRECT
            "block" -> Act.BLOCK
            null -> if (tag == "direct") Act.DIRECT else Act.PROXY
            else -> Act.PROXY
        }
        for (item in route["rules"]?.array().orEmpty()) {
            val r = item.obj()
            val tag = r.text("outbound")
            val action = r.text("action") ?: "route"
            rules.row(null, tag, act = if (action == "reject") Act.BLOCK else target(tag)) {
                r.simple(routeKeys)
                if (action != "route" && action != "reject" || action == "reject" && tag != null) {
                    unsupported("Choose a rule that routes or rejects traffic.")
                }
                destinations(r)
                lan = r.flag("ip_is_private", false)
                val mixed = !empty() || lan
                r.values("rule_set").forEach { key ->
                    val set = definitions[key] ?: unsupported("This rule refers to a missing list. Include its definition.")
                    if (mixed && ((set.text("type") ?: "inline") != "inline" || set["rules"]?.array()?.size != 1)) {
                        unsupported("The way this list combines with other destinations depends on its contents. Choose a separate list rule.")
                    }
                    when (set.text("type") ?: "inline") {
                        "remote" -> remote(key, set.text("url"))
                        "inline" -> source(set["rules"]?.array() ?: unsupported(EMPTY))
                        else -> unsupported("This rule needs a local file. Choose the list separately.")
                    }
                }
                ports((r.values("port") + r.values("port_range")).toList(), r.values("network").toList())
            }
        }
        val fallback = route.text("final")
        return rules.policy("sing-box", fallback = fallback, act = fallback?.let(::target))
    }

    fun read(text: String): Policy {
        val s = input(text)
        val root = json(s)
        if (root is JsonArray) return xray(root, "v2rayNG / v2rayN")
        val o = root.obj()
        o["route"]?.let { return sing(it.obj(), o["outbounds"]?.array()) }
        o["routing"]?.let {
            val routing = it.obj()
            return xray(routing["rules"]?.array() ?: throw IllegalArgumentException(EMPTY), "Xray", routing)
        }
        val lower = o.keysBy { it.lowercase() }
        lower["ruleset"]?.let {
            return xray((if (it is JsonPrimitive) json(it.value()) else it).array(), "v2rayN", lower)
        }
        if ("outboundtag" in lower || "balancertag" in lower) return xray(JsonArray(listOf(o)), "Xray")
        val items = o["rules"]?.array() ?: throw IllegalArgumentException(EMPTY)
        if ("version" in o) throw IllegalArgumentException("This is a destination list. Open it as a list and choose a route.")
        return xray(items, "Xray", o)
    }

    fun list(text: String): Terms {
        val s = input(text)
        val match = Match(Limits())
        val o = json(s).obj()
        o.only(setOf("version", "rules"))
        require(o.text("version") in setOf("1", "2", "3", "4", "5")) { "Choose a sing-box source list with a supported version." }
        match.source(o["rules"]?.array() ?: throw IllegalArgumentException(EMPTY))
        return match.terms()
    }
}
