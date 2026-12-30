@file:OptIn(app.unbraid.data.SavedSites::class)
package app.unbraid.data

import app.unbraid.Unbraid
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.TsNode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64
import java.util.IdentityHashMap

/**
 * What a restore does to the traffic, asked of the compiler rather than worked out beside it.
 *
 * 1. Situations. What the compiler builds depends on more than the setup: Android's lockdown, the tailnet domain
 *    Tailscale reported (a Headscale tailnet's own domain takes its names off website rules) and whether Tailscale
 *    waits for a sign-in (its sign-in pages then skip the exit). Each is an explicit input ([Situation]), every value
 *    it can take is walked, and none is read from the running VPN: the check holds whatever state Tailscale is in.
 *    Routes waiting for their config are walked as they are and as once it is added ([Duo.later]).
 * 2. Traffic classes. Both setups are compiled as the engine gets them: each provider route with a stand-in tunnel of
 *    its own (a restore sheet has no sign-in, and nothing about a provider route's protection depends on its tunnel),
 *    each own server with its config except local SOCKS5 proxies, which are always refused (the socket owner can't
 *    be checked), a route waiting for its config refused, and the real user ids of apps that share one.
 *    A connection is an app (a user id, or none: Android names no app), the name it looked up (or none), the
 *    address it really goes to, and how: TCP, UDP (which goes as TCP does but where an exit carries TCP only, and to port
 *    443 where a rule refuses that) or a ping. A lookup alone has a question type. Every condition a rule can test is a package list or pattern, a name list,
 *    an address range, the network and port, or the question type, so the classes are read from the configs' own rules:
 *    every user id a package list names, one none names, and none; every name a rule names, and one no rule covers;
 *    one address between every two range boundaries; each question type a rule names, and one it doesn't. A made-up probe is checked against every rule. Classes that meet the same conditions are walked once.
 *    What a list of names and addresses holds is read too ([Contents]): of its thousands, one name and one address for
 *    each set of lists and other rules that hold it. Its patterns are never run, so where they or the parts of names it
 *    goes by meet names of other rules isn't known, and said when it may matter ([LOOSE]).
 * 3. Outcomes, part by part ([Outcome]): the exit (refused, an empty answer, a tunnel or Direct, per protocol), who
 *    answered the name and the way that question went out, and what that resolver blocks. Each part is compared on its
 *    own ([losses]): refused above any tunnel above Direct; a question kept on the phone or sent through a tunnel above
 *    one sent Direct; the filter above the provider's blocking above any other resolver; and blocking that covers every
 *    kind of site it covered. A hold ([HELD]) ranks against Direct only, as a refusal; a question answered on the phone against no exit.
 * 4. Setups compared: the one in use against the restored one, then every other pair the phone can run without this
 *    sheet ([pairs]): after any order of networks, the setups the switch by network really makes (on a network with no
 *    rule, or where it refuses the switch, the one before), and each profile both have by name, as picked by hand or from a tile.
 * 5. Sentences. A weaker class is said for what decides it ([Who], [who]), each thing once, for the worst it loses,
 *    each kind of thing in its own sentence ([trafficNotes]).
 * 6. Cost. Before anything is built or walked, its cost is worked out from the setups and the configs' rule counts and
 *    taken from one [Budget] for the whole check: nothing is done that the budget can't pay for, and what is left out
 *    is said ([CUT]). Range lists are tested by binary search, so a long one costs no more per test than a short one. What a
 *    list of names and addresses holds is paid for as it is read, indexed and sorted into classes.
 */
object RestoreTraffic {
    const val REJECT = "reject"
    /** An answer the engine makes up, empty (a website's HTTPS and SVCB records): the question never leaves the phone. */
    const val EMPTY = "empty"
    /** Refused because Android names no app for it, or a ping: held off Direct, as a VPN app's traffic would be. */
    const val HELD = "held"
    /** UDP an exit can't carry (a Shadowsocks plugin carries TCP only): refused there. */
    const val TCP_ONLY = "tcp-only"
    private const val DIRECT_TAG = "direct"
    /** How the compiler tags a rule's own DNS server (`dns-rule-0`): one kind of resolver, never the filter. */
    private const val RULE_TAG = "dns-rule-"
    private const val PUBLIC = "203.0.113.80"

    /** Who answered a connection's name: unbraid's filter, the provider's own blocking, the phone's network, a route's own, the home network's, a rule's own. */
    enum class Resolver { Filter, Provider, Local, Route, Home, Rule }

    /**
     * How one connection leaves: [exit] ([REJECT], [EMPTY], [TCP_ONLY], Direct, the home tunnel, the tailnet or a
     * tunnel's tag); [resolver], who answered its name, through exit [via]; and what that resolver blocks ([blocks]).
     * For a lookup alone, [exit] is the way the question goes out.
     */
    data class Outcome(val exit: String, val resolver: Resolver? = null, val via: String? = null, val blocks: Set<String> = emptySet())

    /**
     * What decided an outcome, least specific first: the default; an app's own rule; an app before any rule for a name
     * (Android leaving it out, Block); an address range (or a ping); a name.
     */
    enum class By { None, App, AppFirst, Address, Name }

    /**
     * An outcome, what decided its exit ([by]), what decided who answered its name ([rby]), the tag of the resolver that
     * did, and the list whose rule decided its exit, or else its resolver ([ListRule.list]).
     */
    class Step(val out: Outcome, val by: By, val rby: By, val tag: String? = null, val list: String? = null)

    /** One state of the phone that changes what the compiler builds ([RestoreTraffic] point 1). */
    data class Situation(val lockdown: Boolean, val suffix: String? = null, val signIn: Boolean = false)

    /** Every situation a phone with [a] or [b] can be in: lockdown off and on, and Tailscale's states where they change the config. */
    fun situations(a: Setup, b: Setup): List<Situation> {
        // Tailscale's own server: all of ts.net is the tailnet's anyway. A Headscale's domain counts only once reported, and only the allowed one.
        val suffixes = listOf<String?>(null) + listOf(a, b).mapNotNull { s -> s.home.tsSuffixAllowed.takeIf { s.home.tailscale && !Compiler.officialTs(s.home) } }.distinct()
        val signIn = listOf(false) + listOfNotNull(true.takeIf { a.tsExit != null || b.tsExit != null })
        return listOf(false, true).flatMap { l -> suffixes.flatMap { x -> signIn.map { Situation(l, x, it) } } }
    }

    /** What the whole check may spend: config entries built and rule tests walked. [tick] is called often, to stop a cancelled check. */
    class Budget(var left: Long = BUDGET, val tick: () -> Unit = {}) {
        /** Takes [n] when there is that much left. */
        fun take(n: Long): Boolean { tick(); return (n <= left).also { if (it) left -= n } }
    }

    /** About a second of work on a computer, a few on a phone (measured with the largest setups a backup may hold). */
    const val BUDGET = 60_000_000L

    /** The most entries one config may hold to be checked: a few megabytes in memory, far beyond any real setup. */
    const val MAX_ENTRIES = 100_000L

    /** Set while a walk tests the real address: when it doesn't, every address goes the same way. */
    class Touch { var hit = false }

    /** Address ranges merged into sorted stretches: whether one holds an address is a binary search. */
    class Ranges(list: List<Pair<Long, Int>>) {
        private val from: LongArray
        private val to: LongArray
        init {
            val merged = mutableListOf<LongArray>()
            for ((a, l) in list.map { (x, l) -> val lo = if (l == 0) 0L else x and (0xFFFFFFFFL shl (32 - l)) and 0xFFFFFFFFL; lo to lo + (1L shl (32 - l)) }.sortedBy { it.first })
                if (merged.isNotEmpty() && a <= merged.last()[1]) merged.last()[1] = maxOf(merged.last()[1], l) else merged += longArrayOf(a, l)
            from = LongArray(merged.size) { merged[it][0] }; to = LongArray(merged.size) { merged[it][1] }
        }
        fun has(ip: Long): Boolean { val i = from.binarySearch(ip).let { if (it < 0) -it - 2 else it }; return i >= 0 && ip < to[i] }
        /** Where a stretch starts, and where the addresses after one do. */
        val edges get() = from.asSequence() + to.asSequence()
        internal val edgeCount get() = from.size * 2
    }

    /**
     * What the list with this digest holds, as the walk tests it. Its patterns are written for the engine and never run
     * here: [fits] is a made-up name that stands for all they take.
     */
    class Contents(digest: String, val terms: ListTerms) {
        val ranges = Ranges(terms.ranges.mapNotNull(Compiler::ipv4))
        val fits = "#$digest"
        fun holds(name: String) = if (name.startsWith("#")) name == fits else terms.covers(name) == true
        private val asked = HashMap<String, Boolean>()
        /** [holds], for the few names that are walked again and again. */
        fun has(name: String) = asked.getOrPut(name) { holds(name) }
    }

    /** Kept between pairs of profiles while the same lists are on. */
    class ReadLists {
        internal val byDigest = HashMap<String, Contents>()
        internal var index: ListIndex? = null
    }

    /** One bit per digest, up to [Lists.MAX] on each side. All names in just one list share its bit. */
    internal class ListIndex(private val lists: List<Contents>) {
        private val exact = HashMap<String, BigInteger>()
        private val suffix = HashMap<String, BigInteger>()
        private val under = HashMap<String, BigInteger>()
        private val fits = HashMap<String, BigInteger>()
        private val words = mutableListOf<Pair<Set<String>, BigInteger>>()
        private val edges = LongArray(lists.sumOf { it.ranges.edgeCount })
        init {
            var at = 0
            for ((i, c) in lists.withIndex()) {
                val bit = BigInteger.ONE.shiftLeft(i)
                fun add(map: HashMap<String, BigInteger>, names: Set<String>) {
                    for (n in names) map[n] = map[n]?.or(bit) ?: bit
                }
                add(exact, c.terms.exact)
                add(suffix, c.terms.suffix)
                add(under, c.terms.under)
                fits[c.fits] = bit
                if (c.terms.keyword.isNotEmpty()) words += c.terms.keyword to bit
                // Low byte: which list, then starts before ends, the order in Ranges.edges.
                for ((j, a) in c.ranges.edges.withIndex())
                    edges[at++] = (a shl 8) or (2L * i + if (j < c.ranges.edgeCount / 2) 0 else 1)
            }
            edges.sort()
        }

        private var beside: Set<String>? = null
        private var fromLists = emptyList<String>()
        /** The closest other rule's name determines all the ones above it. Patterns have only their own made-up name. */
        internal fun names(roots: Set<String>, top: String, budget: Budget): List<String>? {
            if (roots == beside) return fromLists
            val label = top.substringBefore('.')
            val candidates = lists.asSequence().flatMap { c ->
                sequenceOf(c.terms.exact, c.terms.suffix).flatten() + sequenceOf(c.terms.exact, c.terms.under).flatten().map { "$label.$it" } +
                    c.terms.keyword.asSequence().map { "$it.$top" } + listOfNotNull(c.fits.takeIf { c.terms.regex.isNotEmpty() })
            }
            val keywords = words.sumOf { it.first.size.toLong() }
            val seen = HashSet<Pair<String?, BigInteger>>()
            val out = mutableListOf<String>()
            for (n in candidates) {
                val pattern = n.startsWith("#")
                // Per label: the other rules, a suffix and either an exact name or one taken only from below.
                if (!budget.take(3L * (1 + n.count { it == '.' }) + 1 + (if (pattern) 0L else keywords))) return null
                var held = if (pattern) fits[n] else exact[n]
                var root: String? = null
                var end = n
                while (end.isNotEmpty()) {
                    if (root == null && end in roots) root = end
                    if (!pattern) {
                        suffix[end]?.let { held = held?.or(it) ?: it }
                        if (end != n) under[end]?.let { held = held?.or(it) ?: it }
                    }
                    end = end.substringAfter('.', "")
                }
                if (!pattern) for ((parts, bit) in words) if (parts.any { it in n }) held = held?.or(bit) ?: bit
                if (seen.add(root to (held ?: BigInteger.ZERO))) out += n
            }
            beside = roots
            fromLists = out
            return out
        }

        private var between: List<Long>? = null
        private var fromRanges = emptyList<Long>()
        /** At a shared edge every stretch that ends is out and every one that starts is in. Keep the first sample in list order. */
        internal fun addresses(bounds: List<Long>, pool: Ranges, budget: Budget): List<Long>? {
            if (bounds == between) return fromRanges
            if (!budget.take(3L * edges.size)) return null
            val first = HashMap<Pair<Int, BigInteger>, Long>()
            var held = BigInteger.ZERO
            var b = 0
            var i = 0
            while (i < edges.size) {
                val a = edges[i] shr 8
                if (a == (1L shl 32)) break
                val order = ((edges[i] and 255) shl 32) or a
                do {
                    held = held.flipBit(((edges[i] and 255) shr 1).toInt())
                    i++
                } while (i < edges.size && (edges[i] shr 8) == a)
                if (pool.has(a)) continue
                while (bounds[b + 1] <= a) b++
                val key = b to held
                first[key] = minOf(first[key] ?: order, order)
            }
            // Restore list order for just the samples. Like the edges, at most 2^20 of them.
            if (!budget.take(20L * first.size)) return null
            between = bounds
            fromRanges = first.values.sorted().map { it and 0xFFFFFFFFL }
            return fromRanges
        }
    }

    /** A compiled config, read for walking. [contents]: what the list with a digest holds, null when that isn't known. */
    class Config(text: String, setup: Setup, contents: (String) -> Contents? = { null }) {
        private val o = Json.parseToJsonElement(text).jsonObject
        private val dns = o.obj("dns")
        val dnsRules = dns.list("rules")
        val dnsFinal = dns.str("final") ?: "local"
        val servers = dns.list("servers").associateBy { it.str("tag").orEmpty() }
        /** What the fake resolver hands out: an address in the range this config's lookups get, wherever the pool stands. */
        val fake = servers["fake"]?.str("inet4_range")?.let(Compiler::ipv4)?.first?.plus(5) ?: 0xC6120005L
        val rules = o.obj("route").list("rules")
        val final = o.obj("route").str("final") ?: DIRECT_TAG
        val resolver = o.obj("route").str("default_domain_resolver") ?: "local"
        private val tun = o.list("inbounds").first { it.str("type") == "tun" }
        val included = strings(tun["route_address"])
        val excluded = strings(tun["route_exclude_address"])
        val left = strings(tun["exclude_package"]).toHashSet()
        val includedRanges = included.mapNotNull(Compiler::ipv4)
        val excludedRanges = excluded.mapNotNull(Compiler::ipv4)
        /** Exits that carry TCP only: UDP is refused there. */
        val tcpOnly = Compiler.tcpOnly(text)
        /**
         * What a provider's own blocking blocks, with this setup's choices, by the tag of the route resolver it answers as:
         * only where that route's provider policy chose it, as the compiler does. Another resolver at the same address (a
         * WireGuard config's own DNS server) blocks nothing known. And what the filter blocks.
         */
        private val policy = setup.routes.mapNotNull { r ->
            val p = Providers.get(r.loc.provider)?.takeIf { !r.imported && setup.protects(r) } ?: return@mapNotNull null
            val tag = "dns-r-${r.id}"
            tag.takeIf { p.blockingDns { setup.opt(p.id, it) }.let { it != null && it == servers[tag]?.str("server") } }?.let { it to (p.id to providerBlocks(p, setup)) }
        }.toMap()
        val blocking = policy.mapValues { it.value.second }
        /** The provider whose blocking a resolver is, by its tag. */
        val providerOf = policy.mapValues { it.value.first }
        val filterBlocks = setup.prefs.filter.server()?.let { blocks(it.blocks) }.orEmpty()
        private val ruleSets = o.obj("route").list("rule_set")
        /** What its lists hold, by the tags its rules have for them ([Lists.tag]). */
        val lists = ruleSets.filter { it.str("type") == "local" }.associate { it.str("tag").orEmpty() to contents(it.str("path").orEmpty().substringAfterLast('/').substringBefore('.')) }
        private val typed = ruleSets.filter { it.str("type") == "inline" }.flatMap { it.list("rules") }
        /** Whether [host] is under a website typed by hand, which the lists' lookup rules leave alone. */
        fun byHand(host: String) = typed.any { named(host, it["domain"], it["domain_suffix"]) }
        /** The list each rule goes by ([ListRule.list]); null for any other rule. */
        private val listBy = { r: JsonObject -> if (refusesQuic(r)) UDP443 else tagsOf(r).firstNotNullOfOrNull { Lists.ofRule("rule_set=$it", setup)?.second?.id } }
        val dnsList = dnsRules.map(listBy)
        val routeList = rules.map(listBy)
        val dnsBy = decided(dnsRules)
        val routeBy = decided(rules)
        /** Refusals of what no app is named for, or of pings: there to keep a VPN app's traffic off Direct, they count as a tunnel ([level]). Never a list's: that is a block. */
        val held = rules.mapIndexed { i, r -> r.str("action") == "reject" && routeList[i] == null && ("network" in keys(r) || unnamed(r)) }
        /** UDP refused for a website or list whose exit carries TCP only. */
        val udpRefused = rules.map(::refusesUdp)
        /** The same for lookups: those of what no app is named for. */
        val heldDns = dnsRules.map { r -> r.str("action") == "reject" && unnamed(r) }
        private fun unnamed(r: JsonObject): Boolean = ((r["invert"] as? JsonPrimitive)?.booleanOrNull == true && "package_name_regex" in r) ||
            (r["rules"] as? JsonArray).orEmpty().any { it is JsonObject && unnamed(it) }
        /** Every network and port a rule tests is one the walk knows: TCP, UDP refused by a TCP-only exit or to port 443, a ping, and UDP to port 53 taken over as a lookup. And so is what every list holds. */
        val known = (dnsRules + rules).all(::transports) && lists.values.all { it != null }
        // By the list itself, then by what it holds: the address rules come again after every app group, as equal lists.
        private val sets = IdentityHashMap<JsonElement, Set<String>>()
        private val setsByContent = HashMap<JsonElement, Set<String>>()
        private val patterns = IdentityHashMap<JsonElement, List<Regex>>()
        private val ranges = IdentityHashMap<JsonElement, Ranges>()
        private val rangesByContent = HashMap<JsonElement, Ranges>()
        private val insides = HashMap<Long, Boolean>()
        fun set(e: JsonElement?): Set<String> = e?.let { sets.getOrPut(it) { setsByContent.getOrPut(it) { strings(it).toHashSet() } } }.orEmpty()
        fun regexes(e: JsonElement): List<Regex> = patterns.getOrPut(e) { strings(e).map(::Regex) }
        fun ranges(e: JsonElement): Ranges = ranges.getOrPut(e) { rangesByContent.getOrPut(e) { Ranges(strings(e).mapNotNull(Compiler::ipv4)) } }
        fun inside(ip: Long): Boolean = insides.getOrPut(ip) { insideOf(this, ip) }

        /**
         * The rules of [list] an app of user id [pkgs] can meet: an app list or pattern that names none of its packages
         * skips the rule (a rule of rules or an inverted one is always kept). Only for speed: what matches is unchanged.
         */
        fun reach(dns: Boolean, pkgs: Set<String>): IntArray = (if (dns) reachedDns else reachedRoute).getOrPut(pkgs) {
            val list = if (dns) dnsRules else rules
            list.indices.filter { i -> val r = list[i]
                r["type"] != null || r["invert"] != null ||
                    (r["package_name"]?.let { e -> pkgs.any { it in set(e) } } ?: true) && (r["package_name_regex"]?.let { e -> pkgs.any { p -> regexes(e).any { it.containsMatchIn(p) } } } ?: true)
            }.toIntArray()
        }
        private val reachedDns = IdentityHashMap<Set<String>, IntArray>()
        private val reachedRoute = IdentityHashMap<Set<String>, IntArray>()

        /** Whether [host] is in name list [domain], fits a pattern of [regex] or is under a name of suffix list [suffix], as the engine matches: by the host's own label endings. */
        fun named(host: String, domain: JsonElement?, suffix: JsonElement?, regex: JsonElement? = null): Boolean {
            if (domain != null && host in set(domain) || regex != null && regexes(regex).any { it.containsMatchIn(host) }) return true
            val s = set(suffix ?: return false)
            var i = -1
            do { val end = host.substring(i + 1); if (end in s || (i >= 0 && ".$end" in s)) return true; i = host.indexOf('.', i + 1) } while (i >= 0)
            return false
        }

        /** Every list under [key] in every rule, those inside a rule of rules too. */
        fun atoms(key: String): List<Set<String>> = (dnsRules + rules).flatMap { all(it, key) }.map(::set)
        /** Every name a rule goes by, but for what lists hold. */
        val names get() = (atoms("domain") + atoms("domain_suffix")).flatten().toSet()
        private fun all(r: JsonObject, key: String): List<JsonElement> = listOfNotNull(r[key]) + (r["rules"] as? JsonArray).orEmpty().flatMap { all(it as? JsonObject ?: return@flatMap emptyList(), key) }

        /** The ranges an address rule sends through a home tunnel, and those it lets go to the local network straight. */
        val home = rules.filter { it.str("outbound").let { o -> o == "home-wg" || o == Compiler.TS_TAG || o == Compiler.NB_TAG } }.flatMapTo(HashSet()) { strings(it["ip_cidr"]) }
        val local = (excluded + rules.filter { it.str("outbound") == DIRECT_TAG && "ip_cidr" in it && "wifi_ssid" !in it }.flatMap { strings(it["ip_cidr"]) }).toHashSet()
    }

    private fun JsonObject.obj(k: String) = this[k] as? JsonObject ?: JsonObject(emptyMap())
    private fun JsonObject.list(k: String) = (this[k] as? JsonArray).orEmpty().map { it.jsonObject }
    private fun JsonObject.str(k: String) = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun strings(e: JsonElement?): List<String> = when (e) { is JsonArray -> e.mapNotNull { (it as? JsonPrimitive)?.content }; is JsonPrimitive -> listOf(e.content); else -> emptyList() }

    /** What a resolver's description says it blocks; "?" when it names nothing unbraid knows (a NextDNS profile, an own server). */
    fun blocks(text: String): Set<String> = text.lowercase().split(Regex("[^a-z]+")).let { w ->
        listOfNotNull("ads".takeIf { "ads" in w }, "trackers".takeIf { "trackers" in w }, "malware".takeIf { "malware" in w || "malicious" in w }, "adult".takeIf { "adult" in w })
    }.toSet().ifEmpty { setOf("?") }

    /** Provider choices that add to what its blocking blocks, by their key. */
    private val EXTRA = linkedMapOf("adult" to "adult sites", "gambling" to "gambling sites", "social" to "social media", "hardcore" to "Google and Facebook")

    /** What provider [p]'s own blocking blocks with [s]'s choices: what its switch says, and each extra choice that is on. */
    private fun providerBlocks(p: Provider, s: Setup) = (p.protection?.sub?.let(::blocks) ?: setOf("?")) + EXTRA.keys.filter { s.opt(p.id, it) == "on" }

    /** The condition keys of [r], those of its rules of rules too. */
    private fun keys(r: JsonObject): Set<String> = r.keys + (r["rules"] as? JsonArray).orEmpty().flatMap { (it as? JsonObject)?.let(::keys).orEmpty() }

    /** The rule sets [r] goes by, those of its rules of rules too. */
    private fun tagsOf(r: JsonObject): List<String> = strings(r["rule_set"]) + (r["rules"] as? JsonArray).orEmpty().flatMap { (it as? JsonObject)?.let(::tagsOf).orEmpty() }

    /** What each rule of [list] decides by; an app's rule before any rule about where or how a connection goes holds for all of them. */
    private fun decided(list: List<JsonObject>): List<By> {
        val first = list.indexOfFirst { r -> keys(r).any { it in setOf("domain", "domain_suffix", "domain_regex", "rule_set", "ip_cidr", "network", "port", "protocol", "query_type") } }.let { if (it < 0) Int.MAX_VALUE else it }
        return list.mapIndexed { i, r -> keys(r).let { k -> when {
            // A list's rule for its addresses tests the app and the tunnel's own range too.
            "rule_set" in k -> if (tagsOf(r).any { it.endsWith("-n") }) By.Name else By.Address
            refusesQuic(r) -> By.Address
            "domain" in k || "domain_suffix" in k || "domain_regex" in k -> By.Name
            "ip_cidr" in k -> By.Address
            "package_name" in k || "package_name_regex" in k -> if (i < first) By.AppFirst else By.App
            "network" in k -> By.Address
            else -> By.None
        } } }
    }

    private fun transports(r: JsonObject): Boolean {
        val net = strings(r["network"]); val port = strings(r["port"])
        val ok = net.all { it in setOf("tcp", "udp", "icmp") } && (r["rules"] as? JsonArray).orEmpty().all { it is JsonObject && (transports(it) || it == UDP_ONLY && refusesUdp(r)) }
        // Port 53 appears twice: taken over as a lookup over UDP, and refused over TCP at the tunnel's own DNS address.
        val fiftyThree = port == listOf("53") && (net == listOf("udp") && r.str("action") == "hijack-dns" || net == listOf("tcp") && r.str("action") == "reject")
        // Any TCP and UDP: a list's addresses, which a ping never takes.
        val both = port.isEmpty() && net.containsAll(listOf("tcp", "udp"))
        return ok && ("udp" !in net && port.isEmpty() || both || fiftyThree || refusesUdp(r) || refusesQuic(r))
    }

    /** What keeps a rule of rules to UDP. */
    private val UDP_ONLY = JsonObject(mapOf("network" to JsonPrimitive("udp")))
    private fun refusesUdp(r: JsonObject) = r.str("action") == "reject" && "port" !in r && (strings(r["network"]) == listOf("udp") || UDP_ONLY in (r["rules"] as? JsonArray).orEmpty())
    /** The rule for [UDP443]. */
    private fun refusesQuic(r: JsonObject) = r.str("action") == "reject" && strings(r["port"]) == listOf("443") && strings(r["network"]) == listOf("udp")

    internal enum class AppRule(val label: String) {
        Outside("Outside the VPN"), Block("App blocked"), Proxy("Proxy app"), SignIn("Sign-in exception"), App("App rule"), Default("Default route")
    }
    internal class AppPath(val rule: AppRule, val route: String, val blocked: Boolean, val tcpOnly: Boolean, val shared: Boolean)

    private val NOTHING = Contents("", ListTerms(emptySet(), emptySet(), emptySet(), emptySet(), emptySet(), emptySet()))

    /** One ordinary internet address. Only credit a choice whose rule and tunnel both agree. */
    internal fun preview(text: String, input: Compiler.Input, tags: Map<String, String>, pkgs: Set<String>, excluded: Boolean?): AppPath? {
        val s = input.setup
        val c = Config(text, s) { NOTHING } // an ordinary address is in no list
        val outside = pkgs.any { it in c.left }
        if (pkgs.isEmpty() || outside != (excluded == true)) return null
        if (!c.known) return null
        val tcp = walk(c, pkgs, null, ip(PUBLIC), "tcp", null) ?: return null
        val tag = tcp.out.exit
        val udp = connect(c, pkgs, null, net = "udp")?.exit ?: return null
        val tcpOnly = tag in c.tcpOnly && udp == TCP_ONLY
        if (!tcpOnly && udp != tag) return null
        val blocked = tag == REJECT || tag == HELD
        fun agrees(id: String) = if (blocked) id != DIRECT && id !in tags else tags[id] == tag
        val id = when {
            tag == DIRECT_TAG && tcp.by != By.Address -> DIRECT
            blocked && pkgs.any { s.apps[it] == BLOCK } -> BLOCK
            tcp.by == By.None -> s.defaultRoute.takeIf(::agrees)
            tcp.by == By.App -> pkgs.mapNotNull { s.apps[it] }.distinct().filter(::agrees).singleOrNull()
            else -> null
        } ?: return null
        val rule = when {
            outside -> AppRule.Outside
            id == BLOCK -> AppRule.Block
            pkgs.any { it in input.socksCompanions } -> AppRule.Proxy
            tcp.by == By.None -> AppRule.Default
            id == DIRECT && pkgs.any {
                val r = s.route(s.routeOf(it))
                (it == input.tsLoginApp && input.tsLoginPending && r?.tsExit != null) || (it == s.home.nbSignInApp && r?.nbExit != null)
            } -> AppRule.SignIn
            else -> AppRule.App
        }
        return AppPath(rule, id, blocked, tcpOnly, pkgs.size > 1)
    }

    /**
     * [s] compiled with stand-in tunnels for its provider routes (and, [given], for routes waiting for their config, as
     * once it is added), in situation [at]; null when the compiler refuses it. [kin]: the apps sharing a user id with an app.
     * [nbNets]: the networks NetBird reported, as [Store.nbMap] holds them; empty, a DNS filter at a peer's private
     * address is taken for one out on the internet. A NetBird sign-in page open now is left out: it is over in minutes.
     * [contents]: what the list with a digest holds.
     */
    fun compile(s: Setup, kin: (String) -> Set<String>, given: Boolean = false, at: Situation = Situation(false),
                nbNets: Compiler.NbNets = Compiler.NbNets(), contents: (String) -> Contents? = { null }): Config? = runCatching {
        val p = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { Providers.get(it) }
        // The preview cannot verify a live socket owner, even in its hypothetical "after refill" pass.
        val active = s.activeRoutes
        val local = active.filter { it.socks5 != null }.mapTo(HashSet()) { it.id }
        // A NetBird exit whose NetBird can't sign in yet is still a VPN route here, as a Tailscale exit is: the picker
        // blocks it, and blocking it would say an app on it is blocked now rather than going through a tunnel.
        val nb = { r: Route -> r.nbExit != null && r.via == null && !s.home.netbirdReady }
        val providers = active.filter { it.id !in local && (!it.imported || given && p.blocked[it.id] is LinkPicker.KeyLeftOut || nb(it)) }
        val links = (p.links - local) + providers.mapIndexed { n, r -> r.id to standIn(r, n) }
        Config(Compiler.compile(Compiler.Input(s.copy(home = s.home.copy(nbSignInHost = null, nbSignInApp = null)), links, "app.unbraid", at.lockdown, "", "", at.suffix, blocked = (p.blocked.keys + local) - providers.map { it.id }.toSet(),
            tsLoginPending = at.signIn, blockedKin = Compiler.keptIn(s, kin), nbNets = nbNets)), s, contents)
    }.getOrNull()

    /** About how many entries [s]'s config holds, known before it is built: the address rules come again after every app group, website and list. What a list holds isn't in it. */
    internal fun size(s: Setup): Long {
        val homeWg = s.home.wg?.let(Compiler::homeCidrs)?.size ?: 0
        val paused = if (homeWg > 0 && s.home.pauseOnWifi) homeWg + 2 else 0
        val ranges = homeWg + paused + s.home.subnets.size + 12
        val sites = Sites.applied(s).size
        val exits = s.apps.values.toSet().size + 3L
        // The websites once more, in one set for all of them. The lists' addresses come again after every app group too.
        val lists = s.rules.count { it.on }.let { n -> if (n == 0) 0L else n * (ranges + 120L + exits * 24) + ranges + sites * 2 + 40 }
        return (exits + sites) * (ranges + 6) + s.apps.size + sites * 8L + s.routes.size * 8L + s.prefs.dnsRules.size + lists
    }

    /**
     * A tunnel of its own for provider route [r], made up: distinct per route, so no two share one. A WireGuard one, but
     * for a Shadowsocks route waiting for its config: that keeps the plugin the backup records, as a plugin carries TCP only.
     */
    private fun standIn(r: Route, n: Int): Link {
        val key = { salt: String -> Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest((salt + r.id).toByteArray())) }
        val host = "198.51.100.${n % 250 + 1}"
        r.ss?.let {
            val shadow = if (it.shadowTls) ShadowTls("server.example", key("shadow")) else null
            return SsLink(Server(r.originalName, host, host, "", 0), it.copy(server = host, password = key("password"), shadow = shadow))
        }
        val peer = WgPeer(r.originalName, key("private"), listOf("10.5.0.2/32"), key("public"), null, "$host:51820", listOf("0.0.0.0/0"))
        return WgLink(Server(r.originalName, host, host, peer.publicKey, 0), peer)
    }

    private fun ip(a: String) = Compiler.ipv4(a)!!.first

    /**
     * A connection from an app of user id [pkgs] (empty: Android names no app) to [name] (looked up as the app would) whose
     * real address is [address], by TCP ([net] "tcp"), UDP ("udp", or [UDP443] to port 443) or a ping ("icmp"). Null when a rule holds something this walk doesn't know.
     */
    fun connect(c: Config, pkgs: Set<String>, name: String?, address: String = PUBLIC, net: String = "tcp"): Outcome? = walk(c, pkgs, name, ip(address), net, null)?.out

    fun walk(c: Config, pkgs: Set<String>, name: String?, address: Long, net: String, touch: Touch?): Step? {
        // Left outside unbraid by Android: Direct, looked up by the phone's network.
        if (pkgs.any { it in c.left }) return Step(Outcome(DIRECT_TAG, Resolver.Local.takeIf { name != null }, DIRECT_TAG.takeIf { name != null }), By.AppFirst, By.AppFirst)
        var ip = address
        var real = true
        var host = name
        var resolver: String? = null
        var rby = By.None
        var list: String? = null // whose rule chose the resolver
        val outcome = { tag: String -> if ((net == "udp" || net == UDP443) && tag in c.tcpOnly) Outcome(TCP_ONLY) else if (name == null) Outcome(tag) else (resolver ?: c.resolver).let { Outcome(tag, kind(c, it), via(c, it), blocksOf(c, it)) } }
        val answered = { name?.let { resolver ?: c.resolver } }
        if (name != null) {
            // The app's lookup: refused, a stand-in address (the name goes on with the connection), or the real one from another resolver.
            val i = c.reach(true, pkgs).firstOrNull {
                val r = c.dnsRules[it]
                if (!(match(c, r, pkgs, name, address, resolver != null, "A", net, touch) ?: return null)) false
                else if (r.str("action") == "evaluate") { resolver = r.str("server"); false } else true
            }
            val r = i?.let(c.dnsRules::get)
            val server = r?.str("server") ?: if (r == null) c.dnsFinal else resolver.takeIf { r.str("action") == "respond" }
            when {
                r?.str("action") == "reject" -> return Step(Outcome(if (c.heldDns[i]) HELD else REJECT), c.dnsBy[i], c.dnsBy[i], list = c.dnsList[i])
                server == "fake" -> { ip = c.fake; real = false }
                server != null -> { resolver = server; host = null; rby = i?.let(c.dnsBy::get) ?: By.None }
                else -> return null
            }
        }
        // Outside the tunnel's own routes, Android sends it straight to the network.
        if (c.included.isNotEmpty()) { if (real) touch?.hit = true; if (!c.inside(ip)) return Step(outcome(DIRECT_TAG), By.Address, rby, answered()) }
        for (i in c.reach(false, pkgs)) {
            val r = c.rules[i]
            if (!(match(c, r, pkgs, host, ip, real, null, net, touch) ?: return null)) continue
            val d = c.routeBy[i]
            // Sent on with its name not yet looked up: the exit looks it up, as this rule decided.
            r.str("outbound")?.let { if (host != null && !real) rby = d; return Step(outcome(it), d, rby, answered(), c.routeList[i] ?: list) }
            when (r.str("action")) {
                "reject" -> return if (c.udpRefused[i]) Step(Outcome(TCP_ONLY), d, rby, answered(), c.routeList[i] ?: list)
                    else Step(Outcome(if (c.held[i]) HELD else REJECT), d, d, list = c.routeList[i])
                // A rule's server is taken to answer with an address its tunnel carries. A MagicDNS stand-in, only
                // given to apps on the TUN, keeps the address tested at the lookup.
                "resolve" -> if (host != null && !real) {
                    resolver = r.str("server") ?: c.resolver; rby = d; list = c.routeList[i]
                    ip = if (resolver == "dns-tailnet" && "inbound" in r) address else ruled(c, resolver) ?: address
                    real = true
                }
                "sniff", "route-options" -> Unit
                else -> return null
            }
        }
        return Step(outcome(c.final), By.None, rby, answered())
    }

    /** The address of a rule's own server [tag] (Tailscale's own resolver for the tailnet's DNS and NetBird's); null for any other resolver. */
    private fun ruled(c: Config, tag: String?) = when {
        tag == "dns-tailnet" || tag == "dns-netbird" -> ip(DnsRules.TAILNET_DNS) // both networks lie in its range
        tag?.startsWith(RULE_TAG) == true -> c.servers[tag]?.str("server")?.let(Compiler::ipv4)?.first
        else -> null
    }

    /** A lookup alone, of question [type], for [name] by an app of user id [pkgs]: refused, answered empty, or by which resolver through which exit. */
    fun lookup(c: Config, pkgs: Set<String>, name: String, type: String): Step? {
        if (pkgs.any { it in c.left }) return Step(Outcome(DIRECT_TAG, Resolver.Local), By.AppFirst, By.AppFirst)
        var evaluated: String? = null // the server a rule's own `evaluate` asked
        for (i in c.reach(true, pkgs)) {
            val r = c.dnsRules[i]
            if (!(match(c, r, pkgs, name, null, false, type, "udp", null) ?: return null)) continue
            val by = c.dnsBy[i]
            val list = c.dnsList[i]
            when (r.str("action")) {
                "reject" -> return Step(Outcome(if (c.heldDns[i]) HELD else REJECT), by, by, list = list)
                "predefined" -> return Step(Outcome(EMPTY), by, by, list = list)
                // A rule asks its own server: what it answered is what `respond` hands on, and a stand-in follows for addresses.
                "evaluate" -> evaluated = r.str("server")
                "respond" -> return (evaluated ?: return null).let { Step(answer(c, it), by, by, it) }
                else -> return (r.str("server") ?: return null).let { Step(answer(c, it), by, by, it, list) }
            }
        }
        return Step(answer(c, c.dnsFinal), By.None, By.None, c.dnsFinal)
    }

    private fun answer(c: Config, tag: String) = Outcome(if (tag == "fake") "fake" else via(c, tag), kind(c, tag), blocks = blocksOf(c, tag))

    /** The exit a resolver's questions go out through. */
    private fun via(c: Config, tag: String) = c.servers[tag]?.let { it.str("detour") ?: it.str("endpoint") } ?: DIRECT_TAG

    /** Whether rule [r] matches; null when it holds a condition this walk can't judge. [dns]: the question type, for a lookup rule. */
    private fun match(c: Config, r: JsonObject, pkgs: Set<String>, host: String?, ip: Long?, real: Boolean, dns: String?, net: String, touch: Touch?): Boolean? {
        var hit = true
        // A rule's name conditions are one: any of them matching is enough, as in the engine.
        if ("domain" in r || "domain_suffix" in r || "domain_regex" in r) hit = host != null && c.named(host, r["domain"], r["domain_suffix"], r["domain_regex"])
        for ((k, v) in r) when (k) {
            "action", "outbound", "server", "no_drop", "rewrite_ttl", "invert", "mode", "domain", "domain_suffix", "domain_regex", "rcode" -> Unit
            // A rule's own server is taken to have answered (as the sheet says about one rule): the response
            // is there, so these hold, and the cache options and strategy are no condition on the question at all.
            "match_response", "ip_accept_any", "disable_cache", "disable_optimistic_cache", "strategy" -> Unit
            "type" -> if ((v as? JsonPrimitive)?.content != "logical") return null
            "rules" -> {
                val subs = (v as? JsonArray ?: return null).map { match(c, it as? JsonObject ?: return null, pkgs, host, ip, real, dns, net, touch) ?: return null }
                hit = hit && if (r.str("mode") == "or") subs.any { it } else subs.all { it }
            }
            "inbound" -> hit = hit && "tun" in strings(v)
            // The app's own tests, and DNS: never a connection walked here (lookups are walked as lookups).
            // Nor Android's own resolver, by its user id.
            "auth_user", "protocol", "user_id" -> hit = false
            "network" -> hit = hit && (if (net == UDP443) "udp" else net) in strings(v)
            // Else ports appear only on the lookups taken over at port 53: no connection walked here goes there.
            "port" -> hit = hit && net == UDP443 && "443" in strings(v)
            "rule_set" -> hit = hit && strings(v).any { tag ->
                val list = c.lists[tag]
                when {
                    list == null -> host != null && c.byHand(host)
                    tag.endsWith("-n") -> host != null && list.has(host)
                    // A stand-in reaches the engine as its name: a list's addresses are asked once that is looked up.
                    else -> { if (real) touch?.hit = true; real && ip != null && list.ranges.has(ip) }
                }
            }
            "query_type" -> hit = hit && dns != null && dns in strings(v)
            "ip_cidr" -> { if (real) touch?.hit = true; hit = hit && ip != null && c.ranges(v).has(ip) }
            "package_name" -> hit = hit && pkgs.any { it in c.set(v) }
            "package_name_regex" -> hit = hit && pkgs.any { p -> c.regexes(v).any { it.containsMatchIn(p) } }
            // The preview can't know which Wi-Fi the phone is on, so a Wi-Fi-gated rule never matches here.
            "wifi_ssid" -> hit = false
            else -> return null
        }
        return hit != ((r["invert"] as? JsonPrimitive)?.booleanOrNull == true)
    }

    /** Whether Android sends [ip] into the tunnel: the most specific of its routes and exclusions wins, an exclusion on a tie. */
    private fun insideOf(c: Config, ip: Long): Boolean {
        if (c.included.isEmpty()) return true
        val len = { l: List<Pair<Long, Int>> -> l.filter { within(ip, it) }.maxOfOrNull { it.second } }
        val inc = len(c.includedRanges) ?: return false
        return len(c.excludedRanges)?.let { it < inc } ?: true
    }

    internal fun within(ip: Long, r: Pair<Long, Int>) = r.second == 0 || (r.first xor ip) shr (32 - r.second) == 0L

    private fun kind(c: Config, tag: String): Resolver = when {
        tag == "dns-filter" -> Resolver.Filter
        tag == "local" -> Resolver.Local
        tag == "dns-tailnet" || tag == "dns-netbird" -> Resolver.Home
        // A rule's own server answers for that rule alone, never for the filter: it is written without a port of its own.
        tag.startsWith(RULE_TAG) -> Resolver.Rule
        // The filter is written with its own port (and TLS or a path); a route's resolver with neither.
        else -> c.servers[tag]?.let { d -> if ("server_port" in d) Resolver.Filter else if (tag in c.blocking) Resolver.Provider else null } ?: Resolver.Route
    }

    private fun blocksOf(c: Config, tag: String) = when (kind(c, tag)) {
        Resolver.Filter -> c.filterBlocks
        Resolver.Provider -> c.blocking[tag].orEmpty()
        else -> emptySet()
    }

    // ---- what gets weaker ----

    /** How a connection protects less after the restore, the worst first. */
    enum class Loss { Unblocked, ToDirect, Lookups, Filter, ProviderBlocking, Blocking, Udp }

    /** Losses that what chose the resolver decides, not what chose the exit. */
    private val ANSWERED = setOf(Loss.Lookups, Loss.Filter, Loss.ProviderBlocking, Loss.Blocking)

    private fun level(o: Outcome) = when (o.exit) { REJECT, TCP_ONLY, EMPTY -> 2; DIRECT_TAG -> 0; else -> 1 }
    private fun shield(o: Outcome) = when (o.resolver) { Resolver.Filter -> 2; Resolver.Provider -> 1; else -> 0 }

    /**
     * [now] against [was], part by part ([RestoreTraffic] point 3): empty when it protects as much. [lookup]: a question
     * alone, whose exit is the way it goes out; one answered on the phone counts only against one sent Direct.
     */
    fun losses(was: Outcome, now: Outcome, lookup: Boolean = false): Set<Loss> {
        // Held off Direct, then out Direct: a refusal lifted, and Direct.
        if (was.exit == HELD && now.exit == DIRECT_TAG) return setOf(Loss.Unblocked, Loss.ToDirect)
        if (was.exit == HELD || now.exit == HELD) return emptySet()
        if (was.exit == EMPTY || now.exit == EMPTY) return if (was.exit == EMPTY && now.exit == DIRECT_TAG) setOf(Loss.Lookups) else emptySet()
        val out = HashSet<Loss>()
        if (level(now) < level(was)) out += when {
            was.exit == TCP_ONLY && level(now) == 1 -> Loss.Udp
            was.exit == REJECT || was.exit == TCP_ONLY -> Loss.Unblocked
            lookup -> Loss.Lookups
            else -> Loss.ToDirect
        }
        // What could not leave and now leaves outside any VPN is both: a refusal lifted, and Direct.
        if (!lookup && level(was) == 2 && now.exit == DIRECT_TAG) out += Loss.ToDirect
        if (level(was) == 2 || level(now) == 2) return out
        // The way the name's question went out.
        if (!lookup && was.via != null && was.via != DIRECT_TAG && now.via == DIRECT_TAG) out += Loss.Lookups
        when {
            shield(now) < shield(was) -> out += if (was.resolver == Resolver.Filter) Loss.Filter else Loss.ProviderBlocking
            !now.blocks.containsAll(was.blocks) -> out += Loss.Blocking
        }
        return out
    }

    /** What a weaker class is said for. */
    sealed interface Who {
        data object Default : Who
        /** App [pkg], or an app sharing its user id with [of], whose choice it follows. */
        data class App(val pkg: String, val of: String = pkg) : Who
        data class Site(val name: String) : Who
        /** A name one of your own DNS rules answers (or refuses, when its tunnel can't carry its server): its own tunnel. */
        data class Rule(val names: String) : Who
        /** Connections Android names no app for, pings included. */
        data object NoApp : Who
        /** The local network, its addresses and the names its own resolver answers. */
        data object Local : Who
        /** The home network behind a home tunnel, its addresses and the names the tailnet answers. */
        data object Home : Who
        /** Tailscale's sign-in pages, which skip the exit while Tailscale waits for a sign-in. */
        data object SignIn : Who
        /** What the list [id] holds. */
        data class Listed(val id: String) : Who
        /** UDP to port 443 where the rule for it refuses it ([UDP443]). */
        data object Quic : Who
    }

    /**
     * What a restore makes weaker, by what it is said for; [later]: what gets weaker once the routes waiting for their
     * config get it, both setups compared that way (the sheet says what it adds to now); [leaving]: apps that go outside unbraid (left out by Android), where no website rule, filter or home
     * tunnel reaches them, with the worst their own traffic loses; [cut] when the budget left part of it unchecked;
     * [answered]: each provider whose own blocking answered some traffic before, with what that traffic no longer gets blocked;
     * [loose] when names that a list takes by a part or a pattern may have got another rule, which isn't walked.
     */
    data class Found(val losses: Map<Who, Set<Loss>>, val leaving: Map<Who, Loss?> = emptyMap(), val cut: Boolean = false, val later: Map<Who, Set<Loss>> = emptyMap(),
        val answered: Map<String, Set<String>> = emptyMap(), val loose: Boolean = false)

    private class Program(val pkgs: Set<String>, val members: List<Set<String>>, val ping: Boolean = false)
    private class Name(val name: String?, val members: List<String>)
    private class Address(val ip: Long, val home: Boolean, val local: Boolean)
    /**
     * Two steps and what the second loses; [later]: the steps of routes waiting for their config, as once it is added.
     * [then]: those, compared on their own, beside the steps now.
     */
    private class Duo(val was: Step, val now: Step, val losses: Set<Loss>, val later: Boolean = false, val then: Duo? = null) {
        val phases get() = listOfNotNull(this, then)
    }

    /** The first of [base], then [base] numbered, that [taken] refuses: a probe no rule names. */
    private fun fresh(base: (Int) -> String, taken: (String) -> Boolean) = generateSequence(0) { it + 1 }.map(base).first { !taken(it) }

    /**
     * What restoring [next] over [current] makes weaker, class by class, in every [situations]; null when a config
     * can't be built or walked. [kin]: the apps sharing an Android user id with an app (Android and the engine decide by
     * user id). Paid from [budget]: what it can't pay for is left out and [Found.cut] set. What the lists hold comes with
     * them ([RuleList.text]) or from [files], and stays in [read] for the next two setups; null also when one can't be read.
     */
    fun found(current: Setup, next: Setup, kin: (String) -> Set<String> = { emptySet() }, budget: Budget = Budget(),
              nbNets: Compiler.NbNets = Compiler.NbNets(), files: () -> ListFiles = { Unbraid.store.lists }, read: ReadLists = ReadLists()): Found? {
        val waiting = listOf(current, next).any { s -> s.routes.any { it.keyless } || s.servers.any { it.keyless } }
        val sits = situations(current, next)
        // Too large to hold and walk, or more app choices than are checked: said so before anything is built.
        if (maxOf(size(current), size(next)) > MAX_ENTRIES || listOf(current, next).any { it.apps.size > Backup.MAX_APPS || it.prefs.filter.apps.size > Backup.MAX_APPS })
            return Found(emptyMap(), cut = true)
        val used = listOf(current, next).flatMap { s -> s.lists.filter { l -> s.rules.any { it.on && it.list == l.id } } }
        val digests = used.mapTo(HashSet()) { it.digest }
        val contents = read.byDigest
        if (contents.keys != digests) read.index = null
        contents.keys.retainAll(digests) // the most of them in memory: two profiles' ([Lists.MAX_TERMS])
        for (l in used) if (l.digest !in contents) {
            if (!budget.take(60L * (l.names + l.addresses))) return Found(emptyMap(), cut = true)
            contents[l.digest] = (l.text ?: files().read(l))?.let { ListTerms.of(it) }?.let { Contents(l.digest, it) } ?: return null
        }
        val lists = contents.values.toList()
        val index = read.index ?: run {
            // One entry per name and one sort of at most a million edges (two profiles, two edges per range).
            if (!budget.take(lists.sumOf { it.terms.names + 21L * it.ranges.edgeCount })) return Found(emptyMap(), cut = true)
            ListIndex(lists).also { read.index = it }
        }
        val patterned = lists.any { it.terms.keyword.isNotEmpty() || it.terms.regex.isNotEmpty() }
        var loose = patterned && current.listRoutes.map { it.first } != next.listRoutes.map { it.first }
        class Side(val was: Config, val now: Config, val wasGiven: Config?, val nowGiven: Config?) { val all = listOfNotNull(was, now, wasGiven, nowGiven) }
        val keys = (current.apps.keys + next.apps.keys + current.prefs.filter.apps.keys + next.prefs.filter.apps.keys).toSortedSet()
        // Whose a name is: a website's, the local network's, the tailnet's, or else one of Tailscale's sign-in pages.
        val sites = listOf(current, next).flatMap { s -> sits.flatMap { Sites.applied(s, reported = it.suffix).keys } }.toSet()
        val tailnet = listOf(current, next).flatMap { Compiler.tsDomains(it.home, it.home.tsSuffixAllowed) }
        val byName = { m: String, home: Boolean -> Sites.match(m, sites)?.let { Who.Site(it) } ?: if (Compiler.LOCAL_NAMES.any { Sites.under(m, it) }) Who.Local
            else if (home || tailnet.any { Sites.under(m, it) }) Who.Home else Who.SignIn }
        val rules = listOf(current, next).flatMap { DnsRules.all(it) }.sortedByDescending { it.names.length } // yours and the tailnet's
        val lost = HashMap<Who, MutableSet<Loss>>()
        val later = HashMap<Who, MutableSet<Loss>>()
        val leaving = HashMap<Who, Loss?>()
        val answered = HashMap<String, MutableSet<String>>()
        var cut = false
        // One situation at a time, so only its configs are held.
        sides@ for (x in sits) {
            if (!budget.take((if (waiting) 2L else 1L) * (size(current) + size(next)))) { cut = true; break }
            val side = Side(compile(current, kin, false, x, nbNets, contents::get) ?: return null, compile(next, kin, false, x, nbNets, contents::get) ?: return null,
                if (waiting) compile(current, kin, true, x, nbNets, contents::get) ?: return null else null, if (waiting) compile(next, kin, true, x, nbNets, contents::get) ?: return null else null)
            val all = side.all
            if (all.any { !it.known }) return null
            // The rules decide in their order: where the lists' and the names the others go by are as they were, a name meets
            // the rule it met before, and each rule is checked by names of its own.
            if (patterned && side.was.names != side.now.names) loose = true
            // A name a rule of yours covers is that rule's, ahead of any website, as the compiler orders them; but the
            // tailnet's own names, while Reach your tailnet is on with this situation's domain, stay the tailnet's.
            val ts = listOf(current, next).filter { it.home.tailscale }.flatMap { Compiler.tsDomains(it.home, x.suffix) }
            val place = { m: String, home: Boolean ->
                rules.firstOrNull { DnsRules.covers(it, m) }?.let { r -> if (ts.any { Sites.under(m, it) }) Who.Home else Who.Rule(r.names) } ?: byName(m, home) }

            // ---- the classes, read from the configs ----
            val pkgLists = (all.flatMap { it.atoms("package_name") } + all.map { it.left }).distinct()
            val pkgPatterns = all.flatMap { c -> c.atoms("package_name_regex").map { s -> s.map(::Regex) } }.distinct()
            val inLists = HashMap<String, MutableList<Int>>().apply { pkgLists.forEachIndexed { i, l -> l.forEach { getOrPut(it) { mutableListOf() } += i } } }
            val named = (inLists.keys + keys).toSortedSet()
            val other = fresh({ "app.unbraid.check.other" + if (it == 0) "" else "$it" }) { it in named }
            val pkgSig = { g: Set<String> -> g.flatMap { inLists[it].orEmpty() }.toSortedSet().toString() + pkgPatterns.indices.filter { i -> g.any { p -> pkgPatterns[i].any { it.containsMatchIn(p) } } } }
            val programs = (listOf(setOf(other), emptySet()) + named.map { kin(it) + it }.distinct())
                .groupBy(pkgSig).values.map { Program(it.first(), it) } + Program(emptySet(), listOf(emptySet()), ping = true)

            // The user's own Wi-Fi Calling names have a line of their own ([callingChanges]), unless a website or your Tailscale server is one of them.
            val calling = listOf(current, next).map { it.prefs.callingNames.toSet() }
            val exact = all.flatMap { it.atoms("domain") }.distinct().filter { l -> l !in calling || l.any { n -> listOf(current, next).any { n in it.sites || n == CallingNames.server(it) } } }
            // Wi-Fi Calling's names are left out: they are asked where the default's other lookups go, whose changes are said for it.
            val under = all.flatMap { it.atoms("domain_suffix") }.distinct()
                .filter { it != Compiler.CARRIERS.toSet() }
            val roots = (exact.flatten() + under.flatten()).map { it.removePrefix(".") }.toSortedSet()
            val endings = { n: String -> generateSequence(n) { it.substringAfter('.', "").ifEmpty { null } }.toList() }
            val covered = { n: String -> endings(n).any { it in roots } || lists.any { it.has(n) } }
            // A list may take any name with "check" in it, so the next ones are one letter over and over.
            val top = (sequenceOf("unbraid-check.example") + ('a'..'z').asSequence().flatMap { c -> (3..8).asSequence().map { "$c".repeat(it).let { l -> "$l.$l" } } })
                .firstOrNull { !covered(it) } ?: return null
            // A list may hold thousands of names. What one meets depends on the lists that hold it and on the other rules'
            // names above it, so one is walked for each such case: of the lists' own names, and of the names under one that a
            // list takes without them, or them without it. Then one with each part of names a list goes by, and one for its patterns.
            val fromLists = index.names(roots, top, budget)
            if (fromLists == null) { cut = true; break@sides }
            val patterns = all.flatMap { it.atoms("domain_regex") }.flatten().distinct().map(::Regex)
            val nameSig = { n: String -> patterns.map { it.containsMatchIn(n) }.toString() + endings(n).let { e -> exact.map { n in it } + under.map { l -> e.withIndex().any { (i, x) -> x in l || (i > 0 && ".$x" in l) } } }.toString() + lists.map { it.has(n) } }
            // A name under a rule's name meets the same rules as that name: every list the compiler writes takes a name with the
            // names under it, but the sign-in host while Tailscale waits, whose names are walked without that rule too.
            // One of NetBird's own records takes its name alone, or, a wildcard, only the names under it: one below is walked too.
            val below = rules.filter(DnsRules::record).mapNotNull { r -> "unbraid-check.${r.names.removePrefix("*.")}".takeIf { n -> rules.any { DnsRules.covers(it, n) } || Sites.match(n, sites) != null } }
            val candidates = (listOf(top) + roots + below + fromLists).distinct()
            val names = listOf(Name(null, emptyList())) + candidates.groupBy(nameSig).values.map { Name(it.first(), it) }.sortedBy { it.name != top }

            // Range lists once each, tested by binary search: one address between every two boundaries, those alike everywhere walked once.
            val parse = { l: Collection<String> -> l.mapNotNull(Compiler::ipv4) }
            val homeRanges = Ranges(parse(all.flatMapTo(HashSet()) { it.home }))
            val localRanges = Ranges(parse(all.flatMapTo(HashSet()) { it.local }))
            val cidrLists = all.flatMap { c -> c.atoms("ip_cidr") + listOf(c.included.toSet(), c.excluded.toSet()) }.distinct().map(parse)
            val pool = Compiler.FAKE_RANGES.mapNotNull(Compiler::ipv4)
            val bounds = (cidrLists.flatten().distinct() + parse(all.flatMap { it.home + it.local }.distinct()) + pool).flatMap { (a, l) -> val lo = if (l == 0) 0L else a and (0xFFFFFFFFL shl (32 - l)) and 0xFFFFFFFFL; listOf(lo, lo + (1L shl (32 - l))) }
                .plus(listOf(0L, 1L shl 32, ip(PUBLIC), ip(PUBLIC) + 1)).toSortedSet().toList()
            val ranges = cidrLists.map(::Ranges) + lists.map { it.ranges }
            val poolRanges = Ranges(pool)
            // The stand-in pool (a benchmark range) is no real destination: only lookups' stand-ins point there.
            // Paid before it is done: every address against every range list, and against each config's routes and exclusions.
            if (!budget.take(bounds.size * (ranges.size + all.sumOf { it.included.size + it.excluded.size } + 1L))) { cut = true; break@sides }
            // Of the lists' ranges, as of their names, one address for each set of lists that hold it between two of the others' boundaries.
            val samples = index.addresses(bounds, poolRanges, budget)
            if (samples == null) { cut = true; break@sides }
            val fromRanges = samples.map { Address(it, homeRanges.has(it), localRanges.has(it)) }
            val addresses = (bounds.zipWithNext().filter { (a, _) -> !poolRanges.has(a) }.map { (a, b) -> Address(if (b - a > 2) a + 1 else a, homeRanges.has(a), localRanges.has(a)) } + fromRanges)
                .groupBy { a -> "${a.home}${a.local}" + ranges.map { it.has(a.ip) } + all.map { it.inside(a.ip) } }.values
                .map { g -> g.firstOrNull { it.ip == ip(PUBLIC) } ?: g.first() }
            val public = addresses.first { it.ip == ip(PUBLIC) }

            val typeLists = all.flatMap { it.atoms("query_type") }
            val other2 = fresh({ listOf("TXT", "NULL", "CAA", "NAPTR")[it % 4] + if (it < 4) "" else "$it" }) { t -> typeLists.any { t in it } }
            val types = (typeLists.flatten() + "HTTPS" + other2).distinct().groupBy { t -> typeLists.map { t in it }.toString() }.values.map { it.first() }
                .filter { t -> typeLists.map { t in it } != typeLists.map { "A" in it } }
            // UDP goes as TCP does but where an exit carries TCP only, and to port 443 where a rule refuses that.
            val nets = listOfNotNull("tcp", "udp".takeIf { all.any { it.tcpOnly.isNotEmpty() } }, UDP443.takeIf { all.any { UDP443 in it.routeList } })

            // What a provider's blocking answered before, and what of it is gone after.
            val provided = { was: Step, cfg: Config, now: Step -> was.tag?.let(cfg.providerOf::get)?.takeIf { was.out.resolver == Resolver.Provider }?.let { answered.getOrPut(it) { HashSet() } += was.out.blocks - now.out.blocks } }
            // Now, and once the routes waiting for their config get it: two comparisons, each on its own.
            fun duo(lookup: Boolean = false, f: (Config) -> Step?): Duo? {
                val a = f(side.was) ?: return null
                val b = f(side.now) ?: return null
                provided(a, side.was, b)
                val then = if (side.wasGiven == null || side.nowGiven == null) null else {
                    val c = f(side.wasGiven) ?: return null
                    val e = f(side.nowGiven) ?: return null
                    provided(c, side.wasGiven, e)
                    Duo(c, e, losses(c.out, e.out, lookup), later = true)
                }
                return Duo(a, b, losses(a.out, b.out, lookup), then = then)
            }
            val say = { w: Set<Who>, d: Duo, l: Loss -> w.forEach { (if (d.later) later else lost).getOrPut(it) { mutableSetOf() } += l } }
            // Each phase of [d] said against the same phase of the program's own traffic [own], for [pe] of that phase.
            fun told(d: Duo, own: Duo, pe: List<Set<Who>>, w: (Duo, Duo, Set<Who>, Loss) -> Set<Who>?) =
                d.phases.zip(own.phases).forEachIndexed { i, (x, o) -> x.losses.forEach { l -> w(x, o, pe[i], l)?.let { say(it, x, l) } } }
            // The default program's own traffic and lookups: what traffic no app is named for is judged against.
            var dflt: Duo? = null
            val dfltLookups = HashMap<String, Duo>()
            for ((pi, p) in programs.withIndex()) {
                // Paid before it is done: the rules this program can meet, times every walk it may take.
                if (!budget.take(side.all.sumOf { it.rules.size + it.dnsRules.size }.toLong())) { cut = true; break@sides }
                val rules = side.all.sumOf { c -> c.reach(false, p.pkgs).size + c.reach(true, p.pkgs).size }.toLong()
                val protos = if (p.ping) listOf("icmp") else nets
                val walks = { n: Int -> n * protos.size * (1L + addresses.size) + (if (p.ping) 0L else types.size * (n + 1L)) + protos.size }
                val whole = budget.take(rules * walks(names.size))
                if (!whole) { cut = true; if (!budget.take(rules * walks(2))) break@sides }
                val ownName = if (p.ping) null else top
                val own = duo { walk(it, p.pkgs, ownName, public.ip, protos[0], null) } ?: return null
                if (pi == 0) dflt = own
                // What its own traffic is said for, in each phase, and what it loses there.
                val mine = { o: Duo, d: Duo? -> o.phases.mapIndexed { i, x -> entity(p, x, keys, d?.phases?.getOrNull(i)).also { e -> x.losses.forEach { say(e, x, it) } } } }
                val pe = mine(own, dflt)
                val left = { s: Step -> s.by == By.AppFirst && s.out.exit == DIRECT_TAG }
                if (left(own.now) && !left(own.was)) pe[0].filterIsInstance<Who.App>().forEach { leaving[it] = own.losses.minOrNull() }
                // Its own lookups of each question type, which its other lookups are judged against.
                val ownLookups = if (p.ping) emptyMap() else types.associateWith { q -> duo(true) { lookup(it, p.pkgs, top, q) } ?: return null }
                if (pi == 0) dfltLookups.putAll(ownLookups)
                val lookupEntities = ownLookups.mapValues { (q, o) -> mine(o, dfltLookups[q]) }
                for (n in names) {
                    if (p.ping && n.name != null) continue
                    // Beyond the budget an app meets only its own traffic; the sheet says so.
                    if (!whole && n.name != null && n.name != top) continue
                    for (net in protos) {
                        val t = Touch()
                        val first = duo { walk(it, p.pkgs, n.name, addresses[0].ip, net, t) } ?: return null
                        for ((ai, a) in addresses.withIndex()) {
                            val d = if (ai == 0 || !t.hit) first else duo { walk(it, p.pkgs, n.name, a.ip, net, null) } ?: return null
                            if (net == protos[0] && n.name == ownName && a === public) continue
                            told(d, own, pe) { x, o, e, l -> if (opensNearby(x, l)) null else who(n, a, x, o, e, place, l) }
                        }
                    }
                    if (n.name != null && n.name != top && !p.ping) for (q in types) {
                        val d = duo(true) { lookup(it, p.pkgs, n.name, q) } ?: return null
                        told(d, ownLookups.getValue(q), lookupEntities.getValue(q)) { x, o, e, l -> who(n, null, x, o, e, place, l) }
                    }
                }
            }
        }
        return Found(lost, leaving.filterKeys { it in lost }, cut, later, answered, loose)
    }

    /** What an app's own traffic is said for: the app (and the apps sharing its user id) when its own rule decides it on either side, else the default route. */
    private fun entity(p: Program, own: Duo, keys: Set<String>, default: Duo?): Set<Who> {
        val by = setOf(own.was.by, own.now.by, own.was.rby, own.now.rby)
        return when {
            // Traffic with no app goes as the default route's when it leaves as that does; a ping, which has no name, by its exits alone.
            p.pkgs.isEmpty() -> if (default != null && !alike(own, default, if (p.ping) Loss.ToDirect else own.losses.minOrNull())) setOf(Who.NoApp) else setOf(Who.Default)
            p.members.none { g -> g.any { it in keys } } -> setOf(Who.Default)
            by.any { it == By.App || it == By.AppFirst } -> p.members.filter { g -> g.any { it in keys } }
                .flatMapTo(HashSet()) { g -> val k = g.first { it in keys }; g.map { Who.App(it, if (it in keys) it else k) } }
            else -> setOf(Who.Default)
        }
    }

    /** Whether [a] goes as [b] does, for loss [l]: by its exits for a lower exit, by the way its questions go out for those, by its whole outcomes for what answered. */
    private fun alike(a: Duo, b: Duo, l: Loss?): Boolean {
        val part = { o: Outcome -> when (l) { Loss.Unblocked, Loss.ToDirect, Loss.Udp -> o.exit; Loss.Lookups -> o.via ?: o.exit; else -> o } }
        return part(a.was.out) == part(b.was.out) && part(a.now.out) == part(b.now.out)
    }

    /** A refusal lifted to the local or home network by an address range: said as opened, not as gone Direct. A list's addresses may be anywhere. */
    private fun opensNearby(d: Duo, l: Loss) = l == Loss.ToDirect && Loss.Unblocked in d.losses && d.now.by == By.Address && d.now.list == null

    /** What the rule for list [id] ([ListRule.list]) is said for. */
    private fun whose(id: String): Who = if (id == UDP443) Who.Quic else Who.Listed(id)

    /** What loss [l] of a class other than an app's own traffic is said for ([RestoreTraffic] point 5); [place]: whose name a name is. */
    private fun who(n: Name, a: Address?, d: Duo, own: Duo, pe: Set<Who>, place: (String, Boolean) -> Who, loss: Loss): Set<Who>? {
        // Held off Direct only for want of an app to tie it to: said for that traffic; the local and home networks are
        // left as they are for every app without a hold: by address, and for a lookup by name.
        if (d.was.out.exit == HELD) return if (a?.home == true || a?.local == true || a == null && n.members.all { place(it, false).let { w -> w == Who.Local || w == Who.Home } }) null else pe
        // A refusal lifted to Direct is said for what refused it, both ways.
        val l = if (loss == Loss.ToDirect && Loss.Unblocked in d.losses) Loss.Unblocked else loss
        // Going as the app's own traffic goes, or as an app decided before anything else: the app's.
        if (alike(d, own, l)) return pe
        // Left out by Android or blocked now, the app's own rule decides all it does: the app's.
        if (d.now.by == By.AppFirst && d.now.out.exit == own.now.out.exit) return pe
        val at = a?.let { if (it.home) Who.Home else if (it.local) Who.Local else null }
        val list = (d.was.list ?: d.now.list)?.let(::whose)
        // A website's names are its own; others the list's whose rule decided, the local network's, the tailnet's or Tailscale's
        // sign-in pages. One a list decided before was neither network's then, whatever it is called ("local", or under ts.net).
        val home = list == null && (d.was.out.resolver == Resolver.Home || d.now.out.resolver == Resolver.Home)
        val names = { n.members.mapTo(HashSet()) { m -> place(m, home).let { if (it == Who.SignIn || d.was.list != null && (it == Who.Local || it == Who.Home)) list ?: it else it } } }
        // A refusal lifted is said for what refused it.
        if (l == Loss.Unblocked) return when (d.was.by) {
            By.Name -> if (n.name != null) names() else pe
            By.App, By.AppFirst -> if (l in own.losses) pe else at?.let(::setOf) ?: pe
            By.Address -> (d.was.list?.let(::whose) ?: at)?.let(::setOf) ?: pe
            By.None -> pe
        }
        // What answered a name is decided by what chose the resolver; a lower exit by what chose the exit.
        val answered = l in ANSWERED
        val was = if (answered) d.was.rby else d.was.by
        val now = if (answered) d.now.rby else d.now.by
        if (l in own.losses && was == By.AppFirst && d.was.out.exit == own.was.out.exit) return pe
        val range = at.takeIf { !answered }
        // An address range decides when the name was resolved alike on both sides; else what resolved it does.
        if ((was == By.Address || now == By.Address) && range != null && d.was.rby == d.now.rby) return setOf(range)
        if (n.name != null && By.Name in listOf(was, now, d.was.rby, d.now.rby)) return names()
        return (range ?: list)?.let(::setOf) ?: pe
    }

    // ---- in the sheet's words ----

    const val UNKNOWN = "What this restore changes for each app and website couldn't be worked out."
    const val CUT = "This setup is too large to check in full, so not everything that changes may be said here."

    /**
     * Said when the restored setup sets profiles for Wi-Fi networks by name ([AutoSwitch.WIFI_NAME]): with the count
     * ([count]) in place of %s, and never a network's name, as no network is walked here ([wifiNote]).
     */
    const val WIFI_PROFILES = "This restore sets profiles for %s by name. What changes on those networks isn't checked here."

    /** Said instead when the restored setup stops setting profiles by Wi-Fi name ([wifiNote]). */
    const val WIFI_OFF = "This restore turns off switching profiles by Wi-Fi name."

    /** Said when a list goes by parts of names or patterns and the rules around it change ([Found.loose]). */
    const val LOOSE = "Some lists go by parts of names or patterns. What changes for names they share with other rules isn't checked here."

    /** A sentence of the sheet, with the loss and what it is said for when it comes from the walk. */
    data class Note(val text: String, val loss: Loss? = null, val who: Set<Who> = emptySet(), val group: Group? = null)

    /** What a sentence about one server or route is shown under, in this order; the others have no heading. */
    enum class Group(val title: String) { Server("New server"), Spare("Spare server"), Settings("Settings") }

    /** [check]'s sentences. Slow for a large setup: never on the main thread; [tick] may throw to stop it. */
    fun notes(current: Setup, next: Setup, kin: (String) -> Set<String> = { emptySet() }, tick: () -> Unit = {},
              nbNets: Compiler.NbNets = Compiler.NbNets(), files: () -> ListFiles = { Unbraid.store.lists },
              tsExits: List<TsNode> = emptyList()): List<String> = check(current, next, kin, Budget(tick = tick), nbNets, files, tsExits).map { it.text }

    /**
     * What the phone runs on a network of [kind] after [s]: the setup the switch by network makes of it there, as it
     * decides ([AutoSwitch.decide]; a switch it refuses keeps [s]). A provider's connection limit is not known here.
     */
    private fun on(s: Setup, kind: String) = AutoSwitch.decide(s, s.onNet[kind]) { _, _ -> false }.to?.let { s.use(it, PREVIOUS) } ?: s

    /**
     * Every other pair of setups the phone can run after the restore without this sheet, each with the sentence that
     * says when: after any order of networks, what the switch by network of each makes of the setup before (a network
     * with no rule, or a switch refused, keeping it); then each ready profile both have by name, picked by hand or from a tile.
     */
    fun pairs(current: Setup, next: Setup): List<Triple<String, Setup, Setup>> {
        val path = linkedMapOf<Pair<Setup, Setup>, List<String>>((current to next) to emptyList())
        val queue = ArrayDeque(listOf(current to next))
        // Each switch takes a saved profile, so few setups are reached; the bound only guards that.
        while (queue.isNotEmpty() && path.size < 64) {
            val st = queue.removeFirst()
            for (k in NET_KINDS.sorted()) (on(st.first, k) to on(st.second, k)).let { nx -> if (nx !in path) { path[nx] = path.getValue(st) + k; queue += nx } }
        }
        val where = { k: String -> if (k == WIFI) "Wi-Fi" else "mobile data" }
        val runs = { s: Setup, restored: Boolean -> s.profile?.let { "the profile ${Backup.label(it, "with no visible name")}" } ?: if (restored) "the restored setup" else "your current setup" }
        val out = mutableListOf<Triple<String, Setup, Setup>>()
        val seen = hashSetOf(current to next)
        for ((st, ks) in path) {
            val (a, b) = st
            if (a == b || !seen.add(a to b)) continue
            val x = runs(a, false); val y = runs(b, true)
            out += Triple("On ${ks.reversed().joinToString(" after ") { where(it) }} unbraid runs ${if (x == y) "the restored ${y.removePrefix("the ")}" else "$y instead of $x"}. Compared with now there:", a, b)
        }
        val ready = { s: Setup -> s.profiles.filter { it.ready }.map { it.name } }
        for (n in ready(current).filter { it in ready(next) }) {
            val a = current.viewAs(n); val b = next.viewAs(n)
            if (a != b && seen.add(a to b)) out += Triple(Backup.label(n, "with no visible name").let { "When you switch to the profile $it, compared with $it now:" }, a, b)
        }
        return out
    }

    /**
     * What restoring [next] over [current] makes weaker, in a few sentences: settings that are not per connection compared
     * directly (the filter, providers' blocking choices, own servers and the home tunnel by every address they connect
     * to), then what each connection gets ([found]); then the same for every other pair of setups the phone can run
     * ([pairs]), under the sentence that says when. Then, when they change, the rules by Wi-Fi name the restore sets or
     * stops ([wifiNote]): counted, as no network is walked here. All of it paid from one [budget]. The rules of a list that
     * neither [next] carries nor [files] has are compared as the restore leaves them, off ([waitingFor]), and it is counted.
     */
    fun check(current: Setup, next: Setup, kin: (String) -> Set<String> = { emptySet() }, budget: Budget = Budget(),
              nbNets: Compiler.NbNets = Compiler.NbNets(), files: () -> ListFiles = { Unbraid.store.lists },
              tsExits: List<TsNode> = emptyList()): List<Note> {
        val here = { l: RuleList -> l.text != null || files().has(l) }
        val next = next.sharedTexts().waitingFor(here)
        val read = ReadLists()
        val out = mutableListOf<Note>()
        val was = current.prefs.filter.server()
        val now = next.prefs.filter.server()
        val filterOff = was != null && now == null
        if (was != null && now != null && was != now) out += Note("The DNS filter changes to ${filterName(now)}.")
        if (was == null && now != null) out += Note("The DNS filter is added: ${filterName(now)}.")
        if (current.routes.any { it.socks5 != null } || next.routes.any { it.socks5 != null }) {
            out += Note("This comparison treats proxy server routes as blocked because it cannot verify a running proxy app.")
        }
        for (sub in next.subscriptions) {
            val host = sub.host
            if (host == null) out += Note("Enter the address for ${sub.name} again to refresh its servers.")
            else out += Note("Servers in ${sub.name} refresh from $host. " + if (sub.auto)
                "Daily refresh is on and can change where your traffic goes." else "Turning on daily refresh can change where your traffic goes.")
        }
        if (next.servers.any { it.socks5?.needsConfirmation == true }) {
            out += Note("Restored proxy servers stay blocked until you confirm the proxy app on this phone.")
        }
        exitChanges(current, next, kin, tsExits).forEach { if (out.none { n -> n.text == it.text }) out += it }
        out += ruleChanges(current, next).map(::Note)
        out += callingChanges(current, next).map(::Note)
        out += awayNotes((next.lists - current.lists.toSet()).filterNot(here)).map(::Note)
        val wifi = wifiNote(current, next)
        // A new install's placeholder isn't the user's: there is no traffic to compare.
        if (current.untouched) return listOfNotNull(Note(FILTER_OFF).takeIf { filterOff }) + out + listOfNotNull(wifi)
        val first = found(current, next, kin, budget, nbNets, files, read)
        val others = pairs(current, next).map { it to found(it.second, it.third, kin, budget, nbNets, files, read) }
        // A provider's blocking is said where it answered traffic, in any of the setups compared.
        val answered = (listOf(first) + others.map { it.second }).filterNotNull().flatMap { it.answered.entries }.groupBy({ it.key }, { it.value }).mapValues { it.value.flatten().toSet() }
        out += providerWeakens(current, next, answered).map(::Note)
        var cut = first?.cut == true
        val traffic = first?.let { trafficNotes(it, current, filterOff) } ?: (listOfNotNull(Note(FILTER_OFF).takeIf { filterOff }) + Note(UNKNOWN))
        out.addAll(0, traffic.filter { it.text == FILTER_OFF })
        out += traffic.filter { it.text != FILTER_OFF && it.text != CUT }
        for ((pair, f) in others) {
            val (header, a, b) = pair
            cut = cut || f?.cut == true
            val said = movedExits(a, b, kin, tsExits).map(::Note) +
                (f?.let { trafficNotes(it, a, filterOff) } ?: listOf(Note(UNKNOWN))).filter { it.text != FILTER_OFF && it.text != CUT }
            if (said.isNotEmpty()) { out += Note(header); out += said }
        }
        wifi?.let { out += it }
        if (first?.loose == true || others.any { it.second?.loose == true }) out += Note(LOOSE)
        if (cut) out += Note(CUT)
        return out
    }

    /** Lists the restore brings without what they hold: those with an address get it when the user updates them. */
    private fun awayNotes(away: List<RuleList>): List<String> {
        val (come, own) = away.partition { it.url != null }
        return listOfNotNull(
            come.size.takeIf { it > 0 }?.let { "${count(it, "list")} ${if (it == 1) "needs downloading before it works, and its rules are off. Tap Update now in its details on Lists, then turn its rules on." else "need downloading before they work, and their rules are off. Tap Update now in their details on Lists, then turn their rules on."}" },
            own.size.takeIf { it > 0 }?.let { if (it == 1) "1 list isn't in this backup. Add what it holds again, then turn its rules on." else "$it lists aren't in this backup. Add what they hold again, then turn their rules on." },
        )
    }

    /**
     * What a restore does to the rules by Wi-Fi name: [AutoSwitch.rules] of each setup, only the keys under
     * [AutoSwitch.WIFI_NAME], so a kind of network's rule is not one. When they differ, the restored count of networks
     * ([WIFI_PROFILES]) or that they stop ([WIFI_OFF]), said once for the whole sheet and never by a network's name.
     * Null when they are as they are now.
     */
    private fun wifiNote(current: Setup, next: Setup): Note? {
        val named = { s: Setup -> AutoSwitch.rules(s).filterKeys { it.startsWith(AutoSwitch.WIFI_NAME) } }
        val was = named(current)
        val now = named(next)
        return when {
            now == was -> null
            now.isNotEmpty() -> Note(WIFI_PROFILES.format(count(now.size, "Wi-Fi network")))
            was.isNotEmpty() -> Note(WIFI_OFF)
            else -> null
        }
    }

    private const val FILTER_OFF = "The DNS filter is turned off."

    private fun count(n: Int, what: String) = "$n ${if (n == 1) what else what + "s"}"
    private fun list(p: List<String>) = if (p.size < 2) p.joinToString("") else p.dropLast(1).joinToString(", ") + " and " + p.last()
    /** The host of "host:port" or "host:port/network". */
    private fun hostOf(r: String) = r.substringBefore('/').substringBeforeLast(':').trim('[', ']')

    /** A host or name as the sheet shows it: at most 60 characters, its end kept (where names differ most). */
    private fun shown(s: String) = if (s.length <= 60) s else "…" + s.takeLast(59)

    /** A filter server as the sheet names it: your own by its address, NextDNS by its profile ([Filter.server]'s path), a public one by its name. */
    private fun filterName(d: Filters.Dns) = when {
        d.id == Filters.OWN -> shown(d.ip)
        d.id == "nextdns" -> "NextDNS profile " + d.path.orEmpty().removePrefix("/")
        else -> d.name
    }

    /** One exit the user set up: its key (a server's or route's id), name, where it connects and the DNS servers it sets. */
    private data class Exit(val key: String, val name: String, val host: String?, val remotes: List<String>, val peer: String?, val dns: List<String>,
                            val openVpnTrust: OpenVpnTrust?, val wgProtocol: String?, val settings: Any? = null)

    /** What says which server answers a link: the TLS name, key and pin it is held to. The rest, its password included, only says how. */
    private fun linkIdentity(p: RelayProfile) = "${p.protocol}|" + Manual.relayOutbound("", p).obj("tls")?.filterKeys { it !in setOf("alpn", "utls", "cipher_suites", "fragment", "record_fragment") }

    private data class OpenVpnTrust(
        val authorities: Set<String>, val fingerprints: Set<String>, val name: String?, val nameType: String?,
        val keyUsage: Set<String>, val requiresKeyUsage: Boolean, val extendedUsage: String, val netscapeType: String?, val chainProfile: String?,
    )

    // The verifier accepts these OpenSSL names as aliases for their OIDs.
    private val ekuOids = mapOf(
        "server" to "1.3.6.1.5.5.7.3.1", "TLS Web Server Authentication" to "1.3.6.1.5.5.7.3.1",
        "client" to "1.3.6.1.5.5.7.3.2", "TLS Web Client Authentication" to "1.3.6.1.5.5.7.3.2",
        "Code Signing" to "1.3.6.1.5.5.7.3.3", "E-mail Protection" to "1.3.6.1.5.5.7.3.4",
        "IPSec End System" to "1.3.6.1.5.5.7.3.5", "IPSec Tunnel" to "1.3.6.1.5.5.7.3.6", "IPSec User" to "1.3.6.1.5.5.7.3.7",
        "Time Stamping" to "1.3.6.1.5.5.7.3.8", "OCSP Signing" to "1.3.6.1.5.5.7.3.9", "Any Extended Key Usage" to "2.5.29.37.0",
        "Microsoft Server Gated Crypto" to "1.3.6.1.4.1.311.10.3.3", "Netscape Server Gated Crypto" to "2.16.840.1.113730.4.1",
        "Microsoft Commercial Code Signing" to "1.3.6.1.4.1.311.2.1.22", "Microsoft Individual Code Signing" to "1.3.6.1.4.1.311.2.1.21",
    )

    private fun authorities(pem: String): Set<String> {
        val digest = MessageDigest.getInstance("SHA-256")
        return Manual.pemBlocks(pem).filter { it.startsWith("-----BEGIN CERTIFICATE-----") }.mapTo(mutableSetOf()) { cert ->
            val lines = cert.lines()
            val body = lines.drop(1).dropLast(1).joinToString("").filterNot { it == ' ' || it == '\t' }
            val bytes = if (lines.first() == "-----BEGIN CERTIFICATE-----" && lines.last() == "-----END CERTIFICATE-----" && body.length % 4 == 0)
                runCatching { Base64.getDecoder().decode(body) }.getOrNull() else null
            // An older import may have kept malformed PEM. Compare it literally if it cannot be decoded.
            if (bytes == null) cert else Base64.getEncoder().encodeToString(digest.digest(bytes))
        }
    }

    private fun keyUsage(values: List<String>): Set<String> {
        // Go parses base 16 explicitly. A prefixed or overflowing value prevents the endpoint from starting.
        val hex = values.map { it.lowercase().trimStart('0').ifEmpty { "0" } }
        if (hex.any { 'x' in it || it.length > 16 }) return setOf("invalid")
        if (hex.firstOrNull() == "0") return emptySet() // the verifier disables its mask check on a leading zero
        val masks = hex.mapNotNull { it.toIntOrNull(16)?.takeIf { n -> n in 1..255 } }.toSet()
        // The verifier checks eight bits and accepts any mask whose bits are all set.
        // A nonzero mask outside that byte alone can never match.
        if (masks.isEmpty() && hex.isNotEmpty()) return setOf("unmatchable")
        return masks.filter { m -> masks.none { it != m && (m and it) == it } }.mapTo(mutableSetOf()) { it.toString(16) }
    }

    /** Only server-certificate admission settings; the compiled endpoint has already resolved repeated directives. */
    private fun openVpnTrust(tls: JsonObject): OpenVpnTrust {
        val roots = authorities(tls.str("certificate").orEmpty())
        val pins = strings(tls["peer_fingerprint"]).toSet()
        val masks = keyUsage(strings(tls["remote_certificate_ku"]))
        val eku = tls.str("remote_certificate_eku")
        val role = tls.str("remote_certificate_tls") ?: "server".takeIf { eku == null }
        val usage = eku ?: role.orEmpty()
        val oid = ekuOids[usage] ?: usage.split('.').joinToString(".") { it.toLongOrNull()?.toString() ?: it }
        return OpenVpnTrust(roots, pins, tls.str("server_name"), tls.str("server_name_type"), masks,
            role != null || masks.isNotEmpty(), oid, tls.str("ns_certificate_type"),
            if (tls.str("certificate") == null && pins.isNotEmpty()) null else tls.str("certificate_profile") ?: "legacy")
    }

    /** Every own server, every route through one (it runs its own copy) and the home tunnel; none waiting for its config. */
    private fun exits(s: Setup): List<Exit> {
        fun exit(key: String, name: String, wg: WgPeer?, ovpn: OvpnProfile?, ss: SsProfile?, socks5: Socks5Profile? = null, relay: RelayProfile? = null): Exit {
            // OpenVPN: every remote the engine may pick, with the port and protocol it gets, as the import builds them.
            val endpoint = ovpn?.let { runCatching { Manual.ovpnEndpoint("check", it) }.getOrNull() }
            val remotes = wg?.let { listOf(it.endpoint) } ?: relay?.let { listOf("${it.server}:${it.portText}") } ?: ss?.let { listOf("${it.server}:${it.port}") } ?: socks5?.let { listOf("${it.host}:${it.port}") } ?: endpoint?.let { e ->
                ((e["servers"] as? JsonArray)?.map { it.jsonObject } ?: listOf(e))
                    .map { "${it.str("server")}:${it["server_port"]}/${it.str("network")}" }
            }.orEmpty()
            val host = wg?.endpoint?.substringBeforeLast(':')?.trim('[', ']') ?: relay?.server ?: ss?.server ?: socks5?.host ?: remotes.firstOrNull()?.let(::hostOf)
            return Exit(key, name, host, remotes.map { it.lowercase() }, wg?.publicKey ?: relay?.let(::linkIdentity) ?: ss?.shadow?.host ?: socks5?.let { "${it.packageName}/${it.identity}" }, wg?.dns.orEmpty(),
                endpoint?.obj("tls")?.let(::openVpnTrust), wg?.protocol, relay?.let(Compiler::relayKey) ?: ss?.copy(name = ""))
        }
        return s.servers.filter { !it.keyless }.map { exit("s:" + it.id, it.name, it.wg, it.ovpn, it.ss, it.socks5, it.relay) } +
            s.routes.filter { it.imported && !it.meshExit && !it.keyless }.map { exit("r:" + it.id, it.name, it.wg, it.ovpn, it.ss, it.socks5, it.relay) } +
            listOfNotNull(s.home.wg?.let { exit("home", "", it, null, null) })
    }

    /**
     * An own server, a route through one or the home tunnel that keeps its id or name but connects to another host, port,
     * server or key, or sets other DNS servers: a familiar name is no sign the traffic goes where it went. Hosts are
     * compared whole and shortened only to be shown; never a key.
     */
    private fun exitChanges(current: Setup, next: Setup, kin: (String) -> Set<String>, tsExits: List<TsNode>): List<Note> {
        val was = exits(current)
        val after = exits(next)
        // A spare that clashes here may run in another profile, even one only the backup has.
        // With each: how a note says it is about another profile, as the kept copy of the setup from before.
        val views = listOf(Triple("", current, next)) + next.profiles.filter { it.ready && it.name != next.profile }
            .map { Triple("In profile \"${shown(Backup.label(it.name, "?", 256))}\", ", current.viewAs(it.name), next.viewAs(it.name)) }
        return after.flatMap { n ->
            val c = was.firstOrNull { it.key == n.key } ?: was.firstOrNull { n.key != "home" && it.key != "home" && it.name == n.name }
                ?: return@flatMap if (n.key == "home" && n.host != null) listOf(Note("Your home ${n.wgProtocol} is added and connects to ${shown(n.host)}.")) else emptyList()
            val who = if (n.key == "home") "Your home ${n.wgProtocol}" else Backup.label(n.name, "", 256).let { if (it.isEmpty()) "An own server" else "\"${shown(it)}\"" }
            // The address that is new and the one it takes the place of; with their ports when only those differ.
            // All of them when some were only added or removed.
            val added = n.remotes - c.remotes.toSet()
            val gone = c.remotes - n.remotes.toSet()
            val (to, from) = if (added.isEmpty() == gone.isEmpty()) added to gone else n.remotes to c.remotes
            fun named(l: List<String>) = l.joinToString(transform = ::shown)
            fun hosts(l: List<String>) = l.map(::hostOf).distinct()
            val (now, was) = if (hosts(to).toSet() == hosts(from).toSet()) named(to) to named(from) else named(hosts(to)) to named(hosts(from))
            listOfNotNull(
                when {
                    // Compared whole, shown shortened: two long names that differ only at their start are still two servers.
                    (added + gone).isNotEmpty() && now.isNotEmpty() && was.isNotEmpty() -> Note(if (now != was) "$who: now $now, was $was" else "$who: another server at $now", group = Group.Server)
                    (added + gone).isNotEmpty() -> Note("$who: another server at ${now + was}", group = Group.Server)
                    n.peer != c.peer -> Note("$who: new server identity, same address", group = Group.Server)
                    n.remotes != c.remotes || n.settings != c.settings -> Note("$who: same address, new settings", group = Group.Settings)
                    else -> null
                },
            ) + listOfNotNull(
                if (n.wgProtocol != null && c.wgProtocol != null && n.wgProtocol != c.wgProtocol)
                    "${if (n.key == "home") "Your home tunnel" else who} uses ${n.wgProtocol} instead of ${c.wgProtocol}." else null,
                if (n.openVpnTrust != null && c.openVpnTrust != null && n.openVpnTrust != c.openVpnTrust)
                    "$who changes how it verifies the OpenVPN server's identity." else null,
                if (n.dns == c.dns) null else if (n.dns.isEmpty()) "$who no longer sets its own DNS servers." else "$who uses other DNS servers: ${n.dns.joinToString(", ") { shown(it) }}.",
            ).map(::Note)
        }.plus(next.routes.flatMap { n ->
            fun server(s: Setup, id: String?) = s.servers.firstOrNull { it.id == id }
            val old = current.route(n.id)
            val lost = old?.spares.orEmpty() - n.spares.toSet()
            fun label(s: OwnServer) = "\"${shown(Backup.label(s.name, s.kind, 256))}\""
            val who = "\"${shown(Backup.label(n.name, n.source, 256))}\""
            (lost.mapNotNull { server(current, it)?.let { s -> "Restored $who loses its spare, ${label(s)}" } } +
                listOfNotNull(
                    "$who: spare off, no internet check".takeIf { n.spare != null && !n.checksInternet && old?.checksInternet == true && old.spare != null },
                    "$who starts on the fastest server.".takeIf { n.fastestFirst && old?.fastestFirst != true && n.checksInternet },
                    "$who starts on the main server.".takeIf { !n.fastestFirst && old?.fastestFirst == true && n.spare != null },
                ) + n.spares.mapNotNull { id ->
                    server(next, id)?.takeIf { it.keyless }?.let { "$who: add ${label(it)}'s settings again before it can take over" }
                }).map { Note(it, group = Group.Spare) }
        }).plus(next.routes.filter { it.spare != null }.flatMap { n ->
            val old = current.route(n.id)
            fun uses(s: Setup) = n.id in s.withEntries(s.live.own)
            val ordered = views.sortedBy { (_, _, b) -> !uses(b) }
            n.spares.mapIndexedNotNull { i, id ->
                val (place, spare) = ordered.firstNotNullOfOrNull { (place, a, b) ->
                    if (b !== next && !uses(b)) return@firstNotNullOfOrNull null
                    if (old != null && old.spares.getOrNull(i) == id && (!n.checksInternet || old.checksInternet && a.spareRoute(old, id) != null)) null
                    else b.spareRoute(n, id)?.let { place to it }
                } ?: return@mapIndexedNotNull null
                val exit = after.first { it.key == "s:" + spare.own }
                val host = exit.host?.let { " at ${shown(it)}" }.orEmpty()
                val dns = if (exit.dns.isEmpty()) "" else " with DNS ${exit.dns.joinToString(", ") { shown(it) }}"
                val action = if (n.checksInternet && !n.keyless) "can switch to" else "has"
                val number = if (n.moreSpares.isEmpty()) "" else " ${i + 1}"
                Note("$place\"${shown(Backup.label(n.name, n.source))}\" $action spare server$number \"${shown(Backup.label(spare.name, spare.source))}\"$host$dns.", group = Group.Spare)
            }
        }).plus(next.routes.filter { it.tsExit != null }.mapNotNull { n ->
            // A Tailscale exit route keeping its id but exiting through another device: both compile to the same tunnel.
            val c = current.route(n.id)?.takeIf { it.tsExit != null && !it.tsExit.equals(n.tsExit, true) && !sameTsDevice(it, n, tsExits) } ?: return@mapNotNull null
            Note("\"${shown(Backup.label(n.name, n.source, 256))}\" exits through another ${n.source} device: ${devices(c, n)}.")
        }).plus(next.routes.filter { it.nbExit != null }.mapNotNull { n ->
            val c = current.route(n.id)?.takeIf { it.nbExit != null && it.nbExit != n.nbExit } ?: return@mapNotNull null
            Note("\"${shown(Backup.label(n.name, n.source, 256))}\" exits through another ${n.source} device: ${devices(c, n)}.")
        }).plus(movedExits(current, next, kin, tsExits).map(::Note))
    }

    /** Each device by its name, or by what its network is told, whole, when the names are the same; all cleaned for showing. */
    private fun devices(was: Route, now: Route): String {
        val id = { r: Route -> Backup.label(r.tsExit ?: r.nbExit, "?", 256) }
        val named = { r: Route -> shown(Backup.label(r.tsName ?: r.nbName, id(r), 256)) }
        val (to, from) = (named(now) to named(was)).takeIf { it.first != it.second } ?: (id(now) to id(was))
        return "$to instead of $from"
    }

    /**
     * Two phones' own routes have their own ids: what goes through one Tailscale or NetBird device now and through
     * another after, on a route with another id (the same id is said by the route). One sentence for each network.
     * NetBird goes by network id. On Tailscale only two addresses, or two names, that can't be one device count.
     */
    private fun movedExits(current: Setup, next: Setup, kin: (String) -> Set<String>, tsExits: List<TsNode>): List<String> {
        // Each network's one node in use, found once per setup and not once per app and website. Routes on another node are blocked.
        fun exits(s: Setup): Map<String, Route> {
            val blocked = Compiler.otherNodes(s)
            return s.activeRoutes.filter { it.meshExit && it.via == null && it.id !in blocked }.associateBy { it.id }
        }
        val before = exits(current)
        val after = exits(next)
        if (before.isEmpty() || after.isEmpty()) return emptyList()
        fun moved(a: String, b: String): Pair<Route, Route>? {
            if (a == b) return null
            val was = before[a] ?: return null
            val now = after[b] ?: return null
            if (was.source != now.source) return null
            return (was to now).takeIf { if (was.nbExit != null) was.nbExit != now.nbExit else otherTsDevice(was.tsExit!!, now.tsExit!!, tsExits) }
        }
        val default = moved(current.defaultRoute, next.defaultRoute)
        // Apps with an entry of their own in either setup. One sharing its Android identity with an app on another route is left out.
        val apps = (current.apps.keys + next.apps.keys).mapNotNull { pkg ->
            moved(current.routeOf(pkg), next.routeOf(pkg))?.takeIf { listOf(current, next).all { s -> kin(pkg).all { s.routeOf(it) == s.routeOf(pkg) } } }
        }
        // A name under a Headscale domain you allowed is left out: there the tailnet answers it, not the website's rule.
        val was = Sites.applied(current, reported = current.home.tsSuffixAllowed)
        val now = Sites.applied(next, reported = next.home.tsSuffixAllowed)
        // A narrower or wider rule covers the same name too: compare by each setup's closest one.
        fun closest(rules: Map<String, String>, name: String) =
            generateSequence(name) { it.substringAfter('.', "").ifEmpty { null } }.firstNotNullOfOrNull(rules::get)
        val sites = (was.keys + now.keys).mapNotNull { site -> closest(was, site)?.let { a -> closest(now, site)?.let { moved(a, it) } } }
        // A list is the same one when it holds the same or, updated, by its id.
        fun listed(s: Setup) = s.rules.filter { it.on }.mapNotNull { r -> s.lists.firstOrNull { it.id == r.list }?.let { it to r.to } }
        val then = listed(next)
        val lists = listed(current).mapNotNull { (l, a) -> then.firstOrNull { it.first.id == l.id || it.first.digest == l.digest }?.let { moved(a, it.second) } }
        return (listOfNotNull(default) + apps + sites + lists).distinctBy { it.first.source }.map { (from, to) ->
            val main = default?.first?.source == from.source
            val n = apps.count { it.first.source == from.source }
            val m = sites.count { it.first.source == from.source }
            val k = lists.count { it.first.source == from.source }
            val what = listOfNotNull("the default route".takeIf { main }, n.takeIf { it > 0 }?.let { count(it, "app") },
                m.takeIf { it > 0 }?.let { count(it, "website") }, k.takeIf { it > 0 }?.let { count(it, "list") })
            val one = (if (main) 1 else 0) + n + m + k == 1
            "${list(what).replaceFirstChar(Char::uppercase)} ${if (one) "exits" else "exit"} through another ${from.source} device: ${devices(from, to)}."
        }
    }

    /** One device saved by its address on one side and typed by its name on the other. */
    private fun oneDevice(a: Route, b: Route): Boolean {
        val (byIp, typed) = if (Compiler.ipv4(a.tsExit!!) != null) a to b else b to a
        return Compiler.ipv4(byIp.tsExit!!) != null && Compiler.ipv4(typed.tsExit!!) == null && byIp.tsName?.substringBefore('.').equals(typed.tsExit.substringBefore('.'), ignoreCase = true)
    }

    private fun otherDevice(a: String, b: String): Boolean {
        val x = Compiler.ipv4(a); val y = Compiler.ipv4(b)
        if (x != null || y != null) return x != null && y != null && x != y
        return ':' !in a && ':' !in b && !a.substringBefore('.').equals(b.substringBefore('.'), ignoreCase = true)
    }

    /**
     * A Tailscale exit identifier (address, id, or MagicDNS name) resolved through the current exit list to its device
     * id, as picking an exit node does; null when no single listed device matches.
     */
    private fun tsDevice(exit: String?, tsExits: List<TsNode>): String? {
        if (exit == null || tsExits.isEmpty()) return null
        val name = exit.trimEnd('.')
        if (name.isEmpty()) return null
        var found = tsExits.filter { it.ip == name || sameIpv6(it.ip6, name) || it.id == name }
        if (found.isEmpty() && Compiler.ipv4(name) == null && ':' !in name) {
            val short = name.substringBefore('.')
            val full = '.' in name
            if (full) found = tsExits.filter { it.dns.equals(name, ignoreCase = true) }
            if (found.isEmpty()) found = tsExits.filter {
                it.name.equals(name, ignoreCase = true) ||
                    (!full || it.dns.isEmpty()) && it.name.equals(short, ignoreCase = true)
            }
        }
        return found.singleOrNull()?.id?.takeIf { it.isNotBlank() }
    }

    /** One IPv6 address however it is written. Both are literals, so nothing is looked up. */
    private fun sameIpv6(a: String, b: String) = ':' in a && ':' in b &&
        runCatching { java.net.InetAddress.getByName(a) == java.net.InetAddress.getByName(b) }.getOrDefault(false)

    private fun sameTsDevice(a: Route, b: Route, tsExits: List<TsNode>): Boolean {
        val x = tsDevice(a.tsExit, tsExits)
        val y = tsDevice(b.tsExit, tsExits)
        return if (x != null && y != null) x == y else oneDevice(a, b)
    }

    private fun otherTsDevice(a: String?, b: String?, tsExits: List<TsNode>): Boolean {
        val x = tsDevice(a, tsExits)
        val y = tsDevice(b, tsExits)
        return if (x != null && y != null) x != y else otherDevice(a.orEmpty(), b.orEmpty())
    }

    /**
     * Your own DNS rules added, removed, or answered by another server or sent through another tunnel: a rule takes a
     * name off every website and app rule, so a change of one moves traffic as a change of a route does. Whole names, the
     * way the Local names page shows them.
     */
    private fun ruleChanges(current: Setup, next: Setup): List<String> {
        val was = current.prefs.dnsRules.associateBy { it.names }
        val now = next.prefs.dnsRules.associateBy { it.names }
        val names = { rs: Collection<DnsRule> -> rs.map { it.names } }
        return listOfNotNull(
            if (current.prefs.tailnetDns == next.prefs.tailnetDns) null else "In Local names, \"Use your tailnet's rules\" is turned ${if (next.prefs.tailnetDns) "on" else "off"}.",
            if (current.prefs.netbirdDns == next.prefs.netbirdDns) null else "In Local names, \"Use your NetBird network's rules\" is turned ${if (next.prefs.netbirdDns) "on" else "off"}.",
            names(now.values.filter { it.names !in was }).takeIf { it.isNotEmpty() }?.let { "${count(it.size, "DNS rule")} added for ${list(it)}." },
            names(was.values.filter { it.names !in now }).takeIf { it.isNotEmpty() }?.let { "${count(it.size, "DNS rule")} removed: ${list(it)}." },
            names(now.values.filter { r -> was[r.names]?.let { it != r } == true }).takeIf { it.isNotEmpty() }
                ?.let { "${count(it.size, "DNS rule")} answered by another server or through another tunnel now: ${list(it)}." },
        )
    }

    /** Wi-Fi Calling server names of the user's added or removed: without one, calls over Wi-Fi may stop working. */
    private fun callingChanges(current: Setup, next: Setup): List<String> {
        val was = current.prefs.callingNames; val now = next.prefs.callingNames
        return listOf("added" to now - was.toSet(), "removed" to was - now.toSet()).filter { it.second.isNotEmpty() }
            .map { (what, names) -> "${count(names.size, "Wi-Fi Calling server name")} $what: ${list(names)}." }
    }

    /**
     * Provider settings that block more, or choose more carefully, turned off for a provider [next] has routes on. A
     * blocking one only where that provider's blocking answered traffic before ([answered]: and what it no longer blocks).
     */
    private fun providerWeakens(current: Setup, next: Setup, answered: Map<String, Set<String>>): List<String> {
        val out = mutableListOf<String>()
        for (id in next.routes.filter { !it.imported }.map { it.loc.provider }.distinct().sorted()) {
            val p = Providers.get(id) ?: continue
            val off = { k: String -> k in p.defaults && current.opt(id, k) == "on" && next.opt(id, k) != "on" }
            answered[id]?.let { gone ->
                EXTRA.filterKeys { off(it) && it in gone }.values.toList().takeIf { it.isNotEmpty() }?.let { out += "${p.name} stops blocking ${list(it)}." }
                p.defaults["list"]?.let { d -> if (current.opt(id, "list") != d && next.opt(id, "list") == d) out += "${p.name}'s block list goes back to the standard one." }
            }
            if (off("owned")) out += "${p.name} no longer keeps to the servers it owns."
            if (id == "mullvad" && current.opt(id, DISGUISE_OPT) == "shadowsocks" && next.opt(id, DISGUISE_OPT) != "shadowsocks")
                out += "Mullvad stops using its Shadowsocks disguise, so networks that block VPNs can see its connections."
        }
        return out
    }

    /** How a loss is said of one thing and of several. */
    private val VERB = mapOf(
        Loss.ToDirect to ("goes from a VPN route to Direct" to "go from a VPN route to Direct"),
        Loss.Lookups to ("sends some DNS lookups Direct that don't go out Direct now" to "send some DNS lookups Direct that don't go out Direct now"),
        Loss.Filter to ("loses the DNS filter" to "lose the DNS filter"),
        Loss.ProviderBlocking to ("loses the provider's ad and tracker blocking it has now" to "lose the provider's ad and tracker blocking they have now"),
        Loss.Blocking to ("gets DNS blocking that blocks fewer kinds of sites than now" to "get DNS blocking that blocks fewer kinds of sites than now"),
        Loss.Udp to ("sends UDP traffic through a VPN route, where it is refused now" to "send UDP traffic through a VPN route, where it is refused now"),
    )

    /**
     * The losses in the sheet's sentences: for each kind of loss, one sentence for each kind of thing it is said for, the
     * default route, the home and the local network in their own words, apps, websites, lists and the rest counted together;
     * then what gets weaker once a waiting route gets its config.
     */
    fun trafficNotes(found: Found, current: Setup, filterOff: Boolean): List<Note> {
        val out = mutableListOf<Note>()
        // An app that goes outside unbraid is said once, by what its own traffic loses (a VPN route gone Direct, a block
        // lifted); one on Direct already that loses more than its own, in a sentence of its own.
        val gone = found.leaving.filter { (w, own) -> own != Loss.ToDirect && own != Loss.Unblocked && found.losses[w].orEmpty().any { it != own } }.keys
        gone.size.takeIf { it > 0 }?.let { n -> out += Note(if (n == 1) "1 app on Direct no longer passes through unbraid, so the DNS filter, website rules and the home tunnel don't reach it."
            else "$n apps on Direct no longer pass through unbraid, so the DNS filter, website rules and the home tunnel don't reach them.", null, gone) }
        // Each thing is said once, for the worst it loses.
        val worst = found.losses.filterKeys { it !in gone }.filterValues { it.isNotEmpty() }
            .mapValues { (w, l) -> found.leaving[w] ?: l.minBy { it.ordinal } }
        val with = { l: Loss -> worst.filterValues { it == l }.keys }
        val apps = { w: Set<Who> -> w.filterIsInstance<Who.App>() }
        val sites = { w: Set<Who> -> w.filterIsInstance<Who.Site>() }
        val rules = { w: Set<Who> -> w.filterIsInstance<Who.Rule>() }
        val lists = { w: Set<Who> -> w.filterIsInstance<Who.Listed>() }
        // The parts of a sentence, each with whether it reads as many.
        fun parts(w: Set<Who>): List<Pair<String, Boolean>> = listOfNotNull(
            ("the default route" to false).takeIf { Who.Default in w },
            apps(w).size.takeIf { it > 0 }?.let { count(it, "app") to (it > 1) },
            sites(w).size.takeIf { it > 0 }?.let { count(it, "website") to (it > 1) },
            lists(w).size.takeIf { it > 0 }?.let { count(it, "list") to (it > 1) },
            rules(w).size.takeIf { it > 0 }?.let { if (it == 1) "1 name your DNS rules answer" to false else "$it names your DNS rules answer" to true },
            ("traffic Android can't tie to an app" to false).takeIf { Who.NoApp in w },
            ("Tailscale's sign-in pages" to true).takeIf { Who.SignIn in w },
            ("QUIC (UDP to port 443)" to false).takeIf { Who.Quic in w },
            ("the local network" to false).takeIf { Who.Local in w },
            ("the home network" to false).takeIf { Who.Home in w },
        )
        fun say(w: Set<Who>, l: Loss, before: String = "", verb: (Boolean) -> String = { if (it) VERB.getValue(l).second else VERB.getValue(l).first }) {
            val p = parts(w).takeIf { it.isNotEmpty() } ?: return
            out += Note((before + list(p.map { it.first })).replaceFirstChar(Char::uppercase) + " " + verb(p.size > 1 || p[0].second) + ".", l, w)
        }
        val direct = with(Loss.ToDirect)
        if (Who.Default in direct) out += Note("The default route goes from ${Backup.label(current.route(current.defaultRoute)?.name, "a VPN")} to Direct.", Loss.ToDirect, setOf(Who.Default))
        say(direct.filterTo(HashSet()) { it is Who.App || it is Who.Site || it is Who.Listed || it is Who.Rule || it == Who.NoApp }, Loss.ToDirect)
        if (Who.SignIn in direct) out += Note("While Tailscale waits for you to sign in, its sign-in pages go Direct.", Loss.ToDirect, setOf(Who.SignIn))
        if (Who.Home in direct) out += Note("Part of the home network goes Direct instead of through the home tunnel.", Loss.ToDirect, setOf(Who.Home))
        if (Who.Local in direct) out += Note("Apps can reach the local network again.", Loss.ToDirect, setOf(Who.Local))

        // Refused now because its route waits for its server's config, rather than blocked by choice: said apart.
        val applied = Sites.applied(current)
        val waits = { id: String? -> current.route(id)?.let { r -> r.keyless || current.servers.any { it.id == r.own && it.keyless } } == true }
        // A proxy route is counted as blocked by [compile] because a preview can't test a running proxy app: that is not
        // the same as a route that can't connect, so it is not said as one.
        val proxyCounted = { id: String? -> current.route(id)?.let { r -> r.socks5 != null && current.activeRoutes.any { it.id == r.id } } == true }
        val opened = with(Loss.Unblocked)
        // Said Direct where it then leaves outside any VPN.
        val leavesDirect = { w: Who -> Loss.ToDirect in found.losses[w].orEmpty() }
        val goes = if (leavesDirect(Who.Default)) "goes out Direct" else "goes out"
        if (Who.Default in opened) out += Note(when {
            waits(current.defaultRoute) -> "The default route can't connect now, because its route waits for a server's config. After the restore its traffic $goes."
            proxyCounted(current.defaultRoute) -> "The default route is a proxy route, which this comparison counts as blocked. After the restore its traffic $goes."
            else -> "The default route can't connect now. After the restore its traffic $goes."
        }, Loss.Unblocked, setOf(Who.Default))
        val waiting = opened.filterTo(HashSet()) { w -> (w is Who.App && waits(current.routeOf(w.of))) || (w is Who.Site && waits(Sites.match(w.name, applied.keys)?.let(applied::get))) ||
            (w is Who.Listed && waits(current.rules.firstOrNull { it.on && it.list == w.id }?.to)) }
        val blockedApps = apps(opened).filterNot { it in waiting }
        val blockedSites = sites(opened).filterNot { it in waiting }
        val blockedLists = lists(opened).filterNot { it in waiting }
        for ((what, all) in listOf("app" to blockedApps, "website" to blockedSites, "list" to blockedLists)) for (d in listOf(true, false)) all.filter { leavesDirect(it) == d }.takeIf { it.isNotEmpty() }?.let { w ->
            out += Note(if (w.size == 1) "1 $what that is blocked now ${if (d) "goes Direct" else "won't be"}." else "${w.size} ${what}s that are blocked now ${if (d) "go Direct" else "won't be"}.", Loss.Unblocked, w.toSet())
        }
        for (d in listOf(true, false)) say(waiting.filterTo(HashSet()) { leavesDirect(it) == d }, Loss.Unblocked) { many ->
            "that can't connect now, because ${if (many) "their routes wait" else "its route waits"} for a server's config, ${if (many) "go" else "goes"} out${if (d) " Direct" else ""} without it" }
        // Each in a sentence of its own (the names your DNS rules refused together), said Direct where it then leaves
        // outside any VPN.
        val freed = listOf(Who.NoApp, Who.SignIn, Who.Quic).filter { it in opened }.map { setOf(it) } + rules(opened).groupBy(leavesDirect).values.map { it.toSet() }
        for (w in freed) say(w, Loss.Unblocked) { many ->
            (if (many) "are no longer refused" else "is no longer refused") + if (!leavesDirect(w.first())) "" else if (many) " and go Direct" else " and goes Direct" }
        if (Who.Local in opened) out += Note("Blocked apps can reach the local network.", Loss.Unblocked, setOf(Who.Local))
        if (Who.Home in opened) out += Note("Part of the home network that is refused now won't be.", Loss.Unblocked, setOf(Who.Home))

        say(with(Loss.Lookups), Loss.Lookups)
        // Said once for all when the filter is turned off.
        val filter = with(Loss.Filter)
        if (filterOff) out += Note(FILTER_OFF, Loss.Filter, filter) else say(filter, Loss.Filter)
        for (l in listOf(Loss.ProviderBlocking, Loss.Blocking, Loss.Udp)) say(with(l), l)
        // What gets weaker once a route waiting for its config gets it, where it is worse than what is said for now.
        val later = found.later.filterValues { it.isNotEmpty() }
        val then = later.mapValues { (_, l) -> l.minBy { it.ordinal } }.filter { (w, l) -> found.losses[w].orEmpty().none { it <= l } }
        val again = "once a server's config is added again, "
        for (d in listOf(true, false)) say(then.filter { (w, l) -> l == Loss.Unblocked && (Loss.ToDirect in later.getValue(w)) == d }.keys, Loss.Unblocked, again) { many ->
            (if (many) "are no longer blocked" else "is no longer blocked") + if (!d) "" else if (many) " and go Direct" else " and goes Direct" }
        for (l in VERB.keys) say(then.filterValues { it == l }.keys, l, again)
        if (found.cut) out += Note(CUT)
        return out
    }
}
