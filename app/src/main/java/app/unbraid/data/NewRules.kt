package app.unbraid.data

/**
 * A rule on its way into a profile. What it holds is here already ([terms]: typed, pasted or read from a file) or is
 * downloaded first ([url]). [udp443] is the built-in rule, which has no list.
 */
internal class NewRule(
    val name: String, val to: String, val on: Boolean = true,
    val terms: Terms? = null, val url: String? = null, val ref: String? = null, val udp443: Boolean = false,
)

/** One rule of an imported policy: what it adds here, and what is left out of it and why. */
internal class PlannedRow(val row: Row, val rules: List<NewRule>, val note: String?)

/** Publishers offering more than one of the lists this policy names: the choice is worth asking for. */
internal fun Policy.families(): List<String> = rows.filter { it.problem == null && !it.lan }.flatMap { r -> r.refs.mapNotNull(Ref::reference) }.distinct()
    .flatMap { RuleCatalog.resolve(it) }.map { it.family }.distinct()

/** The catalogue's name for a category, or null for a list with an address of its own. */
internal val Ref.reference get() = when (kind) {
    Ref.Kind.SITE -> "geosite:${name.lowercase()}"
    Ref.Kind.IP -> "geoip:${name.lowercase()}"
    Ref.Kind.URL -> null
}

/**
 * What this policy adds here, in its own order. [proxy] is the route for everything it sends through a proxy; a category
 * comes from [family] where that publisher has it, else from the first that does. A part that can't be used is left out
 * and named: the rest of its rule only covers less than it did, never more.
 */
internal fun Policy.plan(proxy: String?, family: String?): List<PlannedRow> {
    val taken = HashSet<String>()
    return rows.map { row ->
        val to = when (row.act) { Act.DIRECT -> DIRECT; Act.BLOCK -> BLOCK; Act.PROXY -> proxy }
        when {
            row.problem != null -> PlannedRow(row, emptyList(), row.problem)
            row.lan -> PlannedRow(row, emptyList(), "Local network access has its own switch in Settings.")
            to == null -> PlannedRow(row, emptyList(), "Choose a route for it above.")
            row.udp443 -> PlannedRow(row, listOf(NewRule("QUIC", BLOCK, row.on, udp443 = true)), null)
            else -> {
                val missing = mutableListOf<String>()
                val own = listOfNotNull(row.terms.takeIf { it.size > 0 }?.let { NewRule(row.name, to, row.on, terms = it) })
                val named = row.refs.mapNotNull { ref ->
                    val key = ref.reference
                    if (key == null) NewRule(ref.name.ifBlank { row.name }, to, row.on, url = ref.url)
                    else RuleCatalog.resolve(key).let { all -> all.firstOrNull { it.family == family } ?: all.firstOrNull() }
                        ?.let { NewRule(it.reference, to, row.on, url = it.url, ref = it.reference) }
                        ?: null.also { missing += key }
                }.filter { it.url != null && (!row.on || taken.add(it.url)) } // the first rule that is on decides for a list
                PlannedRow(row, own + named, listOfNotNull(
                    "No public list called ${missing.joinToString()}.".takeIf { missing.isNotEmpty() },
                    "IPv6 ranges left out: ${row.terms.ip6}.".takeIf { row.terms.ip6 > 0 }).joinToString(" ").ifEmpty { null })
            }
        }
    }
}

/** A new rule with its list read and kept on this phone; null for the built-in rule. */
internal class ReadyRule(val rule: NewRule, val list: RuleList?)

/**
 * These rules added to profile [name] ([Setup.editing]), in their order, after those it has; UDP 443 first, as it is
 * about every connection. A list saved already under the same address is used again. A profile keeps one rule per list,
 * so one that has a rule for it keeps that.
 */
internal fun Setup.withRules(name: String?, ready: List<ReadyRule>): Setup {
    var all = lists
    val rules = ready.map { r ->
        if (r.list == null) return@map ListRule(Lists.UDP443, BLOCK, r.rule.on)
        val same = all.firstOrNull { it.url == r.list.url && it.digest == r.list.digest } ?: all.firstOrNull { it.url != null && it.url == r.list.url }
        all = if (same == null) all + r.list else all.map { if (it.id == same.id && r.list.url != null) r.list.copy(id = same.id, name = same.name, via = same.via ?: r.list.via, auto = same.auto) else it }
        ListRule((same ?: r.list).id, r.rule.to, r.rule.on)
    }
    return copy(lists = all).editing(name) { p ->
        val new = rules.distinctBy { it.list }.filter { n -> p.rules.none { it.list == n.list } }
        p.copy(rules = new.filter { it.list == Lists.UDP443 } + p.rules + new.filter { it.list != Lists.UDP443 })
    }
}

internal fun newListId(taken: List<RuleList>) = generateSequence { "l" + java.util.UUID.randomUUID().toString().take(8) }.first { id -> taken.none { it.id == id } }

/** [RuleList] for what [Lists.put] kept. */
internal fun Lists.Kept.list(id: String, name: String, url: String?, ref: String?, via: String?, auto: Boolean, etag: String?, now: Long) =
    RuleList(id, name, digest, names, addresses, wide, url, ref, via, auto, etag, if (url == null) 0 else now)

/** Rule [list] moved [by] places in the order they are checked; a move past either end changes nothing. */
internal fun List<ListRule>.moved(list: String, by: Int): List<ListRule> {
    val from = indexOfFirst { it.list == list }
    val to = from + by
    if (from < 0 || to !in indices) return this
    return toMutableList().apply { add(to, removeAt(from)) }
}

internal val Terms.size get() = exact.size + suffix.size + under.size + keyword.size + regex.size + ip.size

/**
 * What a list typed here holds, one entry per line, as its editor reads it back ([RuleImport.list]). Names under a name
 * but not itself go as a pattern: a leading dot would make every plain line of the text mean that very name only.
 */
internal fun Terms.lines(): String = (suffix.sorted() + exact.sorted().map { "full:$it" } + under.sorted().map { "regexp:\\.${it.replace(".", "\\.")}$" } +
    keyword.sorted().map { "keyword:$it" } + regex.sorted().map { "regexp:$it" } + ip.sorted()).joinToString("\n")
