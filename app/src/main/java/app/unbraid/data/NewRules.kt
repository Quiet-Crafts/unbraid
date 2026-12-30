package app.unbraid.data

/**
 * A rule on its way into a profile. What it holds is here already ([terms]: typed, pasted or read from a file) or is
 * downloaded first ([url]). [udp443] is the built-in rule, which has no list.
 */
internal class NewRule(
    name: String, val to: String, val on: Boolean = true,
    val terms: Terms? = null, val url: String? = null, val ref: String? = null, val udp443: Boolean = false,
    /** Who keeps a list to download, for the preview: its publisher in the catalogue, else the site it is on. */
    val from: String? = null,
    /** [ListText.noResolve], as far as it is known before the list is downloaded. */
    val noResolve: Boolean = terms?.noResolve == true,
) {
    val name = Lists.name(name)
}

/** Said of [ListText.noResolve]. */
internal const val DIALLED = "Addresses count only where an app opens one itself, not for websites at them (no-resolve)."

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
    val taken = HashSet<Pair<String?, Boolean>>()
    return rows.map { row ->
        val to = when (row.act) { Act.DIRECT -> DIRECT; Act.BLOCK -> BLOCK; Act.PROXY -> proxy }
        when {
            row.problem != null -> PlannedRow(row, emptyList(), row.problem)
            row.lan -> PlannedRow(row, emptyList(), "Local network access has its own switch in Settings.")
            to == null -> PlannedRow(row, emptyList(), "Choose a route for it above.")
            row.udp443 -> PlannedRow(row, listOf(NewRule("QUIC", BLOCK, row.on, udp443 = true)), null)
            else -> {
                val notes = mutableListOf<String>()
                val own = listOfNotNull(row.terms.takeIf { it.size > 0 }?.let { NewRule(row.name, to, row.on, terms = it) })
                val named = row.refs.mapNotNull { ref ->
                    val key = ref.reference
                    val rule = if (key == null) NewRule(ref.name.ifBlank { row.name }, to, row.on, url = ref.url, from = ref.url?.let(::hostOf), noResolve = row.terms.noResolve)
                    else RuleCatalog.resolve(key).let { all -> all.firstOrNull { it.family == family } ?: all.firstOrNull() }
                        ?.let { NewRule(it.reference, to, row.on, url = it.url, ref = it.reference, from = it.family, noResolve = row.terms.noResolve) }
                    when {
                        rule == null -> { notes += "No public list called $key."; null }
                        // The first rule that is on decides for a list. One with no-resolve leaves the websites at its addresses to the next.
                        row.on && ((rule.url to false) in taken || !taken.add(rule.url to rule.noResolve)) -> { notes += "${rule.name}: a rule above already has it."; null }
                        else -> rule
                    }
                }
                if (row.terms.ip6 > 0) notes += "IPv6 ranges left out: ${row.terms.ip6}."
                if (row.terms.noResolve) notes += DIALLED
                PlannedRow(row, own + named, notes.joinToString(" ").ifEmpty { null })
            }
        }
    }
}

/** The site a list comes from: its address can hold a secret, so only this much is shown. */
internal fun hostOf(url: String) = runCatching { java.net.URI(url).host }.getOrNull() ?: "that address"

/**
 * The rules this plan adds, in order. Names and addresses written out in rules that follow one another to the same place
 * go into one list: Clash has a line for every name, and a profile holds a limited number of lists. Addresses with
 * no-resolve and those without can't share one.
 */
internal fun List<PlannedRow>.toAdd(): List<NewRule> {
    val out = mutableListOf<MutableList<NewRule>>() // each one rule, or the parts of one list
    var own: MutableList<NewRule>? = null
    var said: Boolean? = null // what the addresses in it say, once it has any
    for (r in flatMap { it.rules }) {
        val last = out.lastOrNull()?.first()
        val says = r.noResolve.takeIf { !r.terms?.ip.isNullOrEmpty() }
        if (last == null || last.to != r.to || last.on != r.on || said != null && says != null && said != says) own = null
        if (own == null) said = null
        val open = own
        if (r.terms != null && open != null) open += r
        else out += mutableListOf(r).also { if (r.terms != null) own = it }
        said = said ?: says
    }
    return out.map { parts ->
        val first = parts.first()
        if (parts.size == 1) first else NewRule("${first.name} and ${parts.size - 1} more", first.to, first.on, terms = parts.mapNotNull { it.terms }.joined())
    }
}

private fun List<Terms>.joined(): Terms {
    fun all(of: (Terms) -> Set<String>): Set<String> = flatMapTo(LinkedHashSet(), of)
    return Terms(all { it.exact }, all { it.suffix }, all { it.under }, all { it.keyword }, all { it.regex }, all { it.ip }, sumOf { it.ip6 }, sumOf { it.dropped }, any { it.noResolve })
}

/** A new rule with its list and what that holds, still to be saved; both null for the built-in rule. */
internal class ReadyRule(val rule: NewRule, val list: RuleList?, val text: ListText? = null)

/** [name], with a number where a list here has it already: lists are told apart by it in the rules and in Statistics. */
internal fun List<RuleList>.freeName(name: String): String {
    val safe = Lists.name(name)
    return (sequenceOf(safe) + generateSequence(2) { it + 1 }.map { "$safe $it" }).first { n -> none { it.name == n } }
}

/**
 * These rules added to profile [name] ([Setup.editing]), in their order, after those it has. A list saved already under
 * the same address is used again, with what was downloaded now. A profile keeps one rule per list: where it has one, that
 * rule keeps its place and goes where the new one does. When that would change the order of the new ones, which decides
 * between them, all of them go to the end.
 */
internal fun Setup.withRules(name: String?, ready: List<ReadyRule>): Setup {
    var all = lists
    val rules = ready.map { r ->
        val list = r.list ?: return@map ListRule(UDP443, BLOCK, r.rule.on)
        val same = all.firstOrNull { if (list.url != null) it.url == list.url && (it.noResolve == list.noResolve || it.ref == null && list.ref == null) else it.url == null && it.name == list.name && it.digest == list.digest }
        if (same == null) all = all + list.copy(name = all.freeName(list.name))
        else if (list.url != null) {
            val keptName = Lists.name(same.name).let { if (it == same.name) it else all.filter { l -> l.id != same.id }.freeName(it) }
            all = all.map { if (it.id == same.id) list.copy(id = same.id, name = keptName) else it }
        }
        ListRule((same ?: list).id, r.rule.to, r.rule.on)
    }
    // One that is off never stands in for one of the same list that is on.
    val new = rules.filter { r -> r.on || rules.none { it.on && it.list == r.list } }.distinctBy { it.list }
    return copy(lists = all).editing(name) { p ->
        val fresh = new.filter { n -> n.on || p.rules.none { it.list == n.list } }
        val inPlace = p.rules.map { r -> fresh.firstOrNull { it.list == r.list } ?: r } + fresh.filter { n -> p.rules.none { it.list == n.list } }
        p.copy(rules = if (inPlace.filter { it in fresh } == fresh) inPlace else p.rules.filter { r -> fresh.none { it.list == r.list } } + fresh)
    }
}

/** Why these can't all be added to profile [name], as far as it is known before anything is downloaded; null = there is room. */
internal fun Setup.noRoom(name: String?, rules: List<NewRule>): String? =
    Lists.tooMany(withRules(name, rules.mapIndexed { i, r -> ReadyRule(r, if (r.udp443) null else RuleList("new$i", r.name, "new$i", url = r.url, ref = r.ref, noResolve = r.noResolve)) }))

internal fun newListId(taken: List<RuleList>) = generateSequence { "l" + java.util.UUID.randomUUID().toString().take(8) }.first { id -> taken.none { it.id == id } }

/** What a list holds as its files will ([text]), with what the setup says of it. */
internal class Held(val text: ListText, private val terms: ListTerms) {
    fun list(id: String, name: String, url: String?, ref: String?, via: String?, auto: Boolean, etag: String?, now: Long) =
        RuleList(id, name, text.digest, terms.names, terms.ranges.size, terms.wide, url, ref, via, auto, etag, if (url == null) 0 else now, text.noResolve)
}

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
 * but not itself are written as a pattern, which is read as what it is: a leading dot would make every plain line of the
 * text mean that very name only.
 */
internal fun Terms.lines(): String = (suffix.sorted() + exact.sorted().map { "full:$it" } + under.sorted().map { "regexp:\\.${it.replace(".", "\\.")}$" } +
    keyword.sorted().map { "keyword:$it" } + regex.sorted().map { "regexp:$it" } + ip.sorted().map { it.removeSuffix("/32") }.map { if (noResolve) "IP-CIDR,$it,no-resolve" else it }).joinToString("\n")
