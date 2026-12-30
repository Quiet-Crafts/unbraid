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

/** Who keeps [list], in a word or two: its publisher in the catalogue, else the site it is on. Null for one kept on this phone. */
internal fun listFrom(list: RuleList): String? = list.url?.let { url ->
    list.ref?.let(RuleCatalog::resolve)?.firstOrNull { it.url == url }?.family ?: hostOf(url)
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
 * rule goes where the new one does. Each joins the rules of its route ([joined]). When that would change the order of the
 * new ones, which decides between them, all of them go to the end as they are.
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
        val inPlace = fresh.fold(p.rules) { all, n -> all.joined(n) }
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

/** Rules next to each other that go to one route, from place [start] on: the page shows and numbers them as one block. [nth] = how many blocks of that route come before it. */
internal class RuleBlock(val to: String, val start: Int, val nth: Int, val rules: List<ListRule>)

/** The rules as blocks, in the order they are checked. Rules brought from another app can go to one route in two places: that is two blocks, as merging them would change which rule wins. */
internal fun List<ListRule>.blocks(): List<RuleBlock> {
    val out = mutableListOf<RuleBlock>()
    var start = 0
    while (start < size) {
        val to = this[start].to
        val rules = drop(start).takeWhile { it.to == to }
        out += RuleBlock(to, start, out.count { it.to == to }, rules)
        start += rules.size
    }
    return out
}

/** [rule] added as the last of its route's block, or as a new block at the end. A list that has a rule already keeps one, sent there. */
internal fun List<ListRule>.joined(rule: ListRule): List<ListRule> {
    if (any { it.list == rule.list }) return sentTo(rule.list, rule.to).map { if (it.list == rule.list) rule else it }
    val last = indexOfLast { it.to == rule.to }
    return if (last < 0) this + rule else take(last + 1) + rule + drop(last + 1)
}

/** Rule [list] sent to route [to]: it becomes the last of that route's block. With no such block it stays where it is, or comes right after the block it would split. */
internal fun List<ListRule>.sentTo(list: String, to: String): List<ListRule> {
    val rule = firstOrNull { it.list == list } ?: return this
    if (rule.to == to) return this
    val rest = this - rule
    if (rest.any { it.to == to }) return rest.joined(rule.copy(to = to))
    val block = blocks().first { rule in it.rules }
    val edge = rule == block.rules.first() || rule == block.rules.last()
    return if (edge) map { if (it == rule) rule.copy(to = to) else it }
    else (block.start + block.rules.size - 1).let { rest.take(it) + rule.copy(to = to) + rest.drop(it) }
}

/** The whole block that holds rule [list] put before all others, so its route wins; already there, nothing changes. */
internal fun List<ListRule>.blockFirst(list: String): List<ListRule> {
    val block = blocks().firstOrNull { b -> b.rules.any { it.list == list } } ?: return this
    return block.rules + (this - block.rules.toSet())
}

/** One block per route: each where its route comes first now, with its lists in the order they had. It can change which rule wins, so only on request. */
internal fun List<ListRule>.grouped(): List<ListRule> = groupBy { it.to }.values.flatten()

/** Rule [list] moved [by] places among the [shown] ones, in the order they are checked; a move past either end changes nothing. */
internal fun List<ListRule>.moved(list: String, by: Int, shown: List<String> = map { it.list }): List<ListRule> {
    val from = shown.indexOf(list)
    return if (from < 0) this else inOrder(map { it.list }.dragged(shown, list, from + by))
}

/** These rules' lists in order, with [list] dragged to place [to] among the [shown] ones. The hidden ones stay where they are; back on its own place changes nothing. */
internal fun List<String>.dragged(shown: List<String>, list: String, to: Int): List<String> {
    if (to !in shown.indices || shown[to] == list || list !in this) return this
    val at = indexOf(shown[to])
    if (at < 0) return this
    return toMutableList().apply { remove(list); add(at, list) }
}

/** The rules in [order], unless one was added, removed, moved or sent elsewhere since they stood as [before]: the order was chosen for rules that are gone. */
internal fun List<ListRule>.reordered(before: List<ListRule>, order: List<String>): List<ListRule> =
    if (map { it.list to it.to } == before.map { it.list to it.to }) inOrder(order) else this

/** The rules in the order of [lists]. When a rule was added or removed meanwhile, that order is stale and nothing moves. */
internal fun List<ListRule>.inOrder(lists: List<String>): List<ListRule> {
    val byList = associateBy { it.list }
    return if (lists.size == size && byList.keys == lists.toSet()) lists.map(byList::getValue) else this
}

internal val Terms.size get() = exact.size + suffix.size + under.size + keyword.size + regex.size + ip.size

/**
 * What a list typed here holds, one entry per line, as its editor reads it back ([RuleImport.list]). Names under a name
 * but not itself are written as a pattern, which is read as what it is: a leading dot would make every plain line of the
 * text mean that very name only.
 */
internal fun Terms.lines(): String = (suffix.sorted() + exact.sorted().map { "full:$it" } + under.sorted().map { "regexp:\\.${it.replace(".", "\\.")}$" } +
    keyword.sorted().map { "keyword:$it" } + regex.sorted().map { "regexp:$it" } + ip.sorted().map { it.removeSuffix("/32") }.map { if (noResolve) "IP-CIDR,$it,no-resolve" else it }).joinToString("\n")
