@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package app.unbraid.data

import app.unbraid.vpn.Compiler
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** What a [ListRule] goes by when it isn't a [RuleList]: UDP to port 443 (QUIC), whatever the name or address. It can only be on [BLOCK]. */
const val UDP443 = "udp443"

/**
 * A list of names and addresses, someone's published one or the user's own, that rules send to a route as one ([ListRule]).
 * All profiles share it. What it holds isn't here but in files named by its [digest] ([ListFiles]).
 */
@Serializable
data class RuleList(
    val id: String, val name: String,
    /** [ListText.digest] of what it holds. Other contents have another one, so the engine gets them as another list. */
    val digest: String,
    /** How many names and addresses it holds, and how many of the names cover a whole ending ([Sites.wide]). */
    val names: Int = 0, val addresses: Int = 0, val wide: Int = 0,
    /** Where its updates come from; null for one the user keeps. It may hold a secret: never in a log or report. */
    val url: String? = null,
    /** Its entry in the app's catalogue of lists. */
    val ref: String? = null,
    /** The route its updates go through. Null, also once that route is removed: they wait until the user picks one. */
    val via: String? = null,
    /** Updates come by themselves. */
    val auto: Boolean = false,
    /** The server's mark of what was last downloaded: an unchanged list isn't sent again. */
    val etag: String? = null,
    /** When its address was last asked; 0 for one without an address. */
    val checked: Long = 0,
    /** [ListText.noResolve] of what it holds. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val noResolve: Boolean = false,
    /** Backup wire form only ([Backup.export]): what one without a [url] holds. A restore moves it to [ListFiles]. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val text: ListText? = null,
) {
    /** Its [url] may hold a key or a password: a backup without keys leaves it out ([Backup.contents]). */
    val secret get() = url != null && !Lists.shared(url)
    override fun toString() = "RuleList($id, $digest)" // never where it comes from
}

/**
 * A line of a profile's rules ([Profile.rules]): what [list] holds (a [RuleList.id], or [UDP443]) goes to [to], a route's id,
 * [DIRECT] or [BLOCK]. The first line that is [on] and holds a name or address decides about it. One that [waits] is off
 * only until its list is downloaded ([arrived]).
 */
@Serializable
data class ListRule(val list: String, val to: String, val on: Boolean = true, @EncodeDefault(EncodeDefault.Mode.NEVER) val waits: Boolean = false)

/** The list [r] goes by; null for [UDP443], and for one that is gone. */
fun Setup.list(r: ListRule): RuleList? = lists.firstOrNull { it.id == r.list }

/** The rules in use that are on, in order: the digest of each one's list ([UDP443] as it is, "" for a list that is gone), and where it goes. */
val Setup.listRoutes: List<Pair<String, String>>
    get() = rules.filter { it.on }.map { r -> (if (r.list == UDP443) UDP443 else lists.firstOrNull { it.id == r.list }?.digest.orEmpty()) to r.to }

/** The lists that rules which are on go by, in the setup in use or a saved profile. */
val Setup.listsOn: List<RuleList>
    get() = (profiles + live).flatMap { p -> p.rules.filter { it.on }.map { it.list } }.toSet().let { on -> lists.filter { it.id in on } }

/** This setup once lists [gone] were removed: the rules that went by them go too, here and in every saved profile. */
fun Setup.withoutLists(gone: Set<String>): Setup =
    if (gone.isEmpty()) this else copy(rules = rules.filter { it.list !in gone }, profiles = profiles.map { p -> p.copy(rules = p.rules.filter { it.list !in gone }) })

/** This setup with each of its rules, in use and in every saved profile, as [f] makes it. */
private fun Setup.eachRule(f: (ListRule) -> ListRule) = copy(rules = rules.map(f), profiles = profiles.map { it.copy(rules = it.rules.map(f)) })

/**
 * This setup as a restore leaves it: the rules whose list isn't [here] are off. Those that were on wait for a list that can
 * be downloaded; one of the user's own has to be added again.
 */
fun Setup.waitingFor(here: (RuleList) -> Boolean): Setup {
    val away = lists.filterNot(here).associateBy { it.id }
    return eachRule { r -> away[r.list]?.let { r.copy(on = false, waits = (r.on || r.waits) && it.url != null) } ?: if (r.waits) r.copy(on = true, waits = false) else r }
}

/** This setup now that what list [id] holds is on this phone: the rules that waited for it are on again. */
fun Setup.arrived(id: String): Setup = eachRule { if (it.list == id && it.waits) it.copy(on = true, waits = false) else it }

object Lists {
    /** Starting limits, before any was measured on a phone: raise them only with its memory and reconnect time seen. */
    const val MAX = 64
    const val MAX_TERMS = 250_000
    /** The most that lists without a [RuleList.url] take in a backup, together: [Backup.MAX] has to hold them beside 20 full profiles. */
    const val BACKUP = 2 shl 20

    /** Why [s] holds more lists or rules than unbraid runs, in the words of a message; null when it doesn't. */
    fun tooMany(s: Setup): String? {
        if (s.lists.size > MAX) return "unbraid keeps at most $MAX lists. Remove one, then add this one."
        val terms = s.lists.associate { it.id to it.names + it.addresses }
        val on = (s.saved + s.live).map { p -> p.rules.filter { it.on } }
        return when {
            on.any { l -> l.sumOf { terms[it.list] ?: 0 } > MAX_TERMS } -> String.format(java.util.Locale.ROOT,
                "The rules a profile has on can hold %,d names and addresses together. Turn one off, or use a smaller list.", MAX_TERMS)
            else -> null
        }
    }

    private val SITES = setOf("raw.githubusercontent.com", "github.com", "cdn.jsdelivr.net")

    /** Whether [url] is a plain one on a site of files anybody can have. Of any other, each part may be a key: its path too. */
    fun shared(url: String) = runCatching { java.net.URI(url) }.getOrNull()?.let { it.host in SITES && it.rawQuery == null && it.rawUserInfo == null } == true

    /** Why nothing runs while a rule is on whose list ([list], null for one that is gone) isn't all on this phone. An update needs a connection, so the rule goes off first. */
    fun absent(list: RuleList?) = "${list?.let(::named) ?: "A rule's list"} isn't on this phone. To connect without it, turn its rule off."

    /** Why the rule of [list] can't be turned on. */
    fun notHere(list: RuleList) = "${named(list)} isn't on this phone yet. ${if (list.url == null) "Add what it holds again" else "Update it"}, then turn its rule on."

    private fun named(list: RuleList) = "The list ${Backup.label(list.name, "with no name", 40)}"

    /** The engine's name for a list's names or addresses. By digest, so a changed list is a changed config. */
    fun tag(digest: String, names: Boolean) = "l-${digest.take(TAG)}-${if (names) "n" else "a"}"
    private const val TAG = 16
    private val TAGGED = Regex("""\brule_set=l-([0-9a-f]{$TAG})-[na]\b""")

    /** The rule of [s] the engine describes as [text], with its list; null for any other rule. Of two lists that hold the same, the upper rule's: the lower one never decides. */
    fun ofRule(text: String, s: Setup): Pair<ListRule, RuleList>? {
        val digest = TAGGED.find(text)?.groupValues?.get(1) ?: return null
        return s.rules.filter { it.on }.firstNotNullOfOrNull { r -> s.lists.firstOrNull { it.id == r.list && it.digest.startsWith(digest) }?.let { r to it } }
    }
}

/**
 * What a list holds, as its files do: sing-box source JSON (version 2), its names in one and its addresses in the other,
 * null when it has none. [noResolve], as Clash says it: its addresses count only where an app opens one itself, not for a
 * website that turns out to be at one.
 */
@Serializable
data class ListText(val names: String? = null, val ips: String? = null, @EncodeDefault(EncodeDefault.Mode.NEVER) val noResolve: Boolean = false) {
    /** One for all of it: the list is another one when any changes. */
    val digest: String get() = MessageDigest.getInstance("SHA-256").digest("${names.orEmpty()}\u0000${ips.orEmpty()}${if (noResolve) "\u0000no-resolve" else ""}".toByteArray()).toHexString()
    val bytes get() = names.orEmpty().toByteArray().size + ips.orEmpty().toByteArray().size
}

/** A [ListText] term by term, matched as the engine matches it. [under]: names whose own name isn't covered, only those under it. */
class ListTerms(val exact: Set<String>, val suffix: Set<String>, val under: Set<String>, val keyword: Set<String>, val regex: Set<String>, val ranges: Set<String>) {
    val names get() = exact.size + suffix.size + under.size + keyword.size + regex.size
    val wide get() = (suffix + under).count(Sites::wide)

    /** Whether [name] is in it. Null when only a pattern could say: it is written for the engine, and never run here. */
    fun covers(name: String): Boolean? {
        val above = generateSequence(name.substringAfter('.', "")) { it.substringAfter('.', "") }.takeWhile { it.isNotEmpty() }
        return if (name in exact || name in suffix || above.any { it in suffix || it in under } || keyword.any { it in name }) true
            else if (regex.isEmpty()) false else null
    }

    private val lengths = ranges.mapTo(HashSet()) { it.substringAfter('/') }

    /** Whether IPv4 address [ip] is in it. */
    fun holds(ip: String) = lengths.any { Compiler.canonical("$ip/$it") in ranges }

    companion object {
        private val NAMES = setOf("domain", "domain_suffix", "domain_keyword", "domain_regex")
        private val IPS = setOf("ip_cidr")
        /** As an import takes: the engine tries each of them on every name. */
        private const val PATTERNS = 256

        /**
         * [text] read, or null when it holds nothing or anything but names and addresses: the engine would take apps, ports
         * or a rule turned round there too, and a file from elsewhere could bring them.
         */
        fun of(text: ListText): ListTerms? = runCatching {
            val terms = (NAMES + IPS).associateWith { LinkedHashSet<String>() }
            for ((source, keys) in listOf(text.names to NAMES, text.ips to IPS)) {
                val o = Json.parseToJsonElement(source ?: continue).jsonObject
                require(o.keys == setOf("version", "rules") && o["version"] == JsonPrimitive(2))
                for (r in o.getValue("rules").jsonArray.map { it.jsonObject }) {
                    require(r.isNotEmpty() && keys.containsAll(r.keys))
                    for ((k, v) in r) {
                        val l = v.jsonArray.map { it.jsonPrimitive.also { p -> require(p.isString) }.content }
                        require(l.isNotEmpty() && l.all { it.length in 1..1024 })
                        terms.getValue(k) += l
                    }
                }
            }
            val (under, suffix) = terms.getValue("domain_suffix").partition { it.startsWith('.') }
            val ranges = terms.getValue("ip_cidr")
            require(ranges.all { Compiler.canonical(it) == it } && terms.getValue("domain_regex").size <= PATTERNS)
            ListTerms(terms.getValue("domain"), suffix.toSet(), under.mapTo(LinkedHashSet()) { it.drop(1) }, terms.getValue("domain_keyword"), terms.getValue("domain_regex"), ranges)
                .also { require(it.names + ranges.size > 0) }
        }.getOrNull()
    }
}

/**
 * What the lists hold ([RuleList.digest]), in files the engine reads itself. One is written whole, then renamed, and never
 * changed: the engine watches those it has open, so other contents are always another file.
 */
class ListFiles(private val dir: File) {
    val path: String get() = dir.path

    /** Puts [text] on the phone; false when it couldn't be written. */
    fun save(text: ListText): Boolean = runCatching {
        dir.mkdirs()
        val digest = text.digest
        write(names(digest), text.names) && write(ips(digest), text.ips)
    }.getOrDefault(false)

    private fun write(name: String, text: String?): Boolean {
        val file = File(dir, name)
        if (text == null || file.isFile) return true
        val tmp = File.createTempFile("list", ".tmp", dir)
        try {
            FileOutputStream(tmp).use { it.write(text.toByteArray()); it.fd.sync() }
            return tmp.renameTo(file)
        } finally { tmp.delete() }
    }

    /** Whether all that [list] holds is on this phone. Not for a list that holds nothing yet. */
    fun has(list: RuleList) = list.names + list.addresses > 0 &&
        (list.names == 0 || File(dir, names(list.digest)).isFile) && (list.addresses == 0 || File(dir, ips(list.digest)).isFile)

    /** What [list] holds, or null when it isn't all on this phone. */
    fun read(list: RuleList): ListText? = if (!has(list)) null else runCatching {
        ListText(if (list.names > 0) File(dir, names(list.digest)).readText() else null, if (list.addresses > 0) File(dir, ips(list.digest)).readText() else null, list.noResolve)
    }.getOrNull()

    /** The first list a rule in use is on for that isn't all on this phone; null when every one is. */
    fun missing(s: Setup): RuleList? = s.lists.firstOrNull { l -> s.rules.any { it.on && it.list == l.id } && !has(l) }

    /** Deletes the files of every other digest than [digests]. */
    fun keep(digests: Set<String>) { dir.listFiles()?.forEach { if (it.name.substringBefore('.') !in digests) it.delete() } }

    companion object {
        fun names(digest: String) = "$digest.names.json"
        fun ips(digest: String) = "$digest.ips.json"
    }
}
