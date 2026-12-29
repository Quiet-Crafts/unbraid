package app.unbraid.data

import java.util.Locale

/** The bundled index describes available downloads. No list is fetched to search it. */
internal object RuleCatalog {
    enum class Kind(val key: String) { Names("geosite"), Addresses("geoip") }

    class Entry internal constructor(val kind: Kind, val tag: String, val bytes: Int, private val source: String) {
        val family = source.substringBefore('/')
        val publisher = family + "/" + source.substringAfter('/').substringBefore('/')
        val reference = "${kind.key}:$tag"
        val url get() = "https://raw.githubusercontent.com/$source$tag.srs"

        // A two-letter site tag can be a brand. category-pt is about private trackers.
        val countryCode: String? = when {
            kind == Kind.Addresses && tag.length == 2 -> tag
            source.endsWith("/country/geosite-") -> tag
            tag == "cn" || tag == "ir" -> tag
            tag == "geolocation-cn" || tag in listOf("category-ir", "category-ru", "category-tm") -> tag.takeLast(2)
            else -> null
        }?.uppercase()
        val country = countryCode?.let { code ->
            if (code == "XK") "Kosovo" else Locale.Builder().setRegion(code).build().getDisplayCountry(Locale.ENGLISH)
        }

        // Include e.g. ru-blocked in a search for Russia without calling it a country list.
        internal fun matches(word: String, code: String): Boolean {
            if (code == countryCode || code == "RU" && tag.startsWith("ru-") || code == "CN" && tag == "cn-without-bgp") return true
            if (word.length == 2) return word == tag || word.equals(countryCode, true) || tag.startsWith("$word-") || tag.endsWith("-$word")
            return word in reference || family.contains(word, true) || kind.name.contains(word, true) || country?.contains(word, true) == true
        }
    }

    val entries: List<Entry> by lazy {
        val stream = RuleCatalog::class.java.getResourceAsStream("/rule_lists.txt") ?: return@lazy emptyList()
        buildList {
            var kind = Kind.Names
            var sources = emptyList<String>()
            stream.bufferedReader().useLines { lines ->
                for (line in lines) {
                    if (line.startsWith('#')) continue
                    val fields = line.split(' ')
                    val tag = fields.first()
                    if (tag.startsWith('@')) {
                        kind = Kind.entries.single { it.key == tag.drop(1) }
                        sources = fields.drop(1)
                    } else {
                        for (i in 1 until fields.size) {
                            if (fields[i] != "-") add(Entry(kind, tag, fields[i].toInt(), sources[i - 1]))
                        }
                    }
                }
            }
        }
    }

    private val byReference by lazy { entries.groupBy { it.reference } }

    /** The same tag from different publishers can cover quite different destinations. */
    fun resolve(reference: String, family: String? = null): List<Entry> =
        byReference[reference.trim().lowercase()].orEmpty().filter { family == null || it.family.equals(family, true) }

    fun search(query: String): List<Entry> {
        if (query.isBlank()) return entries
        val words = query.trim().lowercase().split(Regex("\\s+")).associateWith { Catalog.code(it) }
        val country = Catalog.code(query)
        return entries.filter { e -> e.countryCode == country || words.all { (word, code) -> e.matches(word, code) } }
    }
}
