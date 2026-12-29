@file:OptIn(SavedSites::class)

package app.unbraid.data

internal object SiteImport {
    const val CAP = 512 * 1024 // a list of Sites.MAX names in hosts format, with comments
    private val addresses = setOf("0.0.0.0", "127.0.0.1", "::1", "::")
    private val space = Regex("\\s+")
    private val cosmetic = Regex("""#[@?$]?#""")

    data class Skipped(val line: Int, val text: String, val reason: String)
    data class Preview(val names: Set<String>, val listed: Set<String>, val skipped: List<Skipped>, val under: List<String>)

    /** Null means the entire input was too large. Count each name once, in the form the Add sheet saves. */
    fun parse(text: String, sites: Map<String, String>): Preview? {
        if (tooLarge(text)) return null
        val names = linkedSetOf<String>()
        val listed = linkedSetOf<String>()
        val skipped = mutableListOf<Skipped>()
        text.removePrefix("\uFEFF").lineSequence().forEachIndexed { index, raw ->
            val hash = raw.indexOf('#')
            val filter = hash > 0 && !raw[hash - 1].isWhitespace() && cosmetic.matchesAt(raw, hash)
            val line = (if (filter || hash < 0) raw else raw.substring(0, hash)).trim()
            if (line.isEmpty() || line.startsWith('!')) return@forEachIndexed
            val parts = line.split(space)
            val candidates = when {
                parts.size == 1 -> parts
                parts.first() in addresses -> parts.subList(1, parts.size)
                else -> listOf(line)
            }
            for (candidate in candidates) {
                if (candidate.startsWith('#')) break // A trailing comment after a cosmetic filter.
                val reason = when {
                    candidate.any { it in "*^$#" } || "||" in candidate || "@@" in candidate -> "Unsupported filter"
                    candidate.any { it.isWhitespace() } -> "Expected a name or a blocking address"
                    else -> runCatching { Sites.refusal(candidate)?.substringBefore(": ")?.substringBefore(". ") }
                        .getOrDefault("Invalid name")
                }
                val name = if (reason == null) runCatching { Sites.clean(candidate) }.getOrNull() else null
                when {
                    // One stray line of a list must not block a whole ending. By hand it can be added.
                    name != null && Sites.wide(name) -> skipped += Skipped(index + 1, candidate, "Covers every name ending in .$name")
                    name == null -> skipped += Skipped(index + 1, candidate, reason ?: "Invalid name")
                    name in sites -> listed += name
                    else -> names += name
                }
            }
        }
        // Check each saved name's parents against the new blocks. Listed names are counted separately.
        val under = if (names.isEmpty()) emptyList() else sites.keys.filter { name ->
            sites[name] != BLOCK && name !in listed && name.indices.any { name[it] == '.' && name.substring(it + 1) in names }
        }
        return Preview(names, listed, skipped, under)
    }

    // Each UTF-16 code unit needs at most three UTF-8 bytes. Avoid encoding short edits.
    fun tooLarge(text: String) = text.length > CAP || (text.length > CAP / 3 && text.toByteArray().size > CAP)

    /** The exact additions from the preview. Refuse a stale preview, including editing's fallback to live. */
    class Batch(private var target: String?, val names: Set<String>) {
        /** Keep the same offer and timeout on a save or rename. Drop it on deletion or replacement. */
        fun moved(from: String?, to: String?): Batch? {
            if (target == from) target = to ?: return null
            else if (to != null && target == to) return null
            return this
        }

        fun add(p: Profile): Profile {
            if (p.name != target.orEmpty() || names.isEmpty() || names.size > Sites.MAX - p.sites.size || names.any { it in p.sites }) return p
            return p.copy(sites = p.sites + names.associateWith { BLOCK })
        }

        /** Whether this went into [profile] (null: the setup in use): the offer shows and works only there. */
        fun into(profile: String?) = target == profile

        fun undo(s: Setup) = s.editing(target) { p ->
            if (p.name != target.orEmpty()) p else p.copy(sites = p.sites - names.filter { p.sites[it] == BLOCK }.toSet())
        }
    }
}
