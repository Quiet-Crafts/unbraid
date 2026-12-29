package app.unbraid.data

import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream

/** V2Ray's GeoSiteList and GeoIPList have identical envelopes. Only the entries tell them apart. */
object RuleDat {
    private const val MAX = 128 * 1024 * 1024
    private const val LARGE = "Choose a DAT file no larger than 128 MiB."
    private const val INVALID = "This file is incomplete or invalid, so choose a fresh geosite.dat or geoip.dat file."

    /** [bytes] counts the category message itself, without its outer tag and length. */
    data class Category(val name: String, val kind: Ref.Kind, val entries: Int, val bytes: Int, val attributes: Set<String>)

    fun categories(input: InputStream): List<Category> = buildList {
        scan(input, emptyMap()) {
            require(size < 10_000) { "Choose a DAT file with at most 10,000 categories." }
            add(it)
        }
    }

    private class Pick(val key: String, limits: RuleImport.Limits) {
        val name = key.lowercase().substringAfter(':').substringBefore('@')
        val attribute = key.substringAfter('@', "").lowercase()
        val match = RuleImport.Match(limits)
    }

    /** Reopen the stream after choosing categories. Keep the requested spelling as the result key. */
    fun read(input: InputStream, names: Set<String>): Map<String, Terms> {
        require(names.isNotEmpty()) { "Choose at least one category." }
        val limits = RuleImport.Limits()
        val picks = names.map { Pick(it, limits) }
        for (pick in picks) {
            require(!pick.key.endsWith('@') && pick.key.count { it == '@' } <= 1) { "Choose a category or a single attribute." }
        }
        scan(input, picks.groupBy { it.name }) {}
        return picks.associate {
            require(!it.match.empty()) { "A chosen category or attribute is missing, so check the list in this file." }
            it.key to it.match.terms()
        }
    }

    private fun scan(input: InputStream, picks: Map<String, List<Pick>>, visit: (Category) -> Unit) {
        try {
            val reader = Reader(input)
            while (true) visit(reader.category(picks) ?: break)
            require(reader.kind != null) { INVALID }
        } catch (_: IOException) {
            throw IllegalArgumentException(INVALID)
        }
    }

    /** All positions are absolute. No nested message can read beyond its enclosing field, even by one byte. */
    private class Reader(input: InputStream) {
        private val data = DataInputStream(input.buffered())
        private val buffer = ByteArray(8192)
        private var position = 0
        var kind: Ref.Kind? = null
            private set

        private fun number(end: Int): Long {
            var value = 0L
            for (shift in 0..63 step 7) {
                require(position < end) { INVALID }
                val b = data.readUnsignedByte()
                position++
                require(shift < 63 || b <= 1) { INVALID }
                value = value or ((b and 127).toLong() shl shift)
                if (b < 128) return value
            }
            throw IllegalArgumentException(INVALID)
        }

        private fun int(end: Int): Int {
            val n = number(end)
            require(n in 0L..Int.MAX_VALUE.toLong()) { INVALID }
            return n.toInt()
        }

        private fun until(end: Int): Int {
            val length = int(end)
            require(length <= end - position) { if (end == MAX) LARGE else INVALID }
            return position + length
        }

        private fun text(end: Int): String {
            val stop = until(end)
            val size = stop - position
            require(size in 1..4 * 1024 * 1024) { INVALID }
            val bytes = if (size <= buffer.size) buffer else ByteArray(size)
            data.readFully(bytes, 0, size)
            position = stop
            return bytes.decodeToString(0, size, throwOnInvalidSequence = true).also {
                require(it.isNotBlank() && it.none { c -> c < ' ' }) { INVALID }
            }
        }

        private fun expect(found: Ref.Kind) {
            require(kind == null || kind == found) { INVALID }
            kind = found
        }

        fun category(picks: Map<String, List<Pick>>): Category? {
            val tag = data.read()
            if (tag < 0) return null
            require(position < MAX) { LARGE }
            require(tag == 10) { INVALID }
            position++
            val end = until(MAX)
            val size = end - position
            // The country code comes first in DAT exports. It lets us discard unchosen entries as they arrive.
            require(int(end) == 10) { INVALID }
            val name = text(end).lowercase()
            val selected = picks[name].orEmpty()
            val attributes = if (picks.isEmpty()) linkedSetOf<String>() else null
            var entries = 0
            while (position < end) {
                when (int(end)) {
                    18 -> {
                        entry(until(end), selected, attributes)
                        entries++
                    }
                    24 -> {
                        expect(Ref.Kind.IP)
                        require(int(end) == 0) { "This file uses inverse IP matching, so choose a list of included networks." }
                    }
                    else -> throw IllegalArgumentException(INVALID)
                }
            }
            require(entries > 0) { INVALID }
            val type = kind ?: throw IllegalArgumentException(INVALID)
            for (pick in selected) {
                if (':' in pick.key) {
                    val prefix = if (type == Ref.Kind.SITE) "geosite" else "geoip"
                    require(pick.key.substringBefore(':').equals(prefix, true)) { "Choose the DAT file for this kind of category." }
                }
                require(type == Ref.Kind.SITE || pick.attribute.isEmpty()) { "Choose an IP category without an attribute." }
            }
            return Category(name, type, entries, size, attributes.orEmpty())
        }

        private fun attribute(end: Int): String {
            var key: String? = null
            while (position < end) {
                when (int(end)) {
                    10 -> {
                        require(key == null) { INVALID }
                        key = text(end).lowercase()
                    }
                    16, 24 -> number(end) // V2Ray filters by key, independent of the optional bool or int value.
                    else -> throw IllegalArgumentException(INVALID)
                }
            }
            return key ?: throw IllegalArgumentException(INVALID)
        }

        private fun entry(end: Int, picks: List<Pick>, attributes: MutableSet<String>?) {
            var type: Int? = null
            var value: String? = null
            var ip = 0
            var prefix: Int? = null
            var keys: MutableSet<String>? = null
            while (position < end) {
                when (int(end)) {
                    8 -> {
                        expect(Ref.Kind.SITE)
                        require(type == null) { INVALID }
                        type = int(end)
                        require(type in 0..3) { INVALID }
                    }
                    18 -> {
                        expect(Ref.Kind.SITE)
                        require(value == null) { INVALID }
                        value = text(end)
                    }
                    26 -> {
                        expect(Ref.Kind.SITE)
                        val key = attribute(until(end))
                        attributes?.add(key)
                        if (picks.any { it.attribute.isNotEmpty() }) {
                            if (keys == null) keys = mutableSetOf()
                            keys.add(key)
                        }
                    }
                    10 -> {
                        expect(Ref.Kind.IP)
                        require(ip == 0) { INVALID }
                        val stop = until(end)
                        ip = stop - position
                        require(ip == 4 || ip == 16) { INVALID }
                        data.readFully(buffer, 0, ip)
                        position = stop
                    }
                    16 -> {
                        expect(Ref.Kind.IP)
                        require(prefix == null) { INVALID }
                        prefix = int(end)
                    }
                    else -> throw IllegalArgumentException(INVALID)
                }
            }
            if (ip != 0) {
                val bits = prefix ?: 0
                require(bits <= ip * 8) { INVALID }
                for (pick in picks) {
                    if (ip == 16) pick.match.ipv6()
                    else pick.match.address((0..3).joinToString(".") { (buffer[it].toInt() and 255).toString() } + "/$bits")
                }
                return
            }
            val term = value ?: throw IllegalArgumentException(INVALID)
            for (pick in picks) {
                if (pick.attribute.isNotEmpty() && pick.attribute !in keys.orEmpty()) continue
                when (type ?: 0) {
                    0 -> pick.match.keyword(term)
                    1 -> pick.match.pattern(term)
                    2 -> pick.match.suffix(term)
                    3 -> pick.match.exact(term)
                }
            }
        }
    }
}
