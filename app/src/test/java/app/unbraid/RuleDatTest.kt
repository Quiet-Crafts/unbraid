package app.unbraid

import app.unbraid.data.Ref
import app.unbraid.data.RuleDat
import app.unbraid.data.RuleImport
import app.unbraid.data.Terms
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class RuleDatTest {
    private fun number(value: Int): ByteArray {
        var n = value
        val out = ByteArrayOutputStream()
        while (n >= 128) {
            out.write(128 or (n and 127))
            n = n ushr 7
        }
        out.write(n)
        return out.toByteArray()
    }

    private fun field(key: Int, bytes: ByteArray) = number(key * 8 + 2) + number(bytes.size) + bytes
    private fun category(name: String, rows: ByteArray) = field(1, field(1, name.toByteArray()) + rows)
    private fun domain(type: Int, name: String, vararg attrs: String): ByteArray {
        val value = field(2, name.toByteArray())
        val entry = if (type == 0) value else byteArrayOf(8, type.toByte()) + value
        return field(2, attrs.fold(entry) { bytes, key -> bytes + field(3, field(1, key.toByteArray())) })
    }

    private fun network(ip: ByteArray, bits: Int) = field(2, field(1, ip) + byteArrayOf(16) + number(bits))

    @Test fun categoriesAndSelectionsUseTheContentsAndExactAttributeKeys() {
        val rows = domain(0, "store") + domain(1, "^shop", "!cn") + domain(2, "example.org", "cn", "ads") +
            domain(3, "www.example.org", "cn")
        val file = category("EXAMPLE", rows) + category("OTHER", domain(0, "other"))
        val short = object : ByteArrayInputStream(file) {
            override fun available() = 0
            override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len))
        }
        val categories = RuleDat.categories(short)
        assertEquals(listOf("example", "other"), categories.map { it.name })
        assertEquals(Ref.Kind.SITE, categories.first().kind)
        assertEquals(rows.size + field(1, "EXAMPLE".toByteArray()).size, categories.first().bytes)
        assertEquals(4, categories.first().entries)
        assertEquals(setOf("cn", "!cn", "ads"), categories.first().attributes)

        val ref = RuleImport.read("""{"domain":"geosite:example@cn","outboundTag":"direct"}""").rows.single().refs.single()
        val keys = setOf("EXAMPLE", ref.name, "geosite:example@!cn")
        val result = RuleDat.read(file.inputStream(), keys)
        assertEquals(keys, result.keys)
        val filtered = Terms(suffix = setOf("example.org"), exact = setOf("www.example.org"))
        assertEquals(filtered, result[ref.name])
        assertEquals(filtered.copy(keyword = setOf("store"), regex = setOf("^shop")), result["EXAMPLE"])
        assertEquals(Terms(regex = setOf("^shop")), result["geosite:example@!cn"])
        for (missing in listOf("missing", "example@missing", "example@", "geoip:example")) {
            assertThrows(IllegalArgumentException::class.java) { RuleDat.read(file.inputStream(), setOf("other", missing)) }
        }
    }

    @Test fun clearHostBitsAndCountIpv6EvenWhenThePrefixComesFirst() {
        val ip = byteArrayOf(203.toByte(), 0, 113, 99)
        val v6 = ByteArray(16).apply { this[0] = 0x20; this[1] = 1; this[2] = 13; this[3] = 0xb8.toByte() }
        val file = category("TEST", network(ip, 24) + network(ip, 24) + field(2, byteArrayOf(16, 32) + field(1, v6)))
        val category = RuleDat.categories(file.inputStream()).single()
        assertEquals(Ref.Kind.IP, category.kind)
        assertEquals(3, category.entries)
        assertTrue(category.attributes.isEmpty())
        assertEquals(Terms(ip = setOf("203.0.113.0/24"), ip6 = 1, dropped = 1),
            RuleDat.read(file.inputStream(), setOf("test"))["test"])
    }

    @Test fun damagedFilesAndUnknownRecordsNeverYieldAPartialSelection() {
        val good = category("OK", domain(2, "example.org"))
        val ip = byteArrayOf(192.toByte(), 0, 2, 1)
        val bad = listOf(
            byteArrayOf(), "not a DAT file".toByteArray(), good.copyOf(good.size - 1),
            good + byteArrayOf(10, 0x80.toByte()), good + category("NEXT", domain(4, "example.net")),
            good + category("IP", network(ip, 24)), category("IP", network(ip, 33)),
            category("IP", network(ip.copyOf(3), 24)), category("SITE", field(2, field(2, byteArrayOf(-1)))),
            category("SITE", field(2, byteArrayOf(18, 12, 97))) + good,
            category("SITE", field(2, byteArrayOf(8, -128))) + good,
            byteArrayOf(10) + ByteArray(10) { -1 },
        )
        for (file in bad) {
            val failure = assertThrows(IllegalArgumentException::class.java) { RuleDat.categories(file.inputStream()) }
            assertTrue(failure.message.orEmpty().contains("file"))
            assertThrows(IllegalArgumentException::class.java) { RuleDat.read(file.inputStream(), setOf("ok")) }
        }
        val inverse = category("TEST", network(ip, 24) + byteArrayOf(24, 1))
        val why = assertThrows(IllegalArgumentException::class.java) { RuleDat.read(inverse.inputStream(), setOf("test")) }
        assertTrue("inverse" in why.message.orEmpty())
        val huge = byteArrayOf(10) + number(128 * 1024 * 1024)
        val size = assertThrows(IllegalArgumentException::class.java) { RuleDat.categories(huge.inputStream()) }
        assertTrue("128 MiB" in size.message.orEmpty())
    }

    private fun repeated(row: ByteArray, times: Int) = ByteArrayOutputStream().apply {
        repeat(times) { write(row) }
    }.toByteArray()

    @Test fun categoryDiscoveryStopsAtTenThousand() {
        val row = domain(0, "x")
        val file = ByteArrayOutputStream().apply {
            repeat(10_000) { write(category("c$it", row)) }
        }.toByteArray()
        assertEquals(10_000, RuleDat.categories(file.inputStream()).size)
        val larger = file + category("extra", row)
        val limit = assertThrows(IllegalArgumentException::class.java) { RuleDat.categories(larger.inputStream()) }
        assertTrue("10,000 categories" in limit.message.orEmpty())
    }

    @Test fun budgetsAreSharedByChosenCategoriesAndCountBeforeDeduplication() {
        val first = category("FIRST", repeated(domain(1, "^a"), 256))
        val file = first + category("SECOND", domain(1, "^b")) + category("OTHER", domain(1, "é".repeat(513)))
        assertEquals(258, RuleDat.categories(file.inputStream()).sumOf { it.entries })
        val selected = RuleDat.read(file.inputStream(), setOf("first")).getValue("first")
        assertEquals(255, selected.dropped)
        assertEquals(setOf("^a"), selected.regex)
        for (keys in listOf(setOf("first", "second"), setOf("other"))) {
            assertThrows(IllegalArgumentException::class.java) { RuleDat.read(file.inputStream(), keys) }
        }
        val many = category("ALL", repeated(domain(0, "a"), 250_001))
        assertEquals(250_001, RuleDat.categories(many.inputStream()).single().entries)
        val limit = assertThrows(IllegalArgumentException::class.java) { RuleDat.read(many.inputStream(), setOf("all")) }
        assertTrue("250,000" in limit.message.orEmpty())
    }
}
