package app.unbraid

import app.unbraid.data.Act
import app.unbraid.data.Ref
import app.unbraid.data.RuleImport
import org.junit.Assert.*
import org.junit.Test

class RuleImportCorpusTest {
    private fun fixture(name: String) = javaClass.getResourceAsStream("/rules/$name")!!.bufferedReader().use { it.readText() }

    @Test fun v2rayPresetsKeepEveryActionIncludingTheLast() {
        // Actions, suffixes, keywords, IPs (both families), port expressions, geosite, geoip and protocol rules.
        val counts = mapOf(
            "v2rayNG-black" to listOf(10, 8, 0, 60, 2, 4, 7, 1),
            "v2rayNG-global" to listOf(4, 0, 0, 0, 2, 1, 1, 0),
            "v2rayNG-white" to listOf(8, 5, 0, 35, 1, 3, 2, 0),
            "v2rayNG-white_iran" to listOf(5, 1, 0, 0, 1, 2, 2, 0),
            "v2rayNG-white_russia" to listOf(6, 0, 0, 0, 1, 2, 2, 1),
            "v2rayN-black" to listOf(9, 0, 1, 0, 2, 4, 7, 1),
            "v2rayN-global" to listOf(4, 0, 0, 0, 2, 1, 1, 0),
            "v2rayN-white" to listOf(6, 0, 0, 0, 1, 3, 2, 0),
            "v2rayN-choco-ir" to listOf(9, 0, 0, 1, 2, 3, 2, 1),
            "v2rayN-2dust" to listOf(4, 0, 0, 0, 2, 1, 1, 0),
        )
        for ((name, expected) in counts) {
            val result = RuleImport.read(fixture("$name.json"))
            val rows = result.rows
            val last = if (result.final == null) 0 else 1
            val refs = rows.flatMap { it.refs }
            assertEquals(name, expected, listOf(rows.size + last, rows.sumOf { it.terms.suffix.size },
                rows.sumOf { it.terms.keyword.size }, rows.sumOf { it.terms.ip.size + it.terms.ip6 },
                rows.count { it.udp443 } + last, refs.count { it.kind == Ref.Kind.SITE },
                refs.count { it.kind == Ref.Kind.IP }, rows.count { it.problem != null }))
            assertEquals(name, Act.BLOCK, rows.single { it.udp443 }.act)
            assertEquals(name, 2, rows.count { it.lan })
            assertTrue(name, rows.all { it.problem == null || "protocol" in it.problem.orEmpty() })
        }
    }

    @Test fun aRemoteSetCountsAtItsUseAndIsNeverFetched() {
        val rows = RuleImport.read(fixture("sing-route-ir.json")).rows
        assertEquals(3, rows.size)
        assertTrue(rows.first().lan)
        val refs = rows.flatMap { it.refs }
        assertEquals(5, refs.count { it.name.startsWith("geosite-") })
        assertEquals(3, refs.count { it.name.startsWith("geoip-") })
        assertTrue(refs.all { it.kind == Ref.Kind.URL && it.url != null })
    }

    @Test fun unsupportedClashRulesKeepTheirPlace() {
        val policy = RuleImport.read(fixture("clash-meta.yaml"))
        assertEquals(Act.DIRECT, policy.final)
        assertEquals(21, policy.rows.size)
        val refs = policy.rows.flatMap { it.refs }
        // Three of 15 site categories have attribute filters. The provider and port rule are also unavailable.
        assertEquals(15 - 3, refs.count { it.kind == Ref.Kind.SITE })
        assertEquals(4, refs.count { it.kind == Ref.Kind.IP })
        assertEquals(5, policy.rows.count { it.problem != null })
        assertEquals(2, policy.rows.count { it.lan })
    }

    @Test fun hiddifyHasNineExplicitActionsAndThreeNameOnlyBuiltins() {
        val rows = RuleImport.read(fixture("hiddify-upload-mixed.json")).rows
        assertEquals(12, rows.size)
        assertEquals(2, rows.count { !it.on })
        assertEquals(7, rows.count { it.problem != null })
        assertTrue(rows.take(3).all { it.problem.orEmpty().contains("built-in") })
        assertTrue(rows[7].problem.orEmpty().contains("fragment"))
        assertEquals(1, rows.sumOf { it.terms.suffix.size })
        assertEquals(1, rows.sumOf { it.terms.ip.size })
        // A fragment rule and a mixed URL/name rule withhold two of six URLs.
        assertEquals(4, rows.sumOf { it.refs.size })
    }

    @Test fun includesAndBinaryListsNeedAnotherSource() {
        val why = assertThrows(IllegalArgumentException::class.java) { RuleImport.list(fixture("dlc-github.txt")) }
        assertTrue(why.message.orEmpty().contains("include"))
        for (binary in listOf("SRS\u0001", "SRS\u0002", "\n\u0005", "(\uFFFD/\uFFFD")) {
            val error = assertThrows(IllegalArgumentException::class.java) { RuleImport.list(binary) }
            assertTrue(error.message.orEmpty().contains("binary"))
        }
    }
}
