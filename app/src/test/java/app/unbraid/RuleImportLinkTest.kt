package app.unbraid

import app.unbraid.data.Act
import app.unbraid.data.Ref
import app.unbraid.data.RuleImport
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class RuleImportLinkTest {
    @Test fun happReadsTheProfileButNeverRunsACommand() {
        val file = """{"Name":"Test","GlobalProxy":"false","Geoipurl":"https://example.net/data",
            "DnsHosts":{"example.org":"192.0.2.1"},"DirectSites":["geosite:example"],
            "ProxySites":["geosite:example"],"BlockIp":["203.0.113.8","geoip:example"]}"""
        val encoded = Base64.getEncoder().encodeToString(file.toByteArray())
        val policy = RuleImport.read(file)
        assertEquals(policy, RuleImport.read("happ://routing/add/$encoded"))
        assertEquals(policy, RuleImport.read("routing: happ://routing/onadd/$encoded"))
        assertEquals(listOf(Act.DIRECT, Act.PROXY, Act.BLOCK), policy.rows.map { it.act })
        assertEquals("Test", policy.name)
        assertEquals(Act.DIRECT, policy.final)
        assertEquals(setOf("203.0.113.8/32"), policy.rows.last().terms.ip)
        assertTrue(policy.notes.any { "DNS" in it })
        assertTrue(policy.notes.any { "order" in it })
        assertThrows(IllegalArgumentException::class.java) { RuleImport.read("happ://routing/off") }
        assertThrows(IllegalArgumentException::class.java) { RuleImport.read("happ://routing/add/%XX") }
        assertEquals(Act.PROXY, RuleImport.read("""{"GlobalProxy":true,"DirectSites":[]}""").final)
    }

    @Test fun happRouteOrderDecidesWhichOverlappingGroupWins() {
        val file = """{"RouteOrder":"block-proxy-direct","DirectSites":["full:pay.example"],
            "BlockIp":["192.0.2.1"],"ProxySites":["full:pay.example"],"BlockSites":["full:pay.example"]}"""
        val policy = RuleImport.read(file)
        assertEquals(listOf("BlockIp", "BlockSites", "ProxySites", "DirectSites"), policy.rows.map { it.name })
        assertTrue(policy.rows.all { it.problem == null })
        assertFalse(policy.notes.any { "file order" in it })
        val other = RuleImport.read(file.replace("block-proxy-direct", "proxy-direct-block"))
        assertEquals(listOf(Act.PROXY, Act.DIRECT, Act.BLOCK, Act.BLOCK), other.rows.map { it.act })
    }

    @Test fun numericHiddifyFilesAndDoubleQuotedLinksHaveTheSameOrder() {
        val file = """{"1":[
            {"1":2,"2":true,"3":"Block","4":3,"9":2,"10":["443"]},
            {"1":1,"2":false,"3":"Direct","4":1,"5":["https://example.org/a.srs"]},
            {"1":0,"2":true,"3":"Example","13":["192.0.2.1"],"16":[".example.org"]}
        ]}"""
        val url = "hiddify:///settings/routing-options?routeRule="
        val policy = RuleImport.read(file)
        val quoted = JsonPrimitive(file).toString().toByteArray()
        assertEquals(policy, RuleImport.read(url + Base64.getUrlEncoder().withoutPadding().encodeToString(quoted)))
        assertEquals(policy, RuleImport.read(url + Base64.getEncoder().encodeToString(quoted)))
        assertEquals(listOf("Example", "Direct", "Block"), policy.rows.map { it.name })
        assertEquals(setOf("example.org"), policy.rows[0].terms.under)
        assertEquals(setOf("192.0.2.1/32"), policy.rows[0].terms.ip)
        assertFalse(policy.rows[1].on)
        // Named by its site: any part of an address may be a key, and the name is kept where the address isn't.
        assertEquals(Ref(Ref.Kind.URL, "example.org", "https://example.org/a.srs"), policy.rows[1].refs.single())
        assertTrue(policy.rows[2].udp443)
    }

    @Test fun hiddifyPortRangesAloneNeverSetTheDefault() {
        for (range in listOf("0-65535", "1:65535")) {
            val policy = RuleImport.read("""{"rules":[{"enabled":true,"outbound":"direct","port_range":["$range"]}]}""")
            assertNull(policy.final)
            assertNotNull(policy.rows.single().problem)
        }
    }

    @Test fun namedHiddifyConditionsStayAttached() {
        val proxy = RuleImport.read("""{"rules":[{"enabled":true,"domain":"example.org"}]}""").rows.single()
        assertEquals(Act.PROXY, proxy.act)
        assertEquals(setOf("example.org"), proxy.terms.exact)
        val file = """{"rules":[
            {"name":"builtin:bypassLan","enabled":true},
            {"outbound":"direct_with_fragment","domain":"example.org"},
            {"outbound":"proxy","domain":"example.org","proxy_filter":"office"},
            {"outbound":"direct","process_name":["example"]},
            {"outbound":"block","source_ip_cidr":["192.0.2.0/24"]},
            {"outbound":"direct","domain":"example.org","rule_set":["https://example.org/list"]},
            {"outbound":"direct","enabled":true,"domain_suffix":["example.org"]}
        ]}"""
        val policy = RuleImport.read("""{"route-rule":$file}""")
        assertEquals(policy, RuleImport.read(file))
        assertEquals(7, policy.rows.size)
        assertTrue(policy.rows.dropLast(1).all { it.problem != null })
        assertTrue(policy.rows[1].problem.orEmpty().contains("fragment"))
        assertEquals(setOf("example.org"), policy.rows.last().terms.suffix)
    }
}
