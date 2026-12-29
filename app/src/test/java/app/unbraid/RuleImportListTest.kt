package app.unbraid

import app.unbraid.data.Act
import app.unbraid.data.RuleImport
import org.junit.Assert.*
import org.junit.Test

class RuleImportListTest {
    @Test fun hostsAreExactAndPlainNamesCoverTheirChildren() {
        val list = RuleImport.list("\uFEFF# comment\n0.0.0.0 www.Example.org other.example # aliases\n::1\tlocal.example\n" +
            "com\nco.uk\nExample.org.\nexample.org\nexample.org")
        assertEquals(setOf("www.example.org", "other.example", "local.example"), list.exact)
        assertEquals(setOf("com", "co.uk", "example.org"), list.suffix)
        assertEquals(setOf("com", "co.uk"), list.wide())
        assertEquals(2, list.dropped)
    }

    @Test fun aClashStarMatchesExactlyOneLabel() {
        val list = RuleImport.list("""payload:
            - "www.example.com"
            - '+.example.org'
            - .example.net
            - '*.example.com'
        """)
        assertEquals(setOf("www.example.com"), list.exact)
        assertEquals(setOf("example.org"), list.suffix)
        assertEquals(setOf("example.net"), list.under)
        val star = Regex(list.regex.single())
        assertTrue(star.matches("one.example.com"))
        assertFalse(star.matches("example.com"))
        assertFalse(star.matches("two.one.example.com"))
        assertFalse(star.matches("one.examplexcom"))
    }

    @Test fun clashRegexesIgnoreCaseInPoliciesAndProviders() {
        val rule = "DOMAIN-REGEX,^[^A-Z]"
        val policy = RuleImport.read("$rule,DIRECT").rows.single()
        val provider = RuleImport.list("payload:\n - $rule")
        assertEquals(provider.regex, policy.terms.regex)
        val pattern = Regex(provider.regex.single())
        assertFalse(pattern.containsMatchIn("example.org"))
        assertTrue(pattern.containsMatchIn("1.example.org"))
        assertNotNull(RuleImport.read("DOMAIN-REGEX,,DIRECT").rows.single().problem)
        assertThrows(IllegalArgumentException::class.java) { RuleImport.list("DOMAIN-REGEX,") }
    }

    @Test fun aClassicalProviderCarriesConditionsWithoutTargets() {
        val list = RuleImport.list("payload:\n - DOMAIN,a.example\n - DOMAIN-KEYWORD,shop\n - IP-CIDR,192.0.2.3/24,no-resolve")
        assertEquals(setOf("a.example"), list.exact)
        assertEquals(setOf("shop"), list.keyword)
        assertEquals(setOf("192.0.2.0/24"), list.ip)
        assertTrue(list.noResolve)
        val ips = RuleImport.list("payload:\n - 203.0.113.8\n - '2001:db8::/32'")
        assertEquals(setOf("203.0.113.8/32"), ips.ip)
        assertEquals(1, ips.ip6)
        assertFalse(ips.noResolve)
    }

    @Test fun clashReadsJustTheRulesSection() {
        val policy = RuleImport.read("""dns:
  enable: true
rules:
  - DOMAIN-SUFFIX,example.org,Office
  - IP-CIDR,203.0.113.0/24,DIRECT,no-resolve
  - DOMAIN,ads.example,REJECT
  - PROCESS-NAME,example,REJECT
  - DOMAIN,other.example,REJECT-DROP
  - MATCH,DIRECT
proxies: []
""")
        assertEquals("Office", policy.rows[0].tag)
        assertEquals(setOf("example.org"), policy.rows[0].terms.suffix)
        assertEquals(setOf("203.0.113.0/24"), policy.rows[1].terms.ip)
        assertTrue(policy.rows[1].terms.noResolve)
        assertTrue(RuleImport.read("GEOIP,example,DIRECT").notes.any { "no-resolve" in it })
        assertEquals(Act.BLOCK, policy.rows[2].act)
        assertNotNull(policy.rows[3].problem)
        assertNotNull(policy.rows[4].problem)
        assertEquals(Act.DIRECT, policy.final)
        assertTrue(policy.notes.isNotEmpty())
        assertEquals("Home", RuleImport.read("GEOSITE,example,DIRECT\nMATCH,Home").finalTag)
    }

    @Test fun dlcIsNotXrayAndIncludesAreNeverExpanded() {
        val list = RuleImport.list("example.org\nfull:www.example.org\ndomain:example.net\nkeyword:ads\nregexp:^a{1,2}")
        assertEquals(setOf("example.org", "example.net"), list.suffix)
        assertEquals(setOf("www.example.org"), list.exact)
        assertEquals(setOf("ads"), list.keyword)
        assertEquals(setOf("^a{1,2}"), list.regex)
        for (line in listOf("include:example", "example.net @ads", "PROCESS-NAME,example", "DOMAIN,a.example,DIRECT",
            "not a name", "192.0.2.256", "2001:db8::/129", "<html>", "https://example.org")) {
            assertThrows(line, IllegalArgumentException::class.java) { RuleImport.list("example.org\n$line") }
        }
    }
}
