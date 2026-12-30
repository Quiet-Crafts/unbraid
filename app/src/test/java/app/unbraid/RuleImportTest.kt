package app.unbraid

import app.unbraid.data.Act
import app.unbraid.data.DIRECT
import app.unbraid.data.NewRule
import app.unbraid.data.plan
import app.unbraid.data.Ref
import app.unbraid.data.RuleImport
import app.unbraid.data.Terms
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.*
import org.junit.Test

class RuleImportTest {
    @Test fun importedListNamesNeverShowAnAddress() {
        val clash = RuleImport.list("payload:\n - example.org")
        for ((label, expected) in listOf("https://example.invalid/private?test=1" to "My list",
            "News https://example.invalid/private?test=1" to "My list", "News" to "News")) {
            val sing = """{"route":{"rule_set":[{"type":"remote","tag":"$label","url":"https://example.invalid/list"}],
                "rules":[{"rule_set":["$label"],"outbound":"direct"}]}}"""
            assertEquals(expected, RuleImport.read(sing).plan(null, null).single().rules.single().name)
            assertEquals(expected, NewRule(label, DIRECT, terms = clash).name)
        }
    }

    @Test fun v2rayNWrapperPreservesOrderAliasesAndSwitches() {
        val rules = """[
            {"Remarks":"First","Enabled":false,"OutboundTag":"Office","Domain":["# note","Example","full:www.Example.org"]},
            {"outboundtag":"direct","ip":["geoip:private"]},
            {"outboundTag":"block","network":"udp","port":443},
            {"outboundtag":"Home","port":"0-65535"}
        ]"""
        val policy = RuleImport.read("""{"Remarks":"Test","RuleSet":${JsonPrimitive(rules)},"FinalOutboundTag":"direct"}""")
        assertEquals("Test", policy.name)
        assertEquals(3, policy.rows.size)
        val first = policy.rows.first()
        assertFalse(first.on)
        assertEquals("First", first.name)
        assertEquals(Act.PROXY, first.act)
        assertEquals("Office", first.tag)
        assertEquals(setOf("example"), first.terms.keyword)
        assertEquals(setOf("www.example.org"), first.terms.exact)
        assertTrue(policy.rows[1].lan)
        assertTrue(policy.rows[2].udp443)
        assertEquals(Act.PROXY, policy.final)
        assertEquals("Home", policy.finalTag)
        assertThrows(IllegalArgumentException::class.java) {
            RuleImport.read("""[{"outboundtag":"direct","outboundTag":"block","domain":"example"}]""")
        }
    }

    @Test fun onlyTheFirstEnabledCatchAllSetsTheDefault() {
        val policy = RuleImport.read("""{"FinalOutboundTag":"direct","RuleSet":[
            {"outboundTag":"block","port":"0-65535","enabled":false},
            {"outboundTag":"direct","domain":"full:early.example"},
            {"outboundTag":"Office","port":"0-65535"},
            {"outboundTag":"direct","domain":"full:late.example"},
            {"outboundTag":"block","port":"0-65535"}
        ]}""")
        assertEquals(Act.PROXY, policy.final)
        assertEquals("Office", policy.finalTag)
        assertEquals(4, policy.rows.size)
        assertFalse(policy.rows.first().on)
        assertNotNull(policy.rows.first().problem)
        assertEquals(setOf("early.example"), policy.rows[1].terms.exact)
        for (row in policy.rows.drop(2)) {
            assertTrue("earlier rule" in row.problem.orEmpty())
            assertEquals(Terms(), row.terms)
        }
        val clash = RuleImport.read("MATCH,REJECT\nDOMAIN,late.example,DIRECT\nMATCH,DIRECT")
        assertEquals(Act.BLOCK, clash.final)
        assertEquals(2, clash.rows.size)
        assertTrue(clash.rows.all { it.problem != null })
    }

    @Test fun aConditionThatCannotBeKeptWithholdsTheEntireRow() {
        val policy = RuleImport.read("""{"routing":{"rules":[
            {"outboundTag":"direct","domain":"example","ip":["203.0.113.8"]},
            {"outboundTag":"direct","domain":"example","process":["app.example"]},
            {"outboundTag":"direct","domain":"example","protocol":["bittorrent"]},
            {"outboundTag":"block","domain":"example","source":["192.0.2.1"]},
            {"outboundTag":"block","domain":"example","network":"udp","port":"443"},
            {"outboundTag":"direct","domain":["geosite:example","ext:other:example"]},
            {"balancerTag":"group","domain":"example"},
            {"outboundTag":"direct","domain":"example","port":"0-65535"},
            {"outboundTag":"block","port":"443"},
            {"outboundTag":"direct","port":"0-65535","enabled":false}
        ]}}""")
        assertNull(policy.final)
        assertEquals(10, policy.rows.size)
        policy.rows.forEach {
            assertFalse(it.problem.isNullOrBlank())
            assertEquals(Terms(), it.terms)
            assertTrue(it.refs.isEmpty())
            assertFalse(it.udp443)
        }
        assertFalse(policy.rows.last().on)
    }

    @Test fun onlyExactBuiltInTagsChooseDirectOrBlock() {
        val rules = """[
            {"outboundTag":"DIRECT","domain":"one.example"},
            {"outboundTag":"Block","domain":"two.example"},
            {"outboundTag":"direct","domain":"three.example"},
            {"outboundTag":"block","domain":"four.example"}
        ]"""
        val wrapper = RuleImport.read("""{"RuleSet":$rules,"FinalOutboundTag":"BLOCK"}""")
        for (policy in listOf(RuleImport.read(rules), wrapper, RuleImport.read("""{"routing":{"rules":$rules}}"""))) {
            assertEquals(listOf(Act.PROXY, Act.PROXY, Act.DIRECT, Act.BLOCK), policy.rows.map { it.act })
            assertEquals(listOf("DIRECT", "Block", null, null), policy.rows.map { it.tag })
        }
        assertEquals(Act.PROXY, wrapper.final)
        assertEquals("BLOCK", wrapper.finalTag)
    }

    @Test fun xrayBareNamesAreKeywords() {
        val row = RuleImport.read("""{"outboundTag":"direct","domains":["example","domain:example.org",
            "keyword:shop","regexp:^a","geosite:example"]}""").rows.single()
        assertEquals(Terms(suffix = setOf("example.org"), keyword = setOf("example", "shop"), regex = setOf("^a")), row.terms)
        assertEquals(listOf(Ref(Ref.Kind.SITE, "example")), row.refs)
    }

    @Test fun aForeignRouteNameDoesNotOverrideItsActualAction() {
        val rows = RuleImport.read("""{"outbounds":[
            {"tag":"direct","protocol":"socks"},
            {"tag":"split","protocol":"freedom","settings":{"fragment":{}}},
            {"tag":"stop","protocol":"blackhole"}
        ],"routing":{"rules":[
            {"outboundTag":"direct","domain":"example"},
            {"outboundTag":"split","domain":"example"},
            {"outboundTag":"stop","domain":"example"},
            {"outboundTag":"stop","ip":"2001:db8::/32"},
            {"outboundTag":"stop","domain":false}
        ]}}""").rows
        assertEquals(Act.PROXY, rows[0].act)
        assertEquals("direct", rows[0].tag)
        assertTrue("fragment" in rows[1].problem.orEmpty())
        assertEquals(Act.BLOCK, rows[2].act)
        assertEquals(Terms(ip6 = 1), rows[3].terms)
        assertNotNull(rows[3].problem)
        assertNotNull(rows[4].problem)
    }

    @Test fun xrayDirectAndBlockAliasesUseTheSameChecks() {
        val rows = RuleImport.read("""{"outbounds":[
            {"tag":"local","protocol":"direct"},
            {"tag":"deny","protocol":"block"},
            {"tag":"split","protocol":"direct","settings":{"fragment":{}}}
        ],"routing":{"rules":[
            {"outboundTag":"local","domain":"example"},
            {"outboundTag":"deny","domain":"ads"},
            {"outboundTag":"split","domain":"example"}
        ]}}""").rows
        assertEquals(Act.DIRECT, rows[0].act)
        assertNull(rows[0].problem)
        assertEquals(Act.BLOCK, rows[1].act)
        assertNull(rows[1].problem)
        assertTrue("fragment" in rows[2].problem.orEmpty())
    }

    @Test fun chainedAndRedirectedXrayOutboundsCannotBecomeDirect() {
        val policy = RuleImport.read("""{"outbounds":[
            {"tag":"office","protocol":"socks"},
            {"tag":"via","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"office"}}},
            {"tag":"chain","protocol":"direct","proxySettings":{"tag":"office"}},
            {"tag":"other","protocol":"freedom","settings":{"redirect":"192.0.2.1:443"}}
        ],"routing":{"rules":[
            {"outboundTag":"via","domain":"example"},
            {"outboundTag":"chain","domain":"example"},
            {"outboundTag":"other","port":"0-65535"}
        ]}}""")
        assertNull(policy.final)
        assertTrue("proxy" in policy.rows[0].problem.orEmpty())
        assertTrue("proxy" in policy.rows[1].problem.orEmpty())
        assertTrue("redirect" in policy.rows[2].problem.orEmpty())
        assertTrue(policy.rows.all { it.terms == Terms() })
    }

    @Test fun singBoxEndpointNamedDirectStillNeedsARoute() {
        val policy = RuleImport.read("""{"endpoints":[{"type":"wireguard","tag":"direct"}],
            "route":{"rules":[{"outbound":"direct","domain":"example.org"}],"final":"direct"}}""")
        val row = policy.rows.single()
        assertNull(row.problem)
        assertEquals(Act.PROXY, row.act)
        assertEquals("direct", row.tag)
        assertEquals(Act.PROXY, policy.final)
        assertEquals("direct", policy.finalTag)
    }

    @Test fun singBoxExpandsTheTagInRemoteListUrls() {
        val policy = RuleImport.read("""{"route":{
            "rule_set":[{"tag":"News","type":"remote","url":"https://example.org/{tag}.srs?name={tag}"}],
            "rules":[{"outbound":"direct","rule_set":"News"}]
        }}""")
        val ref = policy.rows.single().refs.single()
        assertEquals(Ref(Ref.Kind.URL, "News", "https://example.org/News.srs?name=News"), ref)
    }

    @Test fun singBoxNamesAndAddressesAreAlternativesAndCompileSeparately() {
        val policy = RuleImport.read("""{"route":{"rules":[
            {"action":"reject","domain":"www.example.org","domain_suffix":["example.net",".example.com"],
             "domain_keyword":"news","domain_regex":"^a","ip_cidr":["203.0.113.8/24","2001:db8::/32"]},
            {"outbound":"direct","ip_is_private":true},
            {"outbound":"block","rule_set":"example"},
            {"outbound":"direct","domain":"example","invert":true},
            {"outbound":"direct","rule_set":"missing"}
        ],"rule_set":[{"tag":"example","type":"remote","url":"https://example.org/a.srs"}],"final":"home"}}""")
        assertEquals(Act.BLOCK, policy.rows[0].act)
        val terms = policy.rows[0].terms
        assertEquals(1, terms.ip6)
        assertEquals(Terms(setOf("www.example.org"), setOf("example.net"), setOf("example.com"), setOf("news"), setOf("^a")),
            RuleImport.list(terms.ruleSet()!!))
        assertEquals(Terms(ip = setOf("203.0.113.0/24")), RuleImport.list(terms.ipSet()!!))
        assertNull(Terms().ruleSet())
        assertNull(Terms().ipSet())
        assertTrue(policy.rows[1].lan)
        assertEquals(Act.PROXY, policy.rows[2].act)
        assertEquals("block", policy.rows[2].tag)
        assertEquals(Ref(Ref.Kind.URL, "example", "https://example.org/a.srs"), policy.rows[2].refs.single())
        assertNotNull(policy.rows[3].problem)
        assertNotNull(policy.rows[4].problem)
        assertEquals("home", policy.finalTag)
    }

    @Test fun aSourceWithAnUnsupportedRuleIsNotAListOfJustTheOthers() {
        assertThrows(IllegalArgumentException::class.java) {
            RuleImport.list("""{"version":2,"rules":[{"domain":"example.org"},{"ip_cidr":"192.0.2.1","port":80}]}""")
        }
    }

    @Test fun onlyDecodedSrsCanUseTheFullExpansionBudget() {
        val source = """{"version":2,"rules":[{"domain":["a.example"]}]}""".padEnd(16 * 1024 * 1024)
        assertEquals(setOf("a.example"), RuleImport.decodedSrs(source).exact)
        val text = assertThrows(IllegalArgumentException::class.java) { RuleImport.list(source) }
        assertTrue("4 MiB" in text.message.orEmpty())
        val large = assertThrows(IllegalArgumentException::class.java) { RuleImport.decodedSrs(source + " ") }
        assertTrue("16 MiB" in large.message.orEmpty())
    }

    @Test fun limitsApplyBeforeDeduplicationAcrossTheWholeInput() {
        fun rejected(part: String, read: () -> Unit) {
            val why = assertThrows(IllegalArgumentException::class.java) { read() }.message.orEmpty()
            assertTrue(why, part in why)
        }
        rejected("4 MiB") { RuleImport.read("é".repeat(2 * 1024 * 1024 + 1)) }
        rejected("32") { RuleImport.read("[".repeat(33) + "]".repeat(33)) }
        rejected("250,000") { RuleImport.list("""{"version":2,"rules":[{"domain":[${"\"a\",".repeat(250_000)}"b"]}]}""") }
        rejected("1 KiB") { RuleImport.read("""[{"domain":"regexp:${"é".repeat(513)}","outboundTag":"direct"}]""") }
        val row = """{"domain":"regexp:^example","outboundTag":"direct"}"""
        rejected("256") { RuleImport.read(List(257) { row }.joinToString(",", "[", "]")) }
    }

    @Test fun singBoxDirectOutboundsWithRedirectsOrChainsAreNotPlainDirect() {
        val policy = RuleImport.read("""{
            "outbounds":[
                {"type":"direct","tag":"chain","detour":"office"},
                {"type":"direct","tag":"address","override_address":"192.0.2.1"},
                {"type":"direct","tag":"port","override_port":443},
                {"type":"direct","tag":"header","proxy_protocol":1}
            ],
            "route":{"rules":[
                {"outbound":"chain","domain":"one.example"},
                {"outbound":"address","domain":"two.example"},
                {"outbound":"port","domain":"three.example"},
                {"outbound":"header","domain":"four.example"}
            ],"final":"address"}
        }""")
        assertEquals(4, policy.rows.size)
        assertTrue(policy.rows.all { it.problem != null && it.terms == Terms() })
        assertTrue("proxy" in policy.rows[0].problem.orEmpty())
        assertTrue("redirect" in policy.rows[1].problem.orEmpty())
        assertTrue("redirect" in policy.rows[2].problem.orEmpty())
        assertTrue("proxy" in policy.rows[3].problem.orEmpty())
        assertEquals(Act.PROXY, policy.final)
        assertEquals("address", policy.finalTag)
    }

    @Test fun singBoxPlainDirectWithHarmlessFieldsStaysDirect() {
        val policy = RuleImport.read("""{
            "outbounds":[{"type":"direct","tag":"local","domain_strategy":"prefer_ipv4","tcp_fast_open":true}],
            "route":{"rules":[{"outbound":"local","domain":"example.org"}],"final":"local"}
        }""")
        val row = policy.rows.single()
        assertNull(row.problem)
        assertEquals(Act.DIRECT, row.act)
        assertEquals(setOf("example.org"), row.terms.exact)
        assertEquals(Act.DIRECT, policy.final)
        assertNull(policy.finalTag)
    }

    @Test fun happRouteOrderIgnoresCaseSpacingAndPutsUnnamedGroupsLast() {
        val policy = RuleImport.read("""{"RouteOrder":" PROXY - Block ","DirectSites":["full:d.example"],
            "BlockIp":["192.0.2.1"],"BlockSites":["full:b.example"],"ProxySites":["full:p.example"]}""")
        assertEquals(listOf("ProxySites", "BlockIp", "BlockSites", "DirectSites"), policy.rows.map { it.name })
    }

    @Test fun happRouteOrderWithoutSpacesKeepsNormalOrder() {
        val policy = RuleImport.read("""{"RouteOrder":"Block-Proxy-Direct","DirectSites":["full:d.example"],
            "BlockIp":["192.0.2.1"],"ProxySites":["full:p.example"],"BlockSites":["full:b.example"]}""")
        assertEquals(listOf("BlockIp", "BlockSites", "ProxySites", "DirectSites"), policy.rows.map { it.name })
    }

    @Test fun keywordsAreStoredInLowerCaseAcrossFormatsButRegexesKeepCase() {
        assertEquals(setOf("ads"), RuleImport.list("keyword:ADS").keyword)
        assertEquals(setOf("ads"), RuleImport.list("payload:\n - DOMAIN-KEYWORD,ADS").keyword)
        assertEquals(setOf("ads"), RuleImport.list("""{"version":2,"rules":[{"domain_keyword":"ADS"}]}""").keyword)
        val sing = RuleImport.read("""{"route":{"rules":[
            {"outbound":"direct","domain_keyword":"ADS","domain_regex":"^ADS"}
        ]}}""").rows.single()
        assertEquals(setOf("ads"), sing.terms.keyword)
        assertEquals(setOf("^ADS"), sing.terms.regex)
        val xray = RuleImport.read("""[{"outboundTag":"direct","domain":["keyword:ADS","regexp:^ADS"]}]""").rows.single()
        assertEquals(setOf("ads"), xray.terms.keyword)
        assertEquals(setOf("^ADS"), xray.terms.regex)
        val dat = app.unbraid.data.RuleDat.read(
            java.util.Base64.getDecoder().decode("Cg0KBFRFU1QSBRIDQURT").inputStream(), setOf("test"))
        assertEquals(setOf("ads"), dat.getValue("test").keyword)
    }

    @Test fun lowerCaseKeywordsAndMixedCaseRegexesStayAsRead() {
        val list = RuleImport.list("payload:\n - DOMAIN-KEYWORD,shop\n - DOMAIN-REGEX,^Shop")
        assertEquals(setOf("shop"), list.keyword)
        assertEquals(setOf("(?i)^Shop"), list.regex)
    }

    @Test fun keywordsOverOneKiBAreRefusedWhileReading() {
        val long = assertThrows(IllegalArgumentException::class.java) {
            RuleImport.list("keyword:" + "a".repeat(1025))
        }.message.orEmpty()
        assertTrue(long, "1 KiB" in long && "keyword" in long)
        val bytes = assertThrows(IllegalArgumentException::class.java) {
            RuleImport.read("""{"route":{"rules":[{"outbound":"direct","domain_keyword":"${"é".repeat(513)}"}]}}""")
        }.message.orEmpty()
        assertTrue(bytes, "1 KiB" in bytes)
    }

    @Test fun aKeywordAtTheLimitIsAccepted() {
        val value = "a".repeat(1024)
        assertEquals(setOf(value), RuleImport.list("keyword:$value").keyword)
        val bytes = "é".repeat(512)
        assertEquals(setOf(bytes), RuleImport.list("keyword:$bytes").keyword)
        val regex = assertThrows(IllegalArgumentException::class.java) {
            RuleImport.list("regexp:" + "a".repeat(1025))
        }.message.orEmpty()
        assertTrue("1 KiB" in regex)
    }
}
