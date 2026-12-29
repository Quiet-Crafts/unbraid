package app.unbraid

import app.unbraid.data.*
import app.unbraid.ui.Pasted
import app.unbraid.ui.catalogue
import app.unbraid.ui.pasted
import app.unbraid.vpn.ListUpdate
import org.junit.Assert.*
import org.junit.Test

/** Lists and imported rules on their way into a profile. */
class NewRulesTest {
    private fun kept(id: String, digest: String, url: String? = null) = RuleList(id, id, digest.repeat(64), 1, 0, 0, url)
    private fun ready(list: RuleList, to: String = DIRECT) = ReadyRule(NewRule(list.name, to, url = list.url), list)

    @Test fun whatWasPastedIsToldApart() {
        assertNull(pasted("  \n"))
        assertEquals("https://example.com/list.txt", (pasted(" https://example.com/list.txt\n") as Pasted.Link).url)
        val own = pasted("example.com\nru\n203.0.113.0/24") as Pasted.One
        assertEquals(setOf("example.com", "ru"), own.terms.suffix)
        assertEquals(setOf("ru"), own.terms.wide())
        assertEquals(setOf("203.0.113.0/24"), own.terms.ip)
        val rules = pasted("""{"routing":{"rules":[{"outboundTag":"direct","domain":["domain:example.com"]}]}}""") as Pasted.Rules
        assertEquals(1, rules.policy.rows.size)
        assertTrue(pasted("{\"nothing\":1}") is Pasted.Bad)
    }

    @Test fun anImportedPolicyKeepsItsOrderAndNamesWhatIsLeftOut() {
        val policy = RuleImport.read("""{"routing":{"rules":[
            {"outboundTag":"block","domain":["geosite:category-ads-all"]},
            {"outboundTag":"direct","ip":["geoip:private"]},
            {"outboundTag":"proxy","domain":["geosite:youtube","domain:example.com"]},
            {"outboundTag":"direct","domain":["geosite:no-such-list"]},
            {"outboundTag":"direct","domain":"example","process":["app.example"]}
        ]}}""")
        val waiting = policy.plan(null, null)
        assertTrue(waiting[2].rules.isEmpty()); assertNotNull(waiting[2].note)
        val planned = policy.plan("nl", null)
        assertEquals(listOf(BLOCK), planned[0].rules.map { it.to })
        assertEquals("geosite:category-ads-all", planned[0].rules.single().ref)
        assertTrue(planned[1].rules.isEmpty()); assertNotNull(planned[1].note)
        assertEquals(listOf("nl", "nl"), planned[2].rules.map { it.to })
        assertEquals(setOf("example.com"), planned[2].rules.first().terms!!.suffix)
        assertTrue(planned[3].rules.isEmpty()); assertTrue(planned[3].note!!.contains("geosite:no-such-list"))
        assertTrue(planned[4].rules.isEmpty()); assertNotNull(planned[4].note)
    }

    @Test fun aListNamedTwiceIsDownloadedForItsFirstRule() {
        val planned = RuleImport.read("""{"routing":{"rules":[
            {"outboundTag":"block","domain":["geosite:youtube"]},
            {"outboundTag":"direct","domain":["geosite:youtube"]}
        ]}}""").plan(null, null)
        assertEquals(BLOCK, planned[0].rules.single().to)
        assertTrue(planned[1].rules.isEmpty())
    }

    @Test fun newRulesGoAfterTheOnesThereAndAListHasOneRule() {
        val a = kept("a", "1", "https://example.com/a")
        val s = Setup(lists = listOf(a), rules = listOf(ListRule("a", BLOCK)))
        val again = kept("x", "2", a.url)
        val b = kept("b", "3")
        val out = s.withRules(null, listOf(ready(again), ready(b), ReadyRule(NewRule("QUIC", BLOCK, udp443 = true), null)))
        // The list under the same address keeps its id and takes what was just downloaded; its rule stays.
        assertEquals(listOf("a" to again.digest, "b" to b.digest), out.lists.map { it.id to it.digest })
        assertEquals(listOf(ListRule(Lists.UDP443, BLOCK), ListRule("a", BLOCK), ListRule("b", DIRECT)), out.rules)
    }

    @Test fun aRuleMovesOnePlaceAndNeverPastTheEnd() {
        val rules = listOf("a", "b", "c").map { ListRule(it, DIRECT) }
        assertEquals(listOf("b", "a", "c"), rules.moved("a", 1).map { it.list })
        assertEquals(listOf("a", "c", "b"), rules.moved("c", -1).map { it.list })
        assertEquals(rules, rules.moved("a", -1))
        assertEquals(rules, rules.moved("c", 1))
    }

    @Test fun anOwnListReadsBackAsItWasSaved() {
        val terms = Terms(exact = setOf("one.example"), suffix = setOf("example.com", "ru"), under = setOf("example.org"),
            keyword = setOf("video"), regex = setOf("^a[0-9]+\\.example$"), ip = setOf("203.0.113.0/24"))
        val back = RuleImport.list(terms.lines())
        assertEquals(terms.exact, back.exact)
        assertEquals(terms.suffix, back.suffix)
        assertEquals(terms.keyword, back.keyword)
        assertEquals(terms.regex + "\\.example\\.org$", back.regex)
        assertEquals(terms.ip, back.ip)
        assertEquals(terms.size, back.size)
    }

    @Test fun onlyListsInUseAreLookedAtAgainEachDay() {
        val day = 86_400_000L
        fun l(id: String, auto: Boolean = true, checked: Long = 0) = kept(id, "1", "https://example.com/$id").copy(auto = auto, checked = checked)
        val s = Setup(lists = listOf(l("old"), l("fresh", checked = day), l("manual", auto = false), l("unused"), l("off"), l("elsewhere")),
            rules = listOf(ListRule("old", BLOCK), ListRule("fresh", BLOCK), ListRule("manual", BLOCK), ListRule("off", BLOCK, on = false)),
            profiles = listOf(Profile("Work", DIRECT, rules = listOf(ListRule("elsewhere", BLOCK)))))
        assertEquals(listOf("old", "elsewhere"), ListUpdate.due(s, day + 1))
    }

    @Test fun beforeTypingTheCatalogueShowsThisCountryFirst() {
        val shown = catalogue("", "DE")
        assertTrue(shown.first().countryCode == "DE")
        assertTrue(shown.any { it.reference == "geosite:youtube" })
        assertEquals(shown.size, shown.distinctBy { it.url }.size)
        assertTrue(catalogue("telegram", "DE").all { "telegram" in it.reference })
    }
}
