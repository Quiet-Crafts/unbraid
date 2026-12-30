package app.unbraid

import app.unbraid.data.*
import app.unbraid.ui.AppRoutes
import app.unbraid.ui.Pasted
import app.unbraid.ui.usesList
import app.unbraid.ui.catalogue
import app.unbraid.ui.pasted
import app.unbraid.vpn.ListUpdate
import org.junit.Assert.*
import org.junit.Test

/** Lists and imported rules on their way into a profile. */
class NewRulesTest {
    private fun kept(id: String, digest: String, url: String? = null) = RuleList(id, id, digest.repeat(64), 1, 0, 0, url)
    private fun ready(list: RuleList, to: String = DIRECT) = ReadyRule(NewRule(list.name, to, url = list.url), list)

    @Test fun deletingAListChecksEveryProfileWhenViewingAnotherOne() {
        val stored = Setup(profile = "Live", rules = listOf(ListRule("live-only", DIRECT)), profiles = listOf(
            Profile("Live", ""), Profile("Viewed", ""), Profile("Other", "", rules = listOf(ListRule("saved-only", BLOCK, on = false))),
        ))
        val routes = AppRoutes(stored, "Viewed") { null }
        assertTrue(routes.effective.rules.isEmpty())
        assertTrue(routes.usesList("live-only"))
        assertTrue(routes.usesList("saved-only"))
        assertFalse(routes.usesList("unused"))
    }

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
        assertTrue(planned[1].rules.isEmpty()); assertNotNull(planned[1].note)
    }

    @Test fun namesWrittenOneByOneBecomeOneListWhereTheyFollowEachOther() {
        val rules = RuleImport.read("""
            rules:
              - DOMAIN-SUFFIX,one.example,Proxy
              - DOMAIN,two.example,Proxy
              - GEOSITE,youtube,Proxy
              - IP-CIDR,203.0.113.0/24,Proxy
              - DOMAIN-SUFFIX,direct.example,DIRECT
              - DOMAIN-SUFFIX,late.example,Proxy
        """.trimIndent()).plan("nl", null).toAdd()
        assertEquals(listOf("nl", "nl", DIRECT, "nl"), rules.map { it.to })
        val first = rules[0].terms!!
        assertEquals(setOf("one.example"), first.suffix)
        assertEquals(setOf("two.example"), first.exact)
        assertEquals(setOf("203.0.113.0/24"), first.ip)
        assertEquals("geosite:youtube", rules[1].ref)
        // Direct stands between them: the last one stays behind it.
        assertEquals(setOf("late.example"), rules[3].terms!!.suffix)
    }

    @Test fun newRulesGoAfterTheOnesThereInTheirOwnOrder() {
        val a = kept("a", "1", "https://example.com/a")
        val s = Setup(lists = listOf(a), rules = listOf(ListRule("a", BLOCK), ListRule("z", BLOCK)))
        val again = kept("x", "2", a.url)
        val b = kept("b", "3")
        val out = s.withRules(null, listOf(ready(b), ReadyRule(NewRule("QUIC", BLOCK, udp443 = true), null), ready(again)))
        // The list under the same address keeps its id and takes what was just downloaded. Its rule left its place: there it would come before "b", which the import has above it.
        assertEquals(listOf("a" to again.digest, "b" to b.digest), out.lists.map { it.id to it.digest })
        assertEquals(listOf(ListRule("z", BLOCK), ListRule("b", DIRECT), ListRule(UDP443, BLOCK), ListRule("a", DIRECT)), out.rules)
        // With the order kept either way, it stays where it was and goes where the new one does.
        assertEquals(listOf(ListRule("a", DIRECT), ListRule("z", BLOCK), ListRule("b", DIRECT)), s.withRules(null, listOf(ready(again), ready(b))).rules)
    }

    @Test fun aRuleThatIsOffNeverStandsInForOneThatIsOn() {
        val a = kept("a", "1", "https://example.com/a")
        val off = ReadyRule(NewRule("a", DIRECT, on = false, url = a.url), a)
        assertEquals(listOf(ListRule("a", BLOCK)), Setup().withRules(null, listOf(off, ready(a, BLOCK))).rules)
        val s = Setup(lists = listOf(a), rules = listOf(ListRule("a", BLOCK)))
        assertEquals(s.rules, s.withRules(null, listOf(off)).rules)
    }

    @Test fun listsOfTheirOwnWithTheSameContentsStayApart() {
        val out = Setup().withRules(null, listOf(ready(kept("home", "1")), ready(kept("office", "1"), BLOCK)))
        assertEquals(listOf("home", "office"), out.lists.map { it.id })
        assertEquals(2, out.rules.size)
    }

    @Test fun aSecondListOfTheSameNameGetsANumber() {
        val out = Setup().withRules(null, listOf(ready(kept("My list", "1").copy(id = "a")), ready(kept("My list", "2").copy(id = "b")), ready(kept("My list", "3").copy(id = "c"))))
        assertEquals(listOf("My list", "My list 2", "My list 3"), out.lists.map { it.name })
        assertEquals("My list 4", out.lists.freeName("My list")); assertEquals("Office", out.lists.freeName("Office"))
    }

    /** Clash's no-resolve stays with its addresses, and they never share a list with ones that count for websites too. */
    @Test fun noResolveStaysWithItsAddresses() {
        val rules = RuleImport.read("""
            rules:
              - DOMAIN,one.example,Proxy
              - IP-CIDR,203.0.113.0/24,Proxy,no-resolve
              - DOMAIN,two.example,Proxy
              - IP-CIDR,198.51.100.0/24,Proxy
              - GEOIP,telegram,Proxy,no-resolve
              - GEOIP,telegram,REJECT
              - GEOIP,telegram,DIRECT,no-resolve
        """.trimIndent()).plan("nl", null).also {
            assertEquals(listOf(null, DIALLED, null, null, DIALLED, null), it.take(6).map { r -> r.note })
            // The rule above it has all of the list.
            assertTrue(it.last().rules.isEmpty())
        }.toAdd()
        assertEquals(listOf(true, false, true, false), rules.map { it.noResolve }); assertEquals(listOf("nl", "nl", "nl", BLOCK), rules.map { it.to })
        assertEquals(setOf("one.example", "two.example"), rules[0].terms!!.exact)
        assertEquals(setOf("198.51.100.0/24"), rules[1].terms!!.ip)
        // The same download twice, as two lists: the first leaves the websites at its addresses to the second.
        fun add(s: Setup) = s.withRules(null, rules.mapIndexed { i, r -> ReadyRule(r, kept("l$i", "$i", r.url).copy(ref = r.ref, noResolve = r.noResolve)) })
        assertEquals(listOf("l0", "l1", "l2", "l3"), add(Setup()).rules.map { it.list })
        assertEquals(listOf("l2", "l3"), add(add(Setup())).lists.filter { it.url != null }.map { it.id })
        // Edited, each address still says it.
        val own = Terms(suffix = setOf("example.com"), ip = setOf("203.0.113.0/24", "198.51.100.7/32"), noResolve = true)
        assertEquals(own, RuleImport.list(own.lines()))
    }

    /** A list says no-resolve in lines without a target: they are no policy whose route is called that. */
    @Test fun aListWithNoResolveIsNoPolicy() {
        for (text in listOf("IP-CIDR,203.0.113.0/24,no-resolve", "payload:\n  - IP-CIDR,203.0.113.0/24,no-resolve\n  - IP-CIDR6,2001:db8::/32"))
            assertTrue(text, (pasted(text) as Pasted.One).terms.noResolve)
        assertTrue("no-resolve" in (pasted("payload:\n  - IP-CIDR,203.0.113.0/24,no-resolve\n  - IP-CIDR,198.51.100.0/24") as Pasted.Bad).why)
    }

    @Test fun tooManyListsAreRefusedBeforeAnyIsDownloaded() {
        fun rules(n: Int) = List(n) { NewRule("list $it", BLOCK, url = "https://example.com/$it") }
        assertNull(Setup().noRoom(null, rules(3)))
        assertNotNull(Setup().noRoom(null, rules(Lists.MAX + 1)))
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
        assertEquals(terms.regex, back.regex)
        assertEquals(terms.under, back.under)
        assertEquals(terms.ip, back.ip)
        assertEquals(terms.size, back.size)
        // More of them than a list may have patterns.
        val many = Terms(under = List(300) { "s$it.example" }.toSet(), suffix = setOf("ru"))
        assertEquals(many, RuleImport.list(many.lines()))
    }

    @Test fun onlyListsInUseAreLookedAtAgainEachDay() {
        val day = 86_400_000L
        fun l(id: String, auto: Boolean = true, checked: Long = 0) = kept(id, "1", "https://example.com/$id").copy(auto = auto, checked = checked)
        val s = Setup(lists = listOf(l("old"), l("fresh", checked = day), l("manual", auto = false), l("unused"), l("off"), l("elsewhere")),
            rules = listOf(ListRule("old", BLOCK), ListRule("fresh", BLOCK), ListRule("manual", BLOCK), ListRule("off", BLOCK, on = false)),
            // The profile in use as it was before its rule was switched off.
            profile = "Home", profiles = listOf(Profile("Home", DIRECT, rules = listOf(ListRule("off", BLOCK))), Profile("Work", DIRECT, rules = listOf(ListRule("elsewhere", BLOCK)))))
        assertEquals(listOf("old", "elsewhere"), ListUpdate.due(s, day + 1))
    }

    @Test fun beforeTypingTheCatalogueShowsThisCountryFirst() {
        val shown = catalogue("", "DE")
        assertTrue(shown.first().countryCode == "DE")
        assertTrue(shown.any { it.reference == "geosite:youtube" })
        assertEquals(shown.size, shown.distinctBy { it.url }.size)
        val found = catalogue("telegram", "DE")
        assertTrue(found.any { it.reference == "geosite:telegram" })
        assertTrue(found.all { "telegram" in it.reference })
    }
}
