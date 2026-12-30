package app.unbraid

import app.unbraid.data.*
import app.unbraid.data.RuleCatalog
import app.unbraid.data.RuleList
import app.unbraid.data.listFrom
import app.unbraid.ui.AppRoutes
import app.unbraid.ui.Pasted
import app.unbraid.ui.usesList
import app.unbraid.ui.catalogue
import app.unbraid.ui.ClosedCentre
import app.unbraid.ui.Slot
import app.unbraid.ui.listItem
import app.unbraid.ui.edgePull
import app.unbraid.ui.emptyLists
import app.unbraid.ui.pasted
import app.unbraid.ui.shownLists
import app.unbraid.ui.tradePlace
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

    /** Search on the Lists page: by name, in any case, and a rule keeps its number in the whole order. */
    @Test fun searchingListsKeepsEachRulesPlace() {
        val s = Setup(lists = listOf(kept("Ads", "a"), kept("YouTube", "b"), kept("My ads", "c")), rules = listOf(ListRule("YouTube", DIRECT), ListRule("Ads", BLOCK)))
        val all = shownLists(s, "")
        assertEquals(listOf(0 to "YouTube", 1 to "Ads"), all.rules.map { it.index to it.value.list })
        assertEquals(listOf("My ads"), all.unused.map { it.id })
        assertTrue(all.quic)
        val ads = shownLists(s, "ADS")
        assertEquals(listOf(1 to "Ads"), ads.rules.map { it.index to it.value.list })
        assertEquals(listOf("My ads"), ads.unused.map { it.id })
        assertFalse(ads.quic)
        assertTrue(shownLists(s, "nothing").none)
        assertTrue(shownLists(s, "quic").quic)
        // Once it is a rule it is found as one, not offered again.
        val quic = shownLists(s.copy(rules = s.rules + ListRule(UDP443, BLOCK)), "quic")
        assertEquals(listOf(2), quic.rules.map { it.index })
        assertFalse(quic.quic)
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
        // With the order kept either way, it stays where it was and goes where the new one does; the next one joins it there.
        assertEquals(listOf(ListRule("a", DIRECT), ListRule("b", DIRECT), ListRule("z", BLOCK)), s.withRules(null, listOf(ready(again), ready(b))).rules)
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

    /** Held and dragged: the order becomes what is on screen, and what a search or filter hides keeps its place around it. */
    @Test fun aDraggedListTakesThePlaceItIsDroppedOn() {
        val all = listOf("a", "x", "b", "c")
        assertEquals(listOf("x", "b", "c", "a"), all.dragged(all, "a", 3))
        assertEquals(listOf("c", "a", "x", "b"), all.dragged(all, "c", 0))
        assertEquals(listOf("a", "b", "x", "c"), all.dragged(all, "b", 1))
        // "x" is hidden. Dragged away and back again, nothing changed.
        val shown = listOf("a", "b", "c")
        assertEquals(listOf("x", "b", "a", "c"), all.dragged(shown, "a", 1))
        assertEquals(all, all.dragged(shown, "a", 0))
        assertEquals(all, all.dragged(shown, "a", 9))
        assertEquals(all, all.dragged(shown, "gone", 1))
    }

    /** Only the order is saved: a rule keeps its route and whether it is on, and one added or removed meanwhile makes the order stale. */
    @Test fun aDroppedOrderKeepsEachRuleAsItIs() {
        val rules = listOf(ListRule("a", DIRECT), ListRule("b", BLOCK, on = false), ListRule("c", "nl"))
        assertEquals(listOf(rules[2], rules[0], rules[1]), rules.inOrder(listOf("c", "a", "b")))
        assertEquals(rules, rules.inOrder(listOf("b", "a")))
        assertEquals(rules, rules.inOrder(listOf("b", "a", "gone")))
        assertEquals(rules, rules.inOrder(listOf("a", "a", "b")))
    }

    /** Lists of one name are told apart by who keeps them, on the page and in its search. */
    @Test fun aListSaysWhoKeepsIt() {
        val it = RuleCatalog.resolve("geoip:it")
        assertTrue(it.map { e -> e.family }.distinct().size > 1)
        val lists = it.mapIndexed { i, e -> RuleList("l$i", "geoip:it ${i + 1}", "d$i", url = e.url, ref = e.reference) }
        assertEquals(it.map { e -> e.family }, lists.map(::listFrom))
        assertEquals("example.com", listFrom(RuleList("x", "Mine", "d", url = "https://example.com/list.txt?key=secret")))
        assertNull(listFrom(RuleList("x", "Typed", "d")))
        val s = Setup(lists = lists, rules = lists.map { l -> ListRule(l.id, DIRECT) })
        val from = lists.associate { l -> l.id to listFrom(l)!! }
        assertEquals(listOf("l0"), shownLists(s, it.first().family.uppercase(), from = from).rules.map { r -> r.value.list })
    }

    private fun rules(text: String) = text.split(" ").map { ListRule(it.substringBefore(":"), it.substringAfter(":")) }

    /** A drop made while a rule was changed elsewhere must not save an order across two routes. */
    @Test fun aDropIsLeftOutWhenTheRulesChangedMeanwhile() {
        val before = rules("a:it b:it c:nl")
        assertEquals(rules("b:it a:it c:nl"), before.reordered(before, listOf("b", "a", "c")))
        for (now in listOf("a:it b:nl c:nl", "c:nl a:it b:it", "a:it b:it", "a:it b:it c:nl d:nl")) assertEquals(rules(now), rules(now).reordered(before, listOf("b", "a", "c")))
        val off = before.map { it.copy(on = it.list != "a") }
        assertEquals(listOf(true, false, true), off.reordered(before, listOf("b", "a", "c")).map { it.on })
    }

    /** Lists of one route stand together; an order brought from another app is never merged, as that would change which rule wins. */
    @Test fun listsOfOneRouteAreOneBlock() {
        fun shown(text: String) = rules(text).blocks().map { b -> "${b.to}${b.nth}@${b.start} " + b.rules.joinToString("") { it.list } }
        assertEquals(listOf("it0@0 abc", "nl0@3 d"), shown("a:it b:it c:it d:nl"))
        assertEquals(listOf("it0@0 a", "nl0@1 b", "it1@2 c"), shown("a:it b:nl c:it"))
        assertEquals(0, emptyList<ListRule>().blocks().size)
    }

    @Test fun aNewListJoinsItsRoutesBlock() {
        assertEquals(rules("a:it c:it b:nl"), rules("a:it b:nl").joined(ListRule("c", "it")))
        assertEquals(rules("a:it b:nl c:de"), rules("a:it b:nl").joined(ListRule("c", "de")))
        assertEquals(listOf(ListRule("b", "it", false)), rules("b:nl").joined(ListRule("b", "it", false)))
    }

    @Test fun aListSentElsewhereNeverSplitsABlock() {
        assertEquals(rules("a:it c:it d:nl b:nl"), rules("a:it b:it c:it d:nl").sentTo("b", "nl"))
        assertEquals(rules("a:it c:it b:de d:nl"), rules("a:it b:it c:it d:nl").sentTo("b", "de"))
        assertEquals(rules("a:de b:it"), rules("a:it b:it").sentTo("a", "de"))
        assertEquals(rules("a:it b:de"), rules("a:it b:it").sentTo("b", "de"))
        assertEquals(rules("a:it b:it"), rules("a:it b:it").sentTo("b", "it"))
        assertEquals(rules("a:it"), rules("a:it").sentTo("gone", "nl"))
    }

    @Test fun aBlockPutFirstKeepsItsOrder() {
        val all = rules("a:it b:it c:nl d:nl e:de")
        assertEquals(rules("c:nl d:nl a:it b:it e:de"), all.blockFirst("d"))
        assertEquals(all, all.blockFirst("b"))
        assertEquals(all, all.blockFirst("gone"))
        // Of a route shown twice, only the block that was asked for.
        assertEquals(rules("d:it a:it b:nl c:de"), rules("a:it b:nl c:de d:it").blockFirst("d"))
    }

    /** Counts the page's items as it lists them: the offer to group, a label per block, then its rows. */
    @Test fun aMovedListIsFoundOnThePage() {
        assertEquals(1, listItem(rules("a:it b:it"), "b"))
        assertEquals(1, listItem(rules("a:it b:it c:nl"), "a"))
        assertEquals(4, listItem(rules("a:it b:it c:nl"), "c"))
        assertEquals(6, listItem(rules("a:it b:nl c:it"), "c"))
        assertEquals(-1, listItem(rules("a:it"), "gone"))
    }

    @Test fun groupingKeepsTheOrderInsideEachRoute() {
        assertEquals(rules("a:it c:it b:nl d:nl"), rules("a:it b:nl c:it d:nl").grouped())
        assertEquals(rules("a:it b:nl"), rules("a:it b:nl").grouped())
    }

    /** The order an import has between its own rules decides which wins: it is kept, even as two blocks of one route. */
    @Test fun anImportsMixedOrderIsKept() {
        val ready = listOf("a" to DIRECT, "b" to BLOCK, "c" to DIRECT).map { (n, to) -> ready(kept(n, n), to) }
        assertEquals(listOf(DIRECT, BLOCK, DIRECT), Setup().withRules(null, ready).rules.map { it.to })
    }

    /** The number beside a list stays where it was when the row opens and its text grows. */
    @Test fun aRowsNumberStaysPutWhenItOpens() {
        val centre = ClosedCentre()
        assertEquals(2, centre.align(40, 44))
        centre.open = true
        assertEquals(2, centre.align(40, 90))
        assertEquals(0, centre.align(90, 90)) // the text itself starts at the top
        centre.open = false
        assertEquals(20, centre.align(40, 80)) // larger text: centred on the new height
        centre.open = true
        assertEquals(20, centre.align(40, 160))
        assertEquals(10, ClosedCentre().apply { open = true }.align(40, 60)) // open from the start
    }

    /** With a search or filter on, one tap on Move down passes the next row on screen, not a hidden one. */
    @Test fun aMoveCountsTheRowsOnScreen() {
        val rules = listOf("a", "x", "b").map { ListRule(it, DIRECT) }
        assertEquals(listOf("x", "b", "a"), rules.moved("a", 1, listOf("a", "b")).map { it.list })
        assertEquals(rules, rules.moved("b", 1, listOf("a", "b")))
    }

    @Test fun aHeldRowTradesPlacesOnlyWhereItWouldStay() {
        val rows = listOf(Slot(0, 60), Slot(60, 60), Slot(120, 60))
        assertNull(tradePlace(rows, 0, 20f, 60))
        assertEquals(1, tradePlace(rows, 0, 31f, 60))
        assertEquals(1, tradePlace(rows, 2, 85f, 60))
        // Pulled far past either end it still takes that end, so its place never scrolls away from under the finger.
        assertEquals(2, tradePlace(rows, 0, 900f, 60))
        assertEquals(0, tradePlace(rows, 2, -900f, 60))
        assertNull(tradePlace(rows, 2, 900f, 60))
        // A neighbour twice as tall: once passed, the same finger must not trade it back.
        val tall = listOf(Slot(0, 60), Slot(60, 120))
        for (top in 0..200) if (tradePlace(tall, 0, top.toFloat(), 60) == 1) assertNull(tradePlace(listOf(Slot(0, 120), Slot(120, 60)), 1, top.toFloat(), 60))
        assertEquals(1, tradePlace(tall, 0, 95f, 60))
    }

    /** A row cut off by the edge can be held still without the page running off with it. */
    @Test fun thePageScrollsOnlyForARowPulledPastItsEdge() {
        assertEquals(0f, edgePull(970f, 60, from = 970f, start = 0, end = 1000))
        assertEquals(0f, edgePull(-20f, 60, from = -20f, start = 0, end = 1000))
        assertEquals(0f, edgePull(960f, 60, from = 970f, start = 0, end = 1000))
        assertTrue(edgePull(975f, 60, from = 970f, start = 0, end = 1000) > 0)
        assertTrue(edgePull(-25f, 60, from = -20f, start = 0, end = 1000) < 0)
        assertEquals(24f, edgePull(5000f, 60, from = 0f, start = 0, end = 1000))
    }

    @Test fun listsAreFilteredByWhereTheyGo() {
        val s = Setup(lists = listOf(kept("Ads", "a"), kept("News", "b"), kept("Spare", "c")), rules = listOf(ListRule("News", DIRECT), ListRule("Ads", BLOCK)))
        val blocked = shownLists(s, "", BLOCK)
        assertEquals(listOf(1 to "Ads"), blocked.rules.map { it.index to it.value.list })
        assertTrue(blocked.unused.isEmpty() && !blocked.quic)
        assertTrue(shownLists(s, "news", BLOCK).none)
        assertEquals("No lists on Block match \"news\".", emptyLists("news", "Block"))
        assertEquals("No lists use Block.", emptyLists("", "Block"))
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
