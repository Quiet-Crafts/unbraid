package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.Profile
import app.unbraid.data.Setup
import app.unbraid.data.SiteImport
import app.unbraid.data.Sites
import app.unbraid.data.VERSION
import app.unbraid.ui.blockPreview
import org.junit.Assert.*
import org.junit.Test

class SiteImportTest {
    private fun parse(text: String) = SiteImport.parse(text, emptyMap())!!

    @Test fun plainNamesAndHostsUseTheSameSpellingAsAdd() {
        val list = parse("\uFEFF# comment\r\n ! comment\r\n \t\r\nExample.com # home\r\n" +
            "0.0.0.0\twww.example.com\n127.0.0.1  news.example\n::1\tmünchen.de\n:: xn--mnchen-3ya.de\n" +
            "0.0.0.0 ads.example\n:: more.example\nhttps://WWW.shop.example/items#here")
        assertEquals(setOf("example.com", "news.example", "xn--mnchen-3ya.de", "ads.example", "more.example", "shop.example"), list.names)
        assertTrue(list.skipped.isEmpty())
        assertTrue(list.listed.isEmpty())
    }

    @Test fun badLinesAreReportedWithoutTurningFiltersIntoWebsites() {
        val bad = listOf("192.0.2.1 ads.example", "2001:db8::1 news.example", "*.bad.example", "||bad.example", "bad.example^",
            "bad.example\$all", "@@bad.example", "192.0.2.1", "co.uk", "single", "one.example\ttwo.example", "https://bad.example/*")
        val list = parse("# heading\n" + bad.joinToString("\n") + "\nok.example")
        assertEquals(setOf("ok.example"), list.names)
        assertEquals(bad, list.skipped.map { it.text })
        assertEquals(2, list.skipped.first().line)
        assertTrue(list.skipped.all { it.reason.isNotBlank() })
    }

    @Test fun cosmeticFiltersAreSkippedButTrailingCommentsAreAllowed() {
        val filters = listOf("example.com##.ad", "example.com#@#.ad", "example.com#?#x", "example.com#\$#x")
        val list = parse(filters.joinToString("\n") + "\nother.example # note\n0.0.0.0 a.com #x")
        assertEquals(setOf("other.example", "a.com"), list.names)
        assertEquals(filters, list.skipped.map { it.text })
        assertTrue(list.skipped.all { it.reason == "Unsupported filter" })
    }

    @Test fun hostsLinesCheckEachNameButBareNamesNeedSeparateLines() {
        val list = SiteImport.parse("0.0.0.0 a.example b.example c.example\n" +
            "::1 www.A.example\tsingle vpn.example bad.example##.ad d.example # ignore.example\ne.example f.example", existing)!!
        assertEquals(setOf("a.example", "b.example", "c.example", "d.example"), list.names)
        assertEquals(setOf("vpn.example"), list.listed)
        assertEquals(listOf(2 to "single", 2 to "bad.example##.ad", 3 to "e.example f.example"), list.skipped.map { it.line to it.text })
        assertEquals("4 new blocks · 0 already blocked · 1 keeps its existing rule · 3 skipped", blockPreview(list, saved.viewAs("Trip")).first)
    }

    @Test fun capCountsUtf8BytesAndNeverKeepsAPrefix() {
        val prefix = "ok.example\n#"
        val full = prefix + "x".repeat(SiteImport.CAP - prefix.length)
        assertEquals(setOf("ok.example"), parse(full).names)
        assertNull(SiteImport.parse(full + "x", emptyMap()))
        assertNull(SiteImport.parse(full.dropLast(1) + "é", emptyMap()))
    }

    private val existing = mapOf("vpn.example" to "nl", "direct.example" to DIRECT, "old.example" to BLOCK)
    private val saved = Setup(profile = "Home", profiles = listOf(Profile("Home", DIRECT), Profile("Trip", DIRECT, sites = existing)))
    private val preview = SiteImport.parse("www.vpn.example\nvpn.example\ndirect.example\nold.example\na.example\nb.example", existing)!!
    private val batch = SiteImport.Batch("Trip", preview.names)

    @Test fun thePreviewSeparatesBlocksFromRulesKeptInTheViewedProfile() {
        val (summary, kept) = blockPreview(preview, saved.viewAs("Trip"))
        assertEquals("2 new blocks · 1 already blocked · 2 keep their existing rules · 0 skipped", summary)
        assertEquals(listOf("vpn.example · Route Netherlands unchanged", "direct.example · Direct unchanged"), kept)
    }

    @Test fun aParentBlockShowsOnlySavedRulesInTheViewedProfile() {
        val s = saved.site("Home", "home.example.org", DIRECT).site("Trip", "chat.example.org", DIRECT)
        val trip = s.viewAs("Trip")
        val list = SiteImport.parse("example.org", trip.sites)!!
        assertEquals("1 new block · 0 already blocked · 0 skipped" to
            listOf("1 saved rule under this block", "chat.example.org · Direct stays saved"), blockPreview(list, trip))
        val change = SiteImport.Batch("Trip", list.names)
        val imported = s.editing("Trip", change::add)
        assertEquals(s.site("Trip", "example.org", BLOCK), imported)
        assertEquals(s, change.undo(imported))
    }

    @Test fun nestedBlocksCountEachUnlistedRuleOnceAtALabelBoundary() {
        val s = Setup(sites = mapOf("a.team.example.org" to DIRECT, "b.example.org" to "nl", "c.example.org" to BLOCK,
            "notexample.org" to DIRECT, "news.xn--mnchen-3ya.de" to DIRECT, "old.example" to BLOCK, "x.old.example" to DIRECT))
        val list = SiteImport.parse("example.org\nteam.example.org\nb.example.org\nwww.MÜNCHEN.de\nold.example", s.sites)!!
        assertEquals(listOf("b.example.org · Route Netherlands unchanged", "2 saved rules under these blocks",
            "a.team.example.org · Direct stays saved", "news.münchen.de (news.xn--mnchen-3ya.de) · Direct stays saved"), blockPreview(list, s).second)
    }

    @Test fun aFullListCountsEverySavedRuleAndShowsThreeExamples() {
        val half = Sites.MAX / 2
        val s = Setup(sites = (1..half).associate { "x.s$it.example" to DIRECT })
        val list = SiteImport.parse((1..half).joinToString("\n") { "s$it.example" }, s.sites)!!
        assertEquals(listOf("$half saved rules under these blocks") + (1..3).map { "x.s$it.example · Direct stays saved" }, blockPreview(list, s).second)
    }

    @Test fun aSavedRouteWithoutATunnelStillRefusesTheChild() {
        val s = Setup(defaultRoute = DIRECT, sites = mapOf("chat.example.org" to "nl"))
        val list = SiteImport.parse("example.org", s.sites)!!
        assertEquals("chat.example.org · Route Netherlands stays saved", blockPreview(list, s).second.last())
        val imported = s.editing(null, SiteImport.Batch(null, list.names)::add)
        val policy = RoutingProbe.compiled(imported, null, blocked = setOf("nl"))
        assertEquals(RoutingProbe.compiled(s.site(null, "example.org", BLOCK), null, blocked = setOf("nl")), policy)
        assertEquals("reject", RoutingProbe.connect(policy.second, policy.first, "com.browser", "chat.example.org", kept = "fake"))
    }

    @Test fun anAllExistingListShowsUpToThreeExactExceptionsEvenUnderABlock() {
        val sites = existing + mapOf("news.old.example" to DIRECT, "xn--mnchen-3ya.de" to DIRECT)
        val setup = Setup(sites = sites)
        val list = SiteImport.parse("old.example\nnews.old.example\nmünchen.de\nvpn.example\ndirect.example", sites)!!
        assertTrue(list.names.isEmpty())
        val (summary, kept) = blockPreview(list, setup)
        assertEquals("0 new blocks · 1 already blocked · 4 keep their existing rules · 0 skipped", summary)
        assertEquals(listOf("news.old.example · Direct unchanged", "münchen.de (xn--mnchen-3ya.de) · Direct unchanged", "vpn.example · Route Netherlands unchanged"), kept)
        val child = SiteImport.parse("new.old.example", sites)!!
        assertEquals("1 new block · 0 already blocked · 0 skipped" to emptyList<String>(), blockPreview(child, setup))
    }

    @Test fun oneEditOfAnInactiveProfileKeepsEveryExistingRoute() {
        assertEquals(existing.keys, preview.listed)
        assertEquals(setOf("a.example", "b.example"), preview.names)
        var edits = 0
        val result = saved.editing("Trip") { edits++; batch.add(it) }
        assertEquals(1, edits)
        assertEquals(saved.sites, result.sites)
        assertEquals(existing + mapOf("a.example" to BLOCK, "b.example" to BLOCK), result.viewAs("Trip").sites)
        assertEquals(saved, saved.editing("Home", batch::add))
        val removed = saved.copy(profiles = saved.profiles.take(1))
        assertEquals(removed, removed.editing("Trip", batch::add))
        assertEquals(removed, batch.undo(removed))
        val changed = saved.site("Trip", "a.example", "nl")
        assertEquals(changed, changed.editing("Trip", batch::add))
    }

    @Test fun undoOnlyRemovesNewNamesStillBlockedInTheOriginalProfile() {
        val result = saved.editing("Trip", batch::add).site("Trip", "a.example", "nl").site("Home", "b.example", BLOCK)
        val undone = batch.undo(result)
        assertEquals(existing + ("a.example" to "nl"), undone.viewAs("Trip").sites)
        assertEquals(mapOf("b.example" to BLOCK), undone.sites)
    }

    @Test fun undoIsOfferedOnlyInTheProfileTheImportWentInto() {
        val offer = SiteImport.Batch(null, preview.names)
        assertTrue(offer.into(null) && !offer.into("Trip"))
        // Also after the setup in use was saved as a profile, and after a rename.
        val home = offer.moved(null, "Home")!!
        assertTrue(home.into("Home") && !home.into(null) && !home.into("Trip"))
        val work = home.moved("Home", "Work")!!
        assertTrue(work.into("Work") && !work.into("Home"))
    }

    @Test fun undoFollowsTheFirstSaveAndRenameEvenWhenAnotherProfileTakesTheName() {
        val offer = SiteImport.Batch(null, preview.names)
        val home = Setup(defaultRoute = DIRECT).editing(null, offer::add).saveAs("Home")
        assertSame(offer, offer.moved(null, "Home"))
        assertTrue(offer.undo(home).sites.isEmpty())
        val renamed = home.rename("Home", "Work").add("Home", false).use("Home")
        assertSame(offer, offer.moved("Home", "Work"))
        val undone = offer.undo(renamed)
        assertEquals(preview.names, undone.sites.keys)
        assertTrue(undone.viewAs("Work").sites.isEmpty())
    }

    @Test fun deletingOrReplacingOnlyTheOriginalProfileEndsTheOffer() {
        assertSame(batch, batch.moved("Home", null))
        assertNull(batch.moved("Trip", null))
        assertNull(batch.moved(null, "Trip"))
    }

    @Test fun allNewNamesMustFitAtConfirmTime() {
        val almost = Setup(sites = (1 until Sites.MAX).associate { "s$it.example" to DIRECT })
        val one = SiteImport.Batch(null, setOf("last.example"))
        assertEquals(Sites.MAX, almost.editing(null, one::add).sites.size)
        assertEquals(almost, almost.editing(null, SiteImport.Batch(null, preview.names)::add))
        assertEquals(5000, Sites.MAX)
    }

    @Test fun backupAcceptsAFullProfileOfWebsitesAndRefusesOneMore() {
        fun backup(n: Int) = Setup(version = VERSION, defaultRoute = DIRECT,
            profiles = listOf(Profile("Trip", DIRECT, sites = (1..n).associate { "s$it.example" to BLOCK })))
        val full = backup(Sites.MAX)
        assertEquals(full.profiles, Backup.read(Backup.export(full, "test", 0)).setup.profiles)
        assertTrue(runCatching { Backup.valid(backup(Sites.MAX + 1)) }.exceptionOrNull() is Backup.Failed)
    }
}
