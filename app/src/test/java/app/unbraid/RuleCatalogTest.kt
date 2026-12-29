package app.unbraid

import app.unbraid.data.RuleCatalog
import app.unbraid.data.RuleCatalog.Kind
import java.net.URI
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleCatalogTest {
    @Test fun everyEntryNamesOneDownloadAndEveryCountryHasItsAvailableLists() {
        val entries = RuleCatalog.entries
        val ips = entries.filter { it.kind == Kind.Addresses }
        assertEquals(Locale.getISOCountries().toSet() + "XK", ips.mapNotNull { it.countryCode }.toSet())
        assertEquals(entries.size, entries.distinctBy { it.family to it.reference }.size)
        for (entry in entries) {
            assertTrue(entry.bytes in 1..4 * 1024 * 1024)
            val uri = URI(entry.url)
            assertEquals("https", uri.scheme)
            assertEquals("raw.githubusercontent.com", uri.host)
            assertTrue(uri.path.startsWith("/${entry.publisher}/"))
            assertTrue(uri.path.endsWith("${entry.tag}.srs"))
        }
        assertTrue(RuleCatalog.resolve("geosite:ru-blocked-all").isEmpty())
        assertTrue(RuleCatalog.resolve("geosite:de").isEmpty())
        assertTrue(RuleCatalog.resolve("geoip:de").isNotEmpty())
    }

    @Test fun aReferenceKeepsEachPublisherSeparate() {
        val iran = RuleCatalog.resolve(" GEOIP:IR ")
        assertEquals(setOf("SagerNet", "runetfreedom", "Chocolate4U", "hiddify"), iran.map { it.family }.toSet())
        assertTrue(iran.all { it.kind == Kind.Addresses && it.countryCode == "IR" })
        val ru = RuleCatalog.resolve("geosite:category-ru", "sagernet").single()
        assertEquals(Kind.Names, ru.kind)
        assertEquals("SagerNet/sing-geosite", ru.publisher)
        assertEquals("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs", ru.url)
        assertTrue(RuleCatalog.resolve("geosite:ru-blocked", "runetfreedom").single().url.endsWith("/sing-box/rule-set-geosite/geosite-ru-blocked.srs"))
        assertTrue(RuleCatalog.resolve("geosite:ir", "Chocolate4U").single().url.endsWith("/rule-set/geosite-ir.srs"))
        for (code in listOf("af", "br", "id", "tr")) {
            assertTrue(RuleCatalog.resolve("geosite:$code", "hiddify").isEmpty())
            assertTrue(RuleCatalog.resolve("geoip:$code", "hiddify").isNotEmpty())
        }
        assertTrue(RuleCatalog.resolve("geosite:phishing", "hiddify").single().url.endsWith("/block/geosite-phishing.srs"))
        assertTrue(RuleCatalog.resolve("geosite:tracker@!cn", "MetaCubeX").single().url.endsWith("/sing/geo/geosite/tracker@!cn.srs"))
        assertTrue(RuleCatalog.resolve("geosite:ru-blocked", "SagerNet").isEmpty())
    }

    @Test fun searchUsesAllWordsAndDoesNotGuessFromTwoLetterBrands() {
        fun hits(query: String) = RuleCatalog.search(query).map { it.reference }
        assertTrue("geoip:nz" in hits("New Zealand"))
        assertTrue("geoip:xk" in hits("Kosovo"))
        assertTrue("geosite:category-tm" in hits("Turkmenistan names"))
        assertTrue("geosite:category-ru" in hits(" Russia  SagerNet "))
        assertTrue("geosite:ru-blocked" in hits("blocked Russia"))
        assertTrue("geosite:ir" in hits("IR hiddify"))
        assertTrue("geoip:ir" in hits("iran addresses"))
        assertFalse("geoip:ir" in hits("iran names"))
        assertFalse("geosite:category-pt" in hits("Portugal"))
        assertTrue(RuleCatalog.resolve("geosite:hm").all { it.countryCode == null })
    }
}
