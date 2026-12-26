package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.CallingNames
import app.unbraid.data.CallingNames.error
import app.unbraid.data.Home
import app.unbraid.data.Prefs
import app.unbraid.data.Setup
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.VERSION
import app.unbraid.ui.wifiCallingSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CallingNamesTest {
    @Test fun aNameIsKeptOneWay() {
        for (raw in listOf("wifi.carrier.example", "  WiFi.Carrier.Example. ")) assertEquals("wifi.carrier.example", CallingNames.clean(raw))
        // Two spellings of one international name can be two servers: only its plain form is taken.
        assertNull(CallingNames.clean("faß.example")); assertEquals("xn--fa-hia.example", CallingNames.clean("xn--fa-hia.example"))
        assertEquals(listOf("a.example.org", "wifi.carrier.example"), CallingNames.with(listOf("a.example.org"), "WIFI.carrier.example."))
        assertEquals(listOf("b.example.org"), CallingNames.with(listOf("a.example.org"), "b.example.org", editing = "a.example.org"))
        // The name being edited went away meanwhile: nothing comes back.
        assertEquals(emptyList<String>(), CallingNames.with(emptyList(), "b.example.org", editing = "a.example.org"))
    }

    @Test fun whatCantBeAddedSaysWhy() {
        val none = emptyList<String>()
        assertNull(error("", none)); assertNull(error("wifi.carrier.example", none))
        for (ip in listOf("203.0.113.7", "2001:db8::7", "[2001:db8::7]")) assertEquals(ip, "Enter the server's name. Its address can change", error(ip, none))
        for (bad in listOf("https://wifi.carrier.example", "wifi.carrier.example:4500", "wifi.carrier.example/a", "*.carrier.example", "carrier", "a..example", "-a.example", "1.2.3", "x.localhost", "7.113.0.203.in-addr.arpa", "faß.example"))
            assertEquals(bad, "Enter a full server name, like wifi.carrier.example", error(bad, none))
        for (many in listOf("a.example.org b.example.org", "a.example.org,b.example.org", "a.example.org\nb.example.org")) assertEquals("Add one server name at a time", error(many, none))
        assertEquals("This server name is too long", error("a.".repeat(140) + "example", none))
        assertEquals("You've already added this name", error("A.example.org", listOf("a.example.org")))
        for (known in listOf("epdg.carrier.example", "wo.vzwwo.com", "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org")) assertTrue(known, "already recognises" in error(known, none)!!)
        for (ts in listOf("login.tailscale.com", "controlplane.tailscale.com", "derp1.tailscale.io", "phone.tail1234.ts.net")) { assertEquals(ts, "This name is Tailscale's, not a carrier's", error(ts, none)); assertFalse(CallingNames.validStored(listOf(ts))) }
        val ten = List(CallingNames.MAX) { "n$it.example.org" }
        assertEquals("You've added 10 names. Remove one to add another", error("x.example.org", ten)); assertEquals(ten, CallingNames.with(ten, "x.example.org"))
        assertNull(error("x.example.org", ten, editing = ten[0])); assertNull(error(ten[0], ten, editing = ten[0]))
        assertEquals("You've already added this name", error(ten[1], ten, editing = ten[0]))
    }

    @Test fun aLongPasteIsNeverCutToAnotherName() {
        for (paste in listOf(" ".repeat(289) + "foo.example.org", "foo.example.org" + " ".repeat(400))) assertEquals("foo.example.org", CallingNames.typed(paste))
        assertEquals("Add one server name at a time", error(CallingNames.typed("wifi.example.org" + " ".repeat(300) + "second.example.org"), emptyList()))
        assertEquals("This server name is too long", error(CallingNames.typed("a.".repeat(400) + "example.org"), emptyList()))
    }

    @Test fun aSavedListIsChecked() {
        assertTrue(CallingNames.validStored(emptyList())); assertTrue(CallingNames.validStored(listOf("wifi.carrier.example", "epdg.carrier.example")))
        for (bad in listOf(listOf("Wifi.carrier.example"), listOf("a.example.org", "a.example.org"), listOf("203.0.113.7"), listOf(""), List(11) { "n$it.example.org" })) assertFalse("$bad", CallingNames.validStored(bad))
    }

    @Test fun aHeldNameSaysWhatHoldsIt() {
        val s = Setup(version = VERSION, prefs = Prefs(lan = true, callingNames = listOf("wifi.fritz.box")))
        assertEquals("Not used: your network answers this name while Local network bypasses the VPN is on", CallingNames.held("wifi.fritz.box", s))
        assertEquals("a block comes before all else", "Your rule for fritz.box blocks this name", CallingNames.held("wifi.fritz.box", s.copy(sites = mapOf("fritz.box" to BLOCK))))
        val own = s.copy(home = Home(tailscale = true, tsControlUrl = "https://hs.example.org:8443"))
        assertEquals("Not used: this is your Tailscale server", CallingNames.held("hs.example.org", own)); assertNull(CallingNames.held("wifi.example.org", own))
        // However its address was typed, and with Tailscale on for an exit alone.
        val exit = s.copy(home = Home(tsControlUrl = "https://HS.example.org"), routes = listOf(app.unbraid.data.Route("t", tsExit = "100.101.102.103")), defaultRoute = "t")
        assertEquals("Not used: this is your Tailscale server", CallingNames.held("hs.example.org", exit))
    }

    @Test fun aNetbirdRecordComesBeforeTheCarrierForThatNameAlone() {
        val name = "wifi.carrier.example"
        val home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = listOf(TsDnsRoute(name, emptyList())))
        val s = Setup(home = home, prefs = Prefs(callingNames = listOf(name)))
        assertEquals("Not used: a NetBird record comes first", CallingNames.held(name, s))
        assertEquals("Not used: a NetBird record comes first", CallingNames.held(name, s.copy(home = home.copy(nbRefused = true))))
        assertEquals("Your rule for $name blocks this name", CallingNames.held(name, s.copy(sites = mapOf(name to BLOCK))))
        assertNull(CallingNames.held("other.$name", s))
        assertNull(CallingNames.held(name, s.copy(prefs = s.prefs.copy(netbirdDns = false))))
    }

    @Test fun theSettingsRowCounts() = assertEquals(listOf("Most carriers work without changes", "1 server added", "3 servers added"), listOf(0, 1, 3).map { n -> wifiCallingSummary(List(n) { "n$it" }) })
}
