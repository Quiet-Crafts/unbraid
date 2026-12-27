package app.unbraid

import app.unbraid.data.Location
import app.unbraid.data.OvpnProfile
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.SsProfile
import app.unbraid.data.WgPeer
import app.unbraid.stats.SpeedTest
import app.unbraid.stats.Stats
import app.unbraid.ui.providerOf
import app.unbraid.ui.statsExits
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StatsIdentityTest {
    private val nl = Route("r1", Location("nord", 153, "nl", "Netherlands"))

    @Test fun sameCountryPinsKeepDistinctLabels() {
        fun pin(name: String) = nl.copy(loc = nl.loc.copy(pinned = Server(name, "$name.example", "", "", 0)))
        assertEquals("Netherlands", nl.choiceName)
        assertEquals("nl1", pin("nl1").choiceName)
        assertEquals("nl2", pin("nl2").choiceName)
        val exits = statsExits(Setup(routes = listOf(pin("nl1"))), Setup(routes = listOf(pin("nl2"))), emptyMap())
        for (name in listOf("nl1", "nl2")) assertEquals(name, exits.getValue(Stats.idOf(pin(name))).name)
    }

    @Test fun serverLinksAtOneAddressHaveSeparateHistories() {
        val p = app.unbraid.data.Manual.parseRelay("vless://12345678-1234-4234-8234-1234567890ab@relay.test:443?type=ws&security=tls&path=/one")
        val r = Route("r1", relay = p, own = "s1")
        val server = Server(p.kind, p.server, p.server, "", 0)
        assertEquals("", SpeedTest.historyServer(r, server))
        assertEquals("", SpeedTest.historyServer(r, null))
        assertEquals("nl1", SpeedTest.historyServer(nl, server.copy(name = "nl1")))
        assertEquals(Stats.idOf(r), Stats.idOf(r.copy(relay = p.copy(name = "Renamed", credential = "other"))))
        assertNotEquals(Stats.idOf(r), Stats.idOf(r.copy(own = "s2", relay = p.copy(options = p.options + ("path" to "/two")))))
    }

    @Test fun providerAndPlaceMakeANewHistory() {
        val id = Stats.idOf(nl)
        assertTrue(id.startsWith("r1@"))
        assertNotEquals(id, Stats.idOf(nl.copy(loc = nl.loc.copy(provider = "mullvad"))))
        assertNotEquals(id, Stats.idOf(nl.copy(loc = nl.loc.copy(countryCode = "de", countryId = 81))))
        assertNotEquals(id, Stats.idOf(nl.copy(loc = nl.loc.copy(cityId = 1, city = "Amsterdam"))))
        assertNotEquals(id, Stats.idOf(nl.copy(loc = nl.loc.copy(pinned = Server("nl1", "nl1.example", "1.2.3.4", "k", 0)))))
        assertNotEquals(id, Stats.idOf(nl.copy(id = "r2")))
        // A Via, or one tunnel instead of two, is another tunnel's speed.
        val via = Stats.idOf(nl.copy(via = "r9"))
        assertNotEquals(id, via)
        assertNotEquals(via, Stats.idOf(nl.copy(via = "r9", viaNative = true)))
    }

    private val entry = WgPeer("Entry", "private", listOf("10.0.0.2/32"), "A", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
    private val exit = Route("exit", wg = entry.copy(name = "Exit", endpoint = "192.0.2.3:51820", publicKey = "X"), via = "entry")
    private fun through(peer: WgPeer) = Setup(routes = listOf(Route("entry", wg = peer), exit), defaultRoute = exit.id)

    @Test fun changingTheEntryServerInPlaceStartsANewViaHistory() {
        val first = through(entry)
        val id = Stats.note(exit.id, first)
        assertEquals(id, Stats.idOf(exit.id, first))
        assertNotEquals(id, Stats.idOf(exit.id, through(entry.copy(endpoint = "192.0.2.2:51820"))))
        assertNotEquals(id, Stats.idOf(exit.id, through(entry.copy(publicKey = "B"))))
        assertEquals(id, Stats.note(exit.id, through(entry.copy(name = "Renamed", privateKey = "another"))))
        assertEquals("entry@e7eaaca6b2", Stats.idOf("entry", first)) // unchanged direct history
    }

    @Test fun pinsSharingAHostHaveSeparateViaHistoriesButKeepTheirDirectId() {
        fun pin(name: String) = Location("airvpn", countryCode = "US", pinned = Server(name, "us.vpn.airdns.org", "", "", 0))
        fun via(name: String) = Setup(routes = listOf(Route("entry", pin(name)), exit), defaultRoute = exit.id)
        val first = via("Aladfar")
        val second = via("Aquila")
        assertEquals("entry@b6526e5b1e", Stats.idOf("entry", first))
        assertEquals("entry@b6526e5b1e", Stats.idOf("entry", second))
        assertNotEquals(Stats.note(exit.id, first), Stats.idOf(exit.id, second))

        fun pinnedExit(name: String) = Setup(routes = listOf(Route("entry", wg = entry), Route("exit", pin(name), via = "entry")), defaultRoute = exit.id)
        assertNotEquals(Stats.idOf(exit.id, pinnedExit("Aladfar")), Stats.idOf(exit.id, pinnedExit("Aquila")))
    }

    @Test fun aSharedHostPinKeepsItsTestsWithoutInheritingAnotherServersSpeed() {
        fun pin(name: String) = Route("entry", Location("airvpn", countryCode = "US", pinned = Server(name, "us.vpn.airdns.org", "", "", 0)))
        val old = Stats.Test(1L, "entry@b6526e5b1e", "AirVPN", "Aladfar", "", 100_000_000L, 1, 0, 0, 0)
        fun current(name: String) = statsExits(Setup(routes = listOf(pin(name))), null, emptyMap()).getValue(old.exit)
        assertFalse(current("Aladfar").otherPin(old))
        val next = current("Aquila")
        assertTrue(next.otherPin(old))
        assertEquals("Aladfar", next.forTest(old).name)
        val slower = old.copy(server = "Aquila", down = 50_000_000L)
        assertEquals(slower, listOf(old, slower).filterNot(next::otherPin).maxBy { it.down })
        val saved = mapOf(old.exit to Stats.Exit(old.exit, "US", "Aquila", 0, "AirVPN"))
        val removed = statsExits(Setup(routes = emptyList()), null, saved).getValue(old.exit)
        assertEquals("Aladfar", removed.forTest(app.unbraid.ui.historyBest(listOf(old, slower))!!).name)
        assertEquals("Aladfar", removed.forTest(old.copy(grp = 1L)).name)
        assertEquals("Aquila", removed.forTest(slower).name)
        assertEquals("Aquila", removed.forTest(old.copy(server = "")).name)
        assertFalse(removed.otherPin(old))
        val moved = statsExits(Setup(routes = listOf(nl.copy(id = "entry"))), null, saved).getValue(old.exit)
        assertEquals("Aladfar", moved.forTest(old).name)
        val nord = mapOf(old.exit to saved.getValue(old.exit).copy(name = "Netherlands", via = "Nord"))
        val place = statsExits(Setup(routes = emptyList()), null, nord).getValue(old.exit)
        assertEquals("Netherlands", place.forTest(old.copy(via = "Nord", server = "NL1")).name)
        val unpinned = statsExits(Setup(routes = listOf(nl)), null, emptyMap()).getValue(Stats.idOf(nl))
        assertFalse(unpinned.otherPin(old.copy(exit = unpinned.id)))
    }

    @Test fun viaHistoryKeepsEarlierRowsApartFromTheSavedAndRunningPaths() {
        val previous = "exit@54247ea22a" // recorded with only the entry id
        val running = through(entry)
        val saved = through(entry.copy(endpoint = "192.0.2.2:51820", publicKey = "B"))
        val before = Stats.idOf(exit.id, running)
        val after = Stats.idOf(exit.id, saved)
        val stored = listOf(previous, before).associateWith { Stats.Exit(it, "WG", "Exit", 0, "WireGuard") }
        val during = statsExits(saved, running, stored)
        assertEquals("Exit", during.getValue(before).name)
        assertEquals("Exit", during.getValue(after).name)
        val settled = statsExits(saved, saved, stored)
        assertFalse(after in stored)
        assertEquals("Exit", settled.getValue(after).name)
        for (old in listOf(previous, before)) {
            assertEquals("Exit (older data)", settled.getValue(old).name)
            assertEquals("Server (older data)", settled.getValue(old).label("Server"))
        }
        val direct = saved.copy(routes = saved.routes.map { it.copy(via = null) })
        val reopened = statsExits(direct, null, stored)
        assertEquals("Exit", reopened.getValue(Stats.idOf(exit.id, direct)).name)
        assertEquals("Exit (older data)", reopened.getValue(previous).name)
        assertEquals("Server (older data)", reopened.getValue(before).label("Server"))
        assertEquals("WireGuard", reopened.getValue(before).via)
        // Another name already tells the earlier rows apart.
        val renamed = direct.copy(routes = direct.routes.map { if (it.id == exit.id) it.copy(wg = it.wg?.copy(name = "Other")) else it })
        assertEquals("Exit", statsExits(renamed, null, stored).getValue(before).name)
    }

    /** One route's histories by protocol read apart: the protocol joins the provider in the label. */
    @Test fun protocolInTheLabel() {
        val air = Route("a", Location("airvpn", country = "Netherlands", countryCode = "NL"))
        assertEquals("AirVPN", Stats.via(air))
        assertEquals("AirVPN · OpenVPN TCP", Stats.via(air.copy(loc = air.loc.copy(protocol = "openvpn_tcp"))))
        assertEquals("AirVPN · OpenVPN", Stats.via(air.copy(loc = air.loc.copy(protocol = "openvpn_udp"))))
        assertEquals("AirVPN · Automatic", Stats.via(air.copy(loc = air.loc.copy(protocol = app.unbraid.data.AUTO_PROTOCOL))))
        assertNotEquals(Stats.idOf(air), Stats.idOf(air.copy(loc = air.loc.copy(protocol = "openvpn_tcp"))))
    }

    @Test fun usageGroupsProtocolsOnlyForKnownProviders() {
        val air = Route("a", Location("airvpn", countryCode = "NL"))
        val ex = statsExits(Setup(routes = listOf(air)), null, emptyMap()).getValue(Stats.idOf(air))
        fun provider(via: String) = providerOf(ex.id, ex.copy(via = via))
        assertEquals("AirVPN", provider(ex.via))
        assertEquals("AirVPN", provider("AirVPN · OpenVPN TCP"))
        assertEquals("AirVPN", provider("AirVPN · Automatic"))
        assertEquals("Other · OpenVPN", provider("Other · OpenVPN"))
        assertEquals("Own servers", provider("OpenVPN"))
        assertEquals("Own servers", provider("Hysteria2"))
        assertEquals("Own servers", provider("AnyTLS"))
    }

    @Test fun cosmeticsKeepTheHistory() {
        assertEquals(Stats.idOf(nl), Stats.idOf(nl.copy(hue = 5, filter = true)))
    }

    @Test fun importedServersByAddressNotSecret() {
        val wg = Route("r1", wg = WgPeer("home", "PRIVATE", listOf("10.0.0.2/32"), "PUB", null, "1.2.3.4:51820", listOf("0.0.0.0/0")))
        assertEquals("r1@87f9bc57d1", Stats.idOf(wg))
        val awg = wg.copy(wg = wg.wg!!.copy(amnezia = mapOf("Jc" to "3")))
        assertNotEquals(Stats.idOf(wg), Stats.idOf(awg))
        assertEquals(Stats.idOf(wg), Stats.idOf(wg.copy(wg = wg.wg!!.copy(privateKey = "OTHER", name = "renamed"))))
        assertNotEquals(Stats.idOf(wg), Stats.idOf(wg.copy(wg = wg.wg!!.copy(endpoint = "5.6.7.8:51820"))))
        val ov = Route("r1", ovpn = OvpnProfile("x", "client\nremote a.example 1194\n<auth-user-pass>\nremote x\nSECRET\n</auth-user-pass>", "u", "p"))
        assertEquals(Stats.idOf(ov), Stats.idOf(ov.copy(ovpn = ov.ovpn!!.copy(name = "renamed", config = "client\nremote a.example 1194\n<auth-user-pass>\nremote y\nNEW\n</auth-user-pass>", password = "q"))))
        assertNotEquals(Stats.idOf(ov), Stats.idOf(ov.copy(ovpn = ov.ovpn!!.copy(config = "client\nremote b.example 1194"))))
        assertNotEquals(Stats.idOf(ov), Stats.idOf(ov.copy(ovpn = ov.ovpn!!.copy(config = "client\nremote a.example 443"))))
        assertNotEquals(Stats.idOf(ov), Stats.idOf(ov.copy(ovpn = ov.ovpn!!.copy(config = "client\nremote a.example 1194\nproto tcp"))))
        val ss = Route("r1", ss = SsProfile("s", "9.9.9.9", 8388, "aes", "pw"))
        assertEquals(Stats.idOf(ss), Stats.idOf(ss.copy(ss = ss.ss!!.copy(password = "other"))))
        assertNotEquals(Stats.idOf(ss), Stats.idOf(Route("r1", tsExit = "100.64.0.1")))
        listOf(wg, ov, ss).forEach { r -> listOf("PRIVATE", "SECRET", "pw", "PUB").forEach { assertFalse(it in Stats.idOf(r)) } }
    }

    @Test fun olderRowsAreLegacy() {
        assertTrue(Stats.legacy("r1"))
        assertFalse(Stats.legacy(Stats.idOf(nl)))
        assertFalse(Stats.legacy(Stats.HOME))
        assertFalse(Stats.legacy("direct"))
        assertFalse(Stats.legacy("ts:100.64.0.1"))
    }
}
