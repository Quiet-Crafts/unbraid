package app.unbraid

import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.SsProfile
import app.unbraid.data.Store
import app.unbraid.data.WgPeer
import app.unbraid.stats.SpeedTest
import app.unbraid.stats.Stats
import app.unbraid.ui.spareLabel
import app.unbraid.ui.statsExits
import app.unbraid.ui.viaSpoken
import app.unbraid.ui.viaTag
import app.unbraid.vpn.TsNode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test

class SpeedTestTest {
    private val nodes = listOf(TsNode("nas", "100.64.0.5", true, "nStable1"), TsNode("pi", "100.64.0.6", true, "nStable2"))

    @Test fun aStallSuggestsJunkPacketsOnlyForAnOwnWireGuardServerWithThemOff() {
        val peer = WgPeer("Mine", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val server = OwnServer("s", wg = peer)
        val setup = Setup(routes = listOf(Route("r", wg = peer, own = "s"), Route("other")), defaultRoute = "r", servers = listOf(server))
        val stall = "The server answers, but downloads stall on this network."
        assertEquals("$stall Try Junk packets in this server's settings.", SpeedTest.stallText(setup, "r"))
        assertEquals(stall, SpeedTest.stallText(setup.copy(servers = listOf(server.copy(junkPackets = true))), "r"))
        assertEquals(stall, SpeedTest.stallText(setup, "other"))
        assertEquals(stall, SpeedTest.stallText(setup.copy(servers = emptyList()), "r"))
    }

    @Test fun anExitWithNoStableIdIsUnresolvedUntilItCanBeRestored() {
        val settling = TsNode("settling", "100.64.0.7", true)
        val seen = nodes + settling
        assertNull(SpeedTest.restoreTo(settling.ip, null, seen))
        assertNull(SpeedTest.restoreTo(settling.name, null, seen))
        assertEquals("", SpeedTest.restoreTo(null, null, seen))
    }

    @Test fun queuedRecoveryCannotSupersedeThePendingEngineReset() {
        val note = Store.TsTestNote.Recorded("configured\nnode-id")
        val reset = SpeedTest.RecoveryReset()
        assertEquals(SpeedTest.RecoveryReset.Action.Restart, reset.request(note, engine = 4))
        repeat(2) {
            assertTrue(reset.waitingFor(note, engine = 4))
            assertNull(reset.request(note, engine = 4))
        }
        assertFalse(reset.waitingFor(note, engine = 5))
        assertEquals(SpeedTest.RecoveryReset.Action.Hold, reset.request(note, engine = 5))
        assertNull(reset.request(note, engine = 5))
        reset.clear()
        assertEquals(SpeedTest.RecoveryReset.Action.Restart, reset.request(note, engine = 5))
    }

    @Test fun anInvalidLegacyHintIsNotAnExitNodeId() {
        assertNull(SpeedTest.restoreTo("unknown", "unknown", nodes))
        assertNull(SpeedTest.restoreTo("unknown", "unknown\n  ", nodes))
        assertNull(SpeedTest.restoreTo("unknown", "unknown\nnode-id\nsecond-id", nodes))
    }

    /** After testing another node, Tailscale goes back to the node it used, else the routed one, else to no exit at all. */
    @Test fun theExitNodeComesBackOrNoneIsUsed() {
        assertEquals("", SpeedTest.restoreTo(null, "100.64.0.5\nnStable1", nodes)) // no route on Tailscale's exit any more
        // The route's setting now, by address, ID or a unique name.
        assertEquals("nStable2", SpeedTest.restoreTo("100.64.0.6", "", nodes))
        assertEquals("nStable1", SpeedTest.restoreTo("NAS", null, nodes))
        assertEquals("nStable2", SpeedTest.restoreTo("pi.tail1234.ts.net.", "", nodes))
        // The route changed during the test: the new setting wins over the note from the start.
        assertEquals("nStable2", SpeedTest.restoreTo("100.64.0.6", "100.64.0.5\nnStable1", nodes))
        // The node isn't listed now: the note helps only for the same setting.
        assertEquals("nStable1", SpeedTest.restoreTo("nas", "nas\nnStable1", emptyList()))
        assertNull(SpeedTest.restoreTo("nas", "pi\nnStable2", emptyList()))
        // A name two nodes share is no match; not known at all: no exit node meanwhile (null), never the tested one.
        assertNull(SpeedTest.restoreTo("nas", "", nodes + TsNode("nas", "100.64.0.9", true, "nStable3")))
        assertNull(SpeedTest.restoreTo("nas", "nas\nnStable1", nodes + TsNode("nas", "100.64.0.9", true, "nStable3")))
        assertNull(SpeedTest.restoreTo("gone", "", nodes))
    }

    /** A route may name its exit by its full MagicDNS name: two tailnets' "nas" are told apart, never swapped. */
    @Test fun aFullNameNeverRestoresAnotherTailnetsNode() {
        fun peer(id: String, ip: String, dns: String) = app.unbraid.vpn.TsPeer(
            id, dns.substringBefore('.'), "$dns.", "linux", listOf(ip), online = true,
            exitNode = false, exitNodeOption = true, shareeNode = false, lastSeen = 0,
        )
        val one = peer("nStable1", "100.64.0.5", "nas.one.example")
        val two = peer("nStable2", "100.64.0.6", "nas.two.example")

        // Both listed: each full name picks its own node, whichever of them is listed first.
        val both = app.unbraid.vpn.TsDevices.exitNodes(listOf(app.unbraid.vpn.TsGroup("ana@example.com", "Ana", listOf(one, two))))
        assertEquals("nStable1", SpeedTest.restoreTo("nas.one.example", null, both))
        assertEquals("nStable2", SpeedTest.restoreTo("NAS.TWO.EXAMPLE.", null, both))
        // The name they share is no match then: neither is surely the one.
        assertNull(SpeedTest.restoreTo("nas", null, both))
        // A one-label or repeated MagicDNS name doesn't decide it either.
        val label = app.unbraid.vpn.TsDevices.exitNodes(listOf(app.unbraid.vpn.TsGroup("ana@example.com", "Ana", listOf(peer("nStable3", "100.64.0.7", "nas"), two))))
        assertNull(SpeedTest.restoreTo("nas", null, label))
        val twice = app.unbraid.vpn.TsDevices.exitNodes(listOf(app.unbraid.vpn.TsGroup("ana@example.com", "Ana", listOf(one, one.copy(id = "nStable4", ips = listOf("100.64.0.8"))))))
        assertNull(SpeedTest.restoreTo("nas.one.example", null, twice))

        // The first one gone: no exit node rather than the other tailnet's "nas", unless the note names its id.
        val left = app.unbraid.vpn.TsDevices.exitNodes(listOf(app.unbraid.vpn.TsGroup("ana@example.com", "Ana", listOf(two))))
        assertNull(SpeedTest.restoreTo("nas.one.example", "nas.one.example", left))
        assertEquals("nStable1", SpeedTest.restoreTo("nas.one.example", "nas.one.example\nnStable1", left))
        assertEquals("nStable2", SpeedTest.restoreTo("nas.two.example", "nas.one.example\nnStable1", left))
    }

    @Test fun historyCountsTheActualServerAndViaEntry() {
        val wg = WgPeer("Main", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val main = Route("r", own = "a", wg = wg, spare = "b")
        val ovpn = OvpnProfile("Second", "client\nremote 192.0.2.2 1194")
        val exit = Route("out", wg = wg.copy(endpoint = "192.0.2.3:51820"), via = main.id)
        val other = Route("other", own = "b", ovpn = ovpn)
        val s = Setup(routes = listOf(main, exit, other), defaultRoute = exit.id, servers = listOf(OwnServer("a", wg = wg), OwnServer("b", ovpn = ovpn)))
        val live = Server("Second", "Second", "", "", 0, spare = "b")
        val actual = s.onSpares(mapOf("r" to live))
        assertEquals("OV", viaTag(exit, actual.routes))
        assertEquals(", via Second", actual.viaSpoken(exit))
        val manual = s.copy(routes = listOf(other.copy(id = "r"), exit, other))
        val ids = actual.routes.associate { it.id to Stats.idOf(it, actual) }
        for (id in listOf("r", "out")) {
            assertEquals(Stats.idOf(id, manual), ids[id])
            assertTrue(Stats.idOf(id, s) != ids[id])
        }
        assertEquals("Second", SpeedTest.historyServer(actual.route("r"), live))
        assertEquals(main, s.route("r"))

        val choices = statsExits(s, actual, emptyMap())
        assertEquals("Main on spare Second", choices.getValue(ids.getValue("r")).name)
        assertEquals("Second", choices.getValue(ids.getValue("other")).name)
        assertEquals("Main on spare Second", s.spareLabel(actual.route("r")!!))
        assertNull(s.spareLabel(other))
    }

    @Test fun twoSparesAtOneAddressKeepSeparateHistories() {
        val main = SsProfile("Main", "main.example", 443, "aes-128-gcm", "login")
        val other = main.copy(name = "Second", server = "spare.example")
        val route = Route("r", own = "a", ss = main, spare = "b", moreSpares = listOf("c"))
        val s = Setup(routes = listOf(route), defaultRoute = "r", servers = listOf(OwnServer("a", ss = main),
            OwnServer("b", ss = other), OwnServer("c", ss = other.copy(name = "Third", password = "another"))))
        fun history(id: String) = Stats.idOf("r", s.onSpares(mapOf("r" to Server("Spare", "spare.example", "", "", 0, spare = id))))
        assertTrue(history("b") != history("c"))
        assertEquals(Stats.idOf(route.withSpares(emptyList())), Stats.idOf("r", s))
    }

    @Test fun aSpareAtTheSameServerKeepsItsOwnHistory() {
        val wg = WgPeer("Main", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val second = wg.copy(name = "Second", privateKey = "other")
        val main = Route("r", own = "a", wg = wg, spare = "b")
        val s = Setup(routes = listOf(main), defaultRoute = main.id, servers = listOf(OwnServer("a", wg = wg), OwnServer("b", wg = second)))
        val actual = s.onSpares(mapOf("r" to Server("Second", "192.0.2.1", "", "", 0, spare = "b")))
        val onMain = Stats.idOf("r", s)
        val onSpare = Stats.idOf("r", actual)
        assertTrue(onMain != onSpare)
        val names = statsExits(s, actual, emptyMap())
        assertEquals("Main", names.getValue(onMain).name)
        assertEquals("Main on spare Second", names.getValue(onSpare).name)
        // The main's history keeps the key it always had, with a spare or without one.
        assertEquals(Stats.idOf(main.copy(own = null, spare = null)), onMain)
    }
}
