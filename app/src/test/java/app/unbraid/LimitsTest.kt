package app.unbraid

import app.unbraid.data.Ivpn
import app.unbraid.data.Limit
import app.unbraid.data.Limits
import app.unbraid.data.Mullvad
import app.unbraid.data.Nord
import app.unbraid.data.Pia
import app.unbraid.data.Proton
import app.unbraid.data.ProtonFree
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Surfshark
import app.unbraid.data.Windscribe
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LimitsTest {
    /** One wording for every provider: only the name, the numbers and the unit change. */
    @Test fun fixedWording() {
        assertEquals("Proton VPN Free allows 1 connection. unbraid is using 2. Your other devices aren't counted.", Limits.line("Proton VPN Free", 1, "connection", 2))
        assertEquals("IVPN allows 5 devices. unbraid is using 1. Your other devices aren't counted.", Limits.line("IVPN", 5, "device", 1))
        assertEquals("Mullvad allows 5 devices. 1 is in use, by unbraid.", Limits.line("Mullvad", 5, "device", 1, all = 1))
        assertEquals("Mullvad allows 5 devices. 3 are in use, 1 of them by unbraid.", Limits.line("Mullvad", 5, "device", 1, all = 3))
        // The provider's count can lag behind a new connection: never fewer than unbraid's own.
        assertEquals("AirVPN allows 5 connections. 2 are in use, by unbraid.", Limits.line("AirVPN", 5, "connection", 2, all = 1))
        assertEquals("AirVPN allows 5 connections. 4 are in use, 2 of them by unbraid.", Limits.line("AirVPN", 5, "connection", 2, all = 4))
        assertEquals("unbraid is using 1 Proton VPN connection. Check how many your plan allows: over the limit, routes can stop working without an error.", Limits.line("Proton VPN", null, "connection", 1))
        assertEquals("NordVPN allows 10 connections. This would make it 11. Over the limit, routes can stop working without an error.", Limits.warning("NordVPN", 10, "connection", 11))
        assertEquals("All 5 IVPN devices are in use. Sign out another device, then try again.", Limits.full("IVPN", 5, "device"))
        assertEquals("All IVPN devices are in use. Sign out another device, then try again.", Limits.full("IVPN", null, "device"))
        assertEquals("Netherlands keeps dropping. Proton VPN Free may be over its connection limit.", Limits.dropping("Netherlands", "Proton VPN Free", ProtonFree.limit("")))
    }

    @Test fun plansWithoutAFixedCapShowUsageAndKeepPersonalWarnings() {
        for (provider in listOf(Pia, Surfshark, Windscribe)) {
            val plan = provider.limit("")
            assertEquals(Limit("connection", true, noFixedCap = true), plan)
            assertEquals("Home keeps dropping.", Limits.dropping("Home", provider.name, plan))
            assertEquals("unbraid is using 2 ${provider.name} connections.",
                Limits.line(provider.name, null, plan.unit, 2, noFixedCap = plan.noFixedCap))
            val one = Setup(routes = listOf(Route("a", Location(provider.id))), defaultRoute = "a")
            val two = one.copy(routes = one.routes + Route("b", Location(provider.id)), apps = mapOf("test" to "b"))
            assertNull(Limits.over(one, two) { plan })
            val own = two.copy(opts = mapOf(provider.id to mapOf("limit" to "1")))
            val over = requireNotNull(Limits.over(one, own) { plan })
            assertEquals("You set a warning at 1 connection for ${provider.name}. This would make it 2.",
                Limits.warning(provider.name, over.limit, over.unit, over.n, over.others, over.noFixedCap))
        }
    }

    /** The user's own figure wins; empty or nonsense falls back to the provider's, which may be unknown. */
    @Test fun ownLimitFirst() {
        val p = Limit("connection", true, 10)
        assertEquals(3, Limits.effective(p, "3"))
        assertEquals(10, Limits.effective(p, ""))
        assertEquals(10, Limits.effective(p, null))
        assertEquals(10, Limits.effective(p, "0"))
        assertEquals(10, Limits.effective(p, "abc"))
        assertNull(Limits.effective(Limit("connection", true), ""))
        assertEquals(7, Limits.effective(Limit("connection", true), "7"))
    }

    /** What each provider declares: known figures only where documented or reported, how unbraid counts its own use. */
    @Test fun providers() {
        assertEquals(Limit("connection", true, 10), Nord.limit(""))
        assertEquals(Limit("connection", true, 1), ProtonFree.limit(""))
        assertEquals(Limit("connection", true, 10), Proton.limit(""))
        assertEquals(Limit("device", false, 5), Mullvad.limit(""))
        val ivpn = """{"accountId":"i-AAAA-BBBB-CCCC","sessionToken":"t","privateKey":"k","ipAddress":"10.0.0.2","device":"Tidy Falcon","limit":5}"""
        assertEquals(Limit("device", false, 5), Ivpn.limit(ivpn))
        assertEquals(Limit("device", false), Ivpn.limit("""{"accountId":"a","sessionToken":"t","privateKey":"k","ipAddress":"10.0.0.2"}"""))
        assertEquals(Limit("device", false), Ivpn.limit("not json"))
    }

    private val no = Server("NO-FREE#6", "node-no-12.protonvpn.net", "1.2.3.4", "k", -1)
    private fun pf(id: String, country: String, pin: Server? = null) = Route(id, Location("proton-free", null, country, country, pinned = pin))
    private val nord = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val limits = { p: String -> mapOf("proton-free" to ProtonFree.limit(""), "nord" to Nord.limit(""))[p] }

    /** One tunnel per active route; routes pinned to one server share it; routes without apps open none. */
    @Test fun countsTunnels() {
        val s = Setup(routes = listOf(nord, pf("a", "NO"), pf("b", "NL"), pf("c", "JP")), defaultRoute = "nl", apps = mapOf("x" to "a", "y" to "b"))
        assertEquals(2, Limits.tunnels(s, "proton-free"))
        assertEquals(1, Limits.tunnels(s, "nord"))
        val pinned = s.copy(routes = listOf(nord, pf("a", "NO", no), pf("b", "NO", no)))
        assertEquals(1, Limits.tunnels(pinned, "proton-free"))
        val nordPin = Server("nl1302", "nl1302.nordvpn.com", "1.1.1.1", "k", 4)
        val protocols = Setup(routes = listOf(Route("x", Location("nord", pinned = nordPin)), Route("y", Location("nord", pinned = nordPin, protocol = "openvpn_udp"))), defaultRoute = "x", apps = mapOf("a" to "y"))
        assertEquals(2, Limits.tunnels(protocols, "nord")) // one server, two protocols: two tunnels
        // AirVPN gives every server in a country one host name: two pinned servers there are two tunnels.
        val alchiba = Server("Alchiba", "nl.vpn.airdns.org", "1.1.1.2", "k", 4)
        val alhena = Server("Alhena", "nl.vpn.airdns.org", "1.1.1.3", "k", 4)
        val air = Setup(routes = listOf(Route("x", Location("airvpn", pinned = alchiba)), Route("y", Location("airvpn", pinned = alhena)), Route("z", Location("airvpn", pinned = alchiba))), defaultRoute = "x", apps = mapOf("a" to "y", "b" to "z"))
        assertEquals(2, Limits.tunnels(air, "airvpn"))
    }

    @Test fun piaConnectionWarningCountsEachPinnedCityOnce() {
        val pin = Server("shared", "shared", "203.0.113.3", "", 0, "East")
        val east = Location("pia", countryCode = "US", pinned = pin)
        val west = east.copy(pinned = pin.copy(city = "West", ip = "203.0.113.2"))
        val one = Setup(routes = listOf(Route("a", east)), defaultRoute = "a", opts = mapOf("pia" to mapOf("limit" to "1")))
        fun add(loc: Location) = one.copy(routes = one.routes + Route("b", loc), apps = mapOf("app" to "b"))
        assertEquals(1, Limits.tunnels(add(east), "pia"))
        assertNull(Limits.over(one, add(east)) { Pia.limit("") })
        assertEquals(2, Limits.tunnels(add(west), "pia"))
        assertEquals(2, Limits.over(one, add(west)) { Pia.limit("") }?.n)
    }

    /** Only a change that adds a tunnel over the limit asks; changes that keep or lower the count, or other providers, don't. */
    @Test fun asksOnlyWhenGoingOver() {
        val one = Setup(routes = listOf(nord, pf("a", "NO"), pf("b", "NL")), defaultRoute = "nl", apps = mapOf("x" to "a"))
        val two = one.copy(apps = one.apps + ("y" to "b"))
        assertEquals(Limits.Over("proton-free", 1, 2, "connection"), Limits.over(one, two, limit = limits))
        assertNull(Limits.over(two, two.copy(apps = two.apps + ("z" to "b")), limit = limits)) // already over: no new tunnel
        assertNull(Limits.over(two, one, limit = limits)) // fewer
        assertNull(Limits.over(one, one.copy(apps = one.apps + ("z" to "a")), limit = limits)) // same route
        val shared = one.copy(routes = listOf(nord, pf("a", "NO", no), pf("b", "NO", no)))
        assertNull(Limits.over(shared, shared.copy(apps = shared.apps + ("y" to "b")), limit = limits)) // same server
        assertNull(Limits.over(one, two) { null }) // not signed in or unknown: never asks
        val own = two.copy(opts = mapOf("proton-free" to mapOf("limit" to "2")))
        assertNull(Limits.over(one, own, limit = limits)) // the user's own limit counts
        assertNull(Limits.over(one, two) { Limit("device", false, 1) }) // one session for the account
        // Other apps' connections, as the provider last counted them, count too; a change that adds none never asks.
        val nordOnly = Setup(routes = listOf(nord, pf("a", "NO")), defaultRoute = "nl")
        val nordTwo = nordOnly.copy(routes = nordOnly.routes + Route("nl2", Location("nord", 153, "NL", "Netherlands", city = "Amsterdam")), apps = mapOf("x" to "nl2"))
        assertNull(Limits.over(nordOnly, nordTwo, { 0 }, limit = limits))
        assertEquals(Limits.Over("nord", 10, 11, "connection", 9), Limits.over(nordOnly, nordTwo, { if (it == "nord") 9 else 0 }, limit = limits))
        assertNull(Limits.over(nordTwo, nordTwo.copy(apps = nordTwo.apps + ("y" to "nl2")), { 9 }, limit = limits))
        assertEquals("NordVPN allows 10 connections. This would make it 11, 9 of them in your other apps. Over the limit, routes can stop working without an error.", Limits.warning("NordVPN", 10, "connection", 11, 9))
        // Trusted for half an hour, for the account it was counted for; dropped when unknown or when unbraid's own changed meanwhile.
        Limits.counted("airvpn", "acct", 4, 1, now = 1_000)
        assertEquals(3, Limits.others("airvpn", "acct", now = 1_000 + Limits.FRESH - 1))
        assertEquals(0, Limits.others("airvpn", "acct", now = 1_000 + Limits.FRESH))
        assertEquals(0, Limits.others("airvpn", "another", now = 1_000))
        Limits.counted("airvpn", "acct", 0, 2, now = 1_000)
        assertEquals(0, Limits.others("airvpn", "acct", now = 1_000))
        Limits.counted("airvpn", "acct", 4, 0, now = 1_000)
        Limits.counted("airvpn", "acct", 4, 0, ownAfter = 1, now = 1_000)
        assertEquals(0, Limits.others("airvpn", "acct", now = 1_000))
        Limits.counted("airvpn", "acct", 4, 0, now = 1_000)
        Limits.forgetExcept(setOf("nord"))
        assertEquals(0, Limits.others("airvpn", "acct", now = 1_000))
        Limits.counted("airvpn", "acct", null, 0)
        assertEquals(0, Limits.others("airvpn", "acct"))
    }
}
