package app.unbraid

import app.unbraid.data.AuthException
import app.unbraid.data.Http
import app.unbraid.data.Link
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.NordApi
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.vpn.LinkPicker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.URL
import java.net.URLConnection

/** Nord's Dedicated IP when its server is dropped for an unusable key. */
class NordDedicatedTest {
    private val priv = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
    private val key1 = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="
    private val key2 = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="

    /** One Dedicated IP server of the account, with whatever WireGuard key metadata [key] stands for. */
    private fun nordDedicatedServer(key: String) = """[{"id":947235,"name":"United States #947235","hostname":"us2943.nordvpn.com","station":"89.187.175.1","load":3,
        "locations":[{"country":{"code":"US"}}],"technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"$key"}]}]}]"""

    /** Nord's two Dedicated IP answers: the account's own services, then the servers of that group. */
    private fun nordDedicated(services: String, servers: String, paths: MutableList<String> = mutableListOf()) {
        Http.open = { u: URL ->
            paths += u.path
            FakeHttps(u, 200, if (u.path == "/v1/users/services") services else servers) as URLConnection
        }
    }

    private val nordServices = { ids: String ->
        """[{"ID":1,"expires_at":"2099-01-01 00:00:00","service":{"id":1,"name":"VPN"},"details":{}}""" +
            if (ids.isEmpty()) "]" else """,{"ID":2,"expires_at":"2099-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[$ids]}}]"""
    }

    private fun nordDedicatedError(blob: String, loc: Location = Location("nord", group = Nord.DEDICATED_IP)): String =
        try { Nord.connect(loc, blob); "" } catch (e: IOException) { e.message.orEmpty() }

    /**
     * The account's Dedicated IP server is dropped for details this phone can't use, which empties the list: the user
     * owns one, so it must not be told to add one, and must know NordVPN's answer was unusable.
     */
    @Test fun nordDedicatedServerDroppedForItsKeySaysItsDetailsAreUnusable() {
        val original = Http.open
        nordDedicated(nordServices("{\"id\":947235}"), nordDedicatedServer(""))
        try {
            val why = nordDedicatedError(NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv)))
            assertTrue(why, "can't use" in why && "Try again later" in why)
            assertFalse(why, "no Dedicated IP" in why || "Add one in your Nord Account" in why)
        } finally { Http.open = original }
    }

    /** An account that really has no Dedicated IP is still told to add one, and its servers are never asked for. */
    @Test fun nordDedicatedAccountWithoutOneIsStillToldToAddOne() {
        val original = Http.open
        val paths = mutableListOf<String>()
        nordDedicated(nordServices(""), nordDedicatedServer(key1), paths)
        try {
            val why = nordDedicatedError(NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv)))
            assertTrue(why, "no Dedicated IP" in why && "Add one in your Nord Account" in why)
            assertEquals(listOf("/v1/users/services"), paths)
        } finally { Http.open = original }
    }

    @Test fun dedicatedIpUsesTheAccountsCitiesForThePickerAndSavedRoutes() {
        val original = Http.open
        val body = nordDedicatedServer(key1).replace("""{"code":"US"}""", """{"code":"US","city":{"name":"East"}}""")
        nordDedicated(nordServices("{\"id\":947235}"), body)
        try {
            val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
            val country = Location("nord", 1, "US", "USA", group = Nord.DEDICATED_IP)
            val east = country.copy(cityId = 2, city = "East")
            val west = country.copy(cityId = 3, city = "West")
            assertEquals(mapOf("US" to setOf("East")), Nord.dedicatedPlaces(blob, null).cities)
            val link = Nord.connect(country, blob)
            assertEquals("East", link.server.city)
            assertEquals(link.server, Nord.connect(east, blob).server)
            assertTrue(Nord.servers(west, blob, 20).isEmpty())
            assertTrue("West" in nordDedicatedError(blob, west))
            assertTrue("West" in nordDedicatedError(blob, west.copy(pinned = link.server)))
            val route = Route("ip", west)
            val setup = Setup(routes = listOf(route), defaultRoute = route.id)
            Http.open = { u -> FakeHttps(u, 503) }
            val picked = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf("nord" to blob),
                mapOf(LinkPicker.cacheKey(route) to link)) { Nord }
            assertTrue(picked.links.isEmpty())
        } finally { Http.open = original }
    }

    @Test fun aConfirmedDedicatedIpPinCanUseItsTunnelDuringAListOutage() {
        val original = Http.open
        val services = nordServices("{\"id\":947235}")
        nordDedicated(services, nordDedicatedServer(key1))
        try {
            val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
            val country = Location("nord", 1, "US", "USA", group = Nord.DEDICATED_IP)
            val pin = Nord.servers(country, blob, 1).single()
            val r = Route("ip", country.copy(pinned = pin))
            val setup = Setup(routes = listOf(r), defaultRoute = r.id)
            fun pick(last: Map<String, Link>) =
                LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf("nord" to blob), last) { Nord }
            val first = pick(emptyMap())
            assertEquals(pin, first.links.getValue(r.id).server)
            Http.open = { u -> FakeHttps(u, 503) }
            assertEquals(first.links, pick(first.remember).links)
            val old = mapOf("nord|$country|${pin.ip}" to first.links.getValue(r.id))
            assertTrue(pick(old).blocked.getValue(r.id).message.orEmpty().contains("server group"))
            Http.open = { u -> FakeHttps(u, if (u.path == "/v1/users/services") 200 else 503, services) }
            assertEquals(first.links, pick(first.remember).links)
            Http.open = { u -> FakeHttps(u, 401) }
            assertTrue(pick(first.remember).blocked[r.id] is AuthException)
            nordDedicated(nordServices(""), "[]")
            assertTrue(pick(first.remember).blocked[r.id] is app.unbraid.data.NoLongerOffered)
        } finally { Http.open = original }
    }

    /** A pinned Dedicated IP server the account's own list lacks is gone, as any other pin: never the details message. */
    @Test fun nordPinnedDedicatedServerLeftOutOfTheAccountsListIsNoLongerOffered() {
        val original = Http.open
        nordDedicated(nordServices("{\"id\":947235}"), nordDedicatedServer(key1))
        try {
            val pin = Server("United States #9", "us9.nordvpn.com", "89.187.175.9", key2, 3, "", "US")
            val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
            val e = try { Nord.connect(Location("nord", group = Nord.DEDICATED_IP, pinned = pin), blob); null } catch (e: IOException) { e }
            assertTrue(e is app.unbraid.data.NoLongerOffered)
        } finally { Http.open = original }
    }
}
