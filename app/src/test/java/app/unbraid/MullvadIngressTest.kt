package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.Mullvad
import app.unbraid.data.NordApi
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Unsupported
import app.unbraid.data.WgLink
import app.unbraid.data.newSetup
import app.unbraid.vpn.LinkPicker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URL
import java.net.URLConnection

class MullvadIngressTest {
    private val location = Location(Mullvad.id, countryCode = "XX")
    private val account = Mullvad.Account("1234567890123456", "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", "10.66.12.34/32", "dev-1")
    private val accountBlob = NordApi.json.encodeToString(Mullvad.Account.serializer(), account)

    /** Both relays can take WireGuard. Only the lower-weight one has dedicated Shadowsocks ingress. */
    private fun mixedRelays(extras: String = """["45.142.26.12"]""", ranges: String = "[]"): String {
        val key = "cHVibGljLWtleS1wdWJsaWMta2V5LXB1YmxpYy1rZXk="
        return """{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.2","public_key":"$key","weight":10},
            {"hostname":"xx-aaa-wg-002","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.3","public_key":"$key","weight":0,
             "shadowsocks_extra_addr_in":$extras}],"shadowsocks_port_ranges":$ranges}}"""
    }

    private fun <T> disguise(mode: () -> String, block: () -> T): T {
        val before = Providers.opt
        Providers.opt = { provider, key -> if (provider == Mullvad.id && key == DISGUISE_OPT) mode() else before(provider, key) }
        return try { block() } finally { Providers.opt = before }
    }

    private fun <T> withCatalog(response: (URL) -> URLConnection, block: () -> T): T {
        val previousOpen = Http.open
        val previousOwned = Mullvad.ownedRelays
        val previousChanged = Mullvad.listChanged
        Http.open = response
        Mullvad.listChanged = null
        return try { block() } finally {
            Http.open = previousOpen
            Mullvad.ownedRelays = previousOwned
            Mullvad.listChanged = previousChanged
        }
    }

    @Test fun disguisedUnpinnedPickSkipsRelaysWithoutIngress() {
        val list = Mullvad.parse(mixedRelays())
        val plain = disguise({ "off" }) { Mullvad.link(list, location, account) }
        assertEquals("xx-aaa-wg-001", plain.server.host)
        val disguised = disguise({ "shadowsocks" }) { Mullvad.link(list, location, account) }
        assertEquals("xx-aaa-wg-002", disguised.server.host)
        assertTrue(disguised.offers("shadowsocks"))
    }

    @Test fun disguisedServerPickerFiltersBeforeItsLimit() {
        withCatalog({ FakeHttps(it, 200, mixedRelays()) }) {
            val plain = disguise({ "off" }) { Mullvad.servers(location, accountBlob, 1) }
            assertEquals("xx-aaa-wg-001", plain.single().host)
            val disguised = disguise({ "shadowsocks" }) { Mullvad.servers(location, accountBlob, 1) }
            assertEquals("xx-aaa-wg-002", disguised.single().host)
        }
    }

    @Test fun livePinnedRelayWithoutIngressDoesNotUseItsSavedDisguise() = disguise({ "shadowsocks" }) {
        val list = Mullvad.parse(mixedRelays())
        val relay = list.usable.single { it.hostname == "xx-aaa-wg-002" }
        val pin = Server(relay.hostname, relay.hostname, relay.ip, relay.publicKey, 0)
        val cached = Mullvad.link(list, location.copy(pinned = pin), account).copy(ssCandidates = emptyList())
        assertTrue(cached.offers("shadowsocks"))
        val route = Route("pin", location.copy(pinned = cached.server))
        val setup = newSetup().copy(routes = listOf(route), defaultRoute = route.id,
            opts = mapOf(Mullvad.id to mapOf(DISGUISE_OPT to "shadowsocks")))
        fun pick() = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf(Mullvad.id to accountBlob),
            mapOf(LinkPicker.cacheKey(route) to cached)) { Mullvad.takeIf { p -> p.id == it } }

        withCatalog({ FakeHttps(it, 503, "") }) { assertEquals(cached, pick().links[route.id]) }
        withCatalog({ FakeHttps(it, 200, mixedRelays("[]")) }) {
            val result = pick()
            assertNull(result.links[route.id])
            assertTrue(result.blocked[route.id] is Unsupported)
            assertTrue(result.remember.isEmpty())
        }
    }

    @Test fun unavailableAlternateKeepsTheWorkingDisguisedRelay() = disguise({ "shadowsocks" }) {
        val body = mixedRelays()
        val routes = listOf(Route("first", location), Route("second", location))
        val setup = newSetup().copy(routes = routes, defaultRoute = "first", apps = mapOf("app.example" to "second"),
            opts = mapOf(Mullvad.id to mapOf(DISGUISE_OPT to "shadowsocks")))
        var calls = 0
        // The optional listing finds a new alternate, but its connection lookup fails.
        withCatalog({ url ->
            when (++calls) {
                3 -> FakeHttps(url, 200, mixedRelays(ranges = "[[51900,51949]]"))
                4 -> FakeHttps(url, 503, "")
                else -> FakeHttps(url, 200, body)
            }
        }) {
            val result = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf(Mullvad.id to accountBlob), emptyMap()) {
                Mullvad.takeIf { p -> p.id == it }
            }
            assertEquals(4, calls)
            assertTrue(result.blocked.isEmpty())
            assertEquals(setOf("first", "second"), result.links.keys)
            assertTrue(result.links.values.all { it is WgLink && it.offers("shadowsocks") && it.server.host == "xx-aaa-wg-002" })
        }
    }

    @Test fun liveLocationWithoutIngressStaysBlockedEvenWithACachedLink() = disguise({ "shadowsocks" }) {
        val list = Mullvad.parse(mixedRelays(ranges = "[[51900,51949]]"))
        val cached = Mullvad.link(list, location, account).copy(ssCandidates = emptyList())
        assertTrue(cached.offers("shadowsocks"))
        val route = Route("region", location)
        val setup = newSetup().copy(routes = listOf(route), defaultRoute = route.id,
            opts = mapOf(Mullvad.id to mapOf(DISGUISE_OPT to "shadowsocks")))
        withCatalog({ FakeHttps(it, 200, mixedRelays("[]")) }) {
            val result = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf(Mullvad.id to accountBlob),
                mapOf(LinkPicker.cacheKey(route) to cached)) { Mullvad.takeIf { p -> p.id == it } }
            assertNull(result.links[route.id])
            assertTrue(route.id in result.blocked)
        }
    }

    @Test fun automaticDisguisePrefersDedicatedIngress() {
        val list = Mullvad.parse(mixedRelays(ranges = "[[51900,51949]]"))
        val primary = Mullvad.link(list, location, account, disguise = false)
        assertEquals("xx-aaa-wg-001", primary.server.host)
        val dedicated = Mullvad.link(list, location, account, disguise = true)
        assertEquals("xx-aaa-wg-002", dedicated.server.host)
        val explicit = Mullvad.link(list, location.copy(pinned = primary.server), account, disguise = true)
        assertEquals(primary.server, explicit.server)
        assertEquals(primary.server.ip, explicit.ss?.server)
    }

    @Test fun automaticAvoidanceChecksTheFullCatalog() {
        disguise({ "shadowsocks" }) {
            val key = "cHVibGljLWtleS1wdWJsaWMta2V5LXB1YmxpYy1rZXk="
            val avoided = (1..11).map { "45.142.27.$it" }
            val relays = (avoided + "45.142.27.20").mapIndexed { index, ip ->
                val weight = if (ip in avoided) 100 else 0
                val extra = if (ip in avoided) "\"45.142.28.${index + 1}\"" else ""
                """{"hostname":"xx-aaa-wg-${index + 1}","location":"xx-aaa","active":true,"ipv4_addr_in":"$ip",
                    "public_key":"$key","weight":$weight,"shadowsocks_extra_addr_in":[$extra]}"""
            }.joinToString(",")
            val catalog = """{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{
                "relays":[$relays],"shadowsocks_port_ranges":[[51900,51949]]}}"""
            val route = Route("region", location)
            val setup = newSetup().copy(routes = listOf(route), defaultRoute = route.id,
                opts = mapOf(Mullvad.id to mapOf(DISGUISE_OPT to "shadowsocks")))
            var requests = 0
            withCatalog({ url -> requests += 1; FakeHttps(url, 200, catalog) }) {
                val result = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf(Mullvad.id to accountBlob), emptyMap(),
                    avoid = avoided.map { "${Mullvad.id}|$it" }.toSet()) { Mullvad.takeIf { p -> p.id == it } }
                val chosen = result.links.getValue(route.id) as WgLink
                assertEquals("45.142.27.20", chosen.server.ip)
                assertTrue(chosen.offers("shadowsocks"))
                assertEquals(1, requests)
            }
        }
    }

    @Test fun connectUsesTheDisguiseSettingFromBeforeTheCatalogRequest() {
        var mode = "shadowsocks"
        disguise({ mode }) {
            withCatalog({ url ->
                assertEquals("/app/v1/relays", url.path)
                mode = "off"
                FakeHttps(url, 200, mixedRelays())
            }) {
                val link = Mullvad.connect(location, accountBlob) as WgLink
                assertTrue(link.offers("shadowsocks"))
            }
        }
    }
}
