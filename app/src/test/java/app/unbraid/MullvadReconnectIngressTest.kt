package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.Mullvad
import app.unbraid.data.NordApi
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.WgLink
import app.unbraid.data.newSetup
import app.unbraid.vpn.LinkPicker
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MullvadReconnectIngressTest {
    @Test fun aNewConnectionAvoidsTheConfirmedFailure() {
        fixture(21_001) {
            val first = connect()
            note(first, failed = true)
            val next = connect()
            assertNotEquals(first.ss, next.ss)
            assertEquals(first.ssCandidates[1], next.ss)
            assertEquals(first.server, next.server)
            assertTrue(next.ssRetryPending)

            note(first, failed = false)
            assertEquals(first.ss, connect().ss)
            assertFalse(connect().ssRetryPending)
        }
    }

    @Test fun networkAccountAndExpiryScopeThePreference() {
        fixture(21_002) {
            val first = connect()
            note(first, failed = true)
            assertNotEquals(first.ss, connect().ss)
            assertEquals(first.ss, connect(blob("other-device")).ss)
            network = 21_003
            assertEquals(first.ss, connect().ss)
            network = 21_002
            now += TimeUnit.MINUTES.toNanos(10)
            assertEquals(first.ss, connect().ss)
        }
    }

    @Test fun aNetworkChangeDuringFetchKeepsTheOrdinaryPair() {
        fixture(21_004) {
            val first = connect()
            note(first, failed = true)
            assertNotEquals(first.ss, connect().ss)
            onRequest = { network = 21_005 }
            assertEquals(first.ss, connect().ss)
        }
    }

    @Test fun exhaustedFailuresKeepAnEligiblePair() {
        fixture(21_006) {
            val first = connect()
            note(first, failed = true)
            assertNotEquals(first.ss, connect().ss)
            first.ssCandidates.forEach { note(first.copy(ss = it), failed = true) }
            assertEquals(first.ss, connect().ss)
            assertFalse(connect().ssRetryPending)
        }
    }

    @Test fun freshPinnedAndAutomaticRoutesShareTheAlternateInEitherOrder() {
        fixture(21_007) {
            val first = connect()
            note(first, failed = true)
            val pin = Route("pinned", pinnedLocation)
            val automatic = Route("automatic", country)
            for (routes in listOf(listOf(pin, automatic), listOf(automatic, pin))) {
                val setup = newSetup().copy(
                    routes = routes, defaultRoute = routes.first().id, apps = mapOf("app.example" to routes.last().id),
                    opts = mapOf(Mullvad.id to mapOf(DISGUISE_OPT to "shadowsocks")),
                )
                val result = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf(Mullvad.id to blob("test-device")), emptyMap()) {
                    Mullvad.takeIf { provider -> provider.id == it }
                }
                assertTrue(result.blocked.isEmpty())
                assertEquals(setOf("pinned", "automatic"), result.links.keys)
                assertTrue(result.links.values.all { link ->
                    link is WgLink && link.ss == first.ssCandidates[1] && link.ssRetryPending
                })
                assertTrue(result.remember.isEmpty())
            }
        }
    }

    private class Fixture(var network: Long) {
        var now = TimeUnit.MINUTES.toNanos(20)
        var onRequest: () -> Unit = {}
        private val account = Mullvad.Account("1234567890123456", "test-private-key", "10.66.0.2/32", "test-device")
        val catalog = """{"locations":{"xx-test":{"country":"Test","city":"Demo"}},"wireguard":{"relays":[
            {"hostname":"xx-test-wg-001","location":"xx-test","active":true,"ipv4_addr_in":"45.142.26.2","public_key":"relay-key",
             "shadowsocks_extra_addr_in":["45.142.26.3","45.142.26.4"]}],"shadowsocks_port_ranges":[[51900,51949]]}}"""
        val country = Location(Mullvad.id, countryCode = "XX")
        val pinnedLocation = country.copy(pinned = Mullvad.link(Mullvad.parse(catalog), country, account, ownedOnly = false, disguise = false).server)
        fun blob(id: String) = NordApi.json.encodeToString(Mullvad.Account.serializer(), account.copy(deviceId = id))
        fun connect(accountBlob: String = blob("test-device")) =
            Mullvad.connect(pinnedLocation, accountBlob) as WgLink

        fun note(link: WgLink, failed: Boolean) {
            // The safety net also runs the reconnect against the build before this hook existed.
            Mullvad::class.java.declaredMethods.singleOrNull {
                it.name.startsWith("notePinnedHop") && it.parameterCount == 4 && !it.isSynthetic
            }
                ?.invoke(Mullvad, network, blob("test-device"), link, failed)
        }
    }

    private fun fixture(network: Long, check: Fixture.() -> Unit) {
        val f = Fixture(network)
        val previousOpen = Http.open
        val previousOptions = Providers.opt
        val previousOwned = Mullvad.ownedRelays
        val previousChanged = Mullvad.listChanged
        val fields = Mullvad::class.java.declaredFields.associateBy { it.name }
        val field = fields["pinNetwork"]?.apply { isAccessible = true }
        val previousNetwork = field?.get(Mullvad)
        val clock = fields.getValue("catalogClock").apply { isAccessible = true }
        val previousClock = clock.get(Mullvad)
        try {
            field?.set(Mullvad, { f.network })
            clock.set(Mullvad, { f.now })
            Providers.opt = { p, k -> if (p == Mullvad.id && k == DISGUISE_OPT) "shadowsocks" else previousOptions(p, k) }
            Http.open = { url ->
                f.onRequest()
                FakeHttps(url, 200, f.catalog)
            }
            Mullvad.listChanged = null
            f.check()
        } finally {
            field?.set(Mullvad, previousNetwork)
            clock.set(Mullvad, previousClock)
            Http.open = previousOpen
            Providers.opt = previousOptions
            Mullvad.ownedRelays = previousOwned
            Mullvad.listChanged = previousChanged
        }
    }
}
