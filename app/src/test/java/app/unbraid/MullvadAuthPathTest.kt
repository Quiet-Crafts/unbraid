package app.unbraid

import app.unbraid.data.Http
import app.unbraid.data.Mullvad
import app.unbraid.data.NordApi
import java.io.IOException
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.net.URLConnection
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MullvadAuthPathTest {
    @Test fun directFallbackIsRememberedAcrossIndependentDeviceChecks() {
        fixture {
            assertFalse(Mullvad.revoked(blob))
            assertEquals(listOf("system token", "bootstrap POST token", "bootstrap GET device"), calls)
            calls.clear()
            assertFalse(Mullvad.revoked(blob))
            assertEquals(listOf("bootstrap POST token", "bootstrap GET device"), calls)
        }
    }

    @Test fun warmedCataloguePathKeepsTheDeviceDeleteSingleShot() {
        fixture {
            Mullvad.countries("")
            calls.clear()
            system = { url -> FakeHttps(url, 200, tokenJson) }
            bootstrap = { method, path, _ ->
                if (method == "DELETE") throw SocketTimeoutException()
                check(path == "token")
                200 to tokenJson
            }

            assertFalse(Mullvad.signOut(blob))
            assertEquals(listOf("bootstrap POST token", "bootstrap DELETE device"), calls)
        }
    }

    @Test fun cachedTransportFailureCanSwitchTheTokenBeforeDeletingOnce() {
        fixture {
            Mullvad.countries("")
            calls.clear()
            system = { url -> FakeHttps(url, 200, tokenJson) }
            bootstrap = { _, _, _ -> throw SocketTimeoutException() }

            assertTrue(Mullvad.signOut(blob))
            assertEquals(listOf("bootstrap POST token", "system token", "system device"), calls)
        }
    }

    @Test fun warmedTokenHttpErrorDoesNotRetryOrMutate() {
        fixture {
            Mullvad.countries("")
            calls.clear()
            system = { url -> FakeHttps(url, 200, tokenJson) }
            bootstrap = { _, _, _ -> 429 to "{}" }

            assertFalse(Mullvad.signOut(blob))
            assertEquals(listOf("bootstrap POST token"), calls)
        }
    }

    @Test fun unsuccessfulTokenDoesNotWarmTheNetworkPreference() {
        fixture {
            bootstrap = { _, _, _ -> 503 to "{}" }
            assertFalse(Mullvad.revoked(blob))
            calls.clear()
            assertFalse(Mullvad.revoked(blob))
            assertEquals(listOf("system token", "bootstrap POST token"), calls)
        }
    }

    @Test fun lostDeviceCreationReplyCanBeReconciledAfterSwitchingNetworks() {
        fixture {
            Mullvad.countries("")
            calls.clear()
            var publicKey = ""
            system = { url ->
                if (url.path == "/auth/v1/token") throw SocketTimeoutException()
                assertEquals("/accounts/v1/devices", url.path)
                FakeHttps(url, 200, """[{"id":"new-device","pubkey":"$publicKey","ipv4_address":"10.66.0.2/32"}]""")
            }
            bootstrap = { method, path, body ->
                when {
                    path == "token" -> 200 to tokenJson
                    method == "POST" -> {
                        publicKey = body.orEmpty().substringAfter("\"pubkey\":\"").substringBefore('"')
                        check(publicKey.isNotEmpty())
                        handle = 42L
                        throw SocketTimeoutException()
                    }
                    else -> throw SocketTimeoutException()
                }
            }

            val adopted = Mullvad.account(Mullvad.signIn(mapOf("account" to "1234567890123456")))
            assertEquals("new-device", adopted.deviceId)
            assertEquals(listOf("bootstrap POST token", "bootstrap POST devices", "bootstrap GET devices", "system devices"), calls)
        }
    }

    private class Fixture {
        val tokenJson = """{"access_token":"test-token"}"""
        private val account = Mullvad.Account("1234567890123456", "test-private", "10.66.0.2/32", "dev-1")
        val blob = NordApi.json.encodeToString(Mullvad.Account.serializer(), account)
        var handle = 41L
        val calls = mutableListOf<String>()
        var system: (URL) -> URLConnection = { throw SocketTimeoutException() }
        var bootstrap: (String, String, String?) -> Pair<Int, String> = { _, path, _ ->
            200 to (if (path == "token") tokenJson else "{}")
        }

        fun name(raw: String) = when (raw) {
            "/auth/v1/token" -> "token"
            "/accounts/v1/devices" -> "devices"
            "/accounts/v1/devices/dev-1" -> "device"
            else -> "catalogue"
        }
    }

    private fun fixture(check: Fixture.() -> Unit) {
        val f = Fixture()
        val beforeOpen = Http.open
        val beforeBootstrap = Mullvad.bootstrapRequest
        val beforeProxy = ProxySelector.getDefault()
        val fields = Mullvad::class.java.declaredFields.associateBy { it.name }
        val network = fields.getValue("catalogNetwork").apply { isAccessible = true }
        val clock = fields.getValue("catalogClock").apply { isAccessible = true }
        val beforeNetwork = network.get(Mullvad)
        val beforeClock = clock.get(Mullvad)
        try {
            network.set(Mullvad, { f.handle })
            clock.set(Mullvad, { TimeUnit.MINUTES.toNanos(20) })
            ProxySelector.setDefault(object : ProxySelector() {
                override fun select(uri: URI): List<Proxy> = listOf(Proxy.NO_PROXY)
                override fun connectFailed(uri: URI, address: SocketAddress, failure: IOException) = Unit
            })
            Http.open = { url ->
                f.calls += "system ${f.name(url.path)}"
                f.system(url)
            }
            Mullvad.bootstrapRequest = { method, url, _, body ->
                val path = f.name(URI(url).path)
                f.calls += "bootstrap $method $path"
                f.bootstrap(method, path, body)
            }
            f.check()
        } finally {
            Http.open = beforeOpen
            Mullvad.bootstrapRequest = beforeBootstrap
            ProxySelector.setDefault(beforeProxy)
            network.set(Mullvad, beforeNetwork)
            clock.set(Mullvad, beforeClock)
        }
    }
}
