package app.unbraid

import app.unbraid.data.Http
import app.unbraid.data.Mullvad
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException

class MullvadApiFallbackTest {
    @Test fun relayListUsesBootstrapAfterSocketTimeout() {
        Http.open = { throw SocketTimeoutException("Address did not answer") }
        var requests = 0
        bootstrap({ method, url, headers, body ->
            requests++
            assertEquals("GET", method)
            assertEquals("https://api.mullvad.net/public/relays/wireguard/v2", url)
            assertEquals(emptyMap<String, String>(), headers)
            assertEquals(null, body)
            200 to "{}"
        }) {
            assertEquals(emptyList<Any>(), Mullvad.countries(""))
            assertEquals(1, requests)
        }
    }

    @Test fun aRealApiErrorDoesNotSwitchAddresses() {
        Http.open = { FakeHttps(it, 429) }
        bootstrap({ _, _, _, _ -> error("HTTP errors must stay on the chosen address") }) {
            assertEquals(429, assertThrows(Http.Status::class.java) { Mullvad.countries("") }.code)
        }
    }

    @Test fun aLostBootstrapRegistrationReplyUsesDeviceListInsteadOfAnotherPost() {
        Http.open = { throw UnknownHostException() }
        val methods = mutableListOf<String>()
        var publicKey = ""
        bootstrap({ method, url, headers, body ->
            methods += method
            when {
                url.endsWith("/auth/v1/token") -> 200 to """{"access_token":"test-token"}"""
                method == "POST" -> {
                    publicKey = body.orEmpty().substringAfter("\"pubkey\":\"").substringBefore('"')
                    throw IOException("Registration reply lost")
                }
                else -> {
                    assertEquals("Bearer test-token", headers["Authorization"])
                    200 to """[{"id":"device-id","pubkey":"$publicKey","ipv4_address":"10.64.0.2/32"}]"""
                }
            }
        }) {
            val account = Mullvad.account(Mullvad.signIn(mapOf("account" to "1234567890123456")))
            assertEquals("device-id", account.deviceId)
            assertEquals(listOf("POST", "POST", "GET"), methods)
        }
    }

    @Test fun fallbackUsesTheCurrentProxySelector() {
        val systemProxy = ProxySelector.getDefault()
        Http.open = { throw SocketTimeoutException() }
        val selected = mutableListOf<Int>()
        try {
            repeat(2) { attempt ->
                ProxySelector.setDefault(object : ProxySelector() {
                    override fun select(uri: URI): List<Proxy> {
                        assertEquals("api.mullvad.net", uri.host)
                        selected += attempt
                        // An invalid port ends the real request after proxy selection, with no network I/O.
                        return listOf(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", 0)))
                    }
                    override fun connectFailed(uri: URI, address: SocketAddress, failure: IOException) = Unit
                })
                assertThrows(IOException::class.java) { Mullvad.countries("") }
            }
            assertEquals(listOf(0, 1), selected)
        } finally {
            ProxySelector.setDefault(systemProxy)
            Http.open = systemOpen
        }
    }

    private val systemOpen = Http.open

    private fun bootstrap(reply: (String, String, Map<String, String>, String?) -> Pair<Int, String>, test: () -> Unit) {
        // The safety-net check runs the same tests against the revision before the bootstrap transport existed.
        val field = Mullvad::class.java.declaredFields.find { it.name == "bootstrapRequest" }
        field?.isAccessible = true
        val original = field?.get(Mullvad)
        try {
            field?.set(Mullvad, reply)
            test()
        } finally {
            Http.open = systemOpen
            field?.set(Mullvad, original)
        }
    }
}
