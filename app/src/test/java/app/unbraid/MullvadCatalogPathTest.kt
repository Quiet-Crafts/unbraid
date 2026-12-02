package app.unbraid

import app.unbraid.data.Http
import app.unbraid.data.Mullvad
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class MullvadCatalogPathTest {
    @Test fun bootstrapPreferenceExpiresAndStaysOnOneNetwork() {
        withCatalog {
            read()
            assertEquals(listOf("system", "bootstrap"), requests.toList())
            requests.clear()
            read()
            assertEquals(listOf("bootstrap"), requests.toList())

            requests.clear()
            now += TimeUnit.MINUTES.toNanos(5)
            read()
            assertEquals(listOf("system", "bootstrap"), requests.toList())

            requests.clear()
            handle = 12L
            read()
            assertEquals(listOf("system", "bootstrap"), requests.toList())
        }
    }

    @Test fun aProxyOrUnknownNetworkDisablesThePreference() {
        withCatalog {
            read()
            requests.clear()
            read()
            assertEquals(listOf("bootstrap"), requests.toList())

            requests.clear()
            proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved("proxy.example", 8080))
            read()
            assertEquals(listOf("system", "bootstrap"), requests.toList())

            requests.clear()
            proxy = Proxy.NO_PROXY
            read()
            assertEquals(listOf("system", "bootstrap"), requests.toList())
            requests.clear()
            handle = null
            read()
            assertEquals(listOf("system", "bootstrap"), requests.toList())
        }
    }

    @Test fun hintedHttpErrorsStayOnTheirPathAndTransportFailureDiscardsTheHint() {
        withCatalog {
            read()
            requests.clear()
            status = 429
            assertEquals(429, assertThrows(Http.Status::class.java) { read() }.code)
            assertEquals(listOf("bootstrap"), requests.toList())

            requests.clear()
            deadBootstrap = true
            systemWorked = true
            read()
            assertEquals(listOf("bootstrap", "system"), requests.toList())
            requests.clear()
            read()
            assertEquals(listOf("system"), requests.toList())
        }
    }

    /**
     * A hinted read that hits OkHttp's whole-call deadline is a dead transport like any other: the wrong hint goes and
     * the read still answers over the system path. Only an answer from the server stays on the bootstrap path.
     */
    @Test fun aCachedReadThatHitsTheCallTimeoutFallsBackToTheSystemPath() {
        withCatalog {
            read()
            requests.clear()
            deadBootstrap = true
            bootstrapFailure = InterruptedIOException("timeout")
            systemWorked = true
            assertEquals(emptyList<Any>(), read())
            assertEquals(listOf("bootstrap", "system"), requests.toList())
        }
    }

    private class Fixture {
        var handle: Long? = 11L
        var now = TimeUnit.MINUTES.toNanos(10)
        var proxy = Proxy.NO_PROXY
        var status = 200
        var deadBootstrap = false
        /** What a dead bootstrap read dies of: the socket's timeout, or OkHttp's whole-call deadline. */
        var bootstrapFailure: IOException = SocketTimeoutException()
        var systemWorked = false
        val requests = mutableListOf<String>()
        fun read() = Mullvad.countries("")
    }

    private fun withCatalog(check: Fixture.() -> Unit) {
        val fixture = Fixture()
        val oldProxy = ProxySelector.getDefault()
        val oldOpen = Http.open
        val oldBootstrap = Mullvad.bootstrapRequest
        // Keep these tests buildable on the revision before the hint existed.
        val fields = Mullvad::class.java.declaredFields.associateBy { it.name }
        val network = fields["catalogNetwork"]?.apply { isAccessible = true }
        val clock = fields["catalogClock"]?.apply { isAccessible = true }
        val oldNetwork = network?.get(Mullvad)
        val oldClock = clock?.get(Mullvad)
        try {
            network?.set(Mullvad, { fixture.handle })
            clock?.set(Mullvad, { fixture.now })
            ProxySelector.setDefault(object : ProxySelector() {
                override fun select(uri: URI) = listOf(fixture.proxy)
                override fun connectFailed(uri: URI, address: SocketAddress, failure: IOException) = Unit
            })
            Http.open = {
                fixture.requests += "system"
                if (!fixture.systemWorked) throw SocketTimeoutException()
                FakeHttps(it, if (it.path == "/auth/v1/token") 503 else 200, "{}")
            }
            Mullvad.bootstrapRequest = { method, _, headers, _ ->
                fixture.requests += "bootstrap"
                assertEquals("GET", method)
                assertEquals(emptyMap<String, String>(), headers)
                if (fixture.deadBootstrap) throw fixture.bootstrapFailure
                fixture.status to "{}"
            }
            fixture.check()
        } finally {
            network?.set(Mullvad, oldNetwork)
            clock?.set(Mullvad, oldClock)
            ProxySelector.setDefault(oldProxy)
            Http.open = oldOpen
            Mullvad.bootstrapRequest = oldBootstrap
        }
    }
}
