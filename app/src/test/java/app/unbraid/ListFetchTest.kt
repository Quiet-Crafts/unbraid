package app.unbraid

import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.vpn.Fail
import app.unbraid.vpn.ListFetch
import app.unbraid.vpn.ListUpdate
import app.unbraid.vpn.Probe
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ListFetchTest {
    private val url = "https://lists.invalid:8443/path%20here?key=a%2Fb"
    private val request = ListFetch.Request(url, "W/\"old\"")
    private val loopback = InetAddress.getByName("127.0.0.1")

    @Test fun onlyTheProxyGetsTheRouteAndOnlyTheListServerGetsThePath() {
        ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 3000
            val head = FutureTask<List<String>> {
                server.accept().use { socket ->
                    socket.soTimeout = 3000
                    val lines = Probe.head(socket.getInputStream())
                    socket.getOutputStream().write("HTTP/1.1 403 Forbidden\r\n\r\n".toByteArray())
                    lines
                }
            }
            Thread(head).start()
            assertThrows(IllegalStateException::class.java) { request.fetch("r-example", server.localPort to "pw", Socket()) }
            val auth = Base64.getEncoder().encodeToString("r-example:pw".toByteArray())
            assertEquals(listOf("CONNECT lists.invalid:8443 HTTP/1.1", "Host: lists.invalid:8443",
                "Proxy-Authorization: Basic $auth"), head.get(4, TimeUnit.SECONDS))
        }
        assertTrue(request.text.startsWith("GET /path%20here?key=a%2Fb HTTP/1.1\r\nHost: lists.invalid:8443\r\n"))
        assertTrue(request.text.contains("\r\nIf-None-Match: W/\"old\"\r\n"))
        assertFalse(request.text.contains("Authorization"))
        assertFalse(request.text.contains("Cookie"))
    }

    @Test fun aSharedTunnelUsesItsInstalledResolverAndATestDoesNotCount() {
        val state = UnbraidVpn.state.value
        val setup = UnbraidVpn.running
        val tags = UnbraidVpn.tags
        val dns = UnbraidVpn.tunnelDns
        try {
            UnbraidVpn.running = Setup(routes = listOf(Route("a"), Route("b"), Route("c"), Route("d")), defaultRoute = "a",
                sites = mapOf("example.org" to "b"), testing = setOf("c"), fetching = "d")
            UnbraidVpn.tags = mapOf("a" to "r-a", "b" to "r-a", "c" to "r-c", "d" to "r-d")
            UnbraidVpn.tunnelDns = mapOf("r-a" to "dns-a", "r-c" to "dns-c", "r-d" to "dns-d")
            UnbraidVpn.state.value = VpnState(VpnState.Phase.On)
            assertEquals("dns-a", ListFetch.resolver("b"))
            assertNull(ListFetch.resolver("c"))
            assertEquals("up for a download", "dns-d", ListFetch.resolver("d"))
            // One nothing uses can be connected for a download, but not an exit that would push another out.
            val offered = listOf(Route("a"), Route("c"), Route("e"), Route("ts", tsExit = "100.64.0.9"), Route("bare", keyless = true))
            assertEquals(listOf("a", "b", "d", "c", "e"), ListUpdate.choices(UnbraidVpn.state.value, offered).map { it.id })
            assertEquals(emptyList<Route>(), ListUpdate.choices(VpnState(), offered))
            assertNull(ListFetch.resolver("direct"))
            UnbraidVpn.state.value = VpnState(VpnState.Phase.Paused)
            assertNull(ListFetch.resolver("a"))
            val failure = assertThrows(IllegalStateException::class.java) { runBlocking { ListFetch.get("a", url) } }
            assertTrue(failure.message.orEmpty().contains("Connect"))
            assertFalse(failure.message.orEmpty().contains("key="))
        } finally {
            UnbraidVpn.running = setup
            UnbraidVpn.tags = tags
            UnbraidVpn.tunnelDns = dns
            UnbraidVpn.state.value = state
        }
    }

    @Test fun acceptsOnlyHttpsAndAnOpaqueValidator() {
        for (bad in listOf("http://lists.invalid", "https://user@lists.invalid", "https://lists.invalid:0", "$url\r\nCookie: x")) {
            assertThrows(IllegalArgumentException::class.java) { ListFetch.Request(bad, null) }
        }
        assertThrows(IllegalArgumentException::class.java) { ListFetch.Request(url, "\"ok\"\r\nCookie: x") }
    }

    private fun read(response: String) = request.read(response.byteInputStream(Charsets.ISO_8859_1))

    @Test fun binaryBodiesAndConditionalRequests() {
        val expected = byteArrayOf(0, -1, 13, 10)
        val fixed = read("HTTP/1.1 200 OK\r\ncontent-length: 4\r\nETag: \"new\"\r\n\r\n\u0000ÿ\r\n")
        assertArrayEquals(expected, fixed.body)
        assertEquals("\"new\"", fixed.etag)
        val chunks = read("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n1;part=a\r\n\u0000\r\n3\r\nÿ\r\n\r\n0\r\nX-End: yes\r\n\r\n")
        assertArrayEquals(expected, chunks.body)
        val unchanged = read("HTTP/1.1 304 Not Modified\r\n\r\n")
        assertNull(unchanged.body)
        assertEquals("W/\"old\"", unchanged.etag)
        val different = "HTTP/1.1 304 Not Modified\r\nETag: \"new\"\r\n\r\n"
        assertEquals("W/\"old\"", read(different).etag)
        assertThrows(IOException::class.java) { ListFetch.Request(url, null).read(different.byteInputStream()) }
    }

    @Test fun noPartialOrOversizedListAndNoRedirect() {
        val chunked = "Transfer-Encoding: chunked\r\n\r\n"
        for (reply in listOf(
            "Content-Length: 4\r\n\r\nabc", "Content-Length: 4194305\r\n\r\n", "Content-Length: 0\r\n$chunked",
            "Content-Length: 0\r\nContent-Length: 2\r\n\r\n", "\r\nabc", "${chunked}1\r\nx\r\n", "${chunked}0\r\n",
            "${chunked}2\r\nx\r\n0\r\n\r\n", "${chunked}1\r\nx\r\n400000\r\n", "${chunked}-1\r\n",
        )) assertThrows(IOException::class.java) { read("HTTP/1.1 200 OK\r\n$reply") }
        val error = assertThrows(Fail::class.java) { read("HTTP/1.1 302 Found\r\nLocation: $url\r\n\r\n") }
        assertFalse(error.message.orEmpty().contains("key="))
    }
}
