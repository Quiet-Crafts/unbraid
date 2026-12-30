package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.Pia
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Unsupported
import app.unbraid.data.favKey
import app.unbraid.vpn.LinkPicker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException

class PiaTest {
    private fun res(name: String) = javaClass.classLoader!!.getResourceAsStream(name)!!.use { String(it.readBytes()) }
    private val list = res("pia_servers_v6.txt")

    @Test
    fun serverListWithSignatureTailParses() {
        assertTrue(list.substringAfter("\n").startsWith("\n"))
        val rs = Pia.parseRegions(list)
        assertEquals(listOf("us_denver", "nl_amsterdam", "nl_netherlands-so", "dz", "de_berlin", "de-frankfurt", "uk", "uk_manchester"), rs.map { it.id })
        val denver = rs.first { it.id == "us_denver" }
        assertEquals(listOf("denver425", "denver429", "denver431"), denver.servers.wg.map { it.cn })
        assertEquals("181.41.206.151", denver.servers.wg.first().ip)
        assertTrue(denver.country == "US" && !denver.geo && !denver.portForward)
        assertTrue(rs.first { it.id == "dz" }.geo)
    }

    @Test
    fun pinnedServerTakesTheListedAddress() {
        val rs = Pia.parseRegions(list)
        fun pin(ip: String, host: String) = Server("d", host, ip, "k", 0, "Denver")
        fun place(ip: String, host: String) = Location("pia", countryCode = "US", pinned = pin(ip, host))
        assertEquals("181.41.206.151", Pia.refreshed(place("10.9.9.9", "denver425"), rs).ip)
        assertEquals("k", Pia.refreshed(place("10.9.9.9", "denver425"), rs).publicKey)
        assertEquals(pin("181.41.206.151", "denver425"), Pia.refreshed(place("181.41.206.151", "denver425"), rs))
        assertEquals(pin("10.9.9.9", "gone1"), Pia.refreshed(place("10.9.9.9", "gone1"), rs))
        assertEquals(pin("10.9.9.9", "denver425"), Pia.refreshed(place("10.9.9.9", "denver425"), null))
    }

    @Test fun piaPinSelectionUsesTheRegionAndAddress() {
        fun region(country: String, city: String, n: Int) = Pia.Region(city, city, country,
            servers = Pia.Servers(listOf(Pia.Wg("203.0.113.$n", "shared"))))
        val list = listOf(region("CA", "East", 1), region("US", "West", 2), region("US", "East", 3))
        val pin = Server("shared", "shared", "203.0.113.3", "", 0, "East")
        val loc = Location("pia", countryCode = "US", pinned = pin)
        val restored = Backup.bare(loc)
        val west = restored.copy(pinned = pin.copy(city = "West", ip = ""))
        assertTrue(restored.favKey() != west.favKey())
        assertTrue(LinkPicker.cacheKey(Route("a", restored)) != LinkPicker.cacheKey(Route("b", west)))
        assertEquals(pin.ip, Pia.refreshed(restored, list).ip)
        assertEquals("203.0.113.2", Pia.refreshed(west, list).ip)
        val next = region("US", "East", 4)
        assertEquals(pin, Pia.refreshed(loc, listOf(next) + list))
        assertEquals("203.0.113.4", Pia.refreshed(loc, list.take(2) + next).ip)
        for (rows in listOf(list + next, list.take(2))) {
            try { Pia.refreshed(restored, rows); fail() } catch (_: Unsupported) { }
        }
    }

    @Test
    fun regionsWithoutWireguardOrOfflineAreSkipped() {
        val body = """{"regions":[{"id":"a","name":"A","country":"NL","servers":{"meta":[{"ip":"1.1.1.1","cn":"x"}]}},""" +
            """{"id":"b","name":"B","country":"NL","offline":true,"servers":{"wg":[{"ip":"1.1.1.2","cn":"y"}]}},""" +
            """{"id":"c","name":"C","country":"NL","servers":{"wg":[{"ip":"1.1.1.3","cn":"z"}]}}]}""" + "\n\nc2ln"
        assertEquals(listOf("c"), Pia.parseRegions(body).map { it.id })
    }

    @Test
    fun garbageListIsAnIoError() {
        try { Pia.parseRegions("<html>nope</html>"); fail() } catch (e: IOException) { }
    }

    @Test
    fun countriesAndCities() {
        val cs = Pia.countries(Pia.parseRegions(list))
        assertEquals(listOf("Algeria", "Germany", "Netherlands", "United Kingdom", "United States"), cs.map { it.name })
        val de = cs.first { it.code == "DE" }
        assertEquals(listOf("Berlin", "Frankfurt"), de.cities.map { it.name })
        assertEquals(listOf("de_berlin", "de-frankfurt"), de.cities.map { it.key })
        assertEquals(4, de.serverCount)
        val nl = cs.first { it.code == "NL" }
        assertEquals(listOf("Netherlands", "Netherlands Streaming Optimized"), nl.cities.map { it.name })
        // Ids come from the region id, so they survive PIA adding or dropping regions.
        assertEquals(nl.cities.map { app.unbraid.data.stableId(it.key!!) }, nl.cities.map { it.id })
        assertEquals(2, nl.cities.map { it.id }.toSet().size)
        assertEquals(cs.size, cs.map { it.id }.toSet().size)
    }

    @Test
    fun addKeyResponseParses() {
        val k = Pia.parseAddKey(res("pia_addkey.json"))
        assertEquals("eo8n2+EwTSaTW8R/q9uJ813QuBY8uaF+vccoM5WNDEs=", k.serverKey)
        assertEquals(1337, k.serverPort)
        assertEquals("10.30.128.2", k.peerIp)
        assertEquals(listOf("10.0.0.243", "10.0.0.242"), k.dns)
    }

    @Test
    fun addKeyErrorsAreIoErrors() {
        try { Pia.parseAddKey("""{"status":"ERROR","message":"Login failed!"}"""); fail() } catch (e: IOException) { assertFalse(e.message!!.contains("Login failed!")) }
        try { Pia.parseAddKey("""{"status":"OK"}"""); fail() } catch (e: IOException) { }
        try { Pia.parseAddKey("not json"); fail() } catch (e: IOException) { }
    }

    /**
     * A port the engine's 16-bit field can't hold, or a resolver that isn't an address, is refused here: past connect
     * it would fail the whole config, and PIA's next server would never be tried.
     */
    @Test fun addKeyReplyWithAnUnusablePortIsRefused() {
        val good = res("pia_addkey.json")
        for (bad in listOf(
            good.replace("\"server_port\":1337", "\"server_port\":70000"),
            good.replace("\"server_port\":1337", "\"server_port\":0"),
            good.replace("\"server_port\":1337", "\"server_port\":-1"),
            good.replace("10.0.0.243", "not-an-address"),
        )) {
            assertTrue(bad != good)
            try { Pia.parseAddKey(bad); fail(bad) } catch (e: IOException) { assertFalse(e is app.unbraid.vpn.Fail) }
        }
        assertEquals(1337, Pia.parseAddKey(good).serverPort)
    }

    /**
     * The compiler gives the tunnel only the reply's first resolver, so that is the one checked here: a later one this
     * phone can't read is left out, while a mask or a port on the one used is refused where connect can still move to
     * the server's next one.
     */
    @Test fun onlyTheFirstResolverIsCheckedAndItMustBeABareAddress() {
        val good = res("pia_addkey.json")
        assertEquals(listOf("10.0.0.243", "not-a-address"), Pia.parseAddKey(good.replace("\"10.0.0.242\"", "\"not-a-address\"")).dns)
        assertEquals(listOf("2606:4700:4700::1111", "10.0.0.242"), Pia.parseAddKey(good.replace("\"10.0.0.243\"", "\"2606:4700:4700::1111\"")).dns)
        for (bad in listOf("10.0.0.243/32", "10.0.0.243/8", "10.0.0.243:53", "1.2.3.4:5.6", "10.0.0.243.5")) {
            try { Pia.parseAddKey(good.replace("\"10.0.0.243\"", "\"$bad\"")); fail(bad) } catch (e: IOException) { assertFalse(e is app.unbraid.vpn.Fail) }
        }
    }

    @Test
    fun staleTokenRefreshesOnceFor400And403AndNonOkAddKey() {
        val original = Http.open
        val good = res("pia_addkey.json")
        val now = System.currentTimeMillis()
        try {
            for (mode in listOf("400", "403", "error")) {
                val asked = mutableListOf<String>()
                Http.open = { u ->
                    when {
                        u.host == "www.privateinternetaccess.com" -> { asked += "refresh"; FakeHttps(u, 200, """{"token":"fresh"}""") }
                        u.host == "1.1.1.1" -> {
                            val token = u.query.removePrefix("pt=").substringBefore('&')
                            asked += token
                            if (token != "old") FakeHttps(u, 200, good)
                            else when (mode) {
                                "400" -> FakeHttps(u, 400, "")
                                "403" -> FakeHttps(u, 403, "")
                                else -> FakeHttps(u, 200, """{"status":"ERROR","message":"Login failed!"}""")
                            }
                        }
                        else -> FakeHttps(u, 503, "")
                    } as java.net.URLConnection
                }
                val a = Pia.Account("refresh-$mode-${System.nanoTime()}", "pw", "old", now, "k", "p")
                val blob = kotlinx.serialization.json.Json.encodeToString(Pia.Account.serializer(), a)
                val pin = Server("nl1", "nl1", "1.1.1.1", "", 0)
                val link = Pia.connect(Location("pia", pinned = pin), blob) as app.unbraid.data.WgLink
                assertEquals(listOf("old", "refresh", "fresh"), asked)
                assertEquals("nl1", link.server.host)
            }
        } finally { Http.open = original }
    }

    @Test
    fun refreshedPiaTokenAttemptErrorSurfacesWithoutAnotherRefresh() {
        val original = Http.open
        val asked = mutableListOf<String>()
        var refreshes = 0
        Http.open = { u ->
            when {
                u.host == "www.privateinternetaccess.com" -> { refreshes++; asked += "refresh"; FakeHttps(u, 200, """{"token":"fresh"}""") }
                u.host == "1.1.1.1" -> {
                    val token = u.query.removePrefix("pt=").substringBefore('&')
                    asked += token
                    if (token == "old") FakeHttps(u, 400, "") else FakeHttps(u, 200, """{"status":"ERROR","message":"RATELIMIT"}""")
                }
                else -> FakeHttps(u, 503, "")
            } as java.net.URLConnection
        }
        try {
            val a = Pia.Account("retry-fails-${System.nanoTime()}", "pw", "old", System.currentTimeMillis(), "k", "p")
            val blob = kotlinx.serialization.json.Json.encodeToString(Pia.Account.serializer(), a)
            val pin = Server("nl1", "nl1", "1.1.1.1", "", 0)
            val e = runCatching { Pia.connect(Location("pia", pinned = pin), blob) }.exceptionOrNull()
            assertTrue(e is IOException && e !is app.unbraid.data.AuthException)
            assertEquals("PIA refused the key", e?.message)
            assertEquals(listOf("old", "refresh", "fresh"), asked)
            assertEquals(1, refreshes)
        } finally { Http.open = original }
    }

    @Test
    fun caLoadsIntoKeyStore() {
        val ks = Pia.caStore()
        assertEquals(listOf("pia"), ks.aliases().toList())
        val cert = ks.getCertificate("pia") as java.security.cert.X509Certificate
        assertTrue(cert.subjectX500Principal.name.contains("Private Internet Access"))
        assertNotNull(Pia.tls)
    }

    @Test
    fun accountBlobRoundTrips() {
        val a = Pia.Account("p1234567", "pw", "tok", 1L, "k1", "k2")
        assertEquals(a, Pia.account(kotlinx.serialization.json.Json.encodeToString(Pia.Account.serializer(), a)))
    }

    @Test
    fun parseFailuresDoNotQuoteTheReply() {
        for (f in listOf({ Pia.parseAddKey("""{"status":"OK","server_key":"SECRET-KEY","server_port":"nope" """) }, { Pia.parseRegions("""{"regions":"SECRET-LIST" """) }, { Pia.account("""{"username":"SECRET-USER" """) })) {
            try { f(); fail() } catch (e: IOException) { assertFalse(e.message!!.contains("SECRET")); assertNull(e.cause) }
        }
    }
}
