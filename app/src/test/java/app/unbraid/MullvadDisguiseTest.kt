package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.Mullvad
import app.unbraid.data.OwnServer
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsHop
import app.unbraid.data.WgLink
import app.unbraid.data.newSetup
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.Socket
import java.net.SocketAddress
import java.net.URI
import java.net.URL
import java.net.URLConnection
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory

class MullvadDisguiseTest {
    private val appV1 by lazy { Mullvad.parse(javaClass.getResource("/mullvad_app_v1.json")!!.readText()) }
    private val acct = Mullvad.Account("1234567890123456", "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", "10.66.12.34/32", "dev-1")
    private val albania = Location("mullvad", countryCode = "AL")

    /** Runs [block] with Mullvad's Disguise set to [mode] through the same provider option the app reads. */
    private fun <T> disguise(mode: String?, block: () -> T): T {
        val before = Providers.opt
        Providers.opt = { provider, key -> if (provider == "mullvad" && key == DISGUISE_OPT) mode else before(provider, key) }
        return try { block() } finally { Providers.opt = before }
    }

    @Test fun mainSettingsOfferDisguiseForAllMullvadRoutes() {
        val d = Mullvad.options("").single { it.key == DISGUISE_OPT }
        assertFalse(d.advanced)
        assertTrue("all Mullvad routes" in d.sub && "slower" in d.sub && "UDP" in d.sub && "disconnected" in d.sub)
        assertEquals(listOf("off" to "Off", "shadowsocks" to "Shadowsocks"), d.choices)
        assertEquals("off", Mullvad.defaults[DISGUISE_OPT])
    }

    @Test fun disguisedLinkCarriesTheShadowsocksHop() {
        val tia = appV1.usable.first { it.hostname == "al-tia-wg-001" }
        val port = Mullvad.ssIngress(tia, appV1).first().port
        assertEquals(51942, port)
        val plain = disguise(null) { Mullvad.link(appV1, albania, acct) }
        val disguised = disguise("shadowsocks") { Mullvad.link(appV1, albania, acct) }
        assertEquals(plain.server, disguised.server)
        assertEquals(plain.peer.endpoint, disguised.peer.endpoint)
        assertEquals(SsHop("45.142.26.12", port, "aes-256-gcm", "mullvad"), disguised.ss)
        assertTrue(disguised.offers("shadowsocks"))
    }

    @Test fun pinnedDisguisedLinkUsesItsDedicatedAddress() {
        val pin = disguise(null) { Mullvad.link(appV1, albania, acct) }.server
        val location = Location("mullvad", pinned = pin)
        val link = disguise("shadowsocks") { Mullvad.link(appV1, location, acct) }
        assertEquals(pin, link.server)
        assertEquals(SsHop("45.142.26.12", 51942, "aes-256-gcm", "mullvad"), link.ss)
    }

    @Test fun pinnedDisguiseOffersDistinctDedicatedRetryPairs() {
        val pin = disguise(null) { Mullvad.link(appV1, albania, acct) }.server
        val link = disguise("shadowsocks") { Mullvad.link(appV1, Location("mullvad", pinned = pin), acct) }
        // The safety-net check runs this test before the field exists too.
        val field = link.javaClass.declaredFields.find { it.name == "ssCandidates" }
        val candidates = (field?.apply { isAccessible = true }?.get(link) as? List<*>)?.filterIsInstance<SsHop>().orEmpty()
        val advertised = Mullvad.ssIngress(appV1.usable.first { it.hostname == pin.host }, appV1)
        assertEquals(link.ss, candidates.firstOrNull())
        assertEquals(8, candidates.distinct().size)
        assertEquals(8, candidates.size)
        assertTrue(candidates.all { candidate -> advertised.any { it.ip == candidate.server } && candidate.port in 51900..51949 })
        assertTrue(candidates.drop(1).any { it.server != link.ss?.server && it.port != link.ss?.port })
        assertEquals(pin, link.server)
    }

    @Test fun retryCanReachTheFifthDedicatedAddress() {
        val extras = (11..15).joinToString(",") { "\"45.142.26.$it\"" }
        val list = Mullvad.parse("""{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.2","public_key":"k",
            "shadowsocks_extra_addr_in":[$extras]}],"shadowsocks_port_ranges":[]}}""")
        val location = Location("mullvad", countryCode = "XX")
        val plain = Mullvad.link(list, location, acct, ownedOnly = false, disguise = false)
        val link = Mullvad.link(list, location.copy(pinned = plain.server), acct, ownedOnly = false, disguise = true)
        val first = link.ssCandidates.take(5).map { it.server }
        assertEquals((11..15).map { "45.142.26.$it" }, first)
        assertEquals(link.ss, link.ssCandidates.first())
        assertEquals(8, link.ssCandidates.toSet().size)
        assertEquals(link.ssCandidates.size, link.ssCandidates.toSet().size)
    }

    @Test fun retryPairsAreTransientAndNeedAFreshDisguisedLink() {
        val pin = disguise(null) { Mullvad.link(appV1, albania, acct) }.server
        val location = Location("mullvad", pinned = pin)
        val link = disguise("shadowsocks") { Mullvad.link(appV1, location, acct) }
        assertTrue(link.ssCandidates.isNotEmpty())
        val codec = Json { encodeDefaults = true }
        val serializer = WgLink.serializer()
        val encoded = codec.encodeToString(serializer, link.copy(ssRetryPending = true))
        assertFalse(encoded.contains("\"ssCandidates\""))
        assertFalse(encoded.contains("\"ssRetryPending\""))
        assertEquals(link.copy(ssCandidates = emptyList()), codec.decodeFromString(serializer, encoded))
        assertTrue(disguise("off") { Mullvad.link(appV1, location, acct) }.ssCandidates.isEmpty())
        assertTrue(disguise("shadowsocks") { Mullvad.link(null, location, acct) }.ssCandidates.isEmpty())
        assertEquals(link.ssCandidates, disguise("shadowsocks") { Mullvad.link(appV1, albania, acct) }.ssCandidates)
    }

    @Test fun retryPairsRespectTheAddressTierAndPortAvailability() {
        fun pinned(ranges: String, extras: String): WgLink {
            val list = Mullvad.parse("""{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
                {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.2","public_key":"k",
                 "shadowsocks_extra_addr_in":$extras}],"shadowsocks_port_ranges":$ranges}}""")
            val pin = disguise("off") { Mullvad.link(list, Location("mullvad", countryCode = "XX"), acct) }.server
            return disguise("shadowsocks") { Mullvad.link(list, Location("mullvad", pinned = pin), acct) }
        }

        val primary = pinned("[[65534,65535],[65535,65535]]", "[]")
        assertEquals(primary.ss, primary.ssCandidates.first())
        assertEquals(2, primary.ssCandidates.size)
        assertEquals(setOf(65534, 65535), primary.ssCandidates.map { it.port }.toSet())
        assertTrue(primary.ssCandidates.all { it.server == primary.server.ip })
        val dedicated = pinned("[]", """["10.0.0.1","45.142.26.12"]""")
        assertEquals(SsHop("45.142.26.12", 443, "aes-256-gcm", "mullvad"), dedicated.ssCandidates.first())
        assertTrue(dedicated.ssCandidates.size > 1)
        assertTrue(dedicated.ssCandidates.all { it.server == "45.142.26.12" && it.port in 1..65535 })
        assertTrue(pinned("[]", "[]").ssCandidates.isEmpty())
    }

    @Test fun apiHealthProbeUsesBoundFactoryAndSkipsSocksProxy() {
        val calls = AtomicInteger()
        val factory = object : SocketFactory() {
            override fun createSocket(): Socket {
                calls.incrementAndGet()
                throw IOException("Test network factory refuses the socket")
            }
            override fun createSocket(host: String, port: Int) = error("Expected an unconnected socket")
            override fun createSocket(host: InetAddress, port: Int) = error("Expected an unconnected socket")
            override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int) = error("Expected an unconnected socket")
            override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int) = error("Expected an unconnected socket")
        }
        val previous = ProxySelector.getDefault()
        var proxy = Proxy.NO_PROXY
        try {
            ProxySelector.setDefault(object : ProxySelector() {
                override fun select(uri: URI): List<Proxy> {
                    assertEquals("https://api.mullvad.net/app/v1/api-addrs", uri.toString())
                    return listOf(proxy)
                }
                override fun connectFailed(uri: URI, address: SocketAddress, failure: IOException) = Unit
            })
            assertFalse(Mullvad.bootstrapReachable(factory))
            assertEquals(1, calls.get())
            proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved("example.invalid", 1080))
            assertFalse(Mullvad.bootstrapReachable(factory))
            assertEquals(1, calls.get())
        } finally {
            ProxySelector.setDefault(previous)
        }
    }

    @Test fun plainModeLinkHasNoHop() {
        val plain = disguise("off") { Mullvad.link(appV1, albania, acct) }
        assertNull(plain.ss)
        assertFalse(plain.offers("shadowsocks"))
        assertEquals(Mullvad.link(appV1, albania, acct), plain)
    }

    @Test fun pinnedWithoutListGetsNoHop() {
        val pinned = Mullvad.link(appV1, albania, acct).server
        val link = disguise("shadowsocks") { Mullvad.link(null, Location("mullvad", pinned = pinned), acct) }
        assertEquals(pinned, link.server)
        assertEquals("${pinned.ip}:51820", link.peer.endpoint)
        assertNull(link.ss)
        assertFalse(link.offers("shadowsocks"))
    }

    @Test fun disguisedFetchReadsTheAppRelayList() {
        val original = Http.open
        val opened = mutableListOf<URL>()
        Http.open = { url: URL -> opened += url; FakeHttps(url, 200, javaClass.getResource("/mullvad_app_v1.json")!!.readText()) as URLConnection }
        try {
            disguise("shadowsocks") { Mullvad.countries("") }
            assertEquals("/app/v1/relays", opened.single().path)
            opened.clear()
            disguise(null) { Mullvad.countries("") }
            assertEquals("/public/relays/wireguard/v2", opened.single().path)
        } finally {
            Http.open = original
            Mullvad.ownedRelays = null
        }
    }

    @Test fun specialPurposeIngressIsDropped() {
        val l = Mullvad.parse("""{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"203.0.113.5","public_key":"k",
             "shadowsocks_extra_addr_in":["198.18.0.1","45.142.26.12"]}],
            "shadowsocks_port_ranges":[[51900,51949]]}}""")
        val got = Mullvad.ssIngress(l.usable.single(), l)
        assertEquals(listOf("45.142.26.12"), got.map { it.ip })
        assertTrue(got.single().port in 51900..51949)
    }

    @Test fun shadowsocksSetupIsStampedFormat10() {
        val shadow = newSetup().copy(opts = mapOf("mullvad" to mapOf(DISGUISE_OPT to "shadowsocks")))
        assertEquals(10, shadow.stamped.version)
        // A format 9 feature no longer decides the stamp alone.
        assertEquals(10, socks5Default().copy(opts = shadow.opts).stamped.version)
    }

    @Test fun withoutItTheStampIsUnchanged() {
        assertEquals(2, newSetup().stamped.version)
        assertEquals(2, newSetup().copy(opts = mapOf("mullvad" to mapOf(DISGUISE_OPT to "v2ray"))).stamped.version)
        assertEquals(2, newSetup().copy(opts = mapOf("mullvad" to mapOf(DISGUISE_OPT to "off"))).stamped.version)
        assertEquals(9, socks5Default().stamped.version)
    }

    private fun socks5Default(): Setup {
        val proxy = Socks5Profile("Local proxy", "127.0.0.1", 1080, "org.example.proxy", "aa".repeat(32), "private-user", "private-pass")
        val server = OwnServer("p", socks5 = proxy)
        val route = Route("r", own = server.id, socks5 = proxy)
        return Setup(routes = listOf(route), servers = listOf(server), defaultRoute = route.id,
            apps = mapOf(proxy.packageName to DIRECT), added = listOf(route.id))
    }

    @Test fun aBackupWithShadowsocksUnderAnOlderFormatIsRefused() {
        val setup = newSetup().copy(
            routes = listOf(Route("al", Location("mullvad", countryCode = "AL"))),
            defaultRoute = "al",
            opts = mapOf("mullvad" to mapOf(DISGUISE_OPT to "shadowsocks")),
        )
        val text = Backup.export(setup, "3.3", 0).toString(Charsets.UTF_8)
        assertTrue("\"version\":10" in text)
        assertEquals("shadowsocks", Backup.read(text.toByteArray()).setup.opts.getValue("mullvad").getValue(DISGUISE_OPT))
        assertThrows(Backup.Failed::class.java) {
            Backup.read(text.replace("\"version\":10", "\"version\":9").toByteArray())
        }
    }
}
