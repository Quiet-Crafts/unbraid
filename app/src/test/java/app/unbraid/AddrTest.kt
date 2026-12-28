package app.unbraid

import app.unbraid.data.Addr
import app.unbraid.data.AirVpn
import app.unbraid.data.Http
import app.unbraid.data.Ivpn
import app.unbraid.data.Mullvad
import app.unbraid.data.NordApi
import app.unbraid.data.Pia
import app.unbraid.data.Windscribe
import app.unbraid.vpn.Fail
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.URL
import java.net.URLConnection

/** Addresses and keys a provider's reply hands over are checked before they are used or saved. */
class AddrTest {
    private val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private val bad = listOf("89.187.175.947235", "10.0.0.9", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.1.2.3", "224.0.0.1", "255.255.255.255",
        "1.2.3.4/32", " 1.2.3.4", "01.2.3.4", "host.example", "", "1.2.3")

    private fun failsAsUnexpected(f: () -> Unit) = try { f(); fail("accepted") } catch (e: Fail) { assertTrue(e.message!!.startsWith("Unexpected reply")) }

    @Test fun serverAddresses() {
        for (ip in listOf("1.2.3.4", "185.65.135.9", "89.187.175.235", "223.255.255.254")) assertTrue(ip, Addr.server(ip))
        for (ip in bad) assertFalse(ip, Addr.server(ip))
    }

    @Test fun aServerLinkMayNameTheInternetOrTheLocalNetworkOnly() {
        for (h in listOf("1.2.3.4", "192.168.1.9", "10.0.0.9", "172.16.0.1", "relay.example", "nas.lan", "localhost.example", "2001:db8::1", "fd00::1", "myts.net"))
            assertTrue(h, Addr.linkServer(h))
        for (h in listOf("127.0.0.1", "127.8.9.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "255.255.255.255", "100.64.0.1", "100.127.1.1", "localhost", "ip6-localhost", "LOCALHOST.",
            "a.localhost", "nas.tail1234.ts.net", "Nas.Tail1234.TS.net.", "::1", "0:0:0:0:0:0:0:1", "::", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "fd7a:115c:a1e0::1"))
            assertFalse(h, Addr.linkServer(h))
    }

    @Test fun aServerLinkToThisPhoneOrATailnetIsRefusedOnImport() {
        fun link(host: String) = app.unbraid.data.Manual.parseRelay("trojan://mockpass@$host:443")
        assertEquals("192.168.1.9", link("192.168.1.9").server)
        assertEquals("relay.example", link("relay.example").server)
        for (h in listOf("127.0.0.1", "localhost", "100.64.0.1", "nas.tail1234.ts.net", "[::1]"))
            assertTrue(h, runCatching { link(h) }.exceptionOrNull() is IllegalArgumentException)
    }

    @Test fun aShadowsocksLinkToThisPhoneOrATailnetIsRefusedOnImport() {
        val own = listOf("127.0.0.1", "127.8.9.1", "127.1", "2130706433", "0x7f.0.0.1", "0.0.0.0", "localhost", "LOCALHOST.", "localhost.", "a.localhost", "[::1]",
            "[::ffff:127.0.0.1]", "100.64.0.1", "[fd7a:115c:a1e0::1]", "nas.tail1234.ts.net", "nas.tail1234.ts.net.",
            "\uFF4C\uFF4F\uFF43\uFF41\uFF4C\uFF48\uFF4F\uFF53\uFF54", "nas.tail1234.\uFF54\uFF53.net", "\uFF11\uFF12\uFF17.0.0.1")
        fun link(host: String) = "ss://aes-256-gcm:mockpass@$host:443"
        for (h in own) {
            val e = runCatching { app.unbraid.data.Manual.parseSs(link(h)) }.exceptionOrNull()
            assertTrue("$h: $e", e is IllegalArgumentException)
        }
        assertEquals("A server link can't use this phone's own address or a tailnet address",
            runCatching { app.unbraid.data.Manual.parseSs(link("127.0.0.1")) }.exceptionOrNull()?.message)
        val rows = app.unbraid.data.Manual.parseServers(link("relay.example") + "\n" + link("localhost"), emptyList())
        assertEquals(listOf(null, "A server link can't use this phone's own address or a tailnet address"), rows.map { it.problem })
    }

    @Test fun aShadowsocksLinkToAnOrdinaryOrHomeServerIsRead() {
        for (h in listOf("192.168.1.9", "10.0.0.2", "nas.lan", "ss.home.example", "relay.example", "203.0.113.7", "1.example", "nas.123", "relay.0xabc"))
            assertEquals(h, app.unbraid.data.Manual.parseSs("ss://aes-256-gcm:mockpass@$h:443").server)
        val plugin = app.unbraid.data.Manual.parseSs("ss://aes-256-gcm:mockpass@relay.example:443/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.example.com")
        assertEquals("obfs-local", plugin.plugin)
    }

    @Test fun assignedAddresses() {
        assertEquals("10.68.1.2", Addr.assigned("10.68.1.2/32"))
        assertEquals("172.16.1.2", Addr.assigned("172.16.1.2"))
        for (ip in listOf("10.68.1.2.5", "10.68.1.256", "fc00::2/128", " 10.1.1.1", "", "x")) assertNull(ip, Addr.assigned(ip))
    }

    @Test fun mullvadDropsRelaysAtLocalAddressesAndRefusesAMalformedDeviceAddress() {
        val l = Mullvad.parse("""{"locations":{"se-got":{"country":"Sweden","city":"Gothenburg"}},"wireguard":{"relays":[
            {"hostname":"a","location":"se-got","ipv4_addr_in":"192.168.1.1","public_key":"$key"},
            {"hostname":"b","location":"se-got","ipv4_addr_in":"185.65.135.9","public_key":"$key"}]}}""")
        assertEquals(listOf("b"), l.usable.map { it.hostname })
        failsAsUnexpected { Mullvad.device(201 to """{"id":"d","pubkey":"k","ipv4_address":"10.68.1.2.5/32"}""", "1234567890123456", key) }
    }

    @Test fun ivpnDropsHostsAtLocalAddressesAndRefusesAMalformedTunnelAddress() {
        val l = Ivpn.parse("""{"wireguard":[{"gateway":"nl.gw","country_code":"NL","country":"Netherlands","city":"Amsterdam","hosts":[
            {"hostname":"a","host":"10.1.2.3","public_key":"$key","local_ip":"172.16.0.1/12"},
            {"hostname":"b","host":"1.2.3.4","public_key":"$key","local_ip":"172.16.0.1/12"}]}]}""")
        assertEquals(listOf("b"), l.wireguard.single().hosts.map { it.hostname })
        failsAsUnexpected {
            Ivpn.session(200 to """{"status":200,"token":"tok","service_status":{"is_active":true},"wireguard":{"status":200,"ip_address":"172.16.1"}}""", "i-ABCD-EFGH-IJKL", "priv", "kem")
        }
    }

    @Test fun airvpnAndWindscribeDropServersAtLocalAddresses() {
        val air = AirVpn.parse("""{"servers":[
            {"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","ip_v4_in1":"127.0.0.1","health":"ok"},
            {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","ip_v4_in1":"1.2.3.5","ip_v4_in3":"10.0.0.1","health":"ok"}]}""", key)
        assertEquals(listOf("B"), air.map { it.serverName })
        assertEquals(listOf("1.2.3.5"), air.single().ips)
        val ws = Windscribe.rows(Windscribe.parse("""{"data":[{"name":"X","country_code":"nl","status":1,"groups":[{"city":"A","wg_pubkey":"$key","nodes":[
            {"hostname":"x-1.w.com","ip3":"999.2.3.4","health":1},{"hostname":"x-2.w.com","ip3":"192.168.0.2","health":1},{"hostname":"x-3.w.com","ip3":"1.2.3.5","health":1}]}]}]}"""))
        assertEquals(listOf("x-3.w.com"), ws.map { it.node.hostname })
    }

    @Test fun nordDropsServersAtMalformedAddresses() {
        fun sv(host: String, station: String) = """{"name":"$host","hostname":"$host.nordvpn.com","station":"$station","load":3,
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"$key"}]}]}"""
        val list = NordApi.parseServers("[${sv("us1", "89.187.175.947235")},${sv("us2", "10.5.0.1")},${sv("us3", "89.187.175.235")}]")
        assertEquals(listOf("us3.nordvpn.com"), list.map { it.host })
    }

    @Test fun nordRefusesAMalformedWireguardKeyAtSignIn() {
        val original = Http.open
        fun reply(k: String) { Http.open = { u: URL -> FakeHttps(u, 200, """{"nordlynx_private_key":"$k","username":"u","password":"p"}""") as URLConnection } }
        try {
            reply(key)
            assertEquals(key, NordApi.credentials("t").first)
            reply("short")
            failsAsUnexpected { NordApi.credentials("t") }
            // 32 bytes without the final "=": Java decodes it, the engine refuses it.
            reply("A".repeat(43))
            failsAsUnexpected { NordApi.credentials("t") }
        } finally { Http.open = original }
    }

    @Test fun piaDropsServersAtLocalAddressesAndChecksTheKeyReply() {
        val rs = Pia.parseRegions("""{"regions":[{"id":"a","name":"A","country":"NL","servers":{"wg":[{"ip":"10.1.1.1","cn":"x"}]}},""" +
            """{"id":"b","name":"B","country":"NL","servers":{"wg":[{"ip":"192.168.0.1","cn":"y"},{"ip":"1.1.1.3","cn":"z"}]}}]}""")
        assertEquals(listOf("b"), rs.map { it.id })
        assertEquals(listOf("z"), rs.single().servers.wg.map { it.cn })
        val ok = Pia.parseAddKey("""{"status":"OK","server_key":"$key","server_port":1337,"peer_ip":"10.1.2.3","dns_servers":["10.0.0.243"]}""")
        assertEquals("10.1.2.3", ok.peerIp)
        failsAsUnexpected { Pia.parseAddKey("""{"status":"OK","server_key":"not-a-key","server_port":1337,"peer_ip":"10.1.2.3"}""") }
        failsAsUnexpected { Pia.parseAddKey("""{"status":"OK","server_key":"$key","server_port":1337,"peer_ip":"10.1.2.3.4"}""") }
        failsAsUnexpected { Pia.parseAddKey("""{"status":"OK","server_key":"${"A".repeat(43)}","server_port":1337,"peer_ip":"10.1.2.3"}""") }
    }

    /** A key passes only in the form the engine decodes: 43 standard Base64 characters and "=", 32 bytes. */
    @Test fun keysMustBeInTheEnginesForm() {
        assertTrue(app.unbraid.data.validWgKey("A".repeat(43) + "="))
        for (bad in listOf("A".repeat(43), "A".repeat(42) + "==", "-_" + "A".repeat(41) + "=", "A".repeat(44) + "=", " " + "A".repeat(43) + "=", ""))
            assertFalse(bad, app.unbraid.data.validWgKey(bad))
    }
}
