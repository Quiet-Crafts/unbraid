package app.unbraid

import app.unbraid.data.Manual
import app.unbraid.data.OvpnProfile
import app.unbraid.data.WgConf
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.Base64
import java.util.zip.DeflaterOutputStream

class ImportTest {
    private val key = "A".repeat(43) + "="
    private fun conf(
        address: String = "10.0.0.2/32", endpoint: String = "203.0.113.1:51820", allowed: String = "0.0.0.0/0",
        private: String = key, public: String = key, extra: String = "",
    ) = "[Interface]\nPrivateKey = $private\nAddress = $address\n$extra\n[Peer]\nPublicKey = $public\nEndpoint = $endpoint\nAllowedIPs = $allowed\n"

    private fun refused(text: String): String = try { WgConf.parse(text, "x"); fail("accepted"); "" } catch (e: IllegalArgumentException) { e.message.orEmpty() }

    @Test fun wireGuardAndAmneziaQrCodesGiveTheSamePeerAsTheFile() {
        val wg = conf(endpoint = "office.example:51820", extra = "DNS = 192.0.2.1, 192.0.2.2\nMTU = 1360") +
            "PresharedKey = $key\nPersistentKeepalive = 25\n"
        val awg = wg.replace("[Peer]", "Jc = 3\nJmin = 12\nJmax = 80\nI1 = <r 12>\nI2 =\nI3 =  \nI4 =\nI5 =\n[Peer]")
        for (text in listOf(wg, awg)) {
            val file = WgConf.parse(text, "Office").also(WgConf::requireFullTunnel)
            val scan = Manual.parseServer(text.trim()).wg!!
            assertEquals(scan, Manual.parseServers(text, emptyList()).single().server?.wg)
            assertEquals(file, scan.copy(name = "Office"))
            assertEquals(if (text == wg) "WireGuard" else "AmneziaWG", scan.protocol)
            assertEquals("office.example:51820", scan.endpoint)
        }
    }

    @Test fun pastedConfigsNeedTheSameFullTunnelAsFiles() {
        val text = conf(allowed = "10.0.0.0/8")
        val why = runCatching { Manual.parseServer(text) }.exceptionOrNull()?.message.orEmpty()
        assertTrue("only reaches" in why)
        assertEquals(why, runCatching { Manual.parseWg(text, "Office") }.exceptionOrNull()?.message)
        val link = "trojan://password@server.example:443"
        assertEquals(Manual.parseRelay(link), Manual.parseServer(link).relay)
    }

    private fun amneziaKey(json: String, size: Int = json.toByteArray().size): String {
        val bytes = ByteArrayOutputStream()
        bytes.write(ByteBuffer.allocate(4).putInt(size).array())
        DeflaterOutputStream(bytes).use { it.write(json.toByteArray()) }
        return "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes.toByteArray())
    }

    private fun container(type: String, text: String) = buildJsonObject {
        put("container", "amnezia-$type")
        putJsonObject(if (type == "awg2") "awg" else type) {
            put("last_config", buildJsonObject { put("config", text) }.toString())
        }
    }

    private fun rejection(input: String): String {
        val error = runCatching { Manual.parseServer(input) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        val message = app.unbraid.ui.problem(error!!)
        assertFalse("never-show" in message || input in message)
        return message
    }

    @Test fun amneziaKeyUsesTheDefaultConnectionAndItsNativeEndpoint() {
        val text = conf(endpoint = "office.example:51820", extra = "Jc = 0\nI2 =\nDNS = \$PRIMARY_DNS, \$SECONDARY_DNS")
        val expected = WgConf.parse(text.replace("\$PRIMARY_DNS, \$SECONDARY_DNS", "192.0.2.1, 192.0.2.2"), "Office")
        val wg = container("wireguard", conf())
        for (type in listOf("awg", "awg2")) {
            val awg = container(type, text)
            val link = amneziaKey("""
                {"hostName":"admin.example","description":"Office 🏠","dns1":"192.0.2.1","dns2":"192.0.2.2",
                 "defaultContainer":"amnezia-$type","containers":[$wg,$awg],
                 "userName":"never-show","password":"never-show","server_priv_key":"never-show"}
            """.trimIndent())
            assertTrue(Manual.isWgConfig(link))
            assertEquals(expected, Manual.parseWg("\uFEFF$link\n", "Office"))
            assertEquals(expected, Manual.parseServer(" $link ").wg!!.copy(name = "Office"))
        }
        val link = amneziaKey("""{"containers":[{"container":"amnezia-dns"},$wg]}""")
        assertEquals(WgConf.parse(conf(), ""), Manual.parseServer(link).wg)
        assertEquals(Manual.parseServer(link), Manual.parseServers("\n$link\n", emptyList()).single().server)
        val broken = link.chunked(80).joinToString("\n")
        assertEquals("Invalid Amnezia key", runCatching { Manual.parseServers(broken, emptyList()) }.exceptionOrNull()?.message)
    }

    @Test fun anAmneziaKeyCanHoldTheConfigItself() {
        fun link(text: String) = "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())
        val text = conf(endpoint = "office.example:51820", extra = "Jc = 3\nJmin = 12\nJmax = 80\nMTU = 1360\n# Office")
        assertEquals(WgConf.parse(text, ""), Manual.parseServer(link(text)).wg)
        assertTrue("only reaches" in rejection(link(conf(allowed = "10.0.0.0/8"))))
        assertTrue("PrivateKey" in rejection(link(conf(private = "never-show"))))
        // One client with two addresses copies as two keys.
        val rows = Manual.parseServers("${link(text)}\n${link(text)}\ntrojan://password@server.example:443", emptyList())
        assertEquals(listOf("Import this Amnezia key on its own", "Import this Amnezia key on its own", null), rows.map { it.problem })
    }

    @Test fun amneziaKeysCheckDnsAndTheWholeTunnelBeforePreview() {
        fun link(text: String) = amneziaKey("""{"dns1":"never-show","containers":[${container("awg", text)}]}""")
        assertTrue("dns1" in rejection(link(conf(extra = "DNS = \$PRIMARY_DNS"))))
        assertTrue("dns2" in rejection(link(conf(extra = "DNS = \$SECONDARY_DNS"))))
        assertTrue("only reaches" in rejection(link(conf(allowed = "10.0.0.0/8"))))
        assertTrue("RelayKey" in rejection(link(conf(extra = "RelayKey = never-show"))))
        assertTrue("PrivateKey" in rejection(link(conf(private = "never-show"))))
        val a = container("awg", conf(extra = "Jc = 0"))
        val b = container("wireguard", conf())
        assertTrue("several" in rejection(amneziaKey("""{"containers":[$a,$b]}""")))
        assertTrue("several" in rejection(amneziaKey("""{"defaultContainer":"amnezia-awg","containers":[$a,$a]}""")))
    }

    @Test fun amneziaServerAccessAndServiceKeysStayOutOfThePreview() {
        val admin = """{"hostName":"admin.example","userName":"root","password":"never-show","containers":[{"container":"amnezia-awg","awg":{}}]}"""
        for (json in listOf(admin, """{"hostName":"admin.example","server_priv_key":"never-show"}""")) {
            val why = rejection(amneziaKey(json))
            assertTrue("access to the server" in why && "one connection" in why)
        }
        val wg = container("wireguard", conf())
        for (field in listOf("api_key", "auth_data", "api_config", "api_endpoint")) {
            assertTrue("API" in rejection(amneziaKey("""{"$field":"never-show","containers":[$wg]}""")))
        }
        for (version in 1..2) assertTrue("API" in rejection(amneziaKey("""{"config_version":$version,"containers":[$wg]}""")))
        assertTrue("backup" in rejection(amneziaKey("""{"Servers/serversList":[],"containers":[$wg]}""")))
        for ((type, name) in listOf("openvpn" to "OpenVPN", "xray" to "Xray", "openvpn-cloak" to "Cloak", "ipsec" to "IPsec")) {
            val json = """{"defaultContainer":"amnezia-$type","containers":[{"container":"amnezia-$type"},$wg]}"""
            assertTrue(name in rejection(amneziaKey(json)))
        }
        assertTrue("no client config" in rejection(amneziaKey("""{"containers":[{"container":"amnezia-awg"}]}""")))
    }

    @Test fun amneziaQrPartsAskForTextOrAConfigFile() {
        val part = ByteBuffer.allocate(11).putShort(1984).put(byteArrayOf(2, 0)).putInt(3).put(byteArrayOf(1, 2, 3)).array()
        val why = rejection(Base64.getUrlEncoder().withoutPadding().encodeToString(part))
        assertTrue("Amnezia QR" in why && "text" in why && ".conf" in why)
    }

    @Test fun amneziaRejectsBadLengthsBrokenCompressionAndMalformedJsonWithoutQuotingTheKey() {
        val json = """{"containers":[${container("wireguard", conf())}]}"""
        val link = amneziaKey(json)
        val broken = """{"containers":[{"container":"amnezia-awg","awg":{"last_config":"{never-show"}}]}"""
        val large = " ".repeat(65_536) + json
        for (input in listOf("vpn://never-show!", "vpn://AQ", link.dropLast(5), link + "AAAA",
            amneziaKey(json, -1), amneziaKey(json, json.length - 1), amneziaKey(json, json.length + 1),
            amneziaKey(large), amneziaKey(large, 100), amneziaKey("{never-show"), amneziaKey(broken))) {
            assertEquals("Invalid Amnezia key", rejection(input))
        }
    }

    @Test fun wireguardAddressesAreChecked() {
        for (bad in listOf("300.1.1.1/32", "10.0.0.2/99", "10.0.0.2/33", "10.0.0.x", "10.0.0.2/32, 1.2.3.999")) assertEquals("Invalid Address in the config", refused(conf(address = bad)))
        assertEquals(listOf("10.0.0.2/32", "10.1.0.5/24"), WgConf.parse(conf(address = "10.0.0.2, 10.1.0.5/24, fd00::2/64"), "x").address)
    }

    @Test fun wireguardOtherFieldsAreChecked() {
        assertEquals("Endpoint needs a host and a port", refused(conf(endpoint = "203.0.113.1:0")))
        assertEquals("Endpoint needs a host and a port", app.unbraid.ui.problem(IllegalArgumentException("Endpoint needs a host and a port")))
        assertEquals("Endpoint has an invalid host", refused(conf(endpoint = "bad host:51820")))
        assertEquals("Endpoint has an invalid host", refused(conf(endpoint = ":51820")))
        WgConf.parse(conf(endpoint = "[2001:db8::1]:51820"), "x")
        WgConf.parse(conf(endpoint = "vpn.example.net:51820"), "x")
        for (good in listOf("203.0.113.1:51820", "[::1]:1", "[::ffff:192.0.2.1]:443", "[2001:db8:0:0:0:0:0:1]:51820", "x:1", "a-1.b_c.example.:65535"))
            WgConf.parse(conf(endpoint = good), "x")
        for (bad in listOf("51820", "[2001:db8::1]", "[2001:db8::1]51820", "203.0.113.1:+51", "203.0.113.1:"))
            assertEquals(bad, "Endpoint needs a host and a port", refused(conf(endpoint = bad)))
        for (bad in listOf("[2001:db8:::1]:51820", "[1:2:3:4:5:6:7:8:9]:1", "[fe80::1%wlan0]:1", "[::1.2.3.999]:1", "[]:1", "999.1.2.3:51820", "1.2.3:51820",
            "-a.example:1", "a..example:1", "a/b:1", "2001:db8::1:51820"))
            assertEquals(bad, "Endpoint has an invalid host", refused(conf(endpoint = bad)))
        assertEquals("Invalid AllowedIPs range in the config", refused(conf(allowed = "0.0.0.0/0, 10.0.0.0/40")))
        // A word pasted into the wrong line is never shown back.
        assertEquals("Invalid AllowedIPs range in the config", refused(conf(allowed = "0.0.0.0/0, rosebud")))
        // Keys are named by field and never quoted.
        val secret = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9v" // right shape, not a key (33 bytes)
        for (bad in listOf(secret, key.dropLast(2) + "!=")) {
            val m = refused(conf(private = bad)); assertEquals("Invalid PrivateKey in the config", m); assertFalse(bad in m)
        }
        assertEquals("Invalid PublicKey in the config", refused(conf(public = "short")))
        assertEquals("Invalid PresharedKey in the config", refused(conf(extra = "").replace("[Peer]", "[Peer]\nPresharedKey = nope")))
        // A DNS entry the engine can't take is left out, not passed on.
        assertEquals(listOf("1.1.1.1"), WgConf.parse(conf(extra = "DNS = 1.1.1.1, 1.2.3.999, 9.9.9.9/8, corp.example"), "x").dns)
    }

    private val ovpn = "client\ndev tun\nremote 203.0.113.1 1194\nremote-cert-tls server\n"
    private fun ovpnWith(ca: String) = "$ovpn<ca>\n$ca\n</ca>\n"

    @Test fun pemScanIsLinear() {
        // 64 KB of BEGIN lines that never close, then one real certificate.
        val noise = "-----BEGIN CERTIFICATE-----\n".repeat(64 * 1024 / 28)
        val real = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
        val t0 = System.nanoTime()
        val found = Manual.pemBlocks(noise + real)
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertEquals(listOf(real), found.map { it.substring(it.lastIndexOf("-----BEGIN")) })
        assertTrue("took $ms ms", ms < 200)
        val t1 = System.nanoTime()
        try { Manual.parseOvpn(ovpnWith(noise), "x", "u", "p"); fail("accepted") } catch (e: IllegalArgumentException) { assertEquals("The <ca> block is empty or malformed", e.message) }
        assertTrue("parse took ${(System.nanoTime() - t1) / 1_000_000} ms", (System.nanoTime() - t1) / 1_000_000 < 500)
        // Many different labels, and many closed pairs, stay fast too.
        val labels = (1..2000).joinToString("\n") { "-----BEGIN L$it-----" }
        val t2 = System.nanoTime(); Manual.pemBlocks(labels + "\n" + labels.replace("BEGIN", "END")); assertTrue((System.nanoTime() - t2) / 1_000_000 < 500)
        val pairs = "-----BEGIN A-----\nx\n-----END A-----\n".repeat(2000)
        val t3 = System.nanoTime(); assertEquals(2000, Manual.pemBlocks(pairs).size); assertTrue((System.nanoTime() - t3) / 1_000_000 < 500)
    }

    @Test fun pemScanMatchesTheOldPattern() {
        val old = Regex("-----BEGIN ([A-Za-z0-9 ]+)-----[\\s\\S]*?-----END \\1-----")
        for (t in listOf(
            "-----BEGIN A-----\nx\n-----END A-----", "-----BEGIN A-----\n-----BEGIN B-----\nx\n-----END B-----", "-----BEGIN A-----\nx\n-----END B-----",
            "-----BEGIN A-----\n-----BEGIN A-----\nx\n-----END A-----\n-----END A-----", "-----BEGIN A B-----x-----END A B-----junk-----BEGIN C-----y-----END C-----",
            "-----BEGIN A-----\n-----END A-----\n-----BEGIN A-----\n-----END A-----", "-----BEGIN -----\n-----END -----", "-----BEGIN A----\n-----END A-----", "",
        )) assertEquals(t, old.findAll(t).map { it.value }.toList(), Manual.pemBlocks(t))
    }

    @Test fun serverNamesAreCleaned() {
        val long = "a" + "\u0301".repeat(12)
        assertEquals(long.repeat(19), Manual.cleanName(long.repeat(30), 40))
        assertEquals("ab", Manual.cleanName("\u202Ea\nb\u200F ", 40))
        // 39 letters then a family emoji (several code points) then more: the cut is before or after it, never inside.
        val cut = Manual.cleanName("a".repeat(39) + "\uD83D\uDC68\u200D\uD83D\uDC69\u200D\uD83D\uDC67bcd", 40)
        assertEquals("a".repeat(39) + "\uD83D\uDC68\u200D\uD83D\uDC69\u200D\uD83D\uDC67", cut)
        assertEquals("a".repeat(39) + "\uD83D\uDE00", Manual.cleanName("a".repeat(39) + "\uD83D\uDE00" + "z", 40))
        val ss = Manual.parseSs("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdw@h.example:8388#%E2%80%AEevil%0Aname")
        assertEquals("evilname", ss.name)
    }

    @Test fun importMessagesNeverQuoteTheFile() {
        val secret = "hunter2hunter2hunter2"
        fun msg(text: String) = try { Manual.parseOvpn(text, "x", "u", "p"); fail("accepted"); "" } catch (e: IllegalArgumentException) { e.message.orEmpty() }
        assertEquals("Invalid remote port", msg("client\ndev tun\nremote h $secret\n"))
        assertEquals("Unsupported protocol (use udp or tcp)", msg("client\ndev tun\nproto $secret\nremote h 1\n"))
        assertEquals("Invalid port", msg("client\ndev tun\nport $secret\nremote h\n"))
        assertTrue(secret !in msg("client\ndev tun\nremote h 1\ncipher $secret\n"))
        assertTrue(secret !in msg("client\ndev tun\nremote h 1\n$secret abc\n"))
        assertEquals("Unsupported OpenVPN option at line 4", msg("client\ndev tun\nremote h 1\nPass1234Word abc\n"))
        assertEquals("Unsupported OpenVPN option at line 4", msg("client\ndev tun\nremote h 1\nfrobnicate abc\n"))
        // A lowercase password or recovery word on a line of its own looks like an option name: it is never shown.
        for (word in listOf("rosebud", "correct-horse-battery")) {
            assertEquals("Unsupported OpenVPN option at line 4", msg("client\ndev tun\nremote h 1\n$word\n"))
            assertEquals("Unterminated block at line 4", msg("client\ndev tun\nremote h 1\n<$word>\nabc\n"))
            assertEquals("Unsupported OpenVPN block at line 4", msg("client\ndev tun\nremote h 1\n<$word>\nabc\n</$word>\n"))
        }
        // A name taken from the host (no fragment, no typed name) has no direction-override character: such a host is refused.
        assertEquals("The link has an invalid server host", try { Manual.parseSs("ss://aes-256-gcm:pw@\u202Ehost.invalid:8388"); "" } catch (e: IllegalArgumentException) { e.message })
        assertEquals("host.invalid", Manual.parseSs("ss://aes-256-gcm:pw@host.invalid:8388").name)
        assertEquals("evil", Manual.parseSs("ss://aes-256-gcm:pw@host.invalid:8388", "\u202Eevil").name)
        for (link in listOf("ss://$secret:pw@h.example:8388", "ss://aes-256-gcm:pw@h.example:8388/?plugin=$secret")) {
            val m = try { Manual.parseSs(link); fail("accepted"); "" } catch (e: IllegalArgumentException) { e.message.orEmpty() }
            assertTrue(m, secret !in m)
        }
    }
}
