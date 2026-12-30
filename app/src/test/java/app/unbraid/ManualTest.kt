package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Http
import app.unbraid.data.Manual
import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.WgConf
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.retryNeeded
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.util.Base64

class ManualTest {
    private val pretty = Json { prettyPrint = true }

    private fun fixture(name: String) = javaClass.getResource("/ovpn/$name")!!.readText()

    private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content
    private fun JsonObject.obj(k: String) = this.getValue(k).jsonObject
    private fun JsonObject.strings(k: String) = getValue(k).jsonArray.map { it.jsonPrimitive.content }

    /** The smallest full sing-box config that routes everything through [tag]; checked with `sing-box check` after the run. */
    private fun write(file: String, tag: String, endpoint: JsonObject? = null, outbound: JsonObject? = null) {
        val cfg = buildJsonObject {
            putJsonObject("log") { put("level", "info") }
            if (endpoint != null) putJsonArray("endpoints") { add(endpoint) }
            putJsonArray("outbounds") {
                add(buildJsonObject { put("type", "direct"); put("tag", "direct") })
                outbound?.let { add(it) }
            }
            putJsonObject("route") { put("final", tag) }
        }
        File("build/manual").apply { mkdirs() }.resolve("$file.json").writeText(pretty.encodeToString(JsonObject.serializer(), cfg))
    }

    private fun ovpn(file: String, text: String, user: String = "u", pass: String = "p"): JsonObject {
        val p = Manual.parseOvpn(text, file, user, pass)
        assertEquals(text, p.config)
        return Manual.ovpnEndpoint("ovpn-$file", p).also { write(file, "ovpn-$file", endpoint = it) }
    }

    private fun rejects(why: String, block: () -> Unit) {
        try { block() } catch (e: IllegalArgumentException) { assertTrue("'${e.message}' should mention '$why'", e.message!!.contains(why, ignoreCase = true)); return }
        fail("expected rejection mentioning '$why'")
    }

    private val id = "12345678-1234-4234-8234-1234567890ab"
    private val vless = "vless://$id@192.0.2.1:443?encryption=none&sni=server.test"

    // Every link accepted below must carry the whole profile to another phone.
    private fun relay(link: String) = Manual.parseRelay(link).also {
        assertEquals(it, Manual.parseRelay(Manual.serverLink(OwnServer("", relay = it))))
    }

    private fun servers(text: String, saved: List<OwnServer>) = Manual.parseServers(text, saved).also { lines ->
        for (s in saved + lines.mapNotNull { it.server }) {
            if (!s.keyless && s.ss == null) assertEquals(s.copy(id = ""), Manual.parseServer(Manual.serverLink(s)))
        }
    }

    private fun shadowsocks(link: String, name: String = "") = Manual.parseSs(link, name).also {
        assertTrue(it == Manual.parseSs(Manual.serverLink(OwnServer("", ss = it))))
    }

    @Test fun sharingEscapesThePasswordPathAndNameSeparately() {
        val link = "trojan://a%40b%3Ac%2B%23@[2001:db8::1]:443?type=ws&path=%2Fa%20b%2B%26%3D#Caf%C3%A9%20%23%2B"
        assertTrue(link == Manual.serverLink(OwnServer("s", relay = relay(link))))
    }

    @Test fun aVmessUriWithoutATransportKeepsItsEncryption() {
        val p = relay("vmess://$id@server.test:443?security=tls&encryption=aes-128-gcm")
        assertEquals("aes-128-gcm", p.options["scy"])
    }

    @Test fun sharingUsesVmessJsonAndSip002UserInfo() {
        val p = relay("vmess://$id@server.test:443?security=tls&type=grpc&serviceName=test&mode=gun")
        val body = Manual.serverLink(OwnServer("s", relay = p)).removePrefix("vmess://")
        val json = Json.parseToJsonElement(String(Base64.getDecoder().decode(body), Charsets.UTF_8)).jsonObject
        assertEquals("grpc", json.str("net"))
        assertEquals("test", json.str("path"))
        assertEquals("tls", json.str("tls"))
        val plain = shadowsocks("ss://2022-blake3-aes-128-gcm:${Http.enc(key16)}@server.test:443")
        assertTrue(Manual.serverLink(OwnServer("s", ss = plain)).startsWith("ss://2022-blake3-aes-128-gcm:${Http.enc(key16)}@"))
        val old = shadowsocks("ss://aes-128-gcm:pw@server.test:443")
        assertTrue(Manual.serverLink(OwnServer("s", ss = old)).startsWith("ss://YWVzLTEyOC1nY206cHc@"))
    }

    @Test fun sharingRefusesMissingKeysAndNamesTheFieldItCannotCarry() {
        val p = relay("trojan://private-pass@server.test:443")
        rejects("config") { Manual.serverLink(OwnServer("s", relay = p.withoutSecrets(), keyless = true)) }
        rejects("no link") { Manual.serverLink(OwnServer("s", ovpn = OvpnProfile("Work", ""))) }
        rejects("name") { Manual.serverLink(OwnServer("s", relay = p.copy(name = "private-pass"))) }
        val unsupported = p.copy(options = mapOf("extra" to "private-value"))
        val error = runCatching { Manual.serverLink(OwnServer("s", relay = unsupported)) }.exceptionOrNull()
        assertEquals("Unsupported extra in the server link", error?.message)
    }

    @Test fun transportAndSecurityErrorsComeBeforeCredentials() {
        rejects("For XHTTP, use a separate proxy app through Proxy server.") {
            Manual.parseRelay("trojan://demo@edge.test:443?type=xhttp&insecure=1")
        }
        rejects("Unsupported headerType") { Manual.parseRelay("$vless&headerType=http&insecure=1") }
        rejects("insecure isn't supported") { Manual.parseRelay("vmess://bad@edge.test:443?insecure=1&security=none") }
        rejects("Trojan security must be TLS or REALITY") { Manual.parseRelay("trojan://@edge.test:443?security=none") }
    }

    @Test fun aPasswordEndingInAColonKeepsTheNameWhenShared() {
        for (scheme in listOf("anytls", "hy2")) {
            val link = "$scheme://demo%3A@edge.test"
            val p = relay("$link#Office")
            assertEquals("Office", p.name)
            assertEquals(p.kind, Manual.parseRelay("$link#demo%3A").name)
            val renamed = p.copy(name = "Work")
            assertEquals(renamed, Manual.parseRelay(Manual.serverLink(OwnServer("", relay = renamed))))
        }
    }

    @Test fun tuicV5KeepsBothCredentialsAndQuicOptions() {
        val link = "tuic://$id:p%40ss%3A%2B@192.0.2.1:443?alpn=h3&congestion_control=bbr&sni=server.example&udp_relay_mode=quic"
        val p = relay("$link#Home")
        assertEquals("$link#Home", Manual.serverLink(OwnServer("", relay = p)))
        assertEquals("TUIC", p.kind)
        assertEquals("QUIC", p.transport)
        assertTrue(Manual.fingerprints(p).isEmpty())
        assertFalse(Manual.canSplit(p))
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"tuic","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","password":"p@ss:+","congestion_control":"bbr","udp_relay_mode":"quic",
            "tls":{"enabled":true,"server_name":"server.example","alpn":["h3"]}}"""), out)
        write("tuic", "r-a", outbound = out)
        val simple = "tuic://$id:demo@[2001:db8::1]:443"
        val rows = Manual.parseServers("$simple\n$simple?congestion_control=cubic&udp_relay_mode=native&alpn=h3&allow_insecure=0&disable_sni=0", emptyList(), true)
        assertEquals(listOf(null, "Same as line 1"), rows.map { it.problem })
        assertEquals("true", Manual.relayOutbound("", relay("$simple?udp_over_stream=true")).str("udp_over_stream"))
        for (secret in listOf(id, id.replace("-", ""), "demo")) assertEquals("TUIC", relay("$simple#$secret").name)
    }

    @Test fun tuicRefusesUnknownParametersAndUncheckedCertificatesByName() {
        for (login in listOf("token", "bad:secret", id, "$id:")) rejects("UUID") { Manual.parseRelay("tuic://$login@server.example:443") }
        val link = "tuic://$id:private-pass@server.example:443"
        for (bad in listOf("insecure=1", "allow_insecure=true", "allowInsecure=1", "alpn=,", "disable_sni=1",
            "fp=chrome", "udp_relay_mode=other", "congestion_control=other", "udp_over_stream=1&udp_relay_mode=native",
            "udp_over_stream=other", "extra=private-value", "flag", "unknown=", "sni=a&sni=b")) {
            val message = runCatching { Manual.parseRelay("$link?$bad") }.exceptionOrNull()!!.message!!
            assertTrue(bad.substringBefore('=') in message)
            assertFalse("private" in message || id in message)
        }
    }

    @Test fun aSingleHysteria2PortDoesNotStartPortHopping() {
        for (host in listOf("edge.test", "[2001:db8::1]")) {
            val link = "hy2://demo@$host"
            val single = relay("$link:8443")
            for (range in listOf("8443-8443", "8443:8443")) {
                assertEquals(single, relay("$link:$range"))
                assertEquals(single, relay("$link:443?mport=$range"))
            }
        }
    }

    @Test fun zeroHysteria2RatesMatchASavedServerWithoutRates() {
        val link = "hy2://demo@edge.test"
        val rows = servers("$link?upmbps=0&downmbps=0\n$link?upmbps=10", listOf(Manual.parseServer(link)))
        assertEquals(listOf("Already saved", null), rows.map { it.problem })
    }

    @Test fun hysteria2KeepsUserAndPasswordAndHopsOnlyOnTheListedPorts() {
        val link = "hy2://test:local%2Bauth@192.0.2.1:443,5000-6000/?sni=server.test&obfs=salamander&obfs-password=cover%2Btest#Home%20VPN"
        val p = relay(link)
        assertEquals("Home VPN", p.name)
        assertEquals("Hysteria2", p.kind)
        assertEquals("QUIC", p.transport)
        assertEquals("TLS · Salamander", p.security)
        assertEquals("443,5000-6000", p.portText)
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"hysteria2","tag":"r-a","server":"192.0.2.1","server_ports":["443:443","5000:6000"],
            "password":"test:local+auth","tls":{"enabled":true,"server_name":"server.test"},"obfs":{"type":"salamander","password":"cover+test"}}"""), out)
        write("hysteria2", "r-a", outbound = out)
        for (secret in listOf("local+auth", "cover+test")) assertEquals(p.kind, Manual.parseRelay(link.substringBefore('#') + "#Home-$secret").name)
        val rows = Manual.parseServers("$link\n${link.replace("hy2:", "hysteria2:")}\n${link.replace("cover", "other")}", emptyList())
        assertEquals(listOf(null, "Same as line 1", null), rows.map { it.problem })
        rejects("ports") { Manual.relayOutbound("a", p.copy(ports = "8443,5000-6000")) }
        rejects("obfs") { Manual.relayOutbound("a", p.copy(options = p.options + ("obfs" to "unknown"))) }
    }

    @Test fun anyTlsChecksTheCertificateAndDefaultsToPort443() {
        val p = relay("anytls://test%3Alocal%2Bauth@192.0.2.1/?sni=server.test&insecure=0#Office")
        assertEquals("Office", p.name)
        assertEquals("AnyTLS", p.kind)
        assertEquals("TCP", p.transport)
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"anytls","tag":"r-a","server":"192.0.2.1","server_port":443,
            "password":"test:local+auth","tls":{"enabled":true,"server_name":"server.test"}}"""), out)
        write("anytls", "r-a", outbound = out)
        val ip = relay("anytls://test@[2001:db8::1]:8443?sni=192.0.2.1")
        assertEquals(8443, ip.port)
        assertEquals("192.0.2.1", Manual.relayOutbound("a", ip).obj("tls").str("server_name"))
    }

    @Test fun threeXUiKeepsGeckoPacketSizesAndThePortList() {
        val p = relay("hysteria2://test@192.0.2.1:443?alpn=h3&fp=&maxPacketSize=1100&minPacketSize=600" +
            "&mport=5000-5010%2C8443&obfs=gecko&obfs-password=cover&security=tls&sni=server.test#Home%20VPN")
        assertEquals("Home VPN", p.name)
        assertEquals("TLS · Gecko", p.security)
        assertEquals("5000-5010,8443", p.portText)
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"hysteria2","tag":"r-a","server":"192.0.2.1","server_ports":["5000:5010","8443:8443"],
            "password":"test","tls":{"enabled":true,"server_name":"server.test"},
            "obfs":{"type":"gecko","password":"cover","min_packet_size":600,"max_packet_size":1100}}"""), out)
        write("hysteria2-gecko", "r-a", outbound = out)
    }

    @Test fun sUiKeepsHysteria2RatesAndAnyTlsBrowserSettings() {
        val hy = relay("hysteria2://test@192.0.2.1:443?downmbps=80&upmbps=20&security=tls&fp=chrome&sni=server.test" +
            "&alpn=h3&obfs=salamander&obfs-password=cover&fastopen=1&mport=5000:5010,8443#Home")
        val out = Manual.relayOutbound("r-a", hy)
        assertEquals("5000-5010,8443", hy.portText)
        assertEquals("80", out.str("down_mbps"))
        assertEquals("20", out.str("up_mbps"))
        assertEquals(setOf("enabled", "server_name"), out.obj("tls").keys)
        write("hysteria2-rates", "r-a", outbound = out)
        val any = relay("anytls://test%3Apass@192.0.2.1:443?security=tls&fp=chrome&sni=server.test&alpn=h2,http/1.1#Work")
        val tcp = Manual.relayOutbound("r-a", any)
        assertEquals("test:pass", tcp.str("password"))
        assertEquals(Json.parseToJsonElement("""{"enabled":true,"server_name":"server.test","alpn":["h2","http/1.1"],
            "utls":{"enabled":true,"fingerprint":"chrome"}}"""), tcp.obj("tls"))
        write("anytls-utls", "r-a", outbound = tcp)
    }

    @Test fun hiddifyLinksMatchTheSameServersWithoutPanelDefaults() {
        val hy = relay("hy2://$id@edge.test:443,5000-5010/?sni=server.test&obfs=salamander&obfs-password=cover#Home")
        assertEquals("443,5000-5010", hy.portText)
        val old = relay("hysteria2://$id@edge.test:443?hiddify=1&obfs=salamander&obfs-password=cover&sni=server.test#Home")
        assertEquals(old, hy.copy(ports = null))
        assertEquals(old.copy(port = 8443), relay("hy2://$id@edge.test:443?mport=8443&obfs=salamander&obfs-password=cover&sni=server.test#Home"))
        val any = relay("anytls://$id@edge.test:443/?sni=server.test&insecure=0#Work")
        assertEquals(Manual.parseRelay("anytls://$id@edge.test?sni=server.test#Work"), any)
        assertEquals(any, Manual.parseRelay("anytls://$id@edge.test?hiddify=1&sni=server.test&type=tcp&alpn=&headerType=none&security=tls#Work"))
    }

    @Test fun pasarGuardAndRemnawaveAcceptOnlyMasksThatRepeatTheLinkSettings() {
        val pg = "hysteria2://test:pass@edge.test:443?mports=20000-20010&fm=" +
            "%7B%22quicParams%22%3A%7B%22udpHop%22%3A%7B%22ports%22%3A%2220000-20010%22%2C%22interval%22%3A%2230%22%7D%7D%7D" +
            "&sni=server.test#Home"
        assertEquals(Manual.parseRelay("hy2://test:pass@edge.test:20000-20010?sni=server.test#Home"), Manual.parseRelay(pg))
        rejects("fm") { Manual.parseRelay(pg.replaceFirst("20000", "20001")) }
        rejects("fm") { Manual.parseRelay(pg.replace("30", "60")) }
        val rw = "hysteria2://test@edge.test:443/?obfs=salamander&obfs-password=cover&sni=server.test&fm=" +
            "%7B%22udp%22%3A%5B%7B%22type%22%3A%22salamander%22%2C%22settings%22%3A%7B%22password%22%3A%22cover%22%7D%7D%5D%7D#Work"
        assertEquals(Manual.parseRelay(rw.substringBefore("&fm=") + "#Work"), Manual.parseRelay(rw))
        assertEquals("Work", Manual.parseRelay("$rw?serverDescription=SG9tZQ==").name)
        rejects("fm") { Manual.parseRelay(rw.replaceFirst("cover", "other")) }
        rejects("fm") { Manual.parseRelay(rw.replace("salamander%22", "other%22")) }
    }

    @Test fun hysteria2AndAnyTlsRefuseUncheckedCertificatesAndUnusedOptionsByName() {
        for (scheme in listOf("anytls", "hysteria2", "hy2")) {
            val base = "$scheme://private-auth@[2001:db8::1]"
            val p = Manual.parseRelay(base)
            assertEquals(443, p.port)
            assertEquals("2001:db8::1", Manual.relayOutbound("a", p).obj("tls").str("server_name"))
            for (bad in listOf("insecure=1", "insecure=0&insecure=1", "allowInsecure=true", "pinSHA256=private-pin", "sni=%00",
                "obfs=private-mode", "obfs-password=private-key", "type=ws", "host=ignored", "path=/", "alpn=,", "ech=private-data",
                "security=none", "security=reality", "fp=private-mode", "pcs=private-pin", "vcn=private-host", "disable_sni=1",
                "allow_insecure=1", "udp=0", "fm=private-data")) {
                val why = runCatching { Manual.parseRelay("$base?$bad") }.exceptionOrNull()!!.message!!
                assertTrue(bad.substringBefore('=') in why)
                assertFalse("private" in why)
            }
            rejects("password") { Manual.parseRelay("$scheme://%00@server.test") }
            rejects("port") { Manual.parseRelay("$base:65536") }
        }
        val hy = "hy2://test@server.test"
        assertEquals(Manual.parseRelay(hy), Manual.parseRelay("$hy?fastopen=0&security=tls&insecure=0&fp=&alpn=h3&udp=1"))
        assertEquals(Manual.parseRelay(hy), Manual.parseRelay("$hy?fp=hellochrome_133"))
        for (bad in listOf("alpn=h2", "up=20", "down=80", "upmbps=-1", "downmbps=fast", "fastopen=2",
            "mport=20-10", "mports=0", "mport=443&mports=8443")) {
            rejects(bad.substringBefore('=')) { Manual.parseRelay("$hy?$bad") }
        }
        rejects("mport") { Manual.parseRelay("$hy:443,8443?mport=5000") }
        rejects("minPacketSize") { Manual.parseRelay("$hy?obfs=gecko&obfs-password=cover&minPacketSize=1300") }
        rejects("maxPacketSize") { Manual.parseRelay("$hy?obfs=salamander&obfs-password=cover&maxPacketSize=900") }
        rejects("fastopen") { Manual.parseRelay("anytls://test@server.test?fastopen=1") }
        rejects("alpn") { Manual.parseRelay("anytls://test@server.test?fp=android&alpn=h2") }
        rejects("obfs-password") { Manual.parseRelay("hy2://test@server.test?obfs=salamander") }
        val hidden = "hy2://user:private@server.test?obfs=salamander&obfs-password=cover"
        for (key in listOf("private", "cover")) {
            rejects("Unsupported parameter") { Manual.parseRelay("$hidden&$key=value") }
            rejects("Repeated parameter") { Manual.parseRelay("$hidden&$key=value&$key=value") }
        }
        rejects("port") { Manual.parseRelay("anytls://test@server.test:1-2") }
        for (ports in listOf("0-10", "20-10", "443,1-65536", "443,", "1--2", "1-65535,1")) {
            rejects("port") { Manual.parseRelay("hy2://test@server.test:$ports") }
        }
    }

    @Test fun theEditorOffersOnlyFingerprintsTheLinkCanUse() {
        val vision = relay("$vless&security=reality&flow=xtls-rprx-vision&pbk=${"A".repeat(43)}")
        val choices = Manual.fingerprints(vision)
        assertTrue("firefox" in choices && "android" !in choices && "360" !in choices && "unsafe" !in choices)
        rejects("fp") { Manual.parseRelay("$vless&security=reality&pbk=${"A".repeat(43)}&fp=360") }
        val changed = vision.withFingerprint("firefox")
        assertEquals(changed, relay(Manual.serverLink(OwnServer("", relay = changed))))
        assertEquals("firefox", Manual.relayOutbound("", changed).obj("tls").obj("utls").str("fingerprint"))
        val any = relay("anytls://demo@server.example?alpn=h2")
        assertEquals(any, any.withFingerprint("chrome").withFingerprint("unsafe"))
        assertFalse("android" in Manual.fingerprints(any))
        assertFalse("randomized" in Manual.fingerprints(relay("$vless&security=tls&type=grpc")))
        assertTrue(Manual.fingerprints(relay("hy2://demo@server.example")).isEmpty())
    }

    @Test fun splittingNeedsOrdinaryTlsWithAServerName() {
        for (link in listOf("$vless&security=tls", "anytls://demo@server.example", "trojan://demo@server.example:443?fp=unsafe")) {
            val p = relay(link)
            assertTrue(Manual.canSplit(p))
            val tls = Manual.relayOutbound("", p).obj("tls")
            assertFalse("fragment" in tls || "record_fragment" in tls)
            for (mode in listOf("fragment", "record_fragment")) {
                val split = p.copy(split = mode)
                assertEquals(tls + (mode to JsonPrimitive(true)), Manual.relayOutbound("", split).obj("tls"))
                assertEquals(p, Manual.parseRelay(Manual.serverLink(OwnServer("", relay = split))))
                assertNotEquals(Manual.linkKey(OwnServer("", relay = p)), Manual.linkKey(OwnServer("", relay = split)))
            }
            rejects("TLS records") { Manual.relayOutbound("", p.copy(split = "insecure")) }
        }
        for (link in listOf("$vless&security=reality&pbk=${"A".repeat(43)}", "hy2://demo@server.example",
            "trojan://demo@192.0.2.1:443", "anytls://demo@[2001:db8::1]:443")) {
            val p = relay(link)
            assertFalse(Manual.canSplit(p))
            rejects("ordinary TLS") { Manual.relayOutbound("", p.copy(split = "record_fragment")) }
        }
    }

    @Test fun multiplexIsLocalAndOptInForCompatibleLinksOnly() {
        for (link in listOf("$vless&security=tls", "vmess://$id@server.example:443?security=tls", "trojan://demo@server.example:443")) {
            val p = relay(link)
            assertFalse("multiplex" in Manual.relayOutbound("", p))
            assertTrue(p.canMux)
            for (mux in listOf("h2mux", "smux", "yamux")) {
                val on = p.copy(mux = mux)
                val out = Manual.relayOutbound("", on)
                assertEquals(Json.parseToJsonElement("""{"enabled":true,"protocol":"$mux"}"""), out["multiplex"])
                assertEquals(p, Manual.parseRelay(Manual.serverLink(OwnServer("", relay = on))))
                assertNotEquals(Manual.linkKey(OwnServer("", relay = p)), Manual.linkKey(OwnServer("", relay = on)))
            }
            rejects("multiplex") { Manual.relayOutbound("", p.copy(mux = "other")) }
        }
        for (link in listOf("$vless&security=tls&flow=xtls-rprx-vision-udp443", "hy2://demo@server.example",
            "tuic://$id:demo@server.example:443", "anytls://demo@server.example")) {
            val p = relay(link)
            assertFalse(p.canMux)
            rejects("multiplex") { Manual.relayOutbound("", p.copy(mux = "smux")) }
        }
        val ss = shadowsocks("ss://aes-128-gcm:demo@server.example:443")
        assertFalse("multiplex" in Manual.ssOutbound("", ss))
        assertEquals("yamux", Manual.ssOutbound("", ss.copy(mux = "yamux")).obj("multiplex").str("protocol"))
        assertEquals(ss, Manual.parseSs(Manual.serverLink(OwnServer("", ss = ss.copy(mux = "yamux")))))
    }

    @Test fun vlessRealityAndVision() {
        val key = "a".repeat(42) + "A"
        val p = relay("$vless&security=reality&flow=xtls-rprx-vision&pbk=$key&sid=1a2b3c4d&fp=chrome#private")
        assertEquals("private", p.name)
        assertEquals("VLESS", p.toString())
        assertEquals("REALITY · Vision", p.security)
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"vless","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"server.test",
            "utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"$key","short_id":"1a2b3c4d"}}}"""), out)
        write("vless-vision", "r-a", outbound = out)
        val udp = relay("$vless&security=reality&flow=xtls-rprx-vision-udp443&pbk=$key&sid=1a2b3c4d&fp=chrome")
        assertEquals("REALITY · Vision", udp.security)
        assertEquals(out, Manual.relayOutbound("r-a", udp))
        val grpc = relay("$vless&security=reality&type=grpc&serviceName=test&pbk=$key")
        assertEquals("chrome", Manual.relayOutbound("r-a", grpc).obj("tls").obj("utls").str("fingerprint"))
        assertEquals("VLESS", relay("$vless&security=reality&pbk=$key#Home-$key").name)
        rejects("fp") { Manual.parseRelay("$vless&security=reality&pbk=$key&fp=android") }
        rejects("REALITY") { Manual.parseRelay("$vless&security=reality&type=ws&pbk=$key") }
    }

    @Test fun shortRealityIdInANameMustBeAWholeWord() {
        val key = "a".repeat(42) + "A"
        val link = "$vless&security=reality&pbk=$key&sid=ab"
        assertEquals("VLESS", relay("$link#Abby%20(AB)").name)
        assertEquals("Abby", relay("$link#Abby").name)
        assertEquals("1ab2", relay("$link#1ab2").name)
    }

    @Test fun aShadowsocksTagThatRepeatsThePasswordIsNotShown() {
        val link = "ss://chacha20-ietf-poly1305:mockpass@server.test:443"
        assertEquals("Shadowsocks", shadowsocks("$link#HomeMOCKPASS").label)
        assertEquals("Home", shadowsocks("$link#Home").label)
    }

    @Test fun realityLinksFromPanelsAndAmnezia() {
        val key = "a".repeat(42) + "A"
        val base = "vless://$id@192.0.2.1:443?"
        val settings = "encryption=none&security=reality&flow=xtls-rprx-vision&sni=server.test&fp=firefox&pbk=$key&sid=1a2b3c4d"
        val amnezia = relay("$base$settings&spiderX=%2F#Home%20office")
        val panel = relay("$base$settings&type=tcp&spx=%2F123456789abcdef&support-x25519mlkem768=true#Home%20office")
        assertEquals("Home office", amnezia.name)
        assertEquals(amnezia.options + ("type" to "tcp"), panel.options)
        assertFalse("spiderX" in amnezia.options)
        assertEquals(Manual.relayOutbound("a", amnezia), Manual.relayOutbound("a", panel))
        val proposal = relay("$vless&security=reality&pbk=$key&sid=&pqv=&spx=&flow=&fp=&ech=&pcs=&vcn=")
        assertEquals(relay("$vless&security=reality&pbk=$key"), proposal)
        rejects("sni") { Manual.parseRelay("${base}security=reality&pbk=$key&sni=") }
        rejects("pbk") { Manual.parseRelay("$vless&security=reality&pbk=") }
        rejects("pqv") { Manual.parseRelay("$base$settings&pqv=private") }
        rejects("support-x25519mlkem768") { Manual.parseRelay("$base$settings&support-x25519mlkem768=false") }
        rejects("support-x25519mlkem768") { Manual.parseRelay("$base${settings.replace("firefox", "edge")}&support-x25519mlkem768=true") }
    }

    @Test fun vlessAcceptsExplicitXudpAsTheDefault() {
        val link = "$vless&security=tls"
        val explicit = "$link&packetEncoding=xudp"
        val plain = relay(link)
        val marked = relay(explicit)
        assertEquals(plain, marked)
        assertEquals(Manual.relayOutbound("a", plain), Manual.relayOutbound("a", marked))
        rejects("Repeated packetEncoding") { Manual.parseRelay("$explicit&packetEncoding=xudp") }
        for (value in listOf("", "packetaddr")) {
            rejects("packetEncoding") { Manual.parseRelay("$link&packetEncoding=$value") }
        }
        rejects("packetEncoding") { Manual.parseRelay("trojan://test@server.test:443?packetEncoding=xudp") }
        rejects("packetEncoding") { Manual.parseRelay("vmess://$id@server.test:443?security=tls&packetEncoding=xudp") }
    }

    @Test fun hiddifyMarkerIsOptionalOnServerUris() {
        for (link in listOf(
            "trojan://pass@192.0.2.1:443/?sni=server.test&security=tls&alpn=h2%2Chttp%2F1.1&type=tcp&headerType=none",
            "$vless&security=reality&pbk=${"a".repeat(42)}A&sid=1234&type=tcp&flow=xtls-rprx-vision"
        )) {
            val marked = link.replace("?", "?hiddify=1&")
            assertEquals(relay(link), relay(marked))
            rejects("hiddify") { Manual.parseRelay("$marked&hiddify=1") }
            rejects("hiddify") { Manual.parseRelay("$link&hiddify=2") }
            rejects("insecure") { Manual.parseRelay("$marked&insecure=true") }
        }
    }

    @Test fun oneLinkWithAUtf8Signature() {
        for (link in listOf("$vless&security=tls", "trojan://test@server.test:443",
            vmess("""{"add":"server.test","port":443,"id":"$id","tls":"tls"}"""))) {
            assertEquals(relay(link), relay("\uFEFF$link\r\n"))
            assertEquals(Manual.parseServer(link), servers("\uFEFF\r\n $link \r\n", emptyList()).single().server)
            rejects("one server link") { Manual.parseRelay("\uFEFF$link\r\n$link") }
        }
    }

    @Test fun aVmessNameInAnotherEncodingIsKeptWithoutItsBrokenLetterAndShares() {
        val p = Manual.parseRelay("vmess://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=ws#Caf%E9")
        assertEquals("Caf", p.name)
        assertEquals(p, Manual.parseRelay(Manual.serverLink(OwnServer("s1", relay = p))))
    }

    @Test fun serverLinksKeepGoodLinesAndExplainBadOnesByLineNumber() {
        val good = "$vless&security=tls#Office"
        val bad = "$vless&security=tls&allowInsecure=private-value#private-name"
        val other = "trojan://private-pass@other.test:443"
        val rows = servers("\uFEFF\r\n $good \r\n \t\r\n$bad\r\nvmess://!\r\n$other\r\n", emptyList())
        assertEquals(listOf(2, 4, 5, 6), rows.map { it.number })
        assertEquals(listOf(Manual.parseServer(good), null, null, Manual.parseServer(other)), rows.map { it.server })
        assertEquals(listOf(null, "allowInsecure isn't supported. Use a link with certificate checks.", "Can't decode the VMess link", null),
            rows.map { it.problem })
    }

    @Test fun savedAndRepeatedLinksUseTheSameServerSettingsEvenWithDifferentNames() {
        val link = "trojan://test@server.test:443"
        val other = "$link?type=ws"
        val saved = Manual.parseServer("$link#Old")
        val waiting = OwnServer("w", relay = relay(other).withoutSecrets(), keyless = true)
        val rows = servers("$link?type=tcp#New\n$other#Home\n\n$other&insecure=0#Office", listOf(saved, waiting))
        assertEquals(listOf("Already saved", null, "Same as line 2"), rows.map { it.problem })
        assertEquals(listOf("New", "Home", "Office"), rows.map { it.server?.name })
    }

    @Test fun differentServersWithTheSameNameAreNumberedInThePreview() {
        val name = "x".repeat(40)
        val links = (1..4).map { "trojan://test@server.test:$it" }
        val rows = servers("${links[0]}#$name\n${links[1]}#$name\n${links[2]}\n${links[3]}", listOf(Manual.parseServer("trojan://test@other.test:443")))
        assertTrue(rows.all { it.problem == null })
        assertEquals(listOf(name, "x".repeat(38) + " 2", "Trojan 2", "Trojan 3"), rows.map { it.server?.name })
    }

    @Test fun aBase64ListReadsLikeThePastedLinks() {
        val text = "trojan://test@server.test:443#Home\r\n$vless&security=tls"
        val encoded = Base64.getEncoder().encodeToString(text.toByteArray()).chunked(40).joinToString("\r\n")
        assertEquals(text.lines().map(Manual::parseServer), servers(encoded, emptyList()).map { it.server })
    }

    @Test fun onlyOneHttpsAddressCanStartASubscription() {
        val url = "https://panel.test/private-token"
        assertEquals("panel.test", Manual.subscription("\uFEFF\n $url \r\n")?.host)
        val mixed = "$url\n$vless&security=tls"
        assertNull(Manual.subscription(mixed))
        assertEquals("Enter a subscription address on its own.", Manual.parseServers(mixed, emptyList()).first().problem)
        val plain = "http://panel.test/private-token"
        assertNull(Manual.subscription(plain))
        rejects("need HTTPS") { Manual.parseServers(plain, emptyList()) }
        for (bad in listOf("https:///private", "https://private@panel.test", "https://panel.test:0", "https://panel.test:65536", "$url%")) {
            assertEquals("Check the HTTPS subscription address.", runCatching { Manual.subscription(bad) }.exceptionOrNull()?.message)
        }
        rejects("too long") { Manual.subscription(url + "a".repeat(8192)) }
    }

    @Test fun rowsThatAreNotServersHereSayWhatToDo() {
        val good = "trojan://test@server.test:443"
        val note = "trojan://1@18.32--2026.12.27.time:1832?sni=fake_ip_for_sub_link&security=tls#name%20%E2%8F%B3%203.1%2F50GB"
        val rows = servers("$note\nss://aes-256-cfb:pw@a.example:443\nwireguard://key@a.example:51820\nwg://key@a.example:51820\nother://a\n$good", emptyList())
        assertEquals(listOf("Hiddify's note about your plan, not a server", "Import this Shadowsocks link on its own",
            "Import this server's .conf file", "Import this server's .conf file",
            "Expected a VLESS, Trojan, VMess, Hysteria2, TUIC v5 or AnyTLS link", null), rows.map { it.problem })
    }

    @Test fun shadowrocketCarriesTwoLoginsInOneShadowsocksLink() {
        fun encode(s: String) = Base64.getEncoder().encodeToString(s.toByteArray())
        val account = "2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==@server.example:443"
        val json = """{"version":"3","host":"cover.example","password":"cover:pass"}"""
        val prefix = "ss://${encode(account)}?shadow-tls="
        val link = prefix + encode(json)
        val p = shadowsocks("$link#Home")
        assertEquals(link, Manual.ssLink(p))
        assertEquals("Home", p.label)
        assertEquals("cover.example", p.shadow!!.host)
        assertEquals("Shadowsocks", Manual.parseSs("$link#cover%3Apass").label)
        val other = prefix + encode(json.replace("cover:pass", "other"))
        assertEquals(listOf(null, "Same as line 1", null), Manual.parseServers("$link\n$link\n$other", emptyList()).map { it.problem })
        for (invalid in listOf(json.replace("\"3\"", "2"), json.replace("cover.example", "192.0.2.1"),
            json.replace("cover:pass", ""), json.replace("{", "{\"host\":\"other.example\","), json.replace("{", "{\"insecure\":true,"), "{")) {
            val why = runCatching { Manual.parseSs(prefix + encode(invalid)) }.exceptionOrNull()!!.message!!
            assertTrue("ShadowTLS" in why)
            assertFalse("cover:pass" in why)
        }
        rejects("shadow-tls") { Manual.parseSs("$link&plugin=obfs-local") }
        rejects("ShadowTLS") { Manual.parseSs(prefix) }
    }

    /** The engine takes every kind of server link, with each local setting that kind can have. */
    @Test fun theEngineTakesEveryKindOfServerLink() {
        val bin = java.io.File(System.getenv("SING_BOX_CLI") ?: "${System.getenv("WORK") ?: "${System.getProperty("user.home")}/.cache/unbraid-libbox"}/sing-box-cli")
        org.junit.Assume.assumeTrue("sing-box-cli not found", bin.canExecute())
        fun encode(s: String) = Base64.getEncoder().encodeToString(s.toByteArray())
        val reality = "$vless&security=reality&pbk=${"A".repeat(43)}&sid=0123456789abcdef"
        val links = listOf("$vless&security=tls", "$vless&security=tls&type=ws&path=%2Fa%3Fed%3D2048", "$vless&security=tls&type=grpc&serviceName=a&mode=gun",
            "$vless&security=tls&type=httpupgrade&path=%2Fa", "$vless&security=tls&type=http&path=%2Fa", "$vless&security=tls&flow=xtls-rprx-vision",
            reality, "$reality&flow=xtls-rprx-vision&fp=firefox", "$reality&type=grpc&serviceName=a&mode=gun",
            "trojan://demo@server.test:443?type=ws&path=%2Fa", "vmess://$id@server.test:443?security=tls&encryption=aes-128-gcm",
            "hy2://demo@server.test:443,5000-6000?obfs=salamander&obfs-password=cover", "hy2://demo@server.test:443?obfs=gecko&obfs-password=cover",
            "anytls://demo@server.test:443?fp=firefox", "tuic://$id:demo@server.test:443?congestion_control=bbr&udp_relay_mode=quic", "tuic://$id:demo@server.test:443?udp_over_stream=1")
            .map(Manual::parseRelay)
        val relays = links.flatMap { p -> listOf(p) + listOf("fragment", "record_fragment").map { p.copy(split = it) }.filter { Manual.canSplit(p) } +
            (if (p.canMux) listOf("h2mux", "smux", "yamux").map { p.copy(mux = it) } else emptyList()) }
        val plain = Manual.parseSs("ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==@server.example:443")
        val shadow = Manual.parseSs("ss://${encode("2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==@server.example:443")}?shadow-tls=" +
            encode("""{"version":"3","host":"cover.example","password":"cover"}"""))
        val servers = relays.map { OwnServer("s", relay = it) } + listOf(plain, plain.copy(mux = "h2mux"), shadow, shadow.copy(mux = "smux", shadow = shadow.shadow!!.copy(fingerprint = "firefox"))).map { OwnServer("s", ss = it) }
        for (s in servers) {
            val f = java.io.File.createTempFile("link", ".json")
            try {
                f.writeText(app.unbraid.vpn.Compiler.serverCheck(s, app.unbraid.data.Filter(), 22331 to "test", "/tmp/check.db"))
                val p = ProcessBuilder(bin.path, "check", "-c", f.path).redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                assertTrue("sing-box check timed out", p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS))
                assertEquals("${s.relay?.run { "$protocol $transport $security split=$split mux=$mux" } ?: "ss ${s.ss!!.plugin} mux=${s.ss!!.mux}"}: $out", 0, p.exitValue())
            } finally { f.delete() }
        }
    }

    @Test fun shadowsocksLinksInAListReadLikeTheOthers() {
        val ss = "ss://aes-256-gcm:pw@a.example:443"
        val saved = OwnServer("s", ss = Manual.parseSs("ss://aes-256-gcm:pw@b.example:443#Old"))
        val rows = servers("\uFEFF$ss#Home\ntrojan://test@server.test:443#Home\n$ss#Again\nss://aes-256-gcm:pw@b.example:443\nss://aes-256-gcm:pw@a.example", listOf(saved))
        assertEquals(listOf(null, null, "Same as line 1", "Already saved", "The link has an invalid port"), rows.map { it.problem })
        assertEquals(listOf("Home", "Home 2", "Again", "b.example", null), rows.map { it.server?.name })
        assertEquals("a.example", rows.first().server?.ss?.server)
    }

    @Test fun aShadowsocksServerIsSavedUnderAHostItsOwnLinkCanCarry() {
        val p = Manual.parseSs("ss://aes-256-gcm:pw@münchen.example:443#Home")
        assertEquals("xn--mnchen-3ya.example", p.server)
        assertEquals(p, Manual.parseSs(Manual.serverLink(OwnServer("s", ss = p))))
        assertEquals("2001:db8::1", Manual.parseSs("ss://aes-256-gcm:pw@[2001:db8::1]:443").server)
        assertTrue(Manual.isSsLink("\uFEFFss://aes-256-gcm:pw@a.example:443\n"))
    }

    @Test fun atMostFiftyNonblankLinesAreAcceptedTogether() {
        val link = "trojan://test@server.test:443"
        val text = "$link\n\n".repeat(50)
        assertEquals(50, servers(text, emptyList()).size)
        rejects("up to 50 server links") { Manual.parseServers(text + link, emptyList()) }
    }

    @Test fun aPastePastTheLimitIsRefusedEvenWhenItIsMostlyBlank() {
        val link = "trojan://test@server.test:443"
        rejects("too large") { Manual.parseServers("$link\n" + "\n".repeat(Manual.MAX_LIST) + "$link?type=ws", emptyList()) }
    }

    @Test fun aRepeatedShadowsocksSettingIsRefused() {
        val link = "ss://aes-256-gcm:pw@a.example:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Da.example"
        assertEquals("v2ray-plugin", Manual.parseSs(link).plugin)
        for (again in listOf("plugin=", "Plugin=", "%70lugin=")) rejects("repeated") { Manual.parseSs("$link&$again") }
    }

    @Test fun aPlusStaysInAPasswordAndInBase64() {
        val p = relay("hy2://test@192.0.2.1:443/?sni=server.test&obfs=salamander&obfs-password=cover+test")
        assertEquals("cover+test", p.options["obfs-password"])
    }

    @Test fun emptyPanelFieldsDoNotChangeTheServer() {
        val base = "vless://$id@relay.example:443?security=tls"
        val marzban = relay("$base&type=tcp&headerType=none&path=&host=&sni=&fp=#Home")
        assertEquals(relay("$base&type=tcp&headerType=none#Home"), marzban)
        for (value in listOf("0", "false")) {
            assertEquals(relay(base), relay("$base&allowInsecure=$value&insecure=$value&alpn=&headerType="))
        }
        assertEquals("Work+WiFi", relay("$base#%20Work+%0AWi%E2%80%AEFi").name)
        assertEquals("x".repeat(40), relay("$base#${"x".repeat(80)}").name)
        assertEquals("VLESS", relay("$base#$id").name)
        for (bad in listOf("unknown=", "host=&host=x", "allowInsecure=1", "insecure=true", "pcs=pin", "vcn=x", "ech=x")) {
            rejects(bad.substringBefore('=')) { Manual.parseRelay("$base&$bad#private") }
        }
    }

    @Test fun panelCommentsAndHeartbeatDoNotChangeTheConnection() {
        for (scheme in listOf("vless", "trojan", "vmess")) {
            val base = "$scheme://$id@server.test:443?security=tls"
            fun out(query: String) = Manual.relayOutbound("a", relay("$base&$query"))
            val ws = "type=ws&host=edge.test&path=/chat"
            assertEquals(out(ws), out("$ws&heartbeatPeriod=30&comment=test&remarks=Home&spx=/&spiderX=/"))
            assertEquals(out("type=tcp"), out("type=raw&headerType=none&host=edge.test&path=/unused&serviceName=test&remark=Home"))
            rejects("headerType") { out("type=tcp&headerType=http&path=/chat") }
            rejects("heartbeatPeriod") { out("$ws&heartbeatPeriod=30&heartbeatPeriod=45") }
        }
        val fields = """"add":"server.test","port":443,"id":"$id","net":"ws","host":"edge.test","path":"/chat","tls":"tls""""
        val plain = relay(vmess("{$fields}"))
        for (ping in listOf("30", "\"30\"")) {
            val json = """{$fields,"heartbeatPeriod":$ping,"comment":"test","spiderX":"/"}"""
            assertEquals(plain, relay(vmess(json)))
        }
    }

    @Test fun webSocketEarlyData() {
        val worker = relay("vless://$id@server.test:443?encryption=none&security=tls&sni=server.test&fp=randomized" +
            "&type=ws&host=server.test&path=%2F%3Fed%3D2048#server.test")
        val out = Manual.relayOutbound("r-a", worker)
        assertEquals("randomized", out.obj("tls").obj("utls").str("fingerprint"))
        assertEquals("/", out.obj("transport").str("path"))
        assertEquals("2048", out.obj("transport").str("max_early_data"))
        val ws = "$vless&security=tls&type=ws&host=&path=/test"
        fun early(suffix: String) = Manual.relayOutbound("r-a", relay(ws + suffix))
        val ed = early("?ed=2048")
        assertEquals(Json.parseToJsonElement("""{"type":"vless","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","tls":{"enabled":true,"server_name":"server.test","utls":{"enabled":true,"fingerprint":"chrome"}},
            "transport":{"type":"ws","path":"/test","max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol",
            "headers":{"Host":"server.test"}}}"""), ed)
        write("vless-ws-early", "r-a", outbound = ed)
        assertEquals(ed, Manual.relayOutbound("r-a", Manual.parseRelay("$vless&security=tls&type=ws&path=test%3Fed%3D2048")))
        assertEquals(early(""), early("?ed=0"))
        for (bad in listOf("?ed=", "?ed=-1", "?ed=4294967296", "?ed=2%26ed=3", "?other=1")) {
            rejects("path") { early(bad) }
        }
    }

    @Test fun webSocketAndHttpUpgradeRecogniseTheSamePathWithOrWithoutTheFirstSlash() {
        for (type in listOf("ws", "httpupgrade")) {
            val base = "$vless&security=tls&type=$type&path="
            val saved = Manual.parseServer(base + "%2Fchat")
            val rows = Manual.parseServers("${base}chat\n${base}test\n${base}/test", listOf(saved))
            assertEquals(listOf("Already saved", null, "Same as line 2"), rows.map { it.problem })
        }
        rejects("path") { Manual.parseRelay("$vless&security=tls&type=http&path=chat") }
    }

    @Test fun webSocketKeepsTheHostPortOutOfTheTlsNameAndServerAddress() {
        val base = "vless://$id@192.0.2.1:443?security=tls&type=ws&host="
        fun out(link: String) = Manual.relayOutbound("a", Manual.parseRelay(link))
        val link = base + "cdn.test%3A8443"
        val ws = out(link)
        assertEquals("192.0.2.1", ws.str("server"))
        assertEquals("443", ws.str("server_port"))
        assertEquals("cdn.test:8443", ws.obj("transport").obj("headers").str("Host"))
        assertEquals("cdn.test", ws.obj("tls").str("server_name"))
        assertEquals("other.test", out("$link&sni=other.test").obj("tls").str("server_name"))
        val ipv6 = out(base + "[2001:db8::1]:8443")
        assertEquals("[2001:db8::1]:8443", ipv6.obj("transport").obj("headers").str("Host"))
        assertEquals("2001:db8::1", ipv6.obj("tls").str("server_name"))
        for (bad in listOf("cdn.test:", "cdn.test:0", "cdn.test:65536", "cdn.test:abc", "cdn.test:443:80", "bad%20host:80")) {
            assertEquals("Invalid host", runCatching { out(base + bad) }.exceptionOrNull()?.message)
        }
        rejects("host") { Manual.parseRelay("$vless&security=tls&type=httpupgrade&host=cdn.test:8443") }
    }

    @Test fun vlessTransportsKeepTheHostAndPath() {
        fun out(params: String) = Manual.relayOutbound("r-a", relay("$vless&security=tls&$params"))
        val ws = out("type=ws&path=%2Ftest")
        assertEquals(Json.parseToJsonElement("""{"type":"vless","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","tls":{"enabled":true,"server_name":"server.test","utls":{"enabled":true,"fingerprint":"chrome"}},
            "transport":{"type":"ws","path":"/test","headers":{"Host":"server.test"}}}"""), ws)
        write("vless-ws", "r-a", outbound = ws)
        assertEquals(ws, out("type=ws&path=/test&host=server.test&fp="))
        assertEquals(ws, out("type=websocket&path=/test"))
        assertEquals("cdn.test", out("type=ws&host=cdn.test").obj("transport").obj("headers").str("Host"))
        assertEquals("android", out("fp=android").obj("tls").obj("utls").str("fingerprint"))
        for (fp in listOf("android", "randomized")) {
            val error = runCatching { out("fp=$fp&alpn=h2") }.exceptionOrNull()!!.message.orEmpty()
            assertTrue("fp" in error && !error.contains(fp, ignoreCase = true))
            rejects("fp") { out("fp=$fp&type=grpc") }
        }
        rejects("authority") { out("type=grpc&authority=other.test") }
        for (same in listOf("authority=server.test%3A443", "authority=server.test", "mode=multi", "mode=multigun")) {
            assertEquals(out("type=grpc"), out("type=grpc&$same"))
        }
        rejects("mode") { out("type=grpc&mode=guna") }
        val grpc = out("type=grpc&serviceName=test&mode=gun&fp=firefox&alpn=h2")
        assertEquals("test", grpc.obj("transport").str("service_name"))
        assertEquals("firefox", grpc.obj("tls").obj("utls").str("fingerprint"))
        assertEquals(listOf("h2"), grpc.obj("tls").strings("alpn"))
        assertEquals(Json.parseToJsonElement("""{"type":"vless","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","tls":{"enabled":true,"server_name":"server.test","utls":{"enabled":true,"fingerprint":"chrome"}},
            "transport":{"type":"grpc","service_name":"test"}}"""), out("type=grpc&serviceName=test"))
        val upgrade = out("type=httpupgrade&host=server.test&path=%2Fteam+one%2B%252Fb")
        assertEquals(Json.parseToJsonElement("""{"type":"vless","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","tls":{"enabled":true,"server_name":"server.test","utls":{"enabled":true,"fingerprint":"chrome"}},
            "transport":{"type":"httpupgrade","path":"/team one+%252Fb","host":"server.test"}}"""), upgrade)
        assertEquals("/a%25", out("type=httpupgrade&path=/a%25").obj("transport").str("path"))
        assertEquals("/a%2Fb", out("type=ws&path=/a%252Fb").obj("transport").str("path"))
        assertNull(out("type=tcp")["transport"])
    }

    @Test fun panelAlpnListsAreNarrowedToTheTransport() {
        val alpn = "h2%2Chttp%2F1.1"
        for (scheme in listOf("vless", "trojan", "vmess")) {
            for ((type, expected) in listOf("ws" to "http/1.1", "httpupgrade" to "http/1.1", "grpc" to "h2")) {
                val uri = "$scheme://$id@192.0.2.1:443?security=tls&sni=server.test&type=$type"
                val out = Manual.relayOutbound("a", relay("$uri&alpn=$alpn"))
                assertEquals(listOf(expected), out.obj("tls").strings("alpn"))
                assertEquals(type, out.obj("transport").str("type"))
                rejects("alpn") { Manual.parseRelay("$uri&alpn=" + if (type == "grpc") "http/1.1" else "h2") }
            }
        }
    }

    @Test fun http2KeepsItsOwnHostListAndPath() {
        val query = "host=cdn.test%2Cedge.test&path=%2Ftest&alpn=h2&security=tls"
        val p = relay("$vless&type=http&$query")
        val out = Manual.relayOutbound("a", p)
        assertEquals("HTTP/2", p.transport)
        assertEquals("http", out.obj("transport").str("type"))
        assertEquals("/test", out.obj("transport").str("path"))
        assertEquals(listOf("cdn.test", "edge.test"), out.obj("transport").strings("host"))
        assertEquals(out, Manual.relayOutbound("a", relay("$vless&type=h2&$query")))
        write("vless-http2", "a", outbound = out)
        rejects("headerType") { Manual.parseRelay("$vless&type=tcp&headerType=http&$query") }
        rejects("alpn") { Manual.parseRelay("$vless&type=http&security=tls&alpn=http%2F1.1") }
    }

    @Test fun standardTlsFrom3xUiKeepsCertificateChecksAndCipherSuites() {
        val first = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        val second = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        val json = """{"add":"server.test","port":443,"id":"$id","tls":"tls","fp":"unsafe","cs":"$first:$second"}"""
        val options = "security=tls&fp=unsafe&cs=$first%3A$second"
        for (link in listOf("$vless&$options", "trojan://test@server.test:443?$options", vmess(json))) {
            val p = relay(link)
            val out = Manual.relayOutbound("a", p)
            val tls = out.obj("tls")
            assertEquals("true", tls.str("enabled"))
            assertNull(tls["utls"])
            assertNull(tls["insecure"])
            assertEquals("server.test", tls.str("server_name"))
            assertEquals(listOf(first, second), tls.strings("cipher_suites"))
            write("${p.protocol}-standard-tls", "a", outbound = out)
        }
        rejects("cs") { Manual.parseRelay("$vless&security=tls&fp=unsafe&cs=TLS_RSA_WITH_RC4_128_SHA") }
        rejects("cs") { Manual.parseRelay("$vless&security=tls&fp=chrome&cs=$first") }
        rejects("insecure") { Manual.parseRelay("$vless&$options&insecure=1") }
        rejects("fp") { Manual.parseRelay("$vless&security=reality&fp=unsafe") }
    }

    @Test fun inlineEchIsPassedToTheTlsClient() {
        val ech = "AD3+DQA5AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAQAKY292ZXIudGVzdAAA"
        val link = "$vless&security=tls&ech=${ech.replace("+", "%2B")}"
        val out = Manual.relayOutbound("a", relay(link))
        val tls = out.obj("tls")
        assertEquals("true", tls.obj("ech").str("enabled"))
        assertEquals("-----BEGIN ECH CONFIGS-----\n$ech\n-----END ECH CONFIGS-----", tls.obj("ech").str("config"))
        write("vless-ech", "a", outbound = out)
        rejects("ech") { Manual.parseRelay(link.dropLast(4)) }
        rejects("fp") { Manual.parseRelay("$link&fp=safari") }
        rejects("ech") { Manual.parseRelay("$vless&security=tls&ech=example.test%2Bhttps%3A%2F%2Fresolver.test") }
    }

    @Test fun tlsNameWithoutAnExplicitSni() {
        fun name(server: String, query: String) = Manual.relayOutbound("a",
            relay("vless://$id@$server:443?security=tls&$query")).obj("tls").str("server_name")
        for (type in listOf("ws", "httpupgrade")) {
            val host = "type=$type&host=server.test"
            assertEquals("server.test", name("192.0.2.1", host))
            assertEquals("server.test", name("relay.test", "$host&sni="))
            assertEquals("other.test", name("relay.test", "$host&sni=other.test"))
            assertEquals("relay.test", name("relay.test", "type=$type&host=127.0.0.2"))
            assertEquals("relay.test", name("relay.test", "type=$type&host=local"))
            assertEquals("127.0.0.2", name("192.0.2.1", "type=$type&host=127.0.0.2"))
            assertEquals("192.0.2.1", name("192.0.2.1", "type=$type"))
        }
    }

    @Test fun vlessNamesUnsupportedSettings() {
        for (type in listOf("XHTTP", "SplitHTTP", "mKCP", "QUIC")) {
            rejects(type) { Manual.parseRelay("$vless&type=$type&security=tls") }
            rejects("Proxy server") { Manual.parseRelay("$vless&type=$type&security=tls") }
        }
        for (key in listOf("encryption", "security", "flow", "allowInsecure", "type", "fp", "pbk", "sid", "other")) {
            val text = "vless://$id@relay.example:443?" + (if (key == "security") "" else "security=tls&") + "$key=private-value#private-name"
            val error = runCatching { Manual.parseRelay(text) }.exceptionOrNull()!!
            assertTrue(error.message!!.contains(key))
            assertFalse(error.message!!.contains("private"))
        }
        rejects("security") { Manual.parseRelay(vless) }
        rejects("security") { Manual.parseRelay("$vless&security=none") }
        rejects("security") { Manual.parseRelay("$vless&security=tls&security=none") }
        rejects("flow") { Manual.parseRelay("$vless&security=tls&type=ws&flow=xtls-rprx-vision") }
        rejects("pbk") { Manual.parseRelay("$vless&security=reality") }
        rejects("sid") { Manual.parseRelay("$vless&security=reality&pbk=${"a".repeat(43)}&sid=abc") }
        rejects("path") { Manual.parseRelay("$vless&security=tls&type=httpupgrade&path=%2Fw%3Fed%3D2048") }
        rejects("host") { Manual.parseRelay("$vless&security=tls&type=ws&host=h%0D%0AX%3Avoid") }
        rejects("UUID") { Manual.parseRelay("vless://not-an-id@relay.example:443?security=tls") }
    }

    @Test fun trojanAlwaysChecksTlsAndKeepsThePassword() {
        val link = "trojan://test+pass%401@192.0.2.1:443?sni=server.test"
        val p = relay(link)
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"trojan","tag":"r-a","server":"192.0.2.1","server_port":443,
            "password":"test+pass@1","tls":{"enabled":true,"server_name":"server.test","utls":{"enabled":true,"fingerprint":"chrome"}}}"""), out)
        write("trojan", "r-a", outbound = out)
        assertFalse(p.toString().contains("pass"))
        val ws = relay("$link&security=tls&type=ws&path=/one+two%2B#US+East")
        val transport = Manual.relayOutbound("a", ws).obj("transport")
        assertEquals("server.test", transport.obj("headers").str("Host"))
        assertEquals("/one two+", transport.str("path"))
        assertEquals("US+East", ws.name)
        val base = "trojan://test%2Bpass%401@192.0.2.1:443?"
        val noSni = relay("${base}type=ws&host=server.test&path=/one+two%2B")
        assertEquals(Manual.relayOutbound("a", ws), Manual.relayOutbound("a", noSni))
        val remnawave = relay("${base}type=grpc&serviceName=test&mode=gun&security=tls&sni=server.test&fp=chrome#My%20server")
        val pasar = relay("${base}security=tls&type=grpc&headerType=none&serviceName=test&mode=gun&sni=server.test&fp=chrome#My%20server")
        assertEquals("My server", remnawave.name)
        assertEquals(Manual.relayOutbound("a", remnawave), Manual.relayOutbound("a", pasar))
        assertEquals(p, relay("$link&insecure=0&flow=&allowInsecure=false"))
        assertNotEquals(app.unbraid.vpn.Compiler.relayKey(p), app.unbraid.vpn.Compiler.relayKey(p.copy(credential = "other")))
        rejects("password") { Manual.parseRelay("trojan://@relay.example:443") }
        rejects("security") { Manual.parseRelay("$link&security=none") }
        rejects("pbk") { Manual.parseRelay("$link&security=reality") }
        rejects("allowInsecure") { Manual.parseRelay("$link&allowInsecure=1") }
        rejects("flow") { Manual.parseRelay("$link&flow=xtls-rprx-vision") }
    }

    @Test fun trojanAndVmessRealityFromPanels() {
        val key = "a".repeat(42) + "A"
        val suffix = "security=reality&type=grpc&sni=server.test&fp=chrome&pbk=$key&sid=12ab&spx=%2Fprobe&serviceName=test"
        val tr = relay("trojan://pass@192.0.2.1:443?$suffix")
        val domain = relay("trojan://pass@server.test:443?security=reality&pbk=$key")
        assertEquals("server.test", Manual.relayOutbound("a", domain).obj("tls").str("server_name"))
        val uri = relay("vmess://$id@192.0.2.1:443?$suffix")
        val json = """{"v":"2","ps":"Home-$key","add":"192.0.2.1","port":443,"id":"$id","scy":"auto",
            "net":"grpc","type":"none","authority":"","path":"test","tls":"reality","sni":"server.test","fp":"chrome","pbk":"$key","sid":"12ab","spx":"/probe"}"""
        val vm = relay(vmess(json))
        assertEquals("VMess", vm.name)
        for (profile in listOf(tr, vm)) {
            val out = Manual.relayOutbound("a", profile)
            assertEquals("server.test", out.obj("tls").str("server_name"))
            assertEquals(key, out.obj("tls").obj("reality").str("public_key"))
            assertEquals("12ab", out.obj("tls").obj("reality").str("short_id"))
            assertEquals("test", out.obj("transport").str("service_name"))
            write("${profile.protocol}-reality", "a", outbound = out)
        }
        assertEquals(Manual.relayOutbound("a", uri), Manual.relayOutbound("a", vm))
        for (scheme in listOf("vless", "trojan", "vmess")) {
            val link = "$scheme://$id@192.0.2.1:443?$suffix"
            fun out(value: String) = Manual.relayOutbound("a", relay(value))
            assertEquals(out(link), out("$link&alpn=h2%2Chttp%2F1.1"))
            rejects("alpn") { out("$link&alpn=http%2F1.1") }
        }
        rejects("pqv") { Manual.parseRelay(vmess(json.dropLast(1) + ""","pqv":"required"}""")) }
        rejects("flow") { Manual.parseRelay("trojan://pass@192.0.2.1:443?$suffix&flow=xtls-rprx-vision") }
    }

    @Test fun trojanQueryErrorsUseFieldNames() {
        fun error(pair: String) = runCatching {
            Manual.parseRelay("trojan://Synthetic7@relay.test:443?type=ws&$pair")
        }.exceptionOrNull()!!.let { app.unbraid.ui.problem(it) }
        assertEquals("Invalid query in the server link", error("Synthetic7"))
        assertFalse("Synthetic7" in error("Synthetic7=yes"))
        assertEquals("Unsupported parameter in the server link", error("node.sYNTHETIC7=1"))
        assertEquals("Repeated parameter in the link", error("node.Synthetic7=1&node.Synthetic7=2"))
        assertTrue("other" in error("other=yes"))
    }

    private fun vmess(json: String) = "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray())

    @Test fun vmessRealityShortIdIsLeftOutOfTheName() {
        val key = "a".repeat(42) + "A"
        val json = """{"ps":"Home (AB)","add":"server.test","port":443,"id":"$id","net":"tcp","tls":"reality","pbk":"$key","sid":"ab"}"""
        assertEquals("VMess", relay(vmess(json)).name)
    }

    @Test fun xrayVmessUriMatchesThePanelJson() {
        val uri = "vmess://$id@192.0.2.1:443?security=tls&type=ws&host=server.test&path=%2Ftest"
        val json = vmess("""{"add":"192.0.2.1","port":443,"id":"$id","net":"ws","host":"server.test","path":"/test","tls":"tls"}""")
        assertEquals(relay(json), relay(uri))
        val named = relay("$uri&encryption=chacha20-poly1305#Home")
        assertEquals("Home", named.name)
        assertEquals("chacha20-poly1305", Manual.relayOutbound("a", named).str("security"))
        rejects("scy") { Manual.parseRelay("$uri&scy=auto&encryption=auto") }
        rejects("aid") { Manual.parseRelay("$uri&aid=1") }
        rejects("encryption") { Manual.parseRelay("$uri&encryption=none") }
    }

    @Test fun hiddifyVmessTcpUsesNoHttpHeader() {
        val fields = """"v":"2","add":"192.0.2.1","port":443,"id":"$id","aid":0,"scy":"auto","net":"tcp",
            "type":"none","host":"cdn.test","path":"/panel","alpn":"h2,http/1.1","sni":"server.test","fp":"chrome""""
        fun out(extra: String) = Manual.relayOutbound("a", relay(vmess("{$fields,$extra}")))
        val tls = out("\"tls\":\"tls\"")
        val implicit = fields.replace(""""net":"tcp",""", "")
        assertEquals(tls, Manual.relayOutbound("a", relay(vmess("""{$implicit,"tls":"tls"}"""))))
        assertNull(tls["transport"])
        assertEquals(listOf("h2", "http/1.1"), tls.obj("tls").strings("alpn"))
        val key = "a".repeat(42) + "A"
        val reality = out(""""tls":"reality","pbk":"$key","sid":"12ab"""")
        assertEquals(key, reality.obj("tls").obj("reality").str("public_key"))
        assertNull(reality.obj("tls")["alpn"])
        rejects("fm") { out(""""tls":"tls","fm":{"tcp":[]}""") }
        rejects("headerType") { Manual.parseRelay(vmess("""{$fields,"tls":"tls"}""".replace("none", "http"))) }
    }

    @Test fun vmessJsonOverTls() {
        val json = """{"v":"2","ps":"private: label","add":"192.0.2.1","port":443,"id":"$id","aid":"0","scy":"auto",
            "net":"ws","type":"none","host":"server.test","path":"/test","tls":"tls","sni":"","alpn":"","fp":""}"""
        val p = relay(vmess(json))
        assertEquals("private: label", p.name)
        assertEquals("VMess", p.toString())
        assertFalse(p.options.containsKey("ps"))
        val out = Manual.relayOutbound("r-a", p)
        assertEquals(Json.parseToJsonElement("""{"type":"vmess","tag":"r-a","server":"192.0.2.1","server_port":443,
            "uuid":"$id","security":"aes-128-gcm","tls":{"enabled":true,"server_name":"server.test","utls":{"enabled":true,"fingerprint":"chrome"}},
            "transport":{"type":"ws","path":"/test","headers":{"Host":"server.test"}}}"""), out)
        write("vmess-ws", "r-a", outbound = out)
        val grpc = """{"add":"server.test","port":"443","id":"$id","aid":0,"net":"grpc","type":"gun","path":"test","tls":"tls","scy":"chacha20-poly1305"}"""
        val url = Base64.getUrlEncoder().withoutPadding().encodeToString(grpc.toByteArray())
        val o = Manual.relayOutbound("a", relay("vmess://$url"))
        assertEquals("chacha20-poly1305", o.str("security"))
        assertEquals("test", o.obj("transport").str("service_name"))
        val marzban = """{"v":"2","ps":"Home\n","add":"server.test","port":443,"id":"$id","aid":"0","scy":"auto",
            "net":"grpc","type":"none","mode":"gun","host":"","path":"test","tls":"tls","sni":"","fp":""}"""
        val home = relay(vmess(marzban))
        assertEquals("Home", home.name)
        assertEquals("test", Manual.relayOutbound("a", home).obj("transport").str("service_name"))
        val authority = marzban.replace("\"host\":\"\"", "\"host\":\"server.test:443\"")
        assertEquals(Manual.relayOutbound("a", home), Manual.relayOutbound("a", relay(vmess(authority))))
        assertEquals(Manual.relayOutbound("a", home), Manual.relayOutbound("a", relay(vmess(authority.replace(":443\"", "\"").replace("\"gun\"", "\"multi\"")))))
        rejects("authority") { Manual.parseRelay(vmess(authority.replace("server.test:443", "other.test"))) }
        assertEquals(home, relay(vmess(marzban.dropLast(1) + ""","allowInsecure":false,"insecure":0,"authority":""}""")))
    }

    @Test fun vmessErrorsIdentifyTheFieldOrFormat() {
        fun link(field: String) = vmess("""{"add":"server.test","port":443,"id":"$id","tls":"tls",$field}""")
        for (key in listOf("aid", "scy", "allowInsecure", "flow", "security", "fp", "other")) {
            val text = link("\"$key\":\"Sensitive7\"")
            val error = runCatching { Manual.parseRelay(text) }.exceptionOrNull()!!
            assertTrue(error.message!!.contains(key))
            assertFalse(error.message!!.contains("Sensitive7"))
        }
        rejects("Repeated") { Manual.parseRelay(link("\"tls\":\"none\"")) }
        rejects("allowInsecure") { Manual.parseRelay(link("\"allowInsecure\":true")) }
        rejects("insecure") { Manual.parseRelay(link("\"insecure\":1")) }
        rejects("other") { Manual.parseRelay(link("\"other\":\"\"")) }
        rejects("XHTTP") { Manual.parseRelay(link("\"net\":\"xhttp\"")) }
        rejects("XHTTP") { Manual.parseRelay(link(""""net":"xhttp","mode":"auto","extra":{"xmux":{}}""")) }
        rejects("SplitHTTP") { Manual.parseRelay(link(""""net":"splithttp","type":"auto","extra":{}""")) }
        rejects("tls") { Manual.parseRelay(vmess("""{"add":"server.test","port":443,"id":"$id","tls":""}""")) }
        rejects("VMess") { Manual.parseRelay("vmess://!!!") }
        val error = runCatching { Manual.parseRelay(vmess("{broken: Sensitive7")) }.exceptionOrNull()
        assertEquals("Invalid VMess JSON", error?.message)
    }

    @Test fun expressVpn() {
        val e = ovpn("expressvpn", fixture("expressvpn.ovpn"))
        assertEquals("openvpn-client", e.str("type"))
        assertEquals("usa-new-york-1-ca-version-2.expressnetw.com", e.str("server"))
        assertEquals("1195", e.str("server_port"))
        assertEquals("udp", e.str("network"))
        assertEquals("u", e.str("username")); assertEquals("p", e.str("password"))
        assertEquals("SHA512", e.str("auth"))
        assertNull(e["data_ciphers"]); assertNull(e["data_ciphers_fallback"])
        assertEquals("no", e.str("compression_lzo"))
        assertNull(e["allow_compression"])
        assertEquals("1300", e.str("fragment")); assertEquals("1200", e.str("mss_fix")); assertEquals("1500", e.str("mtu"))
        assertEquals("true", e.str("route_no_pull"))
        val tls = e.obj("tls")
        assertEquals("Server", tls.str("server_name")); assertEquals("name-prefix", tls.str("server_name_type"))
        assertEquals("server", tls.str("ns_certificate_type"))
        assertTrue(tls.str("certificate")!!.startsWith("-----BEGIN CERTIFICATE-----"))
        assertNull(tls["client_certificate"])
        val wrap = tls.obj("control_wrap")
        assertEquals("tls_auth", wrap.str("type")); assertEquals("client", wrap.str("direction"))
        assertTrue(wrap.str("key")!!.startsWith("-----BEGIN OpenVPN Static key V1-----"))
        assertFalse(wrap.str("key")!!.contains("#"))
    }

    @Test fun cyberGhost() {
        val e = ovpn("cyberghost", fixture("cyberghost.ovpn"))
        assertEquals("87-1-nl.cg-dialup.net", e.str("server")); assertEquals("443", e.str("server_port"))
        assertNull(e["data_ciphers_fallback"]); assertNull(e["data_ciphers"])
        assertEquals("SHA256", e.str("auth"))
        assertEquals("5s", e.str("ping_interval")); assertEquals("20s", e.str("ping_restart"))
        assertEquals("true", e.str("renegotiate_disabled")); assertEquals("2", e.str("explicit_exit_notify"))
        assertEquals("adaptive", e.str("compression_lzo")); assertEquals("asym", e.str("allow_compression"))
        val tls = e.obj("tls")
        assertEquals("server", tls.str("remote_certificate_tls"))
        assertTrue(tls.str("client_certificate")!!.contains("BEGIN CERTIFICATE"))
        assertTrue(tls.str("client_key")!!.contains("BEGIN PRIVATE KEY"))
        val wrap = tls.obj("control_wrap")
        assertEquals("tls_crypt", wrap.str("type")); assertNull(wrap["direction"])
    }

    @Test fun selfHosted() {
        val e = ovpn("selfhosted", fixture("selfhosted.ovpn"))
        assertNull(e["server"])
        val servers = e["servers"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("vpn.example.net", "vpn2.example.net", "203.0.113.10"), servers.map { it.str("server") })
        assertEquals(listOf("443", "8443", "1194"), servers.map { it.str("server_port") })
        assertEquals(listOf("tcp", "tcp", "udp"), servers.map { it.str("network") })
        assertEquals("true", e.str("remote_random"))
        assertEquals(listOf("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"), e.strings("data_ciphers"))
        assertEquals("AES-128-CBC", e.str("data_ciphers_fallback"))
        assertEquals("3600s", e.str("renegotiate_interval"))
        assertEquals("10s", e.str("ping_interval")); assertEquals("60s", e.str("ping_restart"))
        val tls = e.obj("tls")
        assertEquals("vpn.example.net", tls.str("server_name")); assertEquals("name", tls.str("server_name_type"))
        assertEquals("1.2", tls.str("version_min"))
        assertEquals("client", tls.obj("control_wrap").str("direction"))
        assertNull(e["redirect_gateway"])
    }

    @Test fun ovpnRequiresTheNasAddressBeforeLogin() {
        val text = "tls-client\npull\ndev tun\nremote YOUR_SERVER_IP 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n"
        rejects("Replace YOUR_SERVER_IP") { Manual.parseOvpn(text, "NAS", "check", "check") }
        rejects("NAS address") { Manual.parseOvpn(text, "NAS", "", "") }
        val ready = text.replace("YOUR_SERVER_IP", "nas.example")
        rejects("YOUR_SERVER_IP") { Manual.parseOvpn(ready + "remote your_server_ip 443\n", "NAS", "u", "p") }
        rejects("username and password") { Manual.parseOvpn(ready, "NAS", "", "") }
        assertEquals(listOf("nas.example"), Manual.ovpnHosts(Manual.parseOvpn(ready, "NAS", "u", "p")))
        val old = OvpnProfile("NAS", text, "u", "p")
        val s = Setup(routes = listOf(Route("r", ovpn = old)), defaultRoute = "r")
        assertEquals(old, Backup.read(Backup.export(s, "3.9", 0)).setup.routes.single().ovpn)
    }

    @Test fun ovpnRejections() {
        val ex = fixture("expressvpn.ovpn")
        fun with(extra: String) = ex + "\n" + extra
        fun without(re: String) = ex.replace(Regex(re), "")
        rejects("username and password") { Manual.parseOvpn(ex, "x", "", "") }
        rejects("username and password") { Manual.parseOvpn(ex, "x", "u", "") }
        rejects("too large") { Manual.parseOvpn(ex + "#".repeat(300_000), "x", "u", "p") }
        rejects("no 'remote'") { Manual.parseOvpn(without("remote [^\\n]+\\n"), "x", "u", "p") }
        rejects("client profile") { Manual.parseOvpn(without("tls-client\\n"), "x", "u", "p") }
        rejects("<ca>") { Manual.parseOvpn(without("(?s)<ca>.*?</ca>\\n"), "x", "u", "p") }
        rejects("tun") { Manual.parseOvpn(ex.replace("dev tun", "dev tap"), "x", "u", "p") }
        // A lone cipher line isn't used by OpenVPN 2.6; where OpenVPN uses it, it must be one the engine has.
        val badCipher = ex.replace("AES-256-CBC", "BF-CBC")
        val lone = ovpn("bf", badCipher)
        assertNull(lone["data_ciphers"]); assertNull(lone["data_ciphers_fallback"])
        rejects("cipher") { Manual.parseOvpn(badCipher + "\ncompat-mode 2.4.0", "x", "u", "p") }
        rejects("cipher") { Manual.parseOvpn(badCipher + "\nncp-disable", "x", "u", "p") }
        rejects("auth digest") { Manual.parseOvpn(ex.replace("SHA512", "MD5"), "x", "u", "p") }
        rejects("PKCS#12") { Manual.parseOvpn(with("<pkcs12>\nAAAA\n</pkcs12>"), "x", "u", "p") }
        rejects("PKCS#12") { Manual.parseOvpn(with("pkcs12 client.p12"), "x", "u", "p") }
        rejects("inline") { Manual.parseOvpn(without("(?s)<ca>.*?</ca>\\n").let { it + "\nca ca.crt" }, "x", "u", "p") }
        rejects("inline") { Manual.parseOvpn(with("cert client.crt"), "x", "u", "p") }
        rejects("both <cert> and <key>") { Manual.parseOvpn(with("<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>"), "x", "u", "p") }
        rejects("proxy") { Manual.parseOvpn(with("http-proxy 10.0.0.1 8080"), "x", "u", "p") }
        rejects("2FA") { Manual.parseOvpn(with("static-challenge \"Code\" 1"), "x", "u", "p") }
        rejects("fragment only works over UDP") { Manual.parseOvpn(ex.replace("proto udp", "proto tcp"), "x", "u", "p") }
        val mtu = ex.replace("fragment 1300", "fragment 1300 mtu")
        rejects("mtu option on a fragment line") { Manual.parseOvpn(mtu, "x", "u", "p") }
        savedOvpnWaits(mtu, "mtu option on a fragment line")
        rejects("Unsupported OpenVPN option at line") { Manual.parseOvpn(with("frobnicate 1"), "x", "u", "p") }
        rejects("Encrypted private key") {
            Manual.parseOvpn(with("<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAA==\n-----END RSA PRIVATE KEY-----\n</key>"), "x", "u", "p")
        }
        rejects("Unterminated") { Manual.parseOvpn(with("<ca>\nxx"), "x", "u", "p") }
    }

    @Test fun interactiveLoginStopsOnRejection() {
        fun retry(mode: String) = ovpn("retry-$mode", base + "\nauth-retry $mode").str("auth_retry")
        assertEquals("none", retry("interact"))
        assertEquals("none", retry("none"))
        assertEquals("nointeract", retry("nointeract"))
        rejects("auth-retry") { retry("unknown") }
    }

    @Test fun tlsCipherIsEnforcedAndFullTls13SuiteSetsAreAccepted() {
        val ex = fixture("expressvpn.ovpn")
        val e = ovpn("tls-cipher", ex + "\ntls-cipher ECDHE-RSA-AES256-GCM-SHA384:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
        assertEquals("ECDHE-RSA-AES256-GCM-SHA384:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", e.obj("tls").str("cipher"))
        assertNull(ovpn("no-tls-cipher", ex).obj("tls")["cipher"])
        assertEquals(ovpn("same", ex), ovpn("same", ex + "\ntls-cipher DEFAULT"))
        assertEquals(ovpn("same", ex), ovpn("same", ex + "\ntls-cipher \"DEFAULT:@SECLEVEL=0\""))
        for (v in listOf("DEFAULT:@SECLEVEL=2", "DEFAULT:!SHA1", "@SECLEVEL=0")) {
            rejects("tls-cipher") { Manual.parseOvpn(ex + "\ntls-cipher $v", "x", "u", "p") }
        }
        rejects("tls-cipher") { Manual.parseOvpn(ex + "\ntls-cipher TLS-DHE-RSA-WITH-AES-256-GCM-SHA384", "x", "u", "p") }
        val dashed = ovpn("dashed", ex + "\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
        assertEquals(
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            dashed.obj("tls").str("cipher"),
        )
        assertEquals(ovpn("same", ex), ovpn("same", ex + "\ntls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"))
        rejects("tls-ciphersuites") { Manual.parseOvpn(ex + "\ntls-ciphersuites TLS_AES_256_GCM_SHA384", "x", "u", "p") }
        rejects("tls-ciphersuites") { Manual.parseOvpn(ex + "\ntls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256", "x", "u", "p") }
    }

    @Test fun ciphersTheEngineLacksAreLeftOutWhereOpenVpnDoes() {
        val some = "TLS-DHE-RSA-WITH-AES-256-CBC-SHA:TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:!aNULL"
        val e = tls("partial", "tls-cipher $some")
        assertEquals("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", e.str("cipher"))
        rejects("tls-cipher") { Manual.parseOvpn(base + "\ntls-cipher TLS-DHE-RSA-WITH-AES-256-CBC-SHA", "x", "u", "p") }
        for (v in listOf("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:!AESGCM", "HIGH:ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES128-SHA:+SHA1")) {
            rejects("tls-cipher") { Manual.parseOvpn(base + "\ntls-cipher $v", "x", "u", "p") }
        }
    }

    @Test fun optionsTheFileSaysToIgnoreAreIgnored() {
        val plain = ovpn("same", base)
        assertEquals(plain, ovpn("same", base + "\nignore-unknown-option frobnicate --twiddle\nfrobnicate 1 2\ntwiddle"))
        rejects("Unsupported OpenVPN option") { Manual.parseOvpn(base + "\nignore-unknown-option frobnicate\ntwiddle", "x", "u", "p") }
        rejects("tls-ciphersuites") { Manual.parseOvpn(base + "\nignore-unknown-option tls-ciphersuites\ntls-ciphersuites TLS_AES_256_GCM_SHA384", "x", "u", "p") }
        for (option in listOf("verify-hash", "tls-verify", "tls-groups", "ecdh-curve", "proto-force", "remap-usr1", "tun-mtu-max")) {
            rejects("Unsupported OpenVPN option") { Manual.parseOvpn(base + "\nignore-unknown-option $option\n$option x", "x", "u", "p") }
        }
        rejects("Unsupported OpenVPN block") { Manual.parseOvpn(base + "\nignore-unknown-option verify-hash\n<verify-hash>\nAA:BB\n</verify-hash>", "x", "u", "p") }
    }

    @Test fun optionsForThisComputerOnlyChangeNothing() {
        val plain = ovpn("host-same", base)
        for (line in listOf("windows-driver wintun", "disable-dco", "max-routes 500", "route-ipv6-gateway fe80::1", "mark 1", "nice 1",
            "passtos", "http-proxy-retry", "socks-proxy-retry", "writepid /run/x.pid", "status-version 2", "up-delay", "echo hello",
            "allow-recursive-routing", "allow-nonadmin", "cd /tmp", "show-net-up", "hash-size 1280", "setcon user_t")) {
            assertEquals(line, plain, ovpn("host-same", base + "\n$line"))
        }
    }

    @Test fun compressionByItsNewerNames() {
        assertEquals(ovpn("lzo", base + "\ncompress lzo"), ovpn("lzo", base + "\ncomp-lzo yes"))
        assertEquals(ovpn("noadapt", base + "\ncomp-noadapt"), ovpn("noadapt", base))
        assertEquals(ovpn("noadapt-combo", base + "\ncomp-lzo\ncomp-noadapt"), ovpn("noadapt-combo", base + "\ncomp-lzo yes"))
        assertEquals(ovpn("noadapt-order", base + "\ncomp-noadapt\ncomp-lzo"), ovpn("noadapt-order", base + "\ncomp-lzo"))
        assertEquals("migrate", ovpn("migrate", base + "\ncompress migrate").str("compression"))
    }

    @Test fun devTypeTunOverridesTheDeviceName() {
        assertEquals(ovpn("dev-same", base), ovpn("dev-same", base.replace("dev tun", "dev office\ndev-type tun")))
        rejects("tun") { Manual.parseOvpn(base.replace("dev tun", "dev office"), "x", "u", "p") }
    }

    @Test fun commentsAmongServerFingerprints() {
        val hash = "ab:".repeat(31) + "ab"
        val e = ovpn("pins", base + "\n<peer-fingerprint>\n# old server\n$hash\n; new one\n$hash\n</peer-fingerprint>")
        assertEquals(2, e.obj("tls").strings("peer_fingerprint").size)
        val bare = base.lines().filterNot { it.startsWith("remote-cert-") || it.startsWith("ns-cert-type") || it.startsWith("verify-x509-name") }.joinToString("\n")
        fun weak(block: String) = Manual.weakness(OvpnProfile("x", "$bare\n<peer-fingerprint>\n$block\n</peer-fingerprint>", "u", "p"))
        assertNull(weak(hash))
        assertTrue(weak("# $hash")!!.contains("right server"))
    }

    @Test fun ncpDisableWinsOverAnExplicitCipherList() {
        val ex = fixture("expressvpn.ovpn")
        val e = ovpn("ncp-disable", ex + "\nncp-disable\ndata-ciphers AES-128-GCM:CHACHA20-POLY1305\ndata-ciphers-fallback AES-128-CBC")
        assertEquals(listOf("AES-256-CBC"), e.strings("data_ciphers"))
        assertEquals("AES-256-CBC", e.str("data_ciphers_fallback"))
        val gcm = ovpn("ncp-disable-gcm", fixture("cyberghost.ovpn") + "\nncp-disable\nncp-ciphers AES-128-GCM")
        assertEquals(listOf("AES-256-GCM"), gcm.strings("data_ciphers"))
        assertEquals("AES-256-GCM", gcm.str("data_ciphers_fallback"))
        rejects("ncp-disable needs a cipher") { Manual.parseOvpn(ex.replace(Regex("cipher AES-256-CBC\\n"), "") + "\nncp-disable", "x", "u", "p") }
    }

    @Test fun pingRestartZeroDisablesTheRestartTimeout() {
        val ex = fixture("expressvpn.ovpn")
        val off = ovpn("ping-restart-0", ex + "\nping-restart 0")
        assertEquals("true", off.str("ping_restart_disabled")); assertNull(off["ping_restart"])
        val keepalive = ovpn("keepalive-0", ex + "\nkeepalive 10 0")
        assertEquals("true", keepalive.str("ping_restart_disabled")); assertEquals("10s", keepalive.str("ping_interval"))
        assertNull(ovpn("ping-restart-default", ex)["ping_restart_disabled"])
        assertNull(ovpn("ping-restart-30", ex + "\nping-restart 30")["ping_restart_disabled"])
    }

    @Test fun ovpnWithoutLoginNeedsNone() {
        val text = fixture("cyberghost.ovpn").replace("auth-user-pass\n", "")
        val e = Manual.ovpnEndpoint("t", Manual.parseOvpn(text, "x", "", ""))
        assertNull(e["username"])
    }

    @Test fun inlineLoginIsUsedWhenNothingWasTyped() {
        val base = fixture("cyberghost.ovpn")
        val text = base.replace("auth-user-pass\n", "<auth-user-pass>\n  alice \npass word \n</auth-user-pass>\n")
        val e = Manual.ovpnEndpoint("t", Manual.parseOvpn(text, "x", "", ""))
        assertEquals("alice", e.str("username")); assertEquals("pass word ", e.str("password"))
        write("inline-login", "t", endpoint = e)
        val typed = Manual.ovpnEndpoint("t", Manual.parseOvpn(text, "x", "bob", " s p "))
        assertEquals("bob", typed.str("username")); assertEquals(" s p ", typed.str("password"))
        rejects("username and password") { Manual.parseOvpn(base.replace("auth-user-pass\n", "<auth-user-pass>\nalice\n</auth-user-pass>\n"), "x", "", "") }
        rejects("username and password") { Manual.parseOvpn(base, "x", "", "") }
    }

    @Test fun inlineUsernameIsUsedWithATypedPassword() {
        val base = fixture("cyberghost.ovpn")
        val one = base.replace("auth-user-pass\n", "<auth-user-pass>\n  alice \n</auth-user-pass>\n")
        val e = Manual.ovpnEndpoint("t", Manual.parseOvpn(one, "x", "", "secret"))
        assertEquals("alice", e.str("username")); assertEquals("secret", e.str("password"))
        rejects("username and password") { Manual.parseOvpn(one, "x", "", "") }
        val both = base.replace("auth-user-pass\n", "<auth-user-pass>\n  alice \nhers\n</auth-user-pass>\n")
        val b = Manual.ovpnEndpoint("t2", Manual.parseOvpn(both, "x", "", ""))
        assertEquals("alice", b.str("username")); assertEquals("hers", b.str("password"))
        rejects("username and password") { Manual.parseOvpn(both, "x", "bob", "") }
    }

    @Test fun extraCertsExtendTheClientChain() {
        val base = fixture("cyberghost.ovpn")
        val ca = Regex("(?s)<ca>\\s*(.*?)\\s*</ca>").find(base)!!.groupValues[1]
        val e = ovpn("extra-certs", base.replace("<key>", "<extra-certs>\n$ca\n</extra-certs>\n<key>"))
        val chain = e.obj("tls").str("client_certificate")!!
        assertEquals(2, Regex("BEGIN CERTIFICATE").findAll(chain).count())
        assertTrue(chain.endsWith(ca.lines().last().trim()))
        assertEquals(1, Regex("BEGIN CERTIFICATE").findAll(ovpn("no-extra-certs", base).obj("tls").str("client_certificate")!!).count())
        val ex = fixture("expressvpn.ovpn")
        rejects("extra-certs") { Manual.parseOvpn(ex + "\n<extra-certs>\n$ca\n</extra-certs>", "x", "u", "p") }
    }

    @Test fun tlsCryptV2ClientKeyIsImportedUnchanged() {
        val bytes = Base64.getEncoder().encodeToString(ByteArray(256 + 291) { (it * 7).toByte() })
        val rows = bytes.chunked(64).joinToString("\n")
        val key = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n$rows\n-----END OpenVPN tls-crypt-v2 client key-----"
        val text = fixture("cyberghost.ovpn").replace(Regex("(?s)<tls-crypt>.*?</tls-crypt>"), "<tls-crypt-v2>\n$key\n</tls-crypt-v2>")
        for (t in listOf(text, text.replace("\n", "\r\n"))) {
            val e = ovpn("v2", t)
            val wrap = e.obj("tls").obj("control_wrap")
            assertEquals("tls_crypt_v2", wrap.str("type"))
            assertEquals(key, wrap.str("key"))
            assertNull(wrap["direction"])
        }
        val baseNoWrap = fixture("cyberghost.ovpn").replace(Regex("(?s)<tls-crypt>.*?</tls-crypt>"), "")
        fun with(body: String) = baseNoWrap + "\n<tls-crypt-v2>\n$body\n</tls-crypt-v2>"
        val broken = key.replace("END OpenVPN tls-crypt-v2 client", "END OpenVPN tls-crypt-v2 server")
        rejects("empty or malformed") { Manual.parseOvpn(with(broken), "x", "u", "p") }
        val other = "-----BEGIN OpenVPN tls-crypt-v2 server key-----\n${Base64.getEncoder().encodeToString(ByteArray(64) { 1 })}\n-----END OpenVPN tls-crypt-v2 server key-----"
        rejects("empty or malformed") { Manual.parseOvpn(with(other), "x", "u", "p") }
        rejects("empty or malformed") { Manual.parseOvpn(fixture("cyberghost.ovpn").replace(Regex("(?s)<tls-crypt>.*?</tls-crypt>"), "<tls-crypt>\n$key\n</tls-crypt>"), "x", "u", "p") }
    }

    private val key44 = Base64.getEncoder().encodeToString(ByteArray(32) { (it * 7 + 3).toByte() })
    private val key16 = Base64.getEncoder().encodeToString(ByteArray(16) { (it * 11 + 5).toByte() })
    private val key32 = Base64.getEncoder().encodeToString(ByteArray(32) { (it * 13 + 1).toByte() })

    private fun ss(file: String, link: String, name: String = ""): JsonObject {
        val p = shadowsocks(link, name)
        return Manual.ssOutbound("ss-$file", p).also { write(file, "ss-$file", outbound = it) }
    }

    private val base get() = fixture("expressvpn.ovpn").replace("ns-cert-type server\n", "")

    private fun tls(name: String, extra: String) = ovpn(name, base + "\n" + extra).obj("tls")

    @Test fun bareRemoteCertKuKeepsTheExtensionRequirementAlongsideEku() {
        val server = tls("ku-eku-server", "remote-cert-ku\nremote-cert-eku \"TLS Web Server Authentication\"")
        assertEquals("server", server.str("remote_certificate_tls")); assertNull(server["remote_certificate_eku"])
        val client = tls("ku-eku-client", "remote-cert-eku 1.3.6.1.5.5.7.3.2\nremote-cert-ku")
        assertEquals("client", client.str("remote_certificate_tls")); assertNull(client["remote_certificate_eku"])
        val tlsPlusEku = tls("tls-eku", "remote-cert-tls client\nremote-cert-eku clientAuth")
        assertEquals("client", tlsPlusEku.str("remote_certificate_tls")); assertNull(tlsPlusEku["remote_certificate_eku"])
        rejects("can't be combined") { Manual.parseOvpn(base + "\nremote-cert-ku\nremote-cert-eku 1.3.6.1.5.5.7.3.3", "x", "u", "p") }
        // Alone, a bare remote-cert-ku demands a key-usage extension the engine can't express: refused, not dropped.
        rejects("bare remote-cert-ku") { Manual.parseOvpn(base + "\nremote-cert-ku", "x", "u", "p") }
        rejects("can't be combined") { Manual.parseOvpn(base + "\nremote-cert-tls server\nremote-cert-eku 1.3.6.1.5.5.7.3.3", "x", "u", "p") }
        val values = tls("ku-values-eku", "remote-cert-ku a0 88\nremote-cert-eku 1.3.6.1.5.5.7.3.3")
        assertEquals(listOf("a0", "88"), values.strings("remote_certificate_ku")); assertEquals("1.3.6.1.5.5.7.3.3", values.str("remote_certificate_eku"))
        val eku = tls("eku-only", "remote-cert-eku 1.3.6.1.5.5.7.3.3")
        assertEquals("1.3.6.1.5.5.7.3.3", eku.str("remote_certificate_eku")); assertNull(eku["remote_certificate_tls"])
        assertEquals("server", tls("tls-only", "remote-cert-tls server").str("remote_certificate_tls"))
        assertEquals("1.3.6.1.5.5.7.3.3", tls("eku-after-tls-ku", "remote-cert-tls server\nremote-cert-ku a0\nremote-cert-eku 1.3.6.1.5.5.7.3.3").str("remote_certificate_eku"))
    }

    @Test fun cipherAloneNeverWidensNegotiation() {
        val lone = ovpn("cipher-only", base)
        assertNull(lone["data_ciphers"]); assertNull(lone["data_ciphers_fallback"])
        val withList = ovpn("cipher-list", base + "\ndata-ciphers AES-128-GCM")
        assertEquals(listOf("AES-128-GCM"), withList.strings("data_ciphers")); assertNull(withList["data_ciphers_fallback"])
        val fb = ovpn("cipher-fallback", base + "\ndata-ciphers-fallback AES-128-CBC")
        assertNull(fb["data_ciphers"]); assertEquals("AES-128-CBC", fb.str("data_ciphers_fallback"))
        val flipped = ovpn("fallback-then-cipher", base.replace("cipher AES-256-CBC\n", "") + "\ndata-ciphers-fallback AES-128-CBC\ncipher AES-192-CBC")
        assertEquals("AES-192-CBC", flipped.str("data_ciphers_fallback"))
        val onlyFallback = ovpn("fallback-only", base.replace("cipher AES-256-CBC\n", "") + "\ndata-ciphers-fallback AES-128-CBC")
        assertEquals("AES-128-CBC", onlyFallback.str("data_ciphers_fallback"))
    }

    private fun savedOvpnWaits(text: String, reason: String) {
        val old = OvpnProfile("App", text, "u", "p")
        val good = Manual.parseOvpn(base, "Main", "u", "p")
        val s = Setup(servers = listOf(OwnServer("s", ovpn = old)), defaultRoute = "main", apps = mapOf("app.other" to "other"),
            routes = listOf(Route("main", ovpn = good), Route("other", own = "s", ovpn = old)))
        val restored = Backup.read(Backup.export(s, "3.9", 0)).setup
        assertEquals(old, restored.servers.single().ovpn)
        val picked = LinkPicker.pick(restored, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertEquals(setOf("main"), picked.links.keys)
        assertTrue(picked.blocked.getValue("other").message.orEmpty().contains(reason))
        assertFalse(retryNeeded(restored, picked.blocked) { false })
    }

    @Test fun compatModeRestoresTheLegacyCipherOnlyWhereOpenVpnDoes() {
        val c24 = ovpn("compat-2.4.0", base + "\ncompat-mode 2.4.0")
        assertEquals(listOf("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC"), c24.strings("data_ciphers"))
        assertNull(c24["data_ciphers_fallback"])
        val c24Fixed = ovpn("compat-2.4.0-list", base + "\ncompat-mode 2.4.0\ndata-ciphers AES-128-GCM")
        assertEquals(listOf("AES-128-GCM", "AES-256-CBC"), c24Fixed.strings("data_ciphers"))
        val c24Gcm = ovpn("compat-2.4.0-gcm", base.replace("AES-256-CBC", "AES-256-GCM") + "\ncompat-mode 2.4.0")
        assertNull(c24Gcm["data_ciphers"])
        val c25 = ovpn("compat-2.5.0", base + "\ncompat-mode 2.5.0")
        assertNull(c25["data_ciphers"]); assertNull(c25["data_ciphers_fallback"])
        val c23 = ovpn("compat-2.3.0", base + "\ncompat-mode 2.3.0")
        assertEquals("AES-256-CBC", c23.str("data_ciphers_fallback"))
        assertEquals(listOf("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC"), c23.strings("data_ciphers"))
        rejects("compat-mode") { Manual.parseOvpn(base + "\ncompat-mode 2.4", "x", "u", "p") }
        rejects("needs a cipher") { Manual.parseOvpn(base.replace("cipher AES-256-CBC\n", "") + "\ncompat-mode 2.3.0", "x", "u", "p") }
        rejects("verify-x509-name needs a name") { Manual.parseOvpn(base + "\nverify-x509-name", "x", "u", "p") }
        rejects("verify-x509-name needs a name") { Manual.parseOvpn(base + "\nverify-x509-name \"\"", "x", "u", "p") }
        rejects("Invalid data-ciphers-fallback") { Manual.parseOvpn(base + "\ndata-ciphers-fallback AES-128-CBC:AES-256-CBC", "x", "u", "p") }
    }

    @Test fun pullFiltersKeepTheirOrderAndRouteNoPullStaysOn() {
        val e = ovpn("pull-filters", base + "\npull-filter accept \"dhcp-option DNS 10.\"\npull-filter ignore \"dhcp-option\"\npull-filter reject redirect-gateway")
        val f = e.getValue("pull_filters").jsonArray.map { it.jsonObject }
        assertEquals(listOf("accept" to "dhcp-option DNS 10.", "ignore" to "dhcp-option", "reject" to "redirect-gateway"), f.map { it.str("action")!! to it.str("text")!! })
        assertEquals("true", e.str("route_no_pull"))
        assertNull(ovpn("no-pull-filters", base)["pull_filters"])
        val shipped = ovpn("selfhosted-filters", fixture("selfhosted.ovpn")).getValue("pull_filters").jsonArray.single().jsonObject
        assertEquals("ignore", shipped.str("action")); assertEquals("route-ipv6", shipped.str("text"))
        rejects("pull-filter") { Manual.parseOvpn(base + "\npull-filter drop foo", "x", "u", "p") }
        rejects("pull-filter") { Manual.parseOvpn(base + "\npull-filter ignore", "x", "u", "p") }
        rejects("pull-filter") { Manual.parseOvpn(base + "\npull-filter ignore a b", "x", "u", "p") }
    }

    @Test fun connectionBlocksAreTheirServers() {
        val one = base.replace(Regex("(?m)^remote .*$"), "").replace(Regex("(?m)^fragment .*$"), "")
        val e = ovpn("blocks", one + "\nremote ignored.example 1\n<connection>\nremote a.example 1195 udp\nconnect-timeout 5\n</connection>\n"
            + "<connection>\nremote b.example\nport 443\nproto tcp-client\n</connection> # second\n<connection>\nremote c.example\n</connection>")
        val s = e["servers"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("a.example", "b.example", "c.example"), s.map { it.str("server") })
        assertEquals(listOf("1195", "443", "1194"), s.map { it.str("server_port") })
        assertEquals(listOf("udp", "tcp", "udp"), s.map { it.str("network") })
        val order = one.replace(Regex("(?m)^(port|rport|proto) .*$"), "") + "\nport 1195\nproto tcp-client\n<connection>\nremote a.example\n</connection>\nport 443"
        val before = ovpn("order", order)
        val first = before["servers"]?.jsonArray?.firstOrNull()?.jsonObject ?: before
        assertEquals("1195", first.str("server_port"))
        rejects("<connection>") { Manual.parseOvpn(one + "\n<connection>\nremote a.example\nremote b.example\n</connection>", "x", "u", "p") }
        rejects("Invalid remote port") { Manual.parseOvpn(one + "\nremote a.example \"\" tcp", "x", "u", "p") }
        rejects("<connection>") { Manual.parseOvpn(one + "\n<connection>\nremote a.example\nmssfix 1200\n</connection>", "x", "u", "p") }
        rejects("HTTP proxy") { Manual.parseOvpn(one + "\n<connection>\nremote a.example\nhttp-proxy 10.0.0.1 8080\n</connection>", "x", "u", "p") }
        rejects("<connection>") { Manual.parseOvpn(one + "\n<connection>\nproto udp\n</connection>", "x", "u", "p") }
        rejects("Unterminated") { Manual.parseOvpn(one + "\n<connection>\nremote a.example", "x", "u", "p") }
        rejects("Unterminated") { Manual.parseOvpn(one + "\n<connection>\n<ca>\n</connection>", "x", "u", "p") }
    }

    @Test fun portAndRportFollowDirectiveOrderForRemotesWithoutAPort() {
        val noPort = base.replace("remote usa-new-york-1-ca-version-2.expressnetw.com 1195", "remote a.example.net\nremote b.example.net 8443")
        fun ports(extra: String) = ovpn("ports", noPort + "\n" + extra).getValue("servers").jsonArray.map { it.jsonObject.str("server_port") }
        assertEquals(listOf("1194", "8443"), ports(""))
        assertEquals(listOf("443", "8443"), ports("port 1194\nrport 443"))
        assertEquals(listOf("1194", "8443"), ports("rport 443\nport 1194"))
        assertEquals(listOf("443", "8443"), ports("rport 443"))
        assertEquals(listOf("1195", "8443"), ports("port 1195"))
        assertEquals(listOf("443", "8443"), ports("port 1194\nremote-random\nrport 443"))
        rejects("Invalid port") { Manual.parseOvpn(noPort + "\nrport x", "x", "u", "p") }
    }

    @Test fun wireGuardImportRulesForRoutesAndAmnezia() {
        val key = "A".repeat(43) + "="
        fun conf(allowed: String, extra: String = "") =
            "[Interface]\nPrivateKey = $key\nAddress = 10.0.0.2/32\n$extra\n[Peer]\nPublicKey = $key\nEndpoint = 203.0.113.1:51820\nAllowedIPs = $allowed\n"
        val full = WgConf.parse(conf("0.0.0.0/0, ::/0"), "x").also(WgConf::requireFullTunnel)
        assertEquals(listOf("0.0.0.0/0"), full.allowedIps)
        assertTrue(Route("r", wg = full).checksInternet)
        val spaced = WgConf.parse(conf("0.0.0.0/0", "DNS = 192.0.2.53 198.51.100.53").replace("Address = 10.0.0.2/32", "Address = 10.0.0.2/32 10.0.0.4/32"), "x")
        assertEquals(listOf("10.0.0.2/32", "10.0.0.4/32"), spaced.address)
        assertEquals(listOf("192.0.2.53", "198.51.100.53"), spaced.dns)
        assertEquals(spaced, WgConf.parse(WgConf.text(spaced), "x"))
        val subnet = WgConf.parse(conf("10.0.0.0/24, 192.168.1.0/24"), "x")
        assertEquals(listOf("10.0.0.0/24", "192.168.1.0/24"), subnet.allowedIps)
        assertFalse(Route("r", wg = subnet).checksInternet)
        rejects("only reaches 10.0.0.0/24, 192.168.1.0/24; import it under Settings → Local & home access → Home WireGuard tunnel") { WgConf.requireFullTunnel(subnet) }
        // Ranges that together cover every IPv4 address are a full tunnel too, in any order, overlapping or not.
        for (all in listOf("0.0.0.0/1, 128.0.0.0/1", "128.0.0.0/1, 0.0.0.0/1", "0.0.0.0/2, 64.0.0.0/2, 128.0.0.0/2, 192.0.0.0/2", "0.0.0.0/1, 0.0.0.0/0", "0.0.0.0/1, 64.0.0.0/2, 128.0.0.0/1")) {
            val peer = WgConf.parse(conf(all), "x").also(WgConf::requireFullTunnel)
            val route = Route("r", wg = peer)
            assertTrue(route.checksInternet)
            assertFalse(route.copy(checkInternet = false).checksInternet)
        }
        // A malformed range is refused, never silently dropped.
        rejects("Invalid AllowedIPs range in the config") { WgConf.requireFullTunnel(WgConf.parse(conf("0.0.0.0/1, 128.0.0.0/1, 999.1.1.1/32"), "x")) }
        rejects("Invalid AllowedIPs range in the config") { WgConf.requireFullTunnel(WgConf.parse(conf("0.0.0.0/33"), "x")) }
        // A gap of even one address, or the official app's "exclude private IPs" list, is not.
        rejects("leaves out some addresses") { WgConf.requireFullTunnel(WgConf.parse(conf("0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/3, 224.0.0.0/4, 240.0.0.0/5, 248.0.0.0/6, 252.0.0.0/7, 254.0.0.0/8, 255.0.0.0/9, 255.128.0.0/10, 255.192.0.0/11, 255.224.0.0/12, 255.240.0.0/13, 255.248.0.0/14, 255.252.0.0/15, 255.254.0.0/16, 255.255.0.0/17, 255.255.128.0/18, 255.255.192.0/19, 255.255.224.0/20, 255.255.240.0/21, 255.255.248.0/22, 255.255.252.0/23, 255.255.254.0/24, 255.255.255.0/25, 255.255.255.128/26, 255.255.255.192/27, 255.255.255.224/28, 255.255.255.240/29, 255.255.255.248/30, 255.255.255.252/31, 255.255.255.254/32"), "x")) }
        rejects("leaves out some addresses") { WgConf.requireFullTunnel(WgConf.parse(conf("0.0.0.0/5, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/3, 160.0.0.0/5, 168.0.0.0/6, 172.0.0.0/12, 172.32.0.0/11, 172.64.0.0/10, 172.128.0.0/9, 173.0.0.0/8, 174.0.0.0/7, 176.0.0.0/4, 192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15, 192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4, 224.0.0.0/3"), "x")) }
        val burst = "jc = 4\nJmin = 30\nJmax = 80\nI1 = <b 0xaaff><r 5><t>\nI2 = <t>\nI3 = <rd 5>\nI4 = <rc 3>\nI5 = <rc 4> <rd 9>"
        val awg = WgConf.parse(conf("0.0.0.0/0", burst), "x")
        assertEquals("AmneziaWG", awg.protocol)
        val disabled = "ContentPaddingAddition = (off)\nRekeyAfterTime = 0\nRekeyTimeout = (off)\n" +
            "RejectAfterTime = 0-0\nKeepaliveTimeout = off\nMaxHandshakeAttempts = (off)"
        assertEquals(awg, WgConf.parse(conf("0.0.0.0/0", "$burst\n$disabled"), "x"))
        rejects("RekeyTimeout") { WgConf.parse(conf("0.0.0.0/0", "$disabled\nRekeyTimeout = 3-7"), "x") }
        rejects("KeepaliveTimeout") { WgConf.parse(conf("0.0.0.0/0", "KeepaliveTimeout = 0-10"), "x") }
        assertEquals("4", awg.amnezia["Jc"])
        assertEquals(awg, WgConf.parse(conf("0.0.0.0/0", burst.replace("jc", "J c").replace("I1", "I\t1")), "x"))
        rejects("I1") { WgConf.parse(conf("0.0.0.0/0", "I1 = <t>\nI 1 = <t>"), "x") }
        assertEquals(awg, WgConf.parse(WgConf.text(awg), "x"))
        val empty = "I1 =\nI2 =  \nI3 = # unused\ni4=\nI5 ="
        assertEquals(full, WgConf.parse(conf("0.0.0.0/0", empty), "x"))
        val large = WgConf.parse(conf("0.0.0.0/0", "Jc = 128\nJmin = 23\nJmax = 911\nI1 = <t>\n$empty"), "x")
        assertEquals(mapOf("Jc" to "128", "Jmin" to "23", "Jmax" to "911", "I1" to "<t>"), large.amnezia)
        assertEquals(large, WgConf.parse(WgConf.text(large), "x"))
        rejects("I2") { WgConf.checkAmnezia(mapOf("I2" to "")) }
        rejects("Use Import a config file for AmneziaWG") { WgConf.provider(conf("0.0.0.0/0", burst), "x") }
        rejects("Itime") { WgConf.parse(conf("0.0.0.0/0", "Itime = 17\n$burst"), "x") }
        val warp = "S1 = 0\nS2 = 0\nJc = 120\nJmin = 23\nJmax = 911\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n" +
            "MTU = 1280\nI1 = <b 0x${"aa".repeat(1252)}>\nDNS = 192.0.2.1, 2001:db8::1"
        val dual = WgConf.parse(conf("0.0.0.0/0, ::/0", warp).replace("10.0.0.2/32", "10.0.0.2, 2001:db8::2"), "x")
        assertEquals(full.address, dual.address)
        assertEquals(full.allowedIps, dual.allowedIps)
        assertEquals(listOf("192.0.2.1"), dual.dns)
        assertEquals(1280, dual.mtu)
        assertEquals(dual, WgConf.parse(WgConf.text(dual), "x"))
        val wire = "S1 = 40\nS2 = 31\nS3 = 19\nS4 = 19\nH1 = 14275981-14276012\nH2 = 3772225336-3772225400\nH3 = 43847\nH4 = 4294967295"
        val server = WgConf.parse(conf("0.0.0.0/0", "$burst\n$wire"), "x")
        assertEquals(19, server.transportPadding)
        assertEquals("37", WgConf.parse(conf("0.0.0.0/0", "Jc = 0\nS 1 = 37"), "x").amnezia["S1"])
        assertEquals(server, WgConf.parse(WgConf.text(server), "x"))
        for (bad in listOf("S1 = 1253", "S2 = -1", "S3 = 1337", "S4 = 257", "H1 = 4294967296", "H2 = 9-5", "H3 = 12-",
            "H4 = 3", "H1 = 10-20\nH4 = 20-30", "H1 = 1-3-4", "H2 = 3\nH2 = 4")) {
            rejects(bad.take(2)) { WgConf.parse(conf("0.0.0.0/0", bad), "x") }
        }
        for (k in listOf("HeaderProtectionKey", "ContentPaddingAddition",
            "RandomTrailers", "DisableCookies", "KeepaliveTimeout", "RekeyTimeout", "RekeyAfterTime", "RejectAfterTime", "MaxHandshakeAttempts", "RelayKey", "RelayPath", "AdvancedSecurity", "I6")) {
            val why = runCatching { WgConf.parse(conf("0.0.0.0/0", "$k = never-show-this"), "x") }.exceptionOrNull()?.message.orEmpty()
            assertTrue(k, k in why && "never-show-this" !in why)
        }
        for (bad in listOf("Jc = 129\nJmin = 23\nJmax = 911", "Jc =", "Jmax = 1401", "Jmin = -1", "Jc = 2", "Jmin = 50\nJmax = 49", "I1 = <b 123>", "I2 = <t>junk",
            "I3 = <r 1400><b aa>", "S1 17", "I4 = <r 9999999999>", "I5 = <unknown>", "I5 = <t>\ni5 = <t>")) {
            rejects("AmneziaWG") { WgConf.parse(conf("0.0.0.0/0", bad), "x") }
        }
        rejects("AmneziaWG") { WgConf.parse(conf("0.0.0.0/0").replace("Endpoint", "jc = 4\nEndpoint"), "x") }
    }

    @Test fun amneziaKeepaliveRangeCanBeTheOnlyExtension() {
        val key = "A".repeat(43) + "="
        fun parse(value: String) = WgConf.parse(
            "[Interface]\nPrivateKey = $key\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $key\n" +
                "Endpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = $value", "x")
        val p = parse("25-35")
        assertEquals("AmneziaWG", p.protocol)
        assertEquals(mapOf("PersistentKeepalive" to "25-35"), p.amnezia)
        assertNull(p.keepalive)
        assertEquals(p, WgConf.parse(WgConf.text(p), "x"))
        assertEquals(parse("0"), parse("(off)"))
        assertEquals(parse("0"), parse("0-0"))
        assertEquals("WireGuard", parse("25").protocol)
        for (bad in listOf("35-25", "0-25", "-1", "1-65536")) rejects("PersistentKeepalive") { parse(bad) }
    }

    @Test fun amnezia31NativeExport() {
        val key = Base64.getEncoder().encodeToString(ByteArray(32) { (it + 1).toByte() })
        val text = """
            [Interface]
            Address = 10.8.1.2/32
            DNS = 192.0.2.1, 192.0.2.2
            PrivateKey = $key
            Jc = 5
            Jmin = 10
            Jmax = 50
            S1 = 12
            S2 = 12
            S3 = 12
            S4 = 12
            H1 = 1
            H2 = 2
            H3 = 3
            H4 = 4
            HeaderProtectionKey = $key
            ContentPaddingAddition = 10-100
            RekeyAfterTime = 100-120
            RekeyTimeout = 3-7
            RejectAfterTime = 150-180
            KeepaliveTimeout = 5-15
            MaxHandshakeAttempts = 15-20
            RandomTrailers = on
            DisableCookies = on

            [Peer]
            PublicKey = $key
            PresharedKey = $key
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 203.0.113.1:51820
            PersistentKeepalive = 25-35
        """.trimIndent()
        val p = WgConf.parse(text, "x")
        assertEquals(21, p.amnezia.size)
        assertEquals(key, p.amnezia["HeaderProtectionKey"])
        assertEquals("25-35", p.amnezia["PersistentKeepalive"])
        assertEquals(12, p.transportPadding)
        assertNull(p.keepalive)
        assertEquals(p, WgConf.parse(WgConf.text(p), "x"))
        for ((old, bad) in listOf("S2 = 12" to "S2 = 11", "RekeyTimeout = 3-7" to "RekeyTimeout = 0-5",
            "PersistentKeepalive = 25-35" to "PersistentKeepalive = 36-25", "RandomTrailers = on" to "RandomTrailers = yes",
            "HeaderProtectionKey = $key" to "HeaderProtectionKey = ${"A".repeat(43)}=")) {
            rejects(old.substringBefore(' ')) { WgConf.parse(text.replace(old, bad), "x") }
        }
    }

    @Test fun localSocksFillsOnlyThePortAndDecodesEachLoginFieldOnce() {
        val plain = Manual.parseLocalSocks("  SoCkS5://127.0.0.1:00001/\n")
        assertEquals(1, plain.port)
        assertEquals("", plain.username + plain.password)
        val p = Manual.parseLocalSocks("socks5://u%40home%3Ax:marker+%20%2F:%2540@127.0.0.1:65535")
        assertEquals(65535, p.port)
        assertEquals("u@home:x", p.username)
        assertEquals("marker+ /:%40", p.password)
        assertEquals("LocalSocks", p.toString())
        val limit = "é".repeat(127) + "x"
        assertEquals(limit, Manual.parseLocalSocks("socks5://$limit:$limit@127.0.0.1:80").password)
    }

    @Test fun localSocksRequiresOneLiteralLocalAddressAndPort() {
        val link = "socks5://127.0.0.1:1080"
        for (text in listOf(null, "", "ss://127.0.0.1:1080", "127.0.0.1:1080", "$link\n$link", " ".repeat(8192) + link,
            "socks5://two words:p@127.0.0.1:1")) rejects("Copy one") { Manual.parseLocalSocks(text) }
        for (host in listOf("localhost", "127.1", "127.0.0.2", "%31%32%37.0.0.1", "[::1]", "proxy.example"))
            rejects("on this phone") { Manual.parseLocalSocks("socks5://u:p@$host:1080") }
        for (suffix in listOf("", ":", ":0", ":000001", ":65536", ":+1", ":１２", ":1:2"))
            rejects("port from") { Manual.parseLocalSocks("socks5://127.0.0.1$suffix") }
        for (extra in listOf("#name", "/?udp=true", "/path", "//"))
            rejects("extra settings") { Manual.parseLocalSocks(link + extra) }
    }

    @Test fun localSocksChecksBothLoginFields() {
        val long = "é".repeat(128)
        for (info in listOf("", ":", "marker:", ":marker", "marker", "a%3Ab", "u:marker@a", "u:marker%", "u:%ZZ",
            "u:%+1", "u:%FF", "u:%00", "%0A:p", "u:\uFFFD", "$long:marker", "marker:$long")) {
            val failure = runCatching { Manual.parseLocalSocks("socks5://$info@127.0.0.1:1080") }.exceptionOrNull()
            assertEquals("Check the username and password in the link.", failure?.message)
        }
    }

    @Test fun ssSip002Base64() {
        val userinfo = Base64.getUrlEncoder().withoutPadding().encodeToString("chacha20-ietf-poly1305:pa:ss/w0rd+1".toByteArray())
        val o = ss("ss-sip002-b64", "ss://$userinfo@ss.example.net:8388/?outline=1#Outline%20NL")
        assertEquals("shadowsocks", o.str("type"))
        assertEquals("ss.example.net", o.str("server")); assertEquals("8388", o.str("server_port"))
        assertEquals("chacha20-ietf-poly1305", o.str("method")); assertEquals("pa:ss/w0rd+1", o.str("password"))
        assertNull(o["plugin"])
        assertEquals("Outline NL", shadowsocks("ss://$userinfo@ss.example.net:8388#Outline%20NL").name)
        assertEquals("Mine", shadowsocks("ss://$userinfo@ss.example.net:8388#x", "Mine").name)
        assertEquals("ss.example.net", shadowsocks("ss://$userinfo@ss.example.net:8388").name)
        // v2ray-plugin's cert= would make the engine read a file on the phone.
        rejects("certRaw") { Manual.parseSs("ss://$userinfo@ss.example.net:8388/?plugin=v2ray-plugin%3Btls%3Bcert%3D%2Fdev%2Fzero#x") }
        rejects("certRaw") { Manual.parseSs("ss://$userinfo@ss.example.net:8388/?plugin=v2ray-plugin%3Btls%3Bc%5Cert%3D%2Fdev%2Fzero#x") }
        assertEquals("tls;host=a.example", shadowsocks("ss://$userinfo@ss.example.net:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Da.example#x").pluginOpts)
        // The names Xray and older apps write, and keys without padding.
        val alias = Base64.getUrlEncoder().withoutPadding().encodeToString("chacha20-poly1305:pw".toByteArray())
        assertEquals("chacha20-ietf-poly1305", shadowsocks("ss://$alias@ss.example.net:8388").method)
        assertEquals("chacha20-ietf-poly1305", shadowsocks("ss://AEAD_CHACHA20_POLY1305:pw@ss.example.net:8388").method)
        assertEquals("xchacha20-ietf-poly1305", shadowsocks("ss://xchacha20-poly1305:pw@ss.example.net:8388").method)
        assertEquals("aes-128-gcm", shadowsocks("ss://aead_aes_128_gcm:pw@ss.example.net:8388").method)
        val unpadded = key32.dropLast(1)
        assertEquals(key32, shadowsocks("ss://2022-blake3-aes-256-gcm:$unpadded@ss.example.net:443").password)
        rejects("valid 2022-blake3-aes-256-gcm key") { Manual.parseSs("ss://2022-blake3-aes-256-gcm:not-a-key@ss.example.net:443") }
        rejects("valid 2022-blake3-aes-128-gcm key") { Manual.parseSs("ss://2022-blake3-aes-128-gcm:$key32@ss.example.net:443") }
        // The fragment is a name: a stray % is shown as written, and %25 stays a literal %.
        assertEquals("100%", shadowsocks("ss://$userinfo@ss.example.net:8388#100%25").name)
        assertEquals("100%", shadowsocks("ss://$userinfo@ss.example.net:8388#100%").name)
        // Plugin options the engine refuses are refused at import.
        rejects("obfs mode") { Manual.parseSs("ss://$userinfo@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dudp#x") }
        rejects("plugin options can't be read") { Manual.parseSs("ss://$userinfo@ss.example.net:8388/?plugin=v2ray-plugin%3Bmux%3Dabc#x") }
        rejects("plugin options can't be read") { Manual.parseSs("ss://$userinfo@ss.example.net:8388/?plugin=v2ray-plugin%3Bpath%3D%25GG#x") }
        rejects("certRaw= isn't a certificate") { Manual.parseSs("ss://$userinfo@ss.example.net:8388/?plugin=v2ray-plugin%3BcertRaw%3Dnot-a-cert#x") }
    }

    @Test fun ssRequiresUdpOverTcpToBeOff() {
        val pw = java.net.URLEncoder.encode(key32, "UTF-8")
        val link = "ss://2022-blake3-aes-256-gcm:$pw@h.example:443/"
        rejects("uot") { Manual.parseSs(link + "?uot=true&hiddify=1") }
        rejects("uot") { Manual.parseSs(link + "?uot=1") }
        for (off in listOf("false", "0", "off", "no")) {
            assertEquals(shadowsocks(link), shadowsocks(link + "?uot=$off&hiddify=1"))
        }
    }

    @Test fun ssChecksTransportAndSecuritySettings() {
        val link = "ss://aes-256-gcm:pw@h.example:8388"
        val ws = "type=ws&path=%2Fss&host=h.example&security=tls&sni=h.example&fp=chrome&alpn=http%2F1.1"
        rejects("transport type") { Manual.parseSs("$link/?$ws") }
        rejects("security") { Manual.parseSs("$link/?type=tcp&security=tls") }
        rejects("transport type") { Manual.parseSs("$link/?type=%77s&type=tcp") }
        for (params in listOf("type=tcp&security=none", "type=raw", "outline=1")) {
            assertEquals(shadowsocks(link), shadowsocks("$link/?$params"))
        }
    }

    @Test fun oneShadowsocksLinkOpensItsOwnPrompt() {
        val link = "ss://aes-256-gcm:pw@a.example:443#One"
        assertTrue(Manual.isSsLink("\n $link\r\n"))
        assertTrue(Manual.isSsLink("SS" + link.drop(2)))
        for (text in listOf("$link\n$link", "$link\ntrojan://test@server.test:443", "ssconf://a.example/key", "trojan://test@server.test:443", "")) {
            assertFalse(Manual.isSsLink(text))
        }
    }

    @Test fun ssTakesOneLinkAtATime() {
        val first = "ss://aes-256-gcm:pw@a.example:443"
        val second = "ss://aes-256-gcm:pw@b.example:443#Two"
        for (pair in listOf("$first#One\r\n$second", "$first#One $second", "$first\n$second", "$first#One%20ss%3A%2F%2Ftwo")) {
            val error = runCatching { Manual.parseSs(pair) }.exceptionOrNull()
            assertEquals("Paste one Shadowsocks link at a time", error?.message)
        }
        assertEquals("One box", shadowsocks("$first#One%20box").name)
        for (name in listOf("https://example.org/one", "HTTPS%3A%2F%2Fone.example")) assertEquals(name.replace("%3A", ":").replace("%2F", "/"), shadowsocks("$first#$name").label)
    }

    @Test fun ssV2rayPluginUsesFirstMode() {
        val link = "ss://aes-256-gcm:pw@h.example:443/?plugin=v2ray-plugin%3B"
        for (opts in listOf("mode%3Dquic", "tls;mode=quic", "mode=hysteria2", "m%5Code=quic;mode=websocket", "mode")) {
            rejects("WebSocket") { Manual.parseSs(link + opts) }
        }
        for (opts in listOf("tls", "mode=websocket;mode=quic", "path=/x\\;mode=quic", "mode\\=quic")) {
            assertEquals(opts, shadowsocks(link + opts).pluginOpts)
        }
    }

    @Test fun ssSip002PlainWithPlugin() {
        val pw = java.net.URLEncoder.encode(key32, "UTF-8")
        val o = ss("ss-sip002-plain", "ss://2022-blake3-aes-256-gcm:$pw@[2001:db8::1]:443/?plugin=v2ray-plugin%3Bhost%3Dcdn.example.net%3Bpath%3D%2Fws#IPv6")
        assertEquals("2001:db8::1", o.str("server")); assertEquals("443", o.str("server_port"))
        assertEquals("2022-blake3-aes-256-gcm", o.str("method")); assertEquals(key32, o.str("password"))
        assertEquals("v2ray-plugin", o.str("plugin")); assertEquals("host=cdn.example.net;path=/ws", o.str("plugin_opts"))
    }

    @Test fun ssLegacy() {
        val body = Base64.getEncoder().encodeToString("aes-128-gcm:s3cret@legacy.example.net:8443".toByteArray())
        val o = ss("ss-legacy", "ss://$body#Legacy%20box")
        assertEquals("legacy.example.net", o.str("server")); assertEquals("8443", o.str("server_port"))
        assertEquals("aes-128-gcm", o.str("method")); assertEquals("s3cret", o.str("password"))
        assertEquals("Legacy box", shadowsocks("ss://$body#Legacy%20box").name)
    }

    @Test fun ssObfs() {
        val userinfo = Base64.getEncoder().encodeToString("2022-blake3-aes-128-gcm:$key16".toByteArray())
        val o = ss("ss-obfs", "ss://$userinfo@203.0.113.7:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example.com")
        assertEquals("obfs-local", o.str("plugin")); assertEquals("obfs=tls;obfs-host=cdn.example.com", o.str("plugin_opts"))
        assertEquals("obfs-local", shadowsocks("ss://$userinfo@h.example:1/?plugin=simple-obfs%3Bobfs%3Dhttp").plugin)
    }

    @Test fun ssRejections() {
        val ok = Base64.getEncoder().encodeToString("aes-256-gcm:pw".toByteArray())
        rejects("ss://") { Manual.parseSs("vmess://abc") }
        rejects("ssconf") { Manual.parseSs("ssconf://example.com/key") }
        rejects("cipher") { Manual.parseSs("ss://" + Base64.getEncoder().encodeToString("bf-cfb:pw".toByteArray()) + "@h.example:1") }
        rejects("cipher") { Manual.parseSs("ss://none:pw@h.example:1") }
        rejects("port") { Manual.parseSs("ss://$ok@h.example:0") }
        rejects("port") { Manual.parseSs("ss://$ok@h.example:70000") }
        rejects("port") { Manual.parseSs("ss://$ok@h.example") }
        rejects("host") { Manual.parseSs("ss://$ok@:8388") }
        rejects("empty password") { Manual.parseSs("ss://aes-256-gcm:@h.example:1") }
        rejects("plugin") { Manual.parseSs("ss://$ok@h.example:1/?plugin=kcptun%3Bkey%3Dx") }
        rejects("prefix") { Manual.parseSs("ss://$ok@h.example:1/?prefix=%16%03%01") }
        rejects("malformed") { Manual.parseSs("ss://%%%@h.example:1") }
        rejects("decode") { Manual.parseSs("ss://!!!notbase64!!!") }
    }

    @Test fun ssSizeLimits() {
        val ok = Base64.getEncoder().encodeToString("aes-256-gcm:pw".toByteArray())
        rejects("too long") { Manual.parseSs("ss://$ok@h.example:1/?plugin=" + "a".repeat(9000)) }
        val longPw = Base64.getEncoder().encodeToString(("aes-256-gcm:" + "p".repeat(2000)).toByteArray())
        rejects("credentials are too long") { Manual.parseSs("ss://$longPw@h.example:1") }
        rejects("credentials are too long") { Manual.parseSs("ss://aes-256-gcm:" + "p".repeat(2000) + "@h.example:1") }
        rejects("name is too long") { Manual.parseSs("ss://$ok@h.example:1", "n".repeat(200)) }
        // A fragment longer than a name may be is shortened, so a link carrying one still imports under its own name.
        assertEquals(128, shadowsocks("ss://$ok@h.example:1#" + "n".repeat(200)).name.length)
        rejects("host is too long") { Manual.parseSs("ss://$ok@" + "h".repeat(300) + ":1") }
        assertEquals(128, shadowsocks("ss://$ok@h.example:1#" + "n".repeat(128)).name.length)
    }

    /** A profile that only trusts its CA (which signs every customer's certificate too) gets the warning; a server check clears it. */
    @Test fun aProfileThatNeverChecksTheServerIsFlagged() {
        val noCheck = base.lines().filterNot { it.startsWith("remote-cert-tls") || it.startsWith("verify-x509-name") || it.startsWith("ns-cert-type") }.joinToString("\n")
        fun w(extra: String) = Manual.weakness(Manual.parseOvpn(noCheck + "\n" + extra, "x", "u", "p"))
        assertTrue(w("")!!.contains("right server"))
        assertTrue(w("peer-fingerprint")!!.contains("right server")) // a bare directive checks nothing
        for (ok in listOf("remote-cert-tls server", "remote-cert-eku \"TLS Web Server Authentication\"", "remote-cert-eku serverAuth", "ns-cert-type server", "verify-x509-name vpn.example name"))
            assertNull(ok, w(ok))
        // The client's role, or a later EKU overriding a server check, is no server check.
        assertTrue(w("remote-cert-tls client")!!.contains("right server"))
        assertTrue(w("remote-cert-tls server\nremote-cert-eku clientAuth\nremote-cert-ku a0")!!.contains("right server"))
        // Weak crypto and no server check are both named.
        assertTrue(w("tls-version-min 1.0")!!.let { "TLS 1.0" in it && "right server" in it })
    }

    /** The engine checks a name against the CN only: a profile asking for another certificate field is refused. */
    @Test fun x509UsernameFieldOtherThanCnIsRefused() {
        val named = base.lines().filterNot { it.startsWith("verify-x509-name") }.joinToString("\n") + "\nverify-x509-name gw.example name"
        Manual.parseOvpn(named, "x", "u", "p")
        Manual.parseOvpn(named + "\nx509-username-field CN", "x", "u", "p")
        for (f in listOf("OU", "emailAddress", "ext:subjectAltName", "CN OU")) rejects("only the certificate's CN") { Manual.parseOvpn(named + "\nx509-username-field $f", "x", "u", "p") }
        // Without a name check the field changes nothing on the client.
        Manual.parseOvpn(base.lines().filterNot { it.startsWith("verify-x509-name") }.joinToString("\n") + "\nx509-username-field OU", "x", "u", "p")
    }

    @Test fun weakEncryptionIsFlaggedButStillImports() {
        assertNull(Manual.weakness(Manual.parseOvpn(base, "x", "u", "p")))
        for ((extra, says) in listOf("tls-version-min 1.0" to "TLS 1.0", "tls-cipher AES128-SHA:DES-CBC3-SHA" to "3DES", "tls-cert-profile insecure" to "certificates")) {
            assertTrue(extra, Manual.weakness(Manual.parseOvpn(base + "\n" + extra, "x", "u", "p"))!!.contains(says))
        }
        assertNull(Manual.weakness(Manual.parseOvpn(base + "\ntls-version-min 1.2", "x", "u", "p")))
        fun link(userinfo: String) = shadowsocks("ss://" + Base64.getUrlEncoder().withoutPadding().encodeToString(userinfo.toByteArray()) + "@h.example:1")
        assertNull(Manual.weakness(link("chacha20-ietf-poly1305:pw")))
        assertNull(Manual.weakness(link("2022-blake3-aes-128-gcm:$key16")))
        assertTrue(Manual.weakness(link("aes-256-cfb:pw"))!!.contains("aes-256-cfb"))
    }

    @Test fun linksWithoutANameAreToldApart() {
        val p = relay("trojan://demo-pass@server.test:443")
        assertEquals("Trojan", p.name)
        assertEquals("Trojan", p.unnamed(listOf("VLESS")))
        assertEquals("Trojan 3", p.unnamed(listOf("Trojan", "Trojan 2")))
    }
}
