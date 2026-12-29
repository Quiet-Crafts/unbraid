package app.unbraid

import app.unbraid.data.Manual
import app.unbraid.data.ServerImport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerImportTest {
    private val id = "12345678-1234-4234-8234-123456789abc"
    private val key = "a".repeat(42) + "A"
    private val server = "edge.example.org"
    private fun fixture(name: String) = javaClass.getResource("/servers/$name")!!.readText()
    private fun rows(text: String) = requireNotNull(ServerImport.read(text))

    private fun same(line: Manual.ServerLine, link: String) {
        assertNull(line.problem)
        if (link.startsWith("ss://")) assertEquals(Manual.parseSs(link), line.server!!.ss)
        else assertEquals(Manual.parseRelay(link), line.server!!.relay)
    }

    @Test fun panelNamesEachConfigAndSkipsTheOtherOutbounds() {
        val text = fixture("xray.json")
        val list = rows(text)
        assertEquals(listOf(1, 2), list.map { it.number })
        same(list[0], "vless://$id@$server:443?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality" +
            "&sni=cover.example.org&fp=chrome&pbk=$key&sid=1a2b#North")
        same(list[1], "vmess://$id@192.0.2.2:8443?type=ws&path=/test&host=cover.example.org&security=tls" +
            "&sni=$server&encryption=aes-128-gcm#South")
        val one = Json.parseToJsonElement(text).jsonArray.last().toString()
        assertEquals(list[1].server, rows(one).single().server)
    }

    @Test fun singBoxKeepsPortRangesPasswordsAndTheTlsFingerprint() {
        val list = rows(fixture("sing-box.json"))
        assertEquals(2, list.size)
        same(list[0], "hy2://test%3F%23@$server:4000-4020,4443-4443?upmbps=20&downmbps=50" +
            "&obfs=salamander&obfs-password=plus%2Bsign&sni=$server#Hop")
        same(list[1], "anytls://demo@192.0.2.5:443?sni=$server&fp=firefox#Idle")
    }

    @Test fun clashBlockAndFlowWithCommentsQuotedValuesAndNestedLists() {
        val list = rows(fixture("mihomo.yaml"))
        assertEquals(2, list.size)
        same(list[0], "trojan://a%2Bb%27c@$server:443?security=tls&type=grpc&serviceName=demo" +
            "&sni=cover.example.org&alpn=h2#West%20%231")
        same(list[1], "tuic://$id:p%40ss%3A%2B@192.0.2.9:10443?sni=$server&alpn=h3" +
            "&udp_relay_mode=quic&congestion_control=bbr#East")
    }

    @Test fun shadowsocksKeepsThePluginAcrossSip008AndClash() {
        val link = "ss://aes-256-gcm:test%2Bpass@$server:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcover.example.org#South"
        same(rows(fixture("sip008.json")).single(), link)
        same(rows("""proxies: [{type: ss, name: South, server: $server, port: 8388, password: test+pass,
            cipher: aes-256-gcm, plugin: obfs, plugin-opts: {mode: tls, host: cover.example.org}}]""").single(), link)
    }

    @Test fun aPluginCannotTurnOffCertificateChecksOrReadALocalFile() {
        val ss = "type: ss, name: Test, server: $server, port: 443, cipher: aes-128-gcm, password: demo"
        val ws = """proxies: [{$ss, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: $server}}]"""
        same(rows(ws).single(), "ss://aes-128-gcm:demo@$server:443/?plugin=v2ray-plugin;mode=websocket;tls;host=$server#Test")
        rejected(rows(ws.replace("tls: true", "tls: true, skip-cert-verify: true")).single(), "demo")
        val file = fixture("sip008.json").replace("obfs-local", "v2ray-plugin").replace("obfs=tls", "tls;cert=private-file")
        rejected(rows(file).single(), "private-file")
        val shadow = """proxies: [{$ss, plugin: shadow-tls, client-fingerprint: chrome,
            plugin-opts: {version: 3, host: cover.example.org, password: "second"}}]"""
        val profile = rows(shadow).single().server!!.ss!!
        assertEquals("chrome", profile.shadow!!.fingerprint)
        assertEquals(profile.linkFields, Manual.parseSs(Manual.ssLink(profile) + "#Test"))
    }

    private val vless = """"type":"vless","tag":"Test","server":"$server","server_port":443,"uuid":"$id""""
    private fun box(extra: String) = """{"outbounds":[{$vless,"tls":{"enabled":true},$extra}]}"""

    @Test fun vlessTransportsUseLinkChecks() {
        val link = "vless://$id@$server:443?security=tls"
        val cases = mapOf(
            """"type":"ws","path":"/a","headers":{"Host":"$server"}""" to "ws&path=/a&host=$server",
            """"type":"grpc","service_name":"demo"""" to "grpc&serviceName=demo",
            """"type":"http","host":["$server"],"path":"/a"""" to "http&host=$server&path=/a",
            """"type":"httpupgrade","host":"$server","path":"/up"""" to "httpupgrade&host=$server&path=/up",
            """"type":"httpupgrade","path":"/100%25"""" to "httpupgrade&path=/100%25",
        )
        for ((transport, query) in cases) same(rows(box(""""transport":{$transport}""")).single(), "$link&fp=unsafe&type=$query#Test")
        val clash = """proxies:
            |  - name: Test
            |    type: vless
            |    server: $server
            |    port: 443
            |    uuid: $id
            |    tls: true
            |    network: ws
            |    ws-opts:
            |      path: "/a"
            |      headers: {Host: "$server"} # comment
            |    tfo: true
            |    icon: https://example.invalid/icon
        """.trimMargin()
        same(rows(clash).single(), "$link&type=ws&path=/a&host=$server#Test")
    }

    @Test fun singBoxStreamsOnlyUseBrowserTlsWhenEnabledOrRequiredByReality() {
        fun tls(extra: String) = rows("""{"outbounds":[{$vless,"tls":{"enabled":true$extra}}]}""")
            .single().server!!.relay!!.let { Manual.relayOutbound("", it).getValue("tls").jsonObject }
        val standard = Json.parseToJsonElement("""{"enabled":true,"server_name":"$server"}""")
        assertEquals(standard, tls(""))
        assertEquals(standard, tls(""","utls":{"enabled":false,"fingerprint":"firefox"}"""))
        assertTrue("utls" in tls(""","utls":{"enabled":true}"""))
        assertTrue("utls" in tls(""","reality":{"enabled":true,"public_key":"$key"}"""))
    }

    @Test fun aSingBoxWebSocketPathCannotEnableEarlyData() {
        fun ws(fields: String) = rows(box(""""transport":{"type":"ws",$fields}""")).single()
        val literal = ws(""""path":"/ws?ed=1024"""")
        assertNull(literal.server)
        assertEquals("Use TCP, WebSocket, gRPC, HTTP/2 or HTTPUpgrade.", literal.problem)
        val early = ws(""""path":"/ws","max_early_data":1024,"early_data_header_name":"Sec-WebSocket-Protocol"""")
        assertEquals("/ws?ed=1024", early.server!!.relay!!.options["path"])
    }

    @Test fun aWebSocketHostDoesNotChangeTheNameOnTheCertificate() {
        val text = box(""""transport":{"type":"ws","headers":{"Host":"cover.example.org"}}""")
        val p = rows(text).single().server!!.relay!!
        assertEquals(server, p.options["sni"])
        assertEquals("cover.example.org", p.options["host"])
        val xray = fixture("xray.json").replace(""""serverName": "$server", """, "")
        assertEquals("192.0.2.2", rows(xray).last().server!!.relay!!.options["sni"])
    }

    @Test fun multiplexOnlyComesFromAnEnabledKnownSingBoxBlock() {
        fun mux(name: String, on: Boolean = true) = rows(box(""""multiplex":{"enabled":$on,"protocol":"$name"}""")).single()
        for (name in Manual.MUXES) assertEquals(name, mux(name).server!!.relay!!.mux)
        assertNull(mux("smux", false).server!!.relay!!.mux)
        assertNull(mux("other").server)
        assertNull(rows(box(""""flow":"xtls-rprx-vision","multiplex":{"enabled":true,"protocol":"smux"}""")).single().server)
    }

    @Test fun everyUnsafeEntryGetsAReasonWithoutQuotingAnyOfIt() {
        val secret = "private-pass"
        val bad = listOf(
            box(""""detour":"$secret""""), box(""""flow":"$secret""""), box(""""transport":{"type":"$secret"}"""),
            """{"outbounds":[{$vless,"tls":{"enabled":true,"insecure":true}}]}""",
            """{"outbounds":[{$vless,"tls":{"enabled":true,"certificate_public_key_sha256":["$secret"]}}]}""",
            fixture("sip008.json").replace("obfs-local", secret),
            fixture("sip008.json").replace("aes-256-gcm", "aes-256-cfb"),
        )
        for (text in bad) rejected(rows(text).single(), secret)
        val xray = fixture("xray.json")
        for (text in listOf(
            xray.replace(""""security": "tls"""", """"security": "$secret""""),
            xray.replace(""""allowInsecure": false""", """"allowInsecure": true"""),
            xray.replace(""""network": "ws"""", """"sockopt":{"dialerProxy":"$secret"},"network":"ws""""),
        )) {
            val parsed = rows(text)
            assertNull(parsed.first().problem)
            rejected(parsed.last(), secret)
        }
        for (field in listOf("skip-cert-verify: true", "fingerprint: $secret", "dialer-proxy: $secret", "smux: {enabled: true}")) {
            rejected(rows(fixture("mihomo.yaml").replace("skip-cert-verify: false", field)).first(), secret)
        }
    }

    private fun rejected(line: Manual.ServerLine, secret: String) {
        assertNull(line.server)
        val problem = requireNotNull(line.problem)
        assertTrue(problem.isNotBlank())
        for (value in listOf(secret, id, key, "test+pass", "a+b'c")) assertFalse(value in problem)
    }

    @Test fun wireGuardMustRoundTripWithoutDroppingFields() {
        val text = """{"endpoints":[{"type":"wireguard","tag":"Test","private_key":"$key=",
            "address":["192.0.2.2/32"],"peers":[{"address":"$server","port":51820,"public_key":"$key=",
            "allowed_ips":["0.0.0.0/0"]}]}]}"""
        val peer = rows(text).single().server!!.wg!!
        assertEquals("$server:51820", peer.endpoint)
        assertEquals(1408, peer.mtu)
        assertEquals(0, peer.keepalive)
        for (bad in listOf(text.replace("0.0.0.0/0", "192.0.2.0/24"), text.replace("0.0.0.0/0", "0.0.0.0/0\",\"::/0"),
            text.replace("51820", "\"051820\""), text.replace(""""peers":""", """"mtu":1600,"peers":"""),
            text.replace(""""port":""", """"reserved":[1,2,3],"port":"""))) {
            rejected(rows(bad).single(), key)
        }
    }

    @Test fun fallbackAndLimits() {
        for (text in listOf("vless://$id@$server:443?security=tls", "[Interface]\nPrivateKey = $key=",
            """{"routing":{"rules":[]}}""", "rules:\n  - MATCH,DIRECT")) assertNull(ServerImport.read(text))
        assertTrue(rows("""{"outbounds":[{"type":"selector"},{"type":"direct"},{"type":"block"},{"type":"dns"}]}""").isEmpty())
        fun list(n: Int) = """{"outbounds":[${List(n) { """{"type":"other"}""" }.joinToString(",")}]}"""
        assertEquals(200, rows(list(200)).size)
        for (bad in listOf(list(201), "é".repeat(409601), "[".repeat(33), """{"outbounds":[],"outbounds":[]}""",
            "proxies: &defaults []", "proxies:\n- *alias", "proxies: [{<<: *a}]", "proxies: [{name: \"private-pass}]")) {
            val e = assertThrows(IllegalArgumentException::class.java) { ServerImport.read(bad) }
            assertFalse("private-pass" in e.message.orEmpty())
        }
    }

    @Test fun aConfigGoesThroughTheServerPromptLikeAListOfLinks() {
        fun trojan(name: String, host: String) = """{type: trojan, name: $name, server: $host, port: 443, password: demo}"""
        val text = "proxies: [${trojan("A", "one.example.org")}, ${trojan("A", "two.example.org")}, ${trojan("B", "one.example.org")}, {type: snell, name: C}]"
        val read = Manual.parseServers(text, emptyList())
        assertEquals(listOf("A", "A 2", "B", null), read.map { it.server?.name })
        assertEquals(listOf(null, null, "Same as server 1", "Choose a supported server type."), read.map { it.problem })
        assertEquals("Already saved", Manual.parseServers(text, listOf(read[0].server!!.copy(id = "s1"))).first().problem)
        assertThrows(IllegalArgumentException::class.java) { Manual.parseServers("{\"outbounds\":[{\"type\":\"direct\"}]}", emptyList()) }
    }

    @Test fun ambiguousPortsAreRefusedInEveryConfigFormat() {
        val rowsWithZeros = listOf(
            "proxies: [{type: trojan, name: West, server: $server, port: 0443, password: demo}]",
            """{"outbounds":[{$vless,"tls":{"enabled":true}}]}""".replace(":443", ":\"0443\""),
            fixture("xray.json").replace(": 443", ": \"0443\""),
            fixture("sip008.json").replace("8388", "\"08388\""),
            fixture("sing-box.json").replace("4443:4443", "4443:04443"),
        )
        for (text in rowsWithZeros) rejected(rows(text).first(), "demo")
    }

    @Test fun yamlUnicodeEscapesAreDecodedOnlyOnce() {
        val text = """proxies: [{type: trojan, name: West, server: $server, port: 443, password: "p\U0000005Cu0061\U00000022\\U00000041"}]"""
        assertEquals("p\\u0061\"\\U00000041", rows(text).single().server!!.relay!!.credential)
    }

    @Test fun anEmojiWrittenAsACodeInAClashNameIsRead() {
        val name = "\"\\U0001F1E9\\U0001F1EA Berlin\""
        assertEquals("\uD83C\uDDE9\uD83C\uDDEA Berlin",
            rows("proxies:\n  - {type: trojan, name: $name, server: $server, port: 443, password: demo}\n").single().server!!.name)
    }
}
