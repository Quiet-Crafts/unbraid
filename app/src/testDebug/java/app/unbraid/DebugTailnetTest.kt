package app.unbraid

import app.unbraid.data.*
import app.unbraid.vpn.*
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TailnetLab
import app.unbraid.vpn.engineConfig
import java.io.File
import javax.crypto.KeyGenerator
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DebugTailnetTest {
    @get:Rule val tmp = TemporaryFolder()

    @Test fun diagnosticsOnlyShowCountsAndStates() {
        val account = TailnetAccount("b", "private-label", suffix = "private-suffix.example")
        val setup = Setup(routes = emptyList(), home = Home(tailnets = listOf(account)))
        val peer = TsPeer("private-id", "private-peer", "", "", emptyList(), false, false, false, false, 0)
        val report = TsAccountStatus(TsBinding("ts-b", 1, 1, null, null, emptySet()), "Running",
            self = peer, network = "private-network", suffix = account.suffix)
        val state = VpnState(tsAccounts = mapOf("ts-b" to report), tsState = "private-backend")
        for (text in listOf(debugDump(setup), debugState(state, setup))) assertFalse("private-" in text)
        assertEquals("notFinished=true review=none", debugReview(state, setup))
        assertEquals("no extra account", debugReview(state, Setup()))
        assertEquals("routes=0 apps=0 extraAccounts=1", debugDump(setup))
        assertEquals("phase=Off accounts=1 running=1 ignoredDomains=0 new=0 tsDualList=0 state=Pending confirmed=0 disputed=0 reserved=0", debugState(state, setup))
    }

    @Test fun publicSuffixWarningsContainCountsOnly() {
        val dns = TsDns.report("""{"available":true,"controlURL":"https://control.example","magicDNSSuffix":"com",
            "routes":[{"domain":"arpa"},{"domain":"private.example"}],"searchDomains":["co.uk","ip6.arpa","in-addr.arpa"]}""")!!
        val status = TsAccountStatus(TsBinding("ts-b", 1, 1, null, null, emptySet()), "Running", dns = dns)
        val state = VpnState(tsAccounts = mapOf("ts-b" to status))
        assertEquals("phase=Off accounts=1 running=1 ignoredDomains=5 new=0", debugState(state, Setup()))
    }

    @Test fun seedingAndPrivateTrustAreAbsentFromReleaseSources() {
        val src = File("src")
        val markers = listOf("seed-tailnet", "TailnetLab", "tailnet.key", "tailnet-ca.crt", "DebugHooks", "use-these", "signout-tailnet", "forget-tailnet", "browser-login", "\"review\" ->")
        val debug = src.resolve("debug").walkTopDown().filter { it.isFile }.joinToString { it.readText() }
        assertTrue(markers.all { it in debug })
        assertTrue("BuildConfig.DEBUG && TailnetLab.seed" in debug)
        for (root in src.listFiles().orEmpty().filter { !it.name.startsWith("test") && it.name !in setOf("debug", "androidTest") }) {
            for (file in root.walkTopDown().filter { it.extension in setOf("kt", "java", "xml") }) {
                val text = file.readText()
                assertFalse(file.relativeTo(src).path, markers.any { it in text })
            }
        }
    }

    @Test fun consumesTheFileAndOnlySuppliesThePendingEndpoint() {
        val dir = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val store = Store(dir) { key }
        store.update { Setup(routes = emptyList(), defaultRoute = DIRECT, home = Home(tailscale = true)) }
        val file = File(dir, "tailnet.key")
        file.writeText("invalid input")
        assertFalse(TailnetLab.seed(dir, store, "https://control.example"))
        assertFalse(file.exists())
        val fixture = java.util.UUID.randomUUID().toString()
        file.writeText(fixture)
        val ca = File(dir, "tailnet-ca.crt").apply { createNewFile() }
        assertTrue(TailnetLab.seed(dir, store, "https://control.example"))
        assertFalse(file.exists())
        val saved = Store(dir) { key }.setup.value
        assertEquals(TailnetState.Pending, saved.home.tailnets.single().state)
        assertFalse(saved.toString().contains(fixture))
        val i = Compiler.Input(saved, emptyMap(), "app.example", false, File(dir, "tailscale").path, "cache")
        val clean = i.engineConfig()
        assertFalse(fixture in clean)
        val root = Json.parseToJsonElement(clean.forEngineStart()).jsonObject
        assertTrue(clean == i.engineConfig())
        assertTrue(clean == clean.forEngineStart())
        val endpoints = root.getValue("endpoints").jsonArray
        assertNull(endpoints.first().jsonObject["auth_key"])
        assertTrue(endpoints.last().jsonObject["auth_key"] == JsonPrimitive(fixture))
        assertEquals(ca.path, root.getValue("certificate").jsonObject.getValue("certificate_path").jsonArray.single().jsonPrimitive.content)
    }
}
