package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.TsLink
import app.unbraid.data.VERSION
import app.unbraid.data.WgLink
import app.unbraid.vpn.Compiler
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Android's Private DNS set to a provider: Android's own resolver (user id 1051, no app's name) asks for every app. */
class PrivateDnsTest {
    private val wgKey = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private fun sv(n: String) = Server("$n #1", "$n.nordvpn.com", "10.9.0.${n.hashCode() and 0x7f}", "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", 10)
    private fun links(s: Setup, down: Set<String> = emptySet()) =
        s.activeRoutes.filter { it.id !in down }.associate { it.id to if (it.tsExit != null) TsLink(sv(it.id)) else WgLink(sv(it.id), Nord.peer(sv(it.id), wgKey)) }

    /** NL default, A on US, B blocked. */
    private val setup = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"))),
        defaultRoute = "nl", apps = mapOf("com.a" to "us", "com.b" to BLOCK), version = VERSION,
    )

    /** As the app of a connection: Android's resolver. */
    private val resolver = "1051"

    /** The rules with each condition on a user id answered, true or false, for Android's resolver ([own]) or anyone else. */
    private fun seenBy(e: JsonElement, own: Boolean): JsonElement = when (e) {
        is JsonArray -> JsonArray(e.map { seenBy(it, own) })
        is JsonObject -> if ("user_id" !in e) JsonObject(e.mapValues { seenBy(it.value, own) }) else {
            assertEquals(resolver, e["user_id"]!!.jsonPrimitive.content)
            val inverted = e["invert"]?.jsonPrimitive?.content == "true"
            assertTrue("a rule of its own: $e", !inverted || e.keys == setOf("user_id", "invert"))
            // The simulated connection is TCP and no lookup: one always holds, the other never.
            JsonObject(e - "user_id" - "invert" + if (own != inverted) emptyMap() else mapOf("protocol" to JsonPrimitive("dns")))
        }
        else -> e
    }

    /** Where [app]'s connection to [name] goes, its name known from an earlier lookup. */
    private fun exit(s: Setup, app: String, name: String = "dns.example", down: Set<String> = emptySet()): String {
        val c = Json.parseToJsonElement(Compiler.compile(Compiler.Input(s, links(s, down), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", blocked = down))).jsonObject
        val route = seenBy(c["route"]!!, app == resolver).jsonObject
        return RoutingProbe.connect(route, c["dns"]!!.jsonObject, if (app == resolver) "" else app, name, kept = "fake")
    }

    /** With Android's Private DNS on, its resolver asks for every app and names none: a block may not take everyone's names away. */
    @Test fun privateDnsKeepsWorkingWithAnAppOnBlock() {
        assertEquals("r-nl", exit(setup, resolver))
        val direct = setup.copy(defaultRoute = DIRECT, apps = mapOf("com.b" to BLOCK))
        assertEquals("direct", exit(direct, resolver))
        // Only that resolver: the blocked app and a connection Android names no app for are refused as before.
        for (s in listOf(setup, direct)) for (app in listOf("com.b", "")) assertEquals("reject", exit(s, app))
        // Nothing leaves while the default route has no tunnel.
        assertEquals("reject", exit(setup, resolver, down = setOf("nl")))
    }

    /** Those lookups may be an app's on a VPN: with Direct as the default they leave through a VPN route in use, never straight out. */
    @Test fun privateDnsNeverSkipsTheVpnOfAnApp() {
        for (apps in listOf(mapOf("com.a" to "us"), mapOf("com.a" to "us", "com.b" to BLOCK), mapOf("com.a" to "us", "com.d" to "nl"))) {
            val s = setup.copy(defaultRoute = DIRECT, apps = apps, sites = emptyMap())
            assertEquals(if ("com.d" in apps) "r-nl" else "r-us", exit(s, resolver))
            assertEquals("direct", exit(s, "com.other")); assertEquals("reject", exit(s, ""))
            // The next route in use takes over from one without a tunnel; with none left they are refused.
            if ("com.d" in apps) assertEquals("r-us", exit(s, resolver, down = setOf("nl")))
            assertEquals("reject", exit(s, resolver, down = apps.values.toSet() - BLOCK))
        }
        // A VPN default carries them, whatever routes the apps have.
        assertEquals("r-nl", exit(setup.copy(apps = mapOf("com.a" to "us")), resolver))
    }

    /** A website's route may cover the DNS server's own name: Direct never takes a VPN app's lookups, a VPN still takes Direct's. */
    @Test fun aWebsiteRouteNeverTakesPrivateDnsOffTheVpn() {
        val sites = mapOf("dns.example" to DIRECT)
        assertEquals("r-us", exit(setup.copy(defaultRoute = DIRECT, apps = mapOf("com.a" to "us"), sites = sites), resolver))
        assertEquals("r-nl", exit(setup.copy(sites = sites), resolver))
        assertEquals("direct", exit(setup.copy(sites = sites), "com.a")) // an app's own connection there follows the website
        assertEquals("r-us", exit(setup.copy(defaultRoute = DIRECT, apps = mapOf("com.b" to BLOCK), sites = mapOf("dns.example" to "us")), resolver))
        assertEquals("r-nl", exit(setup.copy(apps = emptyMap(), sites = sites), resolver))
        // Nor while that VPN is down: refused, with or without an app on a route of its own.
        for (apps in listOf(emptyMap(), mapOf("com.a" to "us"))) assertEquals("reject", exit(setup.copy(apps = apps, sites = sites), resolver, down = setOf("nl")))
        val direct = setup.copy(defaultRoute = DIRECT, apps = mapOf("com.a" to "us"), sites = sites)
        assertEquals("reject", exit(direct, resolver, down = setOf("us"))); assertEquals("direct", exit(direct, "com.other", down = setOf("us")))
        // A website on a VPN that is up still carries it then.
        assertEquals("r-us", exit(setup.copy(apps = emptyMap(), sites = mapOf("dns.example" to "us")), resolver, down = setOf("nl")))
    }

    /** An exit device may be off or not signed in: a VPN server in use goes first, whatever the order of the routes. */
    @Test fun privateDnsPrefersAVpnServerToAnExitDevice() {
        val ts = Route("ts", tsExit = "100.64.0.9")
        val s = setup.copy(routes = listOf(ts) + setup.routes, defaultRoute = DIRECT, apps = mapOf("com.t" to "ts", "com.a" to "us"))
        assertEquals("r-us", exit(s, resolver))
        assertEquals(Compiler.TS_TAG, exit(s.copy(apps = mapOf("com.t" to "ts")), resolver))
    }

    /** Android on Automatic tries unbraid's own DNS address for this first: still refused at once, never sent on. */
    @Test fun privateDnsIsNotLookedForAtTheTunnelsOwnAddress() = listOf(setup, setup.copy(defaultRoute = DIRECT, apps = mapOf("com.a" to "us"))).forEach { setup ->
        val c = Json.parseToJsonElement(Compiler.compile(Compiler.Input(setup, links(setup), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))).jsonObject
        val rules = c["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val own = rules.indexOfFirst { it["user_id"]?.jsonPrimitive?.content == resolver && it["ip_cidr"].toString() == """["${Compiler.TUN_DNS}/32"]""" }
        assertTrue("no rule for the tunnel's own address", own >= 0)
        assertEquals("reject", rules[own]["action"]!!.jsonPrimitive.content)
        assertTrue(own < rules.indexOfFirst { "192.168.0.0/16" in it["ip_cidr"].toString() })
    }
}
