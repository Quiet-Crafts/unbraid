package app.unbraid

import app.unbraid.data.AUTO_PROTOCOL
import app.unbraid.data.AuthException
import app.unbraid.data.AutoProtocol
import app.unbraid.data.Backup
import app.unbraid.data.Country
import app.unbraid.data.DIRECT
import app.unbraid.data.Disguise
import app.unbraid.data.Field
import app.unbraid.data.Http
import app.unbraid.data.Link
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.NordApi
import app.unbraid.data.OvpnLink
import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.Profile
import app.unbraid.data.Provider
import app.unbraid.data.RelayLink
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsHop
import app.unbraid.data.SsLink
import app.unbraid.data.SsProfile
import app.unbraid.data.Vmess
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.data.asListed
import app.unbraid.ui.withVia
import app.unbraid.ui.withoutServer
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.Fail
import app.unbraid.vpn.Health
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.blockedText
import app.unbraid.vpn.renewBlockedRetry
import app.unbraid.vpn.retryNeeded
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private fun link(sv: Server) = WgLink(sv, WgPeer(sv.name, "priv", listOf("10.5.0.2/32"), sv.publicKey, endpoint = "${sv.ip}:51820", allowedIps = listOf("0.0.0.0/0")))

class LinkPickerTest {
    @Test fun aKnownEmptyNetbirdListHoldsTheExitAndKeepsTheClient() {
        val r = Route("exit", nbExit = "peer", nbName = "Exit")
        val s = setup(r).copy(home = app.unbraid.data.Home(nbManagementUrl = "https://netbird.example",
            nbPrivateKey = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })))
        fun pick(offered: Set<String>?) = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(),
            offeredNetbirdExits = offered) { null }
        val picked = pick(emptySet())
        assertTrue(picked.links.isEmpty())
        assertTrue(picked.blocked[r.id] is LinkPicker.NetbirdExitGone)
        val input = Compiler.Input(s, picked.links, "app.test", false, "", "", blocked = picked.blocked.keys)
        assertTrue(r.id in Compiler.refused(input))
        val json = Compiler.compile(input)
        assertTrue(json.contains(Compiler.NB_TAG))
        assertFalse(json.contains("\"exit_node\""))
        val traffic = app.unbraid.data.RestoreTraffic
        assertEquals(traffic.REJECT, traffic.connect(app.unbraid.data.RestoreTraffic.Config(json, s),
            setOf("com.example"), "example.org", "203.0.113.1")?.exit)
        assertTrue(r.id in pick(null).links)
        assertTrue(r.id in pick(setOf("peer")).links)
    }

    private fun server(n: String, ip: String = "203.0.113.${n.length}", host: String = "shared.example") = Server(n, host, ip, "pub", 0)

    /** [best] is what connect() returns for an unpinned location; a pinned one returns its own server. */
    private class Fake(val best: List<Server>, var online: Boolean = true, var trusted: Boolean = true, var listed: Boolean = true) : Provider {
        override val id = "fake"
        override val oneKey = true
        override val name = "Fake"
        override val fields = emptyList<Field>()
        override val help = ""
        override fun signIn(input: Map<String, String>) = "acc"
        override fun countries(account: String) = emptyList<Country>()
        override fun connect(loc: Location, account: String): Link {
            if (!online) throw java.io.IOException("down")
            return link(loc.pinned ?: best[0])
        }
        override fun servers(loc: Location, account: String, limit: Int) = if (online && listed) best.take(limit) else throw java.io.IOException("down")
        override fun trusts(link: Link, account: String) = trusted
    }

    private fun ivpn(answer: (Location) -> Link) = object : Provider by Fake(listOf(a)) {
        override val id = "ivpn"
        override fun connect(loc: Location, account: String): Link = answer(loc)
    }

    private fun setup(vararg routes: Route) = Setup(routes = routes.toList(), defaultRoute = routes[0].id, apps = routes.drop(1).associate { "app.${it.id}" to it.id })
    private fun pick(s: Setup, p: Fake, last: Map<String, Link> = emptyMap()) =
        LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), last) { if (it == "fake") p else null }

    private val a = server("a")
    private val b = server("bb", "203.0.113.9")
    /** Server [a]'s tunnel, as Automatic's port steps count it ([LinkPicker.serverKey]). */
    private val ka = "fake|${a.ip}"

    @Test fun aServerLinkAtTheSameAddressDoesNotShareProviderPortSteps() {
        val p = app.unbraid.data.Manual.parseRelay("trojan://private-pass@203.0.113.1:443")
        val a = Route("a")
        val b = Route("b", relay = p)
        val c = Route("c", relay = p.withoutSecrets().copy(name = "Private label"), keyless = true)
        val s = setup(a, b, c)
        val host = server("a", ip = p.server)
        val links = mapOf("a" to link(host), "b" to app.unbraid.data.RelayLink(host, p), "c" to app.unbraid.data.RelayLink(host, c.relay!!))
        for (r in s.routes) assertTrue(LinkPicker.alone(s, links, r.id))
        // Port selection never has to build a proxy outbound, even with no credential to build it with.
        val ported = LinkPicker.ported(s, links, emptyMap())
        assertTrue(ported["b"] === links["b"] && ported["c"] === links["c"])
        val blocked = pick(setup(c), Fake(emptyList())).blocked
        val shown = blockedText(setup(c), blocked).orEmpty()
        assertTrue(shown.startsWith("Traffic via Trojan is blocked. "))
        assertFalse("Private label" in shown)
    }

    /** Routes names the server, as its card does, also beside a route blocked for another reason; every reason stays. */
    @Test fun routesNamesTheServerThatWaitsForItsConfig() {
        fun waiting(id: String, name: String) = Route(id, relay = app.unbraid.data.Manual.parseRelay("vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?security=tls#$name").withoutSecrets(), keyless = true)
        fun home(vararg r: Route): String { val s = setup(*r); val b = pick(s, Fake(emptyList())).blocked; return app.unbraid.ui.homeError(blockedText(s, b)!!, s, b.keys.toList()) }
        assertEquals("Traffic via Office is blocked. Add the config for Office again in Settings, Providers & servers", home(waiting("a", "Office")))
        assertEquals("Traffic via Office, Shop is blocked. Add the config for Office again in Settings, Providers & servers", home(waiting("a", "Office"), waiting("b", "Shop")))
        assertEquals("Traffic via Office, Shop and 2 more is blocked. Add", home(waiting("a", "Office"), waiting("b", "Shop"), waiting("c", "Home"), waiting("d", "Lab")).take(51))
        val s = setup(waiting("a", "Office"), Route("r"))
        val sweden = s.route("r")!!.name
        for (ids in listOf(listOf("a", "r"), listOf("r", "a"))) {
            val e = ids.associateWith { if (it == "a") LinkPicker.KeyLeftOut("VLESS") else app.unbraid.data.AuthException("Sign in again") }
            val said = app.unbraid.ui.homeError(blockedText(s, e)!!, s, ids)
            assertEquals("Traffic via ${ids.joinToString { if (it == "a") "Office" else sweden }} is blocked. " +
                if (ids[0] == "a") "Add the config for Office again in Settings, Providers & servers" else "Sign in again", said)
        }
        val other = "Couldn't start the VPN"
        assertEquals(other, app.unbraid.ui.homeError(other, s, listOf("a", "r")))
        assertEquals(other, app.unbraid.ui.homeError(other, s, listOf("gone")))
        assertEquals(other, app.unbraid.ui.homeError(other, s, emptyList()))
    }

    @Test fun unsupportedPluginModeBlocksOnlyItsOwnRoute() {
        val ss = SsProfile("App", "h.example", 443, "aes-256-gcm", "pw", "v2ray-plugin", "mode=quic")
        val s = setup(Route("main", ss = ss.copy(pluginOpts = "mode=websocket")), Route("other", ss = ss))
        val restored = Backup.read(Backup.export(s, "3.9", 0)).setup
        val result = pick(restored, Fake(listOf(a)))
        assertEquals(setOf("main"), result.links.keys)
        assertEquals("Use WebSocket mode for v2ray-plugin", result.blocked.getValue("other").message)
        assertFalse(retryNeeded(restored, result.blocked) { false })
    }

    @Test fun unpinnedCollisionMovesToAnotherServerByIpNotHostname() {
        val p = Fake(listOf(a, b))
        val r = pick(setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE"))), p)
        assertEquals("a", r.links.getValue("1").server.name)
        assertEquals("bb", r.links.getValue("2").server.name)
    }

    @Test fun pinnedMullvadRetriesSameShadowsocksTunnel() {
        val mullvad = app.unbraid.data.Mullvad
        val catalog = javaClass.getResourceAsStream("/mullvad_app_v1.json")!!.bufferedReader().use { it.readLines().joinToString("\n") }
        val relays = mullvad.parse(catalog)
        val account = app.unbraid.data.Mullvad.Account("1234567890123456", "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", "10.66.12.34/32", "dev-1")
        val location = Location("mullvad", countryCode = "AL")
        val oldOpt = app.unbraid.data.Providers.opt
        val unpinned: WgLink
        val pinned: WgLink
        try {
            app.unbraid.data.Providers.opt = { provider, key ->
                if (provider == "mullvad" && key == app.unbraid.data.DISGUISE_OPT) "shadowsocks" else oldOpt(provider, key)
            }
            unpinned = mullvad.link(relays, location, account)
            pinned = mullvad.link(relays, location.copy(pinned = unpinned.server), account)
        } finally {
            app.unbraid.data.Providers.opt = oldOpt
        }
        val pin = Route("pin", location.copy(pinned = pinned.server))
        val other = Route("other", location)
        val s = setup(pin, other).copy(opts = mapOf("mullvad" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
        val links = mapOf(pin.id to pinned, other.id to unpinned)
        val group = links.keys

        fun compiledHop(choices: Map<String, Link>): Pair<String, Int> {
            val ported = LinkPicker.ported(s, choices, emptyMap())
            val compiler = app.unbraid.vpn.Compiler
            assertEquals(1, compiler.shared(s, ported, emptySet()).values.toSet().size)
            val input = app.unbraid.vpn.Compiler.Input(s, ported, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db")
            val json = Json.parseToJsonElement(compiler.compile(input)).jsonObject
            val outbounds = json.getValue("outbounds") as kotlinx.serialization.json.JsonArray
            val shadowsocks = outbounds.single { it.jsonObject["type"]?.jsonPrimitive?.content == "shadowsocks" }.jsonObject
            val endpoints = json.getValue("endpoints") as kotlinx.serialization.json.JsonArray
            val wireguard = endpoints.single { it.jsonObject["type"]?.jsonPrimitive?.content == "wireguard" }.jsonObject
            assertEquals(shadowsocks.getValue("tag"), wireguard.getValue("detour"))
            val peers = wireguard.getValue("peers") as kotlinx.serialization.json.JsonArray
            val peer = peers.single().jsonObject
            assertEquals("127.0.0.1", peer.getValue("address").jsonPrimitive.content)
            assertEquals(pinned.peer.publicKey, peer.getValue("public_key").jsonPrimitive.content)
            return shadowsocks.getValue("server").jsonPrimitive.content to shadowsocks.getValue("server_port").jsonPrimitive.content.toInt()
        }

        val before = compiledHop(links)
        fun reachable(pair: Pair<String, Int>) = pair != before
        assertFalse(reachable(before))
        // The safety net also runs this against the baseline, where this entry point is absent.
        val method = LinkPicker.javaClass.methods.singleOrNull { it.name.substringBefore('$') == "retryPinnedMullvad" }
        @Suppress("UNCHECKED_CAST")
        val next = method?.invoke(LinkPicker, s, s, links, group, setOf(pinned.ss!!), "account", "account") as? Map<String, WgLink> ?: emptyMap()
        assertEquals(group, next.keys)
        val retried = next.getValue(pin.id)
        assertEquals(pinned.server, retried.server)
        assertEquals(pinned.peer, retried.peer)
        assertEquals(retried.ss, next.getValue(other.id).ss)
        assertTrue(reachable(compiledHop(next)))
        val plain = LinkPicker.ported(s.copy(opts = emptyMap()), next, emptyMap())
        assertTrue(plain.values.all { (it as WgLink).peer.ss == null })
    }

    @Test fun pinnedMullvadRetryRejectsExhaustedOrChangedGroups() {
        val relay = server("mullvad relay", "45.142.26.2", "al-tia-wg-001")
        val first = SsHop("45.142.26.12", 51942, "aes-256-gcm", "mullvad")
        val next = first.copy(server = "45.142.26.13", port = 51910)
        val invalid = first.copy(server = "127.0.0.1")
        val pin = Route("pin", Location("mullvad", countryCode = "AL", pinned = relay))
        val other = Route("other", Location("mullvad", countryCode = "AL"))
        val s = setup(pin, other).copy(opts = mapOf("mullvad" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
        val old = link(relay).copy(ss = first)
        val fresh = old.copy(ssCandidates = listOf(first, invalid, next))
        val links = mapOf(pin.id to fresh, other.id to old)
        fun retry(pending: Setup = s, active: String? = "account", choices: Map<String, WgLink> = links, tried: Set<SsHop> = emptySet()) =
            LinkPicker.retryPinnedMullvad(s, pending, choices, links.keys, tried, "account", active)

        val replacements = retry()
        assertEquals(next, replacements.getValue(pin.id).ss)
        assertEquals(emptyList<SsHop>(), replacements.getValue(other.id).ssCandidates)
        assertTrue(retry(choices = replacements, tried = setOf(first, next)).isEmpty())
        // Cached links from older builds have their working hop but no candidates to replace it with.
        assertTrue(retry(choices = mapOf(pin.id to old, other.id to old)).isEmpty())
        assertTrue(retry(pending = s.copy(opts = emptyMap())).isEmpty())
        assertTrue(retry(active = "different-account").isEmpty())
        assertTrue(retry(pending = s.copy(routes = listOf(pin, other.copy(loc = other.loc.copy(countryCode = "DE"))))).isEmpty())
        assertTrue(retry(choices = mapOf(pin.id to fresh, other.id to old.copy(peer = old.peer.copy(privateKey = "another")))).isEmpty())
        assertTrue(retry(pending = s.copy(apps = emptyMap())).isEmpty())
    }

    @Test fun aNewMullvadPinJoinsTheWorkingRetryWithoutCachingAnUnprovenHop() {
        val relay = server("mullvad relay", "45.142.26.2", "al-tia-wg-001")
        val first = SsHop("45.142.26.12", 51942, "aes-256-gcm", "mullvad")
        val alternate = first.copy(server = "45.142.26.13", port = 51910)
        val location = Location("mullvad", countryCode = "AL", pinned = relay)
        val original = Route("original", location)
        val added = Route("added", location)
        val options = mapOf("mullvad" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks"))
        val running = setup(original).copy(opts = options)
        val pending = setup(original, added).copy(opts = options)
        val accounts = mapOf("mullvad" to "account")
        val fresh = link(relay).copy(ss = first, ssCandidates = listOf(first, alternate))
        val provider = object : Provider by Fake(listOf(relay)) {
            override val id = "mullvad"
            override fun connect(loc: Location, account: String): Link = fresh
        }
        fun join(pendingProof: Boolean) = LinkPicker.pick(pending,
            mapOf(original.id to fresh.copy(ss = alternate, ssRetryPending = pendingProof)), running, accounts, accounts, emptyMap()) { provider }
        val tentative = join(true)
        assertTrue(tentative.blocked.isEmpty())
        assertEquals(listOf(alternate, alternate), tentative.links.values.map { (it as WgLink).ss })
        assertTrue(tentative.remember.isEmpty())
        val answered = join(false)
        assertTrue(answered.blocked.isEmpty())
        assertEquals(alternate, (answered.remember.getValue(LinkPicker.cacheKey(added)) as WgLink).ss)
    }

    @Test fun pinnedCollisionSharesTheServer() {
        val p = Fake(listOf(a, b))
        val r = pick(setup(Route("1", Location("fake", countryCode = "NL", pinned = a)), Route("2", Location("fake", countryCode = "DE", pinned = a))), p)
        assertEquals(a, r.links.getValue("1").server)
        assertEquals(a, r.links.getValue("2").server)
    }

    @Test fun pinnedRouteNeverFallsBackToAnotherServer() {
        val p = Fake(listOf(a, b), online = false)
        val loc = Location("fake", countryCode = "NL", pinned = a)
        val other = LinkPicker.cacheKey(Route("x", Location("fake", countryCode = "NL", pinned = b))) to link(b)
        val failed = pick(setup(Route("1", loc)), p, mapOf(other))
        assertTrue("1" !in failed.links)
        assertEquals("Fastest: a is unreachable", (failed.blocked.getValue("1") as Fail).message)
        val same = LinkPicker.cacheKey(Route("1", loc)) to link(a)
        assertEquals(a, pick(setup(Route("1", loc)), p, mapOf(same)).links.getValue("1").server)
    }

    @Test fun unpinnedRouteMayUseTheLastGoodTunnel() {
        val p = Fake(listOf(a), online = false)
        val r = Route("1", Location("fake", countryCode = "NL"))
        assertEquals(a, pick(setup(r), p, mapOf(LinkPicker.cacheKey(r) to link(a))).links.getValue("1").server)
    }

    @Test fun automaticKeepsTcpThroughTheNextWireGuardAttempt() {
        val r = Route("one", app.unbraid.data.Backup.bare(Location("airvpn", protocol = AUTO_PROTOCOL, pinned = a)))
        val tcp = OvpnLink(a, OvpnProfile("a", "client\ndev tun\nremote ${a.ip} 443 tcp-client\n"))
        var failure: Exception? = null
        var listed: Server? = null
        val air = object : Provider by Fake(listOf(a)) {
            override val id = "airvpn"
            override val oneKey = false
            override fun connect(loc: Location, account: String): Link {
                failure?.let { throw it }
                // The list is offline on restart. WireGuard has only the pin the picker supplies.
                return if (loc.protocol == "openvpn_tcp") tcp else link(checkNotNull(listed ?: loc.pinned))
            }
        }
        val accounts = mapOf(air.id to "acc")
        fun pick(last: Map<String, Link>, keep: Map<String, Link> = emptyMap()) =
            LinkPicker.pick(setup(r), keep, setup(r).takeIf { keep.isNotEmpty() }, accounts, accounts, last) { air }
        try {
            AutoProtocol.toTcp(r.id)
            val first = pick(emptyMap()).remember
            val legacy = mapOf(LinkPicker.cacheKey(r) to tcp)
            AutoProtocol.reset()
            assertEquals(link(a), pick(legacy).links[r.id])
            assertTrue(pick(legacy.mapValues { tcp.copy(server = b) }).links.isEmpty())
            val wireGuard = pick(first).remember
            assertEquals(link(a), wireGuard[LinkPicker.cacheKey(r)]) // where 3.9.0 looks
            failure = java.net.SocketTimeoutException()
            assertTrue(pick(first).links.isEmpty())
            assertTrue(pick(legacy).links.isEmpty())
            assertTrue(pick(mapOf(LinkPicker.cacheKey(r) to link(a))).links[r.id] is WgLink)
            val both = first + wireGuard
            assertTrue(pick(both).links[r.id] is WgLink)
            AutoProtocol.toTcp(r.id)
            assertEquals(tcp, pick(both).links[r.id])
            assertTrue(pick(first.mapValues { tcp.copy(server = b) }).links.isEmpty())
            assertTrue(pick(first.mapValues { tcp.copy(profile = tcp.profile.copy(config = "remote 127.0.0.1 443 tcp-client\n")) }).links.isEmpty())
            failure = AuthException("Device removed")
            assertTrue(pick(both).blocked[r.id] is AuthException)
            failure = app.unbraid.data.NoLongerOffered(a)
            assertTrue(pick(both).blocked[r.id] is app.unbraid.data.NoLongerOffered)
            // The only record 3.9.0 left is TCP's: it stays after a round of WireGuard.
            AutoProtocol.reset()
            failure = null
            val updated = legacy + pick(legacy).remember
            // The server moved to another address and only one transport's round learned it.
            val moved = a.copy(ip = b.ip)
            assertEquals(link(moved), pick(both + first.mapValues { tcp.copy(server = moved) }).links[r.id])
            val known = both + mapOf(LinkPicker.cacheKey(r) to link(moved), LinkPicker.cacheKey(r) + "|wg" to link(moved))
            AutoProtocol.toTcp(r.id)
            failure = java.net.SocketTimeoutException()
            assertEquals(tcp, pick(updated).links[r.id])
            val reused = pick(known)
            assertEquals(tcp, reused.links[r.id])
            assertEquals(link(moved), (known + reused.remember)[LinkPicker.cacheKey(r)])
            // Kept on the next change, it still says nothing new.
            assertEquals(link(moved), (known + pick(known, mapOf(r.id to tcp.copy())).remember)[LinkPicker.cacheKey(r)])
            // 3.9.0 wrote only the plain record since.
            AutoProtocol.reset()
            assertEquals(link(moved), pick(both + (LinkPicker.cacheKey(r) to link(moved))).links[r.id])
            // Another route, on WireGuard by choice, learned the new address first.
            failure = null
            listed = moved
            val other = LinkPicker.cacheKey(r.copy(loc = r.loc.copy(protocol = null)))
            assertEquals(link(moved), pick(both + (other to link(moved))).remember[LinkPicker.cacheKey(r)])
        } finally { AutoProtocol.reset() }
    }

    @Test fun anUntrustedCachedTunnelIsNotReused() {
        val p = Fake(listOf(a), online = false, trusted = false)
        val r = Route("1", Location("fake", countryCode = "NL"))
        val out = pick(setup(r), p, mapOf(LinkPicker.cacheKey(r) to link(a)))
        assertTrue("an untrusted cached tunnel was reused", out.links.isEmpty())
        assertEquals("down", out.blocked.getValue("1").message)
    }

    @Test fun anUntrustedKeptTunnelIsReplaced() {
        val r = Route("1", Location("fake", countryCode = "NL"))
        val s = setup(r)
        val accounts = mapOf("fake" to "acc")
        val keep = mapOf("1" to link(b) as Link)
        val trusted = Fake(listOf(a), trusted = true)
        assertEquals(b, LinkPicker.pick(s, keep, s, accounts, accounts, emptyMap()) { trusted }.links.getValue("1").server)
        val untrusted = Fake(listOf(a), trusted = false)
        assertEquals(a, LinkPicker.pick(s, keep, s, accounts, accounts, emptyMap()) { untrusted }.links.getValue("1").server)
    }

    @Test fun pinnedAndUnpinnedHaveDifferentCacheKeys() {
        val loc = Location("fake", countryCode = "NL")
        assertTrue(LinkPicker.cacheKey(Route("1", loc)) != LinkPicker.cacheKey(Route("1", loc.copy(pinned = a))))
        assertTrue(LinkPicker.cacheKey(Route("1", loc.copy(pinned = a))) != LinkPicker.cacheKey(Route("1", loc.copy(pinned = b))))
    }

    @Test fun deadServerIsAvoided() {
        val p = Fake(listOf(a, b))
        val r = Route("1", Location("fake", countryCode = "NL"))
        val dead = LinkPicker.serverKey(r, link(a))
        val picked = LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap(), setOf(dead)) { p }
        assertEquals("bb", picked.links.getValue("1").server.name)
    }

    @Test fun onlyDeadStandardNordLynxPinsCheckThePublicList() {
        val loc = Location("nord", pinned = a)
        val s = setup(Route("pin", loc), Route("legacy", loc.copy(group = "legacy_standard")),
            Route("dedicated", loc.copy(group = Nord.DEDICATED_IP)), Route("p2p", loc.copy(group = "legacy_p2p")),
            Route("tcp", loc.copy(protocol = "openvpn_tcp")), Route("healthy", loc), Route("auto", Location("nord")),
            Route("other", loc.copy(provider = "mullvad")))
        val links = s.routes.associate { it.id to link(a) } + ("tcp" to OvpnLink(a, OvpnProfile("a", "")))
        assertEquals(setOf("pin", "legacy"), LinkPicker.nordPinsToRefresh(s, links, links.keys - "healthy"))
    }

    @Test fun aDeadNordLynxPinRefreshesOnlyItsOwnAddressAndKey() {
        val key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val pin = a.copy(host = "one.example", publicKey = key)
        val route = Route("pin", Location("nord", countryId = 153, pinned = pin))
        val dedicated = Route("dedicated", Location("nord", group = Nord.DEDICATED_IP))
        val setup = setup(route, dedicated)
        val retrying = mapOf(dedicated.id to java.io.IOException("timeout"))
        val accounts = mapOf("nord" to NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", "priv")))
        val running = mapOf(route.id to link(pin))
        val cache = mapOf(LinkPicker.cacheKey(route) to link(pin))
        val refresh = LinkPicker.nordPinsToRefresh(setup, running, running.keys)
        fun row(s: Server) = """{"name":"${s.name}","hostname":"${s.host}","station":"${s.ip}","load":5,
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"${s.publicKey}"}]}]}"""
        val original = Http.open
        val calls = mutableListOf<FakeHttps>()
        var body = ""
        Http.open = { u -> FakeHttps(u, 200, body).also { calls += it } }
        try {
            fun pick(answer: Server?): LinkPicker.Result {
                body = listOfNotNull(b.copy(host = "other.example", publicKey = key), answer).joinToString(",", "[", "]", transform = ::row)
                return LinkPicker.pick(setup, running - refresh, setup, accounts, accounts, cache, refused = retrying) { Nord }
            }
            fun peer(answer: Server): WgPeer {
                val picked = pick(answer)
                assertEquals(retrying, picked.blocked)
                assertFalse(renewBlockedRetry(true, retrying, picked.blocked))
                assertTrue(renewBlockedRetry(false, retrying, picked.blocked))
                val link = picked.links.getValue(route.id) as WgLink
                assertEquals(5, link.server.load)
                return link.peer
            }
            assertEquals(link(pin).peer, peer(pin))
            assertEquals("203.0.113.8:51820", peer(pin.copy(ip = "203.0.113.8")).endpoint)
            val changed = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
            assertEquals(changed, peer(pin.copy(publicKey = changed)).publicKey)
            val gone = pick(null)
            assertTrue(gone.blocked[route.id] is app.unbraid.data.NoLongerOffered)
            assertTrue(renewBlockedRetry(true, retrying, gone.blocked))
            assertEquals(4, calls.size)
            assertTrue(calls.all { it.url.path == "/v1/servers" && "Authorization" !in it.headers })
        } finally { Http.open = original }
    }

    @Test fun aFreshConnectKeepsTheLastServerWhileItIsStillOffered() {
        val r = Route("1", Location("fake", countryCode = "NL"))
        val last = mapOf(LinkPicker.cacheKey(r) to link(b))
        assertEquals("bb", pick(setup(r), Fake(listOf(a, b)), last).links.getValue("1").server.name)
        assertEquals("a", pick(setup(r), Fake(listOf(a)), last).links.getValue("1").server.name)
    }

    @Test fun aFailedRetryOfTheLastServerPicksAsUsual() {
        val r = Route("1", Location("fake", countryCode = "NL"))
        assertEquals("a", pick(setup(r), Fake(listOf(a, b), listed = false), mapOf(LinkPicker.cacheKey(r) to link(b))).links.getValue("1").server.name)
    }

    @Test fun nordUsesAnEligibleCachedTunnelAfterOneRecommendationTimeout() {
        val standard = Location("nord", countryCode = "NL")
        val timeout = java.net.SocketTimeoutException()
        val calls = mutableListOf<String>()
        fun pick(error: Exception?, loc: Location = standard, cached: Server? = b, trusted: Boolean = true, offered: List<Server> = listOf(a)): Server? {
            calls.clear()
            val r = Route("1", loc)
            val nord = object : Provider by Fake(offered, trusted = trusted) {
                override val id = "nord"
                override fun servers(loc: Location, account: String, limit: Int): List<Server> {
                    calls += "list $limit"
                    if (error != null) throw error
                    return offered
                }
                override fun connect(loc: Location, account: String): Link {
                    if (loc.pinned != null) { calls += "pin"; throw timeout }
                    calls += "fresh"
                    return link(a)
                }
            }
            val last = cached?.let { mapOf(LinkPicker.cacheKey(r) to link(it)) }.orEmpty()
            return LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("nord" to "acc"), last) { nord }.links[r.id]?.server
        }
        assertEquals(b, pick(timeout))
        assertEquals(listOf("list 10"), calls)
        assertEquals(b, pick(java.net.UnknownHostException(), standard.copy(group = "legacy_standard", protocol = "wireguard_udp")))
        assertEquals(listOf("list 10"), calls)
        assertEquals(a, pick(timeout, cached = null))
        assertEquals(listOf("fresh"), calls)
        assertEquals(a, pick(timeout, cached = b.copy(ip = "127.0.0.1")))
        assertEquals(a, pick(timeout, trusted = false))
        assertEquals(a, pick(timeout, standard.copy(group = "legacy_dedicated_ip")))
        assertEquals(a, pick(java.io.IOException()))
        assertEquals(a, pick(null))
        assertEquals(a, pick(null, offered = listOf(b)))
        assertEquals(listOf("list 10", "pin", "fresh"), calls)
        assertNull(pick(AuthException("Refused")))
    }

    @Test fun theLastServerIsLeftWhenAvoidedOrTakenByAnotherRoute() {
        val r = Route("1", Location("fake", countryCode = "NL"))
        val p = Fake(listOf(a, b))
        val last = mapOf(LinkPicker.cacheKey(r) to link(b))
        val avoided = LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), last, setOf(LinkPicker.serverKey(r, link(b)))) { p }
        assertEquals("a", avoided.links.getValue("1").server.name)
        val first = Route("0", Location("fake", countryCode = "DE", pinned = b))
        assertEquals("a", pick(setup(first, r), p, last).links.getValue("1").server.name)
    }

    /** A refusal holds: the route stays blocked, and neither the provider nor its cached tunnel is tried again. */
    @Test fun aRefusedRouteStaysBlockedWithoutACachedTunnel() {
        val p = Fake(listOf(a), online = false)
        val r = Route("1", Location("fake", countryCode = "NL"))
        val refusal = AuthException("Sign-in was refused")
        val out = LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), mapOf(LinkPicker.cacheKey(r) to link(a)), refused = mapOf("1" to refusal)) { p }
        assertTrue(out.links.isEmpty())
        assertTrue(out.blocked.getValue("1") === refusal)
    }

    /** Offline, only tunnels kept as they are and imports come out; everything needing the provider waits blocked. */
    @Test fun offlinePickingNeverCallsTheProvider() {
        val p = Fake(listOf(a), online = false)
        val kept = Route("1", Location("fake", countryCode = "NL"))
        val s = setup(kept, Route("2", Location("fake", countryCode = "DE")))
        val out = LinkPicker.pick(s, mapOf("1" to link(a) as Link), s, mapOf("fake" to "acc"), mapOf("fake" to "acc"), emptyMap(), offline = true) { p }
        assertEquals(a, out.links.getValue("1").server)
        assertTrue(out.blocked.getValue("2") is LinkPicker.Waiting)
        // A signed-out provider's route is refused at once, offline too: it never waits for a server.
        val signedOut = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { p }
        assertTrue(signedOut.blocked.values.all { it is AuthException })
    }

    /** One refusal blocks every route of that provider, also one that could keep its running tunnel. */
    @Test fun aRefusalBlocksTheProvidersOtherRoutesToo() {
        val refusing = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String): Link = throw AuthException("Sign-in was refused") }
        val kept = Route("1", Location("fake", countryCode = "NL"))
        val s = setup(kept, Route("2", Location("fake", countryCode = "DE")))
        val out = LinkPicker.pick(s, mapOf("1" to link(a) as Link), s, mapOf("fake" to "acc"), mapOf("fake" to "acc"), emptyMap()) { refusing }
        assertTrue(out.links.isEmpty() && out.remember.isEmpty())
        assertEquals(setOf("1", "2"), out.blocked.keys)
    }

    @Test fun leavingDirectIsSeenExplicitlyAndByDefault() {
        val vpn = Route("v", Location("fake"))
        val directDefault = Setup(routes = listOf(vpn), defaultRoute = DIRECT, apps = mapOf("a" to "v"))
        // Following a Direct default, now sent to the route.
        assertTrue(LinkPicker.leavesDirect(directDefault, directDefault.copy(apps = mapOf("a" to "v", "b" to "v")), setOf("v")))
        // Explicitly Direct, now following a default that is the route (its entry is gone from apps).
        val vpnDefault = Setup(routes = listOf(vpn), defaultRoute = "v", apps = mapOf("b" to DIRECT))
        assertTrue(LinkPicker.leavesDirect(vpnDefault, vpnDefault.copy(apps = emptyMap()), setOf("v")))
        // The default itself turns from Direct to the route.
        assertTrue(LinkPicker.leavesDirect(directDefault, directDefault.copy(defaultRoute = "v"), setOf("v")))
        // Already on the route, or another route waits: nothing leaves Direct for it.
        assertFalse(LinkPicker.leavesDirect(directDefault, directDefault, setOf("v")))
        assertFalse(LinkPicker.leavesDirect(null, directDefault, setOf("v")))
        // An app newly on Block is refused at once, also with no route waiting; one already there changes nothing.
        val blocked = directDefault.copy(apps = directDefault.apps + ("b" to app.unbraid.data.BLOCK))
        assertTrue(LinkPicker.leavesDirect(directDefault, blocked, emptySet()))
        assertFalse(LinkPicker.leavesDirect(blocked, blocked, emptySet()))
        val site = directDefault.copy(sites = mapOf("example.com" to app.unbraid.data.BLOCK))
        assertTrue(LinkPicker.leavesDirect(directDefault, site, emptySet()))
        assertFalse(LinkPicker.leavesDirect(site, site, emptySet()))
        assertFalse(LinkPicker.leavesDirect(site, directDefault, emptySet())) // unblocking may wait
        // The local network and pings: what is let through no more stops at once, the other way may wait.
        val open = directDefault.copy(prefs = directDefault.prefs.copy(lan = true, blockLan = false, directPing = true))
        for (closed in listOf(open.prefs.copy(lan = false), open.prefs.copy(blockLan = true), open.prefs.copy(directPing = false))) {
            assertTrue(LinkPicker.leavesDirect(open, open.copy(prefs = closed), emptySet()))
            assertFalse(LinkPicker.leavesDirect(open.copy(prefs = closed), open, emptySet()))
        }
        // So is the end of a NetBird sign-in that let the browser out, or another browser in its place.
        val letOut = directDefault.copy(home = directDefault.home.copy(nbSignInHost = "login.netbird.io", nbSignInApp = "a"))
        assertTrue(LinkPicker.leavesDirect(letOut, directDefault, emptySet()))
        assertTrue(LinkPicker.leavesDirect(letOut, letOut.copy(home = letOut.home.copy(nbSignInApp = "b")), emptySet()))
    }

    @Test fun websiteChecksDoNotGrowWithTheNumberOfRoutes() {
        val sites = mapOf("news.example" to "a")
        fun scans(routes: Set<String>): Int {
            var count = 0
            val counted = object : Map<String, String> by sites {
                override val entries get() = sites.entries.also { count++ }
            }
            val old = setup(Route("a", Location("fake")), Route("b", Location("fake"))).copy(apps = mapOf("app" to "a"), sites = counted)
            val moved = old.copy(apps = mapOf("app" to "b"))
            assertFalse(LinkPicker.leavesDirect(old, moved, routes))
            return count
        }
        val one = scans(setOf("a"))
        assertTrue(one > scans(emptySet()))
        assertEquals(one, scans(setOf("a", "b")))
    }

    /** A site let through under a blocked one is blocked again the moment its own rule goes, with no route in use. */
    @Test fun aRemovedExceptionUnderABlockedSiteAppliesAtOnce() {
        val block = app.unbraid.data.BLOCK
        val s = Setup(defaultRoute = DIRECT, sites = mapOf("example.com" to block, "ok.a.example.com" to DIRECT, "other.net" to DIRECT))
        assertTrue(LinkPicker.leavesDirect(s, s.copy(sites = s.sites - "ok.a.example.com"), emptySet()))
    }

    /** What the watcher also asks: a site blocked again is newly blocked against the setup saved just before, with it unblocked. */
    @Test fun aSiteBlockedAgainIsNewAgainstTheUnblockedSetup() {
        val s = Setup(defaultRoute = DIRECT, sites = mapOf("example.com" to app.unbraid.data.BLOCK))
        assertTrue(LinkPicker.leavesDirect(s.copy(sites = emptyMap()), s, emptySet()))
        assertFalse(LinkPicker.leavesDirect(s, s, emptySet()))
    }

    /** Removing a rule with nothing blocked above it may wait, and so may one whose nearest rule above lets it through. */
    @Test fun aRemovedRuleWithNothingBlockedAboveMayWait() {
        val block = app.unbraid.data.BLOCK
        val s = Setup(defaultRoute = DIRECT, sites = mapOf("example.com" to block, "a.example.com" to DIRECT, "ok.a.example.com" to DIRECT, "other.net" to DIRECT))
        assertFalse(LinkPicker.leavesDirect(s, s.copy(sites = s.sites - "other.net"), emptySet()))
        assertFalse(LinkPicker.leavesDirect(s, s.copy(sites = s.sites - "ok.a.example.com"), emptySet()))
    }

    @Test fun tailscaleHomeSubnetsApplyAtOnce() {
        val s = setup(Route("v", wg = link(a).peer), Route("wait", Location("fake")))
        fun home(vararg nets: String) = s.copy(home = s.home.copy(tailscale = true, subnets = nets.toList()))
        val before = home("10.0.0.0/8")
        val after = home("10.0.0.0/8", "192.168.1.0/24")
        val ready = LinkPicker.pick(after, emptyMap(), before, emptyMap(), mapOf("fake" to "acc"), emptyMap(), offline = true) { Fake(listOf(a)) }
        assertTrue(ready.blocked["wait"] is LinkPicker.Waiting)
        for (routes in listOf(setOf("v", "wait"), emptySet())) {
            assertTrue(LinkPicker.leavesDirect(before, after, routes))
            assertTrue(LinkPicker.leavesDirect(after, before, routes))
        }
        assertFalse(LinkPicker.leavesDirect(after, home("192.168.1.7/24", "10.0.0.0/8"), setOf("wait")))
        val off = after.copy(home = after.home.copy(tailscale = false))
        assertFalse(LinkPicker.leavesDirect(s, off, setOf("wait")))
        assertTrue(LinkPicker.leavesDirect(off, after, setOf("wait")))
    }

    /** A rule of your own added, moved to another tunnel or removed applies at once, like a website's: its names leave Direct. */
    @Test fun aRuleChangeLeavesDirectAtOnce() {
        val s = Setup(routes = listOf(Route("v", Location("fake"))), defaultRoute = "v",
            home = app.unbraid.data.Home(tailscale = true, subnets = listOf("192.168.1.0/24")))
        val rule = app.unbraid.data.DnsRule("lan", "192.168.1.1", "ts")
        val ruled = s.copy(prefs = s.prefs.copy(dnsRules = listOf(rule)))
        assertTrue(LinkPicker.leavesDirect(s, ruled, setOf("v")))
        assertTrue(LinkPicker.leavesDirect(ruled, s, setOf("v")))
        assertTrue(LinkPicker.leavesDirect(ruled, ruled.copy(prefs = ruled.prefs.copy(dnsRules = listOf(rule.copy(server = "192.168.1.2")))), setOf("v")))
        assertFalse(LinkPicker.leavesDirect(ruled, ruled, setOf("v")))
        // With no route in use at all (Direct default, no app or website on a VPN), a rule still leaves Direct at once.
        val direct = s.copy(defaultRoute = DIRECT)
        assertTrue(LinkPicker.leavesDirect(direct, direct.copy(prefs = ruled.prefs), emptySet()))
        assertFalse(LinkPicker.leavesDirect(direct, direct, emptySet()))
    }

    /** An app or the default moved onto a waiting Via route is installed blocked at once, not left on its old route. */
    @Test fun movingOntoARouteIsSeenExplicitlyAndByDefault() {
        val s = Setup(routes = listOf(Route("a", Location("fake")), Route("v", Location("fake"), via = "a")), defaultRoute = "a", apps = mapOf("x" to "a"))
        assertTrue(LinkPicker.movedOnto(s, s.copy(apps = mapOf("x" to "v")), "v"))
        assertTrue(LinkPicker.movedOnto(s, s.copy(defaultRoute = "v"), "v"))
        // Following the default, now explicitly elsewhere: the explicit choice counts.
        assertTrue(LinkPicker.movedOnto(s.copy(apps = emptyMap()), s.copy(apps = mapOf("y" to "v")), "v"))
        assertFalse(LinkPicker.movedOnto(s, s, "v"))
        assertFalse(LinkPicker.movedOnto(s.copy(apps = mapOf("x" to "v")), s.copy(apps = mapOf("x" to "v", "y" to "a")), "v"))
        // The wiring: the reload stops at once for it.
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        assertTrue(vpn.contains("LinkPicker.movedOnto(it, setup, id)"))
    }

    /** Two imports of one key on one server with other settings: the second is blocked, the first runs. */
    @Test fun aClashingWireGuardRouteIsBlocked() {
        val peer = link(a).peer
        val s = setup(Route("1", wg = peer), Route("2", wg = peer.copy(mtu = 1200)))
        val out = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap()) { null }
        assertEquals(setOf("1"), out.links.keys)
        assertTrue(out.blocked.getValue("2") is Fail)
    }

    /** Offline, a pinned server starts from its last refreshed copy (same host), not the older one saved with the route. */
    @Test fun anOfflinePinnedServerUsesItsLastRefreshedCopy() {
        var asked: Server? = null
        val p = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String): Link { asked = loc.pinned; return link(loc.pinned!!) } }
        val r = Route("1", Location("fake", countryCode = "NL", pinned = a))
        val newer = a.copy(ip = "203.0.113.77", publicKey = "newer")
        LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), mapOf(LinkPicker.cacheKey(r) to link(newer))) { p }
        assertEquals(newer, asked)
    }

    /** A server no longer offered blocks every route pinned to it in the same pass, whichever asked first. */
    @Test fun aServerNoLongerOfferedBlocksEveryRoutePinnedToIt() {
        var calls = 0
        val p = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String): Link = if (calls++ == 0) link(loc.pinned!!) else throw app.unbraid.data.NoLongerOffered(a) }
        val s = setup(Route("1", Location("fake", countryCode = "NL", pinned = a)), Route("2", Location("fake", countryCode = "DE", pinned = a)))
        val out = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap()) { p }
        assertEquals(setOf("1", "2"), out.blocked.keys)
        // Another host that once had this address is never taken from the cache for it.
        val r = Route("3", Location("fake", countryCode = "NL", pinned = a))
        val other = link(a.copy(host = "other.example"))
        val down = Fake(listOf(a), online = false)
        assertTrue(LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), mapOf(LinkPicker.cacheKey(r) to other)) { down }.links.isEmpty())
        // The pin decision: as listed now, as saved without a list, gone when the list lacks it.
        val fresh = a.copy(ip = "203.0.113.88")
        assertEquals(fresh, a.asListed(listOf(fresh)))
        assertEquals(a, a.asListed(null))
        try { a.asListed(listOf(b.copy(host = "elsewhere.example"))); fail() } catch (e: app.unbraid.data.NoLongerOffered) {}
    }

    /** The provider's own multi-hop: when an app's own use of the entry finds its server gone, the exit running through it stops too. */
    @Test fun multiHopUsesTheLatestEntryStatus() {
        val exit = b.copy(host = "exit.example")
        val p = ivpn { throw app.unbraid.data.NoLongerOffered(a) }
        val s = Setup(routes = listOf(Route("in", Location("ivpn", countryCode = "NL", pinned = a)),
            Route("out", Location("ivpn", countryCode = "SE", pinned = exit), via = "in", viaNative = true)), defaultRoute = "out")
        val running = link(exit).copy(hopPort = 2049, hopEntry = a.ip)
        val acc = mapOf("ivpn" to "acc")
        fun next(now: Setup) = LinkPicker.pick(now, mapOf("out" to running), s, acc, acc, emptyMap()) { p }
        assertEquals(running, next(s).links["out"]) // no app uses the entry: it runs on
        val out = next(s.copy(apps = mapOf("app" to "in")))
        assertTrue(out.blocked.getValue("in") is app.unbraid.data.NoLongerOffered)
        assertTrue(out.blocked.getValue("out") is LinkPicker.EntryGone)
    }

    /** A second exit that finds the shared entry gone stops the one already running through it, whichever is listed first. */
    @Test fun sharedEntriesUseOneStatusPerPass() {
        val one = b.copy(host = "one.example")
        val two = Server("two", "two.example", "203.0.113.10", "pub2", 0)
        val p = ivpn { if (it.pinned == a) throw app.unbraid.data.NoLongerOffered(a) else link(it.pinned!!).copy(hopPort = 2050) }
        val entry = Route("in", Location("ivpn", countryCode = "NL", pinned = a))
        val x = Route("x", Location("ivpn", countryCode = "SE", pinned = one), via = "in", viaNative = true)
        val y = Route("y", Location("ivpn", countryCode = "DE", pinned = two), via = "in", viaNative = true)
        val running = link(one).copy(hopPort = 2049, hopEntry = a.ip)
        val acc = mapOf("ivpn" to "acc")
        for (order in listOf(listOf(entry, x, y), listOf(entry, y, x))) {
            val before = Setup(routes = order, defaultRoute = "x")
            val out = LinkPicker.pick(before.copy(apps = mapOf("app" to "y")), mapOf("x" to running), before, acc, acc, emptyMap()) { p }
            assertTrue(out.links.isEmpty())
            assertEquals(setOf("x", "y"), out.blocked.keys)
            assertTrue(out.blocked.values.all { it is LinkPicker.EntryGone })
        }
    }

    @Test fun onlyCachedRemovalsAndAccountRefusalsWaitForAnEdit() {
        val pin = Route("1", Location("ivpn", pinned = a))
        val exit = Route("2", Location("ivpn"), via = pin.id)
        val s = setup(pin, exit)
        val gone = app.unbraid.data.NoLongerOffered(a)
        val blocked = mapOf(pin.id to gone, exit.id to LinkPicker.EntryGone("entry", gone))
        assertFalse(retryNeeded(s, blocked) { it == pin.loc })
        assertTrue(retryNeeded(s, blocked) { false })
        assertFalse(retryNeeded(s, blocked + ("3" to AuthException("sign in"))) { it == pin.loc })
        assertTrue(retryNeeded(s, blocked + ("3" to java.io.IOException("timeout"))) { it == pin.loc })
        assertFalse(retryNeeded(s, emptyMap()) { false })
    }

    /** A pinned server the provider no longer lists is blocked, never brought back from the cache. */
    @Test fun aServerNoLongerOfferedIsNotTakenFromTheCache() {
        val gone = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String): Link = throw app.unbraid.data.NoLongerOffered(a) }
        val r = Route("1", Location("fake", countryCode = "NL", pinned = a))
        val out = LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), mapOf(LinkPicker.cacheKey(r) to link(a))) { gone }
        assertTrue(out.links.isEmpty())
        assertTrue(out.blocked.getValue("1") is app.unbraid.data.NoLongerOffered)
    }

    /** Two pins restored without addresses that share AirVPN's host name stay on their own servers, also from the cache. */
    @Test fun restoredPinsSharingAHostNameKeepTheirOwnServers() {
        val ips = mapOf("Aladfar" to "203.0.113.10", "Aquila" to "203.0.113.20")
        var gone = ""
        val p = object : Provider by Fake(listOf(a)) {
            override val id = "airvpn"
            override fun connect(loc: Location, account: String): Link = loc.pinned!!.let { pin ->
                if (pin.name == gone) throw app.unbraid.data.NoLongerOffered(pin) else link(pin.copy(ip = ips.getValue(pin.name)))
            }
        }
        fun pin(name: String) = app.unbraid.data.Backup.bare(Location("airvpn", countryCode = "US", pinned = Server(name, "us.vpn.airdns.org", ips.getValue(name), "pub", 0)))
        val s = setup(Route("1", pin("Aladfar")), Route("2", pin("Aquila")))
        val accounts = mapOf("airvpn" to "acc")
        val first = LinkPicker.pick(s, emptyMap(), null, emptyMap(), accounts, emptyMap()) { p }
        val again = LinkPicker.pick(s, emptyMap(), null, emptyMap(), accounts, first.remember) { p }
        assertEquals(mapOf("1" to "203.0.113.10", "2" to "203.0.113.20"), again.links.mapValues { it.value.server.ip })
        // One of them no longer offered leaves its namesake running.
        gone = "Aquila"
        val out = LinkPicker.pick(s, emptyMap(), null, emptyMap(), accounts, first.remember) { p }
        assertEquals(setOf("1"), out.links.keys)
        assertTrue(out.blocked.getValue("2") is app.unbraid.data.NoLongerOffered)
        // The service remembers a server no longer offered by the same key, so a later pick doesn't block the namesake either.
        assertTrue(LinkPicker.pinKey("airvpn", pin("Aladfar").pinned!!) != LinkPicker.pinKey("airvpn", pin("Aquila").pinned!!))
        assertEquals(LinkPicker.pinKey("nord", a), LinkPicker.pinKey("nord", a.copy(name = "renamed")))
        // Gone for its protocol only: a Nord server missing from one protocol's list leaves routes on another running.
        val nord = Location("nord", pinned = a)
        assertTrue(LinkPicker.goneKey(nord.copy(protocol = "wireguard_udp")) != LinkPicker.goneKey(nord.copy(protocol = "openvpn_udp")))
    }

    /**
     * After the update, a pin restored without its address doesn't take the tunnel 3.1.1 saved under its host name alone:
     * that one may be another server of the same host name. With the provider unreachable it waits for its list.
     */
    @Test fun aRestoredPinsOlderCacheEntryIsNotTaken() {
        val down = object : Provider by Fake(listOf(a), online = false) { override val id = "airvpn" }
        fun pin(name: String) = Location("airvpn", countryCode = "US", pinned = Server(name, "us.vpn.airdns.org", "", "", -1))
        val older = "airvpn|${pin("x").copy(pinned = null)}|us.vpn.airdns.org"
        val last = mapOf(older to link(Server("Aladfar", "us.vpn.airdns.org", "203.0.113.10", "pub", 0)))
        val out = LinkPicker.pick(setup(Route("1", pin("Aladfar")), Route("2", pin("Aquila"))), emptyMap(), null, emptyMap(), mapOf("airvpn" to "acc"), last) { down }
        assertTrue(out.links.isEmpty())
    }

    @Test fun aSignedOutProvidersRouteIsBlockedAndTheOthersStillRun() {
        val other = object : Provider by Fake(listOf(b)) { override val id = "other" }
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("other", countryCode = "DE")))
        val r = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap()) { if (it == "fake") Fake(listOf(a)) else other }
        assertEquals(a, r.links.getValue("1").server)
        assertTrue(r.blocked.getValue("2") is AuthException)
        assertTrue("2" !in r.links && "2" !in r.remember.values.map { it.server.name })
    }

    /** The entry address the provider page picks, by number; a tunnel without that many entries keeps its own. */
    @Test fun entryFollowsTheProviderPage() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "198.51.100.1:1637", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE")))
        val links = mapOf("1" to WgLink(a, peer, listOf(1637, 47107), listOf("198.51.100.1", "198.51.100.3")), "2" to WgLink(a, peer))
        fun at(s: Setup, step: Map<String, Int> = emptyMap()) = LinkPicker.ported(s, links, step).mapValues { (it.value as WgLink).peer.endpoint }
        assertEquals(mapOf("1" to "198.51.100.1:1637", "2" to "198.51.100.1:1637"), at(s))
        val alt = s.copy(opts = mapOf("fake" to mapOf("entry" to "2")))
        assertEquals(mapOf("1" to "198.51.100.3:1637", "2" to "198.51.100.1:1637"), at(alt))
        assertEquals("198.51.100.3:47107", at(alt, mapOf(ka to 1))["1"])
        assertEquals("198.51.100.1:1637", at(s.copy(opts = mapOf("fake" to mapOf("entry" to "9"))))["1"])
    }

    /** A port the server takes on one entry only goes to that entry, fixed or Automatic; a tunnel without it keeps its own port. */
    @Test fun oneEntryPortTakesItsEntry() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "198.51.100.1:1637", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE")))
        val links = mapOf(
            "1" to WgLink(a, peer, listOf(1637, 47107, 51820), listOf("198.51.100.1", "198.51.100.3"), mapOf(51820 to 2)),
            "2" to WgLink(a, peer),
        )
        fun at(s: Setup, step: Map<String, Int> = emptyMap()) = LinkPicker.ported(s, links, step).mapValues { (it.value as WgLink).peer.endpoint }
        assertEquals(mapOf("1" to "198.51.100.3:51820", "2" to "198.51.100.1:1637"), at(s, mapOf(ka to 2)))
        assertEquals("198.51.100.1:47107", at(s, mapOf(ka to 1))["1"])
        val fixed = s.copy(opts = mapOf("fake" to mapOf("port" to "51820")))
        assertEquals(mapOf("1" to "198.51.100.3:51820", "2" to "198.51.100.1:1637"), at(fixed))
        // The page's entry setting doesn't move it off the only entry that takes it, nor the other ports onto it.
        val alt = s.copy(opts = mapOf("fake" to mapOf("entry" to "2")))
        assertEquals("198.51.100.3:51820", at(alt, mapOf(ka to 2))["1"])
        assertEquals("198.51.100.3:1637", at(alt)["1"])
    }

    /** Without the entry it needs, a one-entry port gives way to the first port any entry takes: fixed, stepped or the tunnel's own. */
    @Test fun oneEntryPortWithoutItsEntry() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "198.51.100.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")))
        val links = mapOf("1" to WgLink(a, peer, listOf(51820, 1637, 47107), emptyList(), mapOf(51820 to 2)))
        fun at(s: Setup, step: Map<String, Int> = emptyMap()) = (LinkPicker.ported(s, links, step)["1"] as WgLink).peer.endpoint
        assertEquals("198.51.100.1:1637", at(s))
        assertEquals("198.51.100.1:1637", at(s.copy(opts = mapOf("fake" to mapOf("port" to "51820")))))
        assertEquals("198.51.100.1:47107", at(s, mapOf(ka to 2)))
    }

    /** A provider's Automatic ports are every tunnel's, in route order: a first route without a port never hides it from the next. */
    @Test fun providerPortsAreEveryTunnels() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "198.51.100.1:1637", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE")))
        val links = mapOf(
            "1" to WgLink(a, peer, listOf(1637, 47107)),
            "2" to WgLink(a, peer.copy(endpoint = "198.51.100.9:1637"), listOf(1637, 47107, 51820), listOf("198.51.100.9", "198.51.100.10"), mapOf(51820 to 2)),
        )
        val at = LinkPicker.ported(s, links, mapOf(ka to 2)).mapValues { (it.value as WgLink).peer.endpoint }
        assertEquals(mapOf("1" to "198.51.100.1:1637", "2" to "198.51.100.10:51820"), at)
    }

    /** A fixed port wins; Automatic walks the server's ports one step at a time, per tunnel; imports keep theirs. */
    @Test fun portsFollowTheProviderPage() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "198.51.100.1:2049", allowedIps = listOf("0.0.0.0/0"))
        val l = WgLink(a, peer, listOf(2049, 443, 53))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", wg = peer))
        val links = mapOf("1" to l, "2" to WgLink(a, peer, listOf(1, 2)))
        fun port(s: Setup, step: Map<String, Int> = emptyMap(), id: String = "1") = (LinkPicker.ported(s, links, step)[id] as WgLink).peer.endpoint
        assertEquals("198.51.100.1:2049", port(s))
        assertEquals("198.51.100.1:443", port(s, mapOf(ka to 1)))
        assertEquals("198.51.100.1:2049", port(s, mapOf(ka to 3)))
        assertEquals("198.51.100.1:53", port(s, mapOf("other" to 1, ka to 2)))
        assertEquals("198.51.100.1:2049", port(s, mapOf(ka to 1), "2"))
        assertEquals("198.51.100.1:80", port(s.copy(opts = mapOf("fake" to mapOf("port" to "80"))), mapOf(ka to 1)))
        assertEquals("198.51.100.1:2049", port(s.copy(opts = mapOf("fake" to mapOf("port" to "99999")))))
        // A tunnel saved without a list (offline) still takes its provider's step, so two on one server never differ.
        val offline = mapOf("1" to l, "3" to WgLink(a, peer))
        val s3 = setup(Route("1", Location("fake", countryCode = "NL")), Route("3", Location("fake", countryCode = "DE")))
        assertEquals(setOf("198.51.100.1:443"), LinkPicker.ported(s3, offline, mapOf(ka to 1)).values.map { (it as WgLink).peer.endpoint }.toSet())
    }

    /** Automatic steps per tunnel: routes on one server move on together, the provider's other servers keep their port. */
    @Test fun portStepsArePerTunnel() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "203.0.113.1:2049", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE")), Route("3", Location("fake", countryCode = "FR")))
        val links = mapOf("1" to WgLink(a, peer, listOf(2049, 443)), "2" to WgLink(a, peer, listOf(2049, 443)), "3" to WgLink(b, peer.copy(endpoint = "203.0.113.9:2049"), listOf(2049, 443)))
        val at = LinkPicker.ported(s, links, mapOf(LinkPicker.serverKey(s.routes[0], links.getValue("1")) to 1)).mapValues { (it.value as WgLink).peer.endpoint }
        assertEquals(mapOf("1" to "203.0.113.1:443", "2" to "203.0.113.1:443", "3" to "203.0.113.9:2049"), at)
        // A dead route moved to another server carries its step there, and the step is never undone by a lower server count.
        val carried = LinkPicker.ported(s, links, mapOf(LinkPicker.routeStepKey(s.routes[2]) to 1)).mapValues { (it.value as WgLink).peer.endpoint }
        assertEquals(mapOf("1" to "203.0.113.1:2049", "2" to "203.0.113.1:2049", "3" to "203.0.113.9:443"), carried)
        assertEquals(1, LinkPicker.stepOf(mapOf(LinkPicker.routeStepKey(s.routes[2]) to 1, "fake|203.0.113.9" to 0), s.routes[2], links.getValue("3"), alone = true))
        // On a server another route uses, the server's step wins: two routes on one server never get two ports.
        val shared = LinkPicker.ported(s, links, mapOf(LinkPicker.routeStepKey(s.routes[0]) to 1)).mapValues { (it.value as WgLink).peer.endpoint }
        assertEquals(shared.getValue("1"), shared.getValue("2"))
        assertEquals("203.0.113.1:2049", shared.getValue("1"))
        // A route moved elsewhere by the user starts over.
        assertTrue(LinkPicker.routeStepKey(s.routes[2]) != LinkPicker.routeStepKey(s.routes[2].copy(loc = s.routes[2].loc.copy(countryCode = "DE"))))
        // The reload picks with the same steps the install uses, and a moved route takes its step along.
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        assertEquals(2, Regex("""offline, portStep, Providers::get|false, portStep, Providers::get""").findAll(vpn).count())
        assertTrue(vpn.contains("LinkPicker.serverKey(r, l).let { k -> k to (portStep[k] ?: 0) + 1 }"))
        assertTrue(vpn.contains("r.id in movable }.associate { (r, l) -> LinkPicker.routeStepKey(r) to LinkPicker.stepOf(portStep, r, l, LinkPicker.alone(s, links, r.id)) + 1 }"))
    }

    /** Two tunnels that meet only on a stepped port clash there: the later one is blocked, the VPN still starts. */
    @Test fun aClashAfterAPortStepBlocksOnlyThatRoute() {
        val ported = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String) = (link(a)).copy(ports = listOf(51820, 443)) }
        val imp = WgPeer("imp", "priv", listOf("10.9.0.2/32"), a.publicKey, endpoint = "${a.ip}:443", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", wg = imp))
        fun run(step: Map<String, Int>) = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap(), step = step) { if (it == "fake") ported else null }
        assertTrue(run(emptyMap()).blocked.isEmpty())
        val r = run(mapOf(ka to 1))
        assertEquals(setOf("1"), r.links.keys)
        assertEquals(app.unbraid.vpn.Compiler.CLASH, r.blocked.getValue("2").message)
        app.unbraid.vpn.Compiler.shared(s, LinkPicker.ported(s, r.links, mapOf(ka to 1)), r.blocked.keys)
    }

    /** Disguise on, a pinned server's list unreadable: its last disguised tunnel stands in; with none, it stays blocked. */
    @Test fun aPinnedDisguisedRouteTakesItsLastDisguisedTunnel() {
        val r = Route("1", Location("fake", countryCode = "NL", pinned = a))
        val s = setup(r).copy(opts = mapOf("fake" to mapOf(app.unbraid.data.DISGUISE_OPT to "v2ray")))
        val p = Fake(listOf(a)) // a pinned connect answers with the saved server and no V2Ray hop, as a provider whose list is down
        val hop = app.unbraid.data.Disguise(app.unbraid.data.Vmess("203.0.113.1", 443, "00000000-0000-0000-0000-000000000000"), 2049)
        val last = mapOf(LinkPicker.cacheKey(r) to link(a).copy(disguise = hop))
        val got = pick(s, p, last)
        assertEquals(hop, (got.links.getValue("1") as WgLink).disguise)
        assertTrue(pick(s, p).blocked.getValue("1").message!!.contains("V2Ray"))
    }

    /** A Shadowsocks disguise carries its hop and keeps the relay's real endpoint; junk never applies. */
    @Test fun shadowsocksDisguiseCarriesTheHopAndKeepsTheRelayEndpoint() {
        val r = Route("1", Location("fake", countryCode = "NL", pinned = a))
        val s = setup(r).copy(opts = mapOf("fake" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks", app.unbraid.data.JUNK_OPT to "on")))
        val hop = SsHop("198.51.100.7", 8388, "aes-256-gcm", "a-password")
        val got = LinkPicker.ported(s, mapOf("1" to link(a).copy(ss = hop)), emptyMap()).getValue("1") as WgLink
        assertEquals(hop, got.ss)
        assertEquals(hop, got.peer.ss)
        assertEquals("203.0.113.1:51820", got.peer.endpoint)
        assertEquals(1280, got.peer.mtu)
        assertEquals(0, got.peer.junk)
    }

    /** With Shadowsocks on, a plain tunnel never stands in, and neither does another kind of disguise. */
    @Test fun shadowsocksModeNeverRunsPlain() {
        val r = Route("1", Location("fake", countryCode = "NL"))
        val s = setup(r).copy(opts = mapOf("fake" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
        val plain = pick(s, Fake(listOf(a)))
        assertTrue(plain.links.isEmpty())
        assertTrue(plain.blocked.getValue("1").message!!.contains("Shadowsocks"))
        val v2 = app.unbraid.data.Disguise(app.unbraid.data.Vmess("203.0.113.1", 443, "00000000-0000-0000-0000-000000000000"), 2049)
        val onlyV2Ray = object : Provider by Fake(listOf(a)) {
            override fun connect(loc: Location, account: String): Link = link(a).copy(disguise = v2)
        }
        val out = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap()) { onlyV2Ray }
        assertTrue(out.links.isEmpty())
        assertTrue(out.blocked.getValue("1").message!!.contains("Shadowsocks"))
    }

    /** A bad Shadowsocks hop refuses only its own route: the other route of the provider still starts. */
    @Test fun aBadShadowsocksHopRefusesOnlyItsRoute() {
        val r = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE")))
        val s = r.copy(opts = mapOf("fake" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
        val bad = SsHop("198.51.100.7", 8388, "rc4-md5", "a-password")
        val good = SsHop("198.51.100.8", 8388, "aes-256-gcm", "a-password")
        val p = object : Provider by Fake(listOf(a, b)) {
            override fun connect(loc: Location, account: String): Link = link(loc.pinned ?: if (loc.countryCode == "NL") a else b)
                .let { it.copy(ss = if (it.server.name == "a") bad else good) }
        }
        val out = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap()) { p }
        assertEquals(setOf("2"), out.links.keys)
        assertTrue(out.blocked.getValue("1").message!!.contains("Shadowsocks"))
    }

    @Test fun aDisguisedRouteWithABadPortRefusesOnlyItself() {
        val r = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", Location("fake", countryCode = "DE")))
        val s = r.copy(opts = mapOf("fake" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
        val hop = SsHop("198.51.100.8", 8388, "aes-256-gcm", "a-password")
        val p = object : Provider by Fake(listOf(a, b)) {
            override fun connect(loc: Location, account: String): Link = link(loc.pinned ?: if (loc.countryCode == "NL") a else b)
                .let { it.copy(ss = hop, peer = if (it.server.name == "a") it.peer.copy(endpoint = "203.0.113.1:x") else it.peer) }
        }
        val out = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap()) { p }
        assertEquals(setOf("2"), out.links.keys)
        assertTrue(out.blocked.getValue("1").message!!.contains("Shadowsocks"))
        app.unbraid.vpn.Compiler.shared(s, LinkPicker.ported(s, out.links, emptyMap()), out.blocked.keys)
    }

    /** A disguise on the exit's or the entry's provider refuses the Via, whichever side it is on. */
    @Test fun anyDisguiseRefusesVia() {
        val hop = SsHop("198.51.100.7", 8388, "aes-256-gcm", "a-password")
        fun provider(pid: String, bestServer: Server) = object : Provider by Fake(listOf(bestServer)) {
            override val id = pid
            override val name = pid
            override fun connect(loc: Location, account: String): Link = link(loc.pinned ?: bestServer).copy(ss = hop)
        }
        val exit = Route("exit", Location("one", countryCode = "NL", pinned = a), via = "entry")
        val entry = Route("entry", Location("two", countryCode = "DE", pinned = b))
        val one = provider("one", a)
        val two = provider("two", b)
        fun run(s: Setup) = LinkPicker.pick(s, emptyMap(), null, emptyMap(), mapOf("one" to "acc", "two" to "acc"), emptyMap()) { if (it == "one") one else two }
        for (p in listOf("one", "two")) {
            val s = Setup(routes = listOf(exit, entry), defaultRoute = "exit", opts = mapOf(p to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
            val out = run(s)
            assertFalse("exit" in out.links)
            assertTrue(out.blocked.getValue("exit").message!!.contains("Disguise"))
        }
    }

    /** Disguise on, a pinned server's list unreadable: its last Shadowsocks tunnel stands in; with none, it stays blocked. */
    @Test fun aPinnedShadowsocksRouteTakesItsLastDisguisedTunnel() {
        val r = Route("1", Location("fake", countryCode = "NL", pinned = a))
        val s = setup(r).copy(opts = mapOf("fake" to mapOf(app.unbraid.data.DISGUISE_OPT to "shadowsocks")))
        val p = Fake(listOf(a)) // a pinned connect answers with the saved server and no hop, as a provider whose list is down
        val hop = SsHop("203.0.113.1", 8388, "aes-256-gcm", "a-password")
        val last = mapOf(LinkPicker.cacheKey(r) to link(a).copy(ss = hop))
        val got = pick(s, p, last)
        assertEquals(hop, (got.links.getValue("1") as WgLink).ss)
        assertTrue(pick(s, p).blocked.getValue("1").message!!.contains("Shadowsocks"))
    }

    /**
     * A Shadowsocks-only link is stored beside a V2Ray one without breaking older builds: 3.3.0 reads links.bin with a
     * required [Disguise] and ignores unknown keys, so the hop is a new WgLink key and a null one writes nothing.
     */
    @Test fun anSsOnlyLinkLeavesTheOfflineCacheReadableForOlderBuilds() {
        val server = Server("ivpn #1", "ivpn.example", "149.22.83.102", "pub", 0)
        val peer = WgPeer("ivpn #1", "priv", listOf("10.5.0.2/32"), "pub", endpoint = "149.22.83.102:51820", allowedIps = listOf("0.0.0.0/0"))
        val d = Disguise(Vmess("149.22.83.99", 80, "27de860d-5601-412d-8b71-baa048a94b98"), 2049)
        val v2ray = WgLink(server, peer, disguise = d)
        val relay = Server("mullvad #1", "mullvad.example", "198.51.100.9", "pub", 0)
        val ssOnly = WgLink(relay, peer.copy(name = "mullvad #1", endpoint = "198.51.100.9:51820"), ss = SsHop("198.51.100.7", 8388, "aes-256-gcm", "a-password"))
        val ser = MapSerializer(String.serializer(), Link.serializer())
        val cache: Map<String, Link> = mapOf("ivpn|NL" to v2ray, "mullvad|DE" to ssOnly)
        val encoded = NordApi.json.encodeToString(ser, cache)
        // (1) The new build reads both back.
        assertEquals(cache, NordApi.json.decodeFromString(ser, encoded))
        // (2) The SS-only record keeps its hop at the WgLink level, with no disguise a 3.3.0 decoder would require.
        val ssJson = Json.parseToJsonElement(NordApi.json.encodeToString(Link.serializer(), ssOnly)).jsonObject
        assertEquals("app.unbraid.data.WgLink", ssJson["type"]!!.jsonPrimitive.content)
        assertTrue("ss" in ssJson)
        assertFalse("disguise" in ssJson)
        // (3) The V2Ray record is byte-identical to main's: a null ss adds no key (explicitNulls/defaults).
        val v2Json = Json.parseToJsonElement(NordApi.json.encodeToString(Link.serializer(), v2ray)).jsonObject
        assertEquals(setOf("type", "server", "peer", "disguise"), v2Json.keys)
        val main = buildJsonObject {
            put("type", "app.unbraid.data.WgLink")
            put("server", Json.encodeToJsonElement(Server.serializer(), server))
            put("peer", Json.encodeToJsonElement(WgPeer.serializer(), peer))
            put("disguise", Json.encodeToJsonElement(Disguise.serializer(), d))
        }
        assertEquals(main.toString(), NordApi.json.encodeToString(Link.serializer(), v2ray))
    }

    /** Provider tunnels take their page's MTU (1280 by default, 1280 to 1420); imports keep theirs, at most 1280. */
    @Test fun mtuFollowsTheProviderPage() {
        val peer = WgPeer("x", "k", listOf("10.0.0.2/32"), "p", endpoint = "198.51.100.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val s = setup(Route("1", Location("fake", countryCode = "NL")), Route("2", wg = peer), Route("3", wg = peer.copy(mtu = 1200)))
        val links = mapOf("1" to WgLink(a, peer), "2" to WgLink(a, peer), "3" to WgLink(a, peer.copy(mtu = 1200)))
        fun mtu(s: Setup) = LinkPicker.ported(s, links, emptyMap()).mapValues { (it.value as WgLink).peer.mtu }
        assertEquals(mapOf("1" to 1280, "2" to 1280, "3" to 1200), mtu(s))
        assertEquals(mapOf("1" to 1400, "2" to 1280, "3" to 1200), mtu(s.copy(opts = mapOf("fake" to mapOf("mtu" to "1400")))))
        for (bad in listOf("9000", "1000", "x")) assertEquals(1280, mtu(s.copy(opts = mapOf("fake" to mapOf("mtu" to bad))))["1"])
        assertEquals("auto", s.opt("anything", "mtu"))
    }

    @Test fun viaUsesTheEntryTunnelAfterPortAndProtocolChanges() {
        val s = setup(Route("out", Location("nord"), via = "in"), Route("in", Location("fake", protocol = AUTO_PROTOCOL)))
            .copy(opts = mapOf("fake" to mapOf("mtu" to "1400"), "nord" to mapOf("mtu" to "1400")))
        val links = mapOf<String, Link>("out" to link(b), "in" to link(a).copy(ports = listOf(51820, 443)))
        val stepped = LinkPicker.ported(s, links, mapOf(ka to 1))
        assertEquals("${a.ip}:443", (stepped.getValue("in") as WgLink).peer.endpoint)
        assertEquals(1320, (stepped.getValue("out") as WgLink).peer.mtu)
        val tcp = OvpnLink(a, OvpnProfile("a", "client\ndev tun\nremote ${a.ip} 443 tcp-client\n"))
        for (changed in listOf(links + ("in" to tcp), links - "in")) {
            assertEquals(1200, (LinkPicker.ported(s, changed, emptyMap()).getValue("out") as WgLink).peer.mtu)
        }
    }

    /**
     * A tunnel saved by an older version at an address this one refuses (a private one): a cached copy never stands in
     * when the provider can't be reached, a kept one is replaced, and the route says to pick the server again rather
     * than that the server is unreachable.
     */
    @Test fun aSavedTunnelAtARefusedAddressIsNeverUsed() {
        val local = server("old", "192.168.1.20")
        val unpinned = Route("1", Location("fake", countryCode = "NL"))
        val down = Fake(listOf(a), online = false)
        val out = pick(setup(unpinned), down, mapOf(LinkPicker.cacheKey(unpinned) to link(local)))
        assertTrue(out.links.isEmpty())
        assertEquals("old has a saved address that can't be used. Pick the server again", out.blocked.getValue("1").message)
        // Pinned to it: the provider refuses the saved address, and the cache can't replace it.
        val refusing = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String): Link = throw app.unbraid.data.Addr.refused(loc.pinned!!.name) }
        val pinned = Route("2", Location("fake", countryCode = "NL", pinned = local))
        val p = LinkPicker.pick(setup(pinned), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), mapOf(LinkPicker.cacheKey(pinned) to link(local))) { refusing }
        assertTrue(p.links.isEmpty())
        assertEquals("old has a saved address that can't be used. Pick the server again", p.blocked.getValue("2").message)
        // Kept from the running engine: replaced by a fresh pick.
        val s = setup(unpinned)
        val accounts = mapOf("fake" to "acc")
        assertEquals(a, LinkPicker.pick(s, mapOf("1" to link(local)), s, accounts, accounts, emptyMap()) { Fake(listOf(a)) }.links.getValue("1").server)
        // An alternate entry address counts too.
        val entry = link(a).copy(entries = listOf("203.0.113.5", "10.1.2.3"))
        assertEquals(false, app.unbraid.data.Addr.usable(entry))
        assertEquals(true, app.unbraid.data.Addr.usable(link(a).copy(entries = listOf("203.0.113.5"))))
    }

    /**
     * A provider's OpenVPN profile comes apart from the server's listed address: one whose remote is a local address
     * (the server's own address public) is refused like a WireGuard tunnel there, fresh or cached. Every remote counts.
     */
    @Test fun aProviderOpenVpnProfileAtALocalRemoteIsRefused() {
        fun ovpn(vararg remotes: String) = app.unbraid.data.OvpnLink(a, app.unbraid.data.OvpnProfile("a",
            "client\ndev tun\n" + remotes.joinToString("") { "remote $it 1194\n" } + "remote-cert-tls server\n", "u", "p"))
        val local = ovpn("192.168.1.1")
        val p = object : Provider by Fake(listOf(a)) { override fun connect(loc: Location, account: String): Link = local }
        val r = Route("1", Location("fake", countryCode = "NL"))
        val out = LinkPicker.pick(setup(r), emptyMap(), null, emptyMap(), mapOf("fake" to "acc"), emptyMap()) { p }
        assertTrue(out.links.isEmpty())
        assertEquals("a has a saved address that can't be used. Pick the server again", out.blocked.getValue("1").message)
        // The provider down, that profile cached: no fallback either.
        assertEquals("a has a saved address that can't be used. Pick the server again",
            pick(setup(r), Fake(listOf(a), online = false), mapOf(LinkPicker.cacheKey(r) to local)).blocked.getValue("1").message)
        assertFalse(app.unbraid.data.Addr.usable(ovpn("203.0.113.1", "10.0.0.1")))
        assertFalse(app.unbraid.data.Addr.usable(ovpn("vpn.example.com")))
        assertTrue(app.unbraid.data.Addr.usable(ovpn("203.0.113.1", "198.51.100.7")))
        val nord = javaClass.getResource("/ovpn/nord-double.tcp.ovpn")!!.readText()
        assertTrue(app.unbraid.data.Addr.usable(app.unbraid.data.OvpnLink(server("n", "89.238.150.123"), app.unbraid.data.OvpnProfile("n", nord))))
        // An imported OpenVPN server keeps its local address.
        val own = Route("2", ovpn = app.unbraid.data.OvpnProfile("home", "client\ndev tun\nremote 192.168.1.1 1194\n"))
        assertTrue("2" in LinkPicker.pick(setup(own), emptyMap(), null, emptyMap(), emptyMap(), emptyMap()) { null }.links)
    }

    @Test fun changingWhoAnswersDeviceNamesNeverWaitsForAProvider() {
        val s = Setup(routes = listOf(Route("v", Location("fake"))), defaultRoute = "v")
        for (h in listOf(s.home.copy(nbSuffixAllowed = "home.example"), s.home.copy(tsSuffixAllowed = "home.example"))) {
            val allowed = s.copy(home = h)
            assertTrue(LinkPicker.leavesDirect(s, allowed, setOf("v")))
            assertTrue(LinkPicker.leavesDirect(allowed, s, setOf("v")))
            assertFalse(LinkPicker.leavesDirect(allowed, allowed, setOf("v")))
        }
    }

    /** A change of the tailnet's rules, or of the switch for them, applies at once like a change of your own. */
    @Test fun aTailnetRuleChangeLeavesDirectAtOnce() {
        val s = Setup(routes = listOf(Route("v", Location("fake"))), defaultRoute = "v", home = app.unbraid.data.Home(tailscale = true))
        val copy = app.unbraid.data.TailnetDns("https://controlplane.tailscale.com", "", "", listOf(app.unbraid.data.TsDnsRoute("corp.example", emptyList())))
        val ruled = s.copy(home = s.home.copy(tsDns = copy))
        assertTrue(LinkPicker.leavesDirect(s, ruled, setOf("v")))
        assertTrue(LinkPicker.leavesDirect(ruled, ruled.copy(prefs = ruled.prefs.copy(tailnetDns = false)), setOf("v")))
        assertFalse(LinkPicker.leavesDirect(ruled, ruled, setOf("v")))
    }

    private val wg = WgPeer("Main", "private", listOf("10.0.0.2/32"), "public", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
    private val main = Route("r", own = "a", wg = wg, spare = "b")
    private val ovpn = OvpnProfile("Second", "client\nredirect-gateway def1")
    private val spare = OwnServer("b", ovpn = ovpn)
    private val pair = Setup(routes = listOf(main), defaultRoute = DIRECT, apps = mapOf("org.example" to "r"),
        servers = listOf(OwnServer("a", wg = wg), spare))

    private fun pickOwn(s: Setup = pair, keep: Map<String, Link> = emptyMap()) =
        LinkPicker.pick(s, keep, if (keep.isEmpty()) null else s, emptyMap(), emptyMap(), emptyMap(), offline = true) { error("No provider") }

    @Test fun retryFollowsTheLiveServerThroughReorderingChangesAndRemoval() {
        val route = main.withSpares(listOf("b", "empty", "c"))
        val third = spare.copy(id = "c", ovpn = ovpn.copy(name = "Third"))
        val s = pair.copy(routes = listOf(route), servers = pair.servers + listOf(spare.copy(id = "empty", keyless = true), third))
        val first = pickOwn(s).links.getValue("r")
        val b = LinkPicker.retryOwn(s, "r", first)!!
        val c = LinkPicker.retryOwn(s, "r", b)!!
        assertEquals("b", b.server.spare)
        assertEquals("c", c.server.spare)
        assertEquals(first, LinkPicker.retryOwn(s, "r", c))
        val live = mapOf("r" to c)
        assertEquals("c", s.runningRoute(route, live.mapValues { it.value.server }).own)
        val changed = s.copy(servers = s.servers.dropLast(1) + third.copy(ovpn = ovpn.copy(name = "Changed")))
        assertEquals("Changed", pickOwn(changed, live).links.getValue("r").server.name)
        val reordered = s.copy(routes = listOf(route.withSpares(listOf("c", "b"))))
        assertEquals(live, pickOwn(reordered, live).links)
        assertTrue(LinkPicker.withdrawnSpares(reordered, live).isEmpty())
        assertEquals(b, LinkPicker.retryOwn(reordered, "r", c))
        val removed = s.withoutServer("c")
        assertEquals(setOf("r"), LinkPicker.withdrawnSpares(removed, live))
        assertEquals(first, pickOwn(removed, live).links["r"])
        assertEquals(first, pickOwn(s).links["r"])
    }

    @Test fun twoLaterSparesCanShareOneTunnelOnlyOnTheSamePath() {
        val shared = OwnServer("d", wg = wg.copy(name = "Shared", publicKey = "shared", endpoint = "192.0.2.4:51820"))
        val r = main.withSpares(listOf("b", "d"))
        val other = main.copy(id = "other", own = "c", wg = wg.copy(publicKey = "other"), via = "in", spare = "e", moreSpares = listOf("d"))
        val s = pair.copy(routes = listOf(r, other, Route("in", ovpn = ovpn)), defaultRoute = other.id,
            servers = pair.servers + listOf(shared, spare.copy(id = "e")))
        assertNull(s.spareRoute(r, "d"))
        assertNull(s.spareRoute(other, "d"))
        val straight = s.copy(routes = listOf(r, other.copy(via = null)))
        val live = straight.activeRoutes.associate { it.id to LinkPicker.ownCandidates(straight, it).last() }
        assertTrue(live.values.all { it.server.spare == "d" })
        assertEquals(1, Compiler.shared(straight, pickOwn(straight, live).links).values.distinct().size)
    }

    @Test fun onlyTheFirstMoveToAUsableSpareCanBeEarly() {
        val trials = Health.OwnTrials()
        trials.round(pair, 1)
        val first = pickOwn().links
        val ids = listOf(main.id)
        fun early(s: Setup, live: Map<String, Link>, now: Long) =
            trials.earlySpares(s, ids, live, Health.Streak(3, now - 36_000, now, validated = true), 0)
        val waiting = pair.copy(servers = listOf(spare.copy(keyless = true)))
        assertTrue(early(waiting, first, 36_000).isEmpty())
        assertTrue(early(pair.copy(routes = listOf(main.copy(checkInternet = false))), first, 36_000).isEmpty())
        val second = pickOwn(pair, early(pair, first, 36_000)).links
        assertEquals(main.spare, second.getValue(main.id).server.spare)
        trials.installed(main, second.getValue(main.id), 36_000)
        assertTrue(early(pair, second, 200_000).isEmpty())
        assertEquals(first, trials.replacements(pair, ids, second, 240_000))
        trials.installed(main, first.getValue(main.id), 240_000)
        assertTrue(early(pair, first, 600_000).isEmpty())
        repeat(3) { trials.checked(main.id, true) }
        assertEquals(second, early(pair, first, 700_000))
    }

    @Test fun editsTakeEffectOnReloadAndNeitherMissingKeysNorADeletionUseTheDefault() {
        val first = pickOwn().links.getValue("r")
        val live = mapOf("r" to LinkPicker.retryOwn(pair, "r", first)!!)
        val renamed = pair.copy(servers = pair.servers.map { if (it == spare) it.copy(ovpn = ovpn.copy(name = "New")) else it })
        assertEquals("New", pickOwn(renamed, live).links.getValue("r").server.name)
        val waiting = pair.copy(servers = pair.servers.map { if (it == spare) it.copy(keyless = true) else it })
        for (s in listOf(waiting, pair.withoutServer("b"))) {
            assertNull(LinkPicker.retryOwn(s, "r", first))
            assertEquals(mapOf("r" to first), pickOwn(s, live).links)
        }
        val unsupported = ovpn.copy(config = "client\nfragment 1200 mtu")
        assertNull(pair.copy(servers = listOf(spare.copy(ovpn = unsupported))).spareRoute(main))
        val noMain = pair.copy(routes = listOf(main.copy(keyless = true)))
        assertTrue(pickOwn(noMain, live).blocked["r"] is LinkPicker.KeyLeftOut)
        assertTrue(pickOwn(noMain, live).links.isEmpty())
    }

    @Test fun reloadFollowsTheSavedPair() {
        val first = pickOwn().links.getValue("r")
        val live = mapOf("r" to LinkPicker.retryOwn(pair, "r", first)!!)
        fun reload(s: Setup) = LinkPicker.pick(s, live, pair, emptyMap(), emptyMap(), emptyMap(), offline = true) { error("No provider") }.links.getValue("r")
        assertEquals(live["r"], reload(pair))
        assertEquals(first, reload(pair.copy(routes = listOf(main.copy(spare = null)))))
        val changed = pair.copy(routes = listOf(main.copy(own = "c", wg = wg.copy(name = "New"))))
        assertEquals("New", reload(changed).server.name)
    }

    @Test fun aChangedMainIsTriedAgain() {
        val live = mapOf(main.id to LinkPicker.retryOwn(pair, main.id, pickOwn().links.getValue(main.id))!!)
        fun spareAfter(s: Setup, applied: Setup = pair, keep: Map<String, Link> = live) =
            LinkPicker.pick(s, keep, applied, emptyMap(), emptyMap(), emptyMap(), offline = true) { error("No provider") }.links.getValue(main.id).server.spare
        val entry = Route("entry", wg = wg.copy(privateKey = "second", publicKey = "entry", endpoint = "192.0.2.3:51820"))
        val peer = wg.copy(endpoint = "192.0.2.9:51820")
        val junk = pair.servers.map { if (it.id == main.own) it.copy(junkPackets = true) else it }
        for ((what, s) in mapOf(
            "config" to pair.copy(routes = listOf(main.copy(wg = peer)), servers = listOf(OwnServer("a", wg = peer), spare)),
            "junk packets" to pair.copy(servers = junk),
            "via" to pair.copy(routes = listOf(main.copy(via = entry.id), entry)),
        )) assertNull(what, spareAfter(s))
        for (relay in listOf("vless://11111111-1111-4111-8111-111111111111@192.0.2.4:443?security=tls&sni=example.com", "trojan://secret@192.0.2.4:443?sni=example.com").map(app.unbraid.data.Manual::parseRelay)) {
            val on = pair.copy(routes = listOf(main.copy(wg = null, relay = relay)), servers = listOf(OwnServer("a", relay = relay), spare))
            val moved = relay.copy(port = 8443)
            assertEquals("b", spareAfter(on, on))
            assertNull(relay.kind, spareAfter(on.copy(routes = listOf(on.routes.single().copy(relay = moved)), servers = listOf(OwnServer("a", relay = moved), spare)), on))
        }
        // The other way round: switched off again, or a Via taken away.
        assertNull(spareAfter(pair, pair.copy(servers = junk)))
        assertNull(spareAfter(pair, pair.copy(routes = listOf(main.copy(via = entry.id), entry))))
    }

    @Test fun otherEditsLeaveARouteOnItsSpare() {
        val live = mapOf(main.id to LinkPicker.retryOwn(pair, main.id, pickOwn().links.getValue(main.id))!!)
        val named = wg.copy(name = "New")
        val other = Route("other", wg = wg.copy(privateKey = "second", publicKey = "other", endpoint = "192.0.2.3:51820"))
        for ((what, s) in mapOf(
            "nothing" to pair,
            "name" to pair.copy(routes = listOf(main.copy(wg = named)), servers = listOf(OwnServer("a", wg = named), spare)),
            "colour" to pair.copy(routes = listOf(main.copy(hue = 4))),
            "checks off" to pair.copy(routes = listOf(main.copy(checkInternet = false))),
            "another route" to pair.copy(routes = listOf(main, other)),
            "apps" to pair.copy(apps = pair.apps + ("org.example.other" to main.id)),
            "default" to pair.copy(defaultRoute = main.id),
        )) {
            val picked = LinkPicker.pick(s, live, pair, emptyMap(), emptyMap(), emptyMap(), offline = true) { error("No provider") }
            assertEquals(what, live[main.id], picked.links[main.id])
        }
    }

    @Test fun aRemovedReplacedOrUnusableSpareIsWithdrawn() {
        val live = mapOf(main.id to LinkPicker.retryOwn(pair, main.id, pickOwn().links.getValue(main.id))!!)
        val replacement = spare.copy(id = "c", ovpn = ovpn.copy(name = "Third"))
        val removed = pair.copy(routes = listOf(main.copy(spare = null)))
        val replaced = pair.copy(routes = listOf(main.copy(spare = replacement.id)), servers = pair.servers + replacement)
        val keyless = pair.copy(servers = listOf(pair.servers.first(), spare.copy(keyless = true)))
        for (s in listOf(removed, replaced, pair.withoutServer(spare.id), keyless)) {
            assertEquals(setOf(main.id), LinkPicker.withdrawnSpares(s, live))
        }

        val peer = wg.copy(name = "Second", publicKey = "second")
        val withWireGuard = pair.copy(servers = listOf(pair.servers.first(), OwnServer(spare.id, wg = peer)))
        val onWireGuard = mapOf(main.id to LinkPicker.retryOwn(withWireGuard, main.id, pickOwn().links.getValue(main.id))!!)
        val clash = withWireGuard.copy(home = withWireGuard.home.copy(wg = peer.copy(endpoint = "192.0.2.2:51820")))
        assertEquals(setOf(main.id), LinkPicker.withdrawnSpares(clash, onWireGuard))
    }

    @Test fun aRemovedSpareIsWithdrawnAlsoFromARouteNoLongerInUse() {
        val live = mapOf(main.id to LinkPicker.retryOwn(pair, main.id, pickOwn().links.getValue(main.id))!!)
        val unused = pair.copy(routes = pair.routes + Route("other", wg = wg), defaultRoute = "other", apps = emptyMap())
        assertFalse(unused.activeRoutes.any { it.id == main.id })
        assertTrue(LinkPicker.withdrawnSpares(unused, live).isEmpty())
        assertEquals(setOf(main.id), LinkPicker.withdrawnSpares(unused.withoutServer(spare.id), live))
        val gone = unused.copy(routes = unused.routes.filter { it.id != main.id })
        assertTrue(LinkPicker.withdrawnSpares(gone, live).isEmpty())
        assertEquals(setOf(main.id), LinkPicker.withdrawnSpares(gone.withoutServer(spare.id), live))
    }

    @Test fun aRunningSpareIsKeptIfStillOfferedOrNowTheMain() {
        val first = pickOwn().links
        val live = mapOf(main.id to LinkPicker.retryOwn(pair, main.id, first.getValue(main.id))!!)
        val swapped = pair.copy(routes = listOf(main.copy(own = spare.id, wg = null, ovpn = ovpn, spare = main.own)))
        assertTrue(LinkPicker.withdrawnSpares(pair, live).isEmpty())
        assertTrue(LinkPicker.withdrawnSpares(swapped, live).isEmpty())
        assertTrue(LinkPicker.withdrawnSpares(pair, first).isEmpty())
    }

    @Test fun withdrawingAnEntrysSpareAlsoWithdrawsItsViaExit() {
        val exit = Route("exit", wg = wg.copy(publicKey = "exit", endpoint = "192.0.2.3:51820"), via = main.id)
        val s = pair.copy(routes = listOf(main, exit), apps = mapOf("org.example" to exit.id))
        val first = pickOwn(s).links
        val live = first + (main.id to LinkPicker.retryOwn(s, main.id, first.getValue(main.id))!!)
        assertEquals(setOf(main.id, exit.id), LinkPicker.withdrawnSpares(s.withoutServer(spare.id), live))
    }

    @Test fun recoveryRefusesTheAppOnAWithdrawnSpareUntilReloadPicksItsMain() {
        val other = Route("other", wg = wg.copy(privateKey = "A".repeat(42) + "E=", publicKey = "A".repeat(42) + "I=",
            endpoint = "192.0.2.3:51820"))
        val before = pair.copy(routes = listOf(main, other), apps = pair.apps + ("org.example.other" to other.id))
        val first = pickOwn(before).links
        val live = first + (main.id to LinkPicker.retryOwn(before, main.id, first.getValue(main.id))!!)
        val saved = before.withoutServer(spare.id)
        val last = Compiler.Input(before, live, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db")
        for (move in listOf(false, true)) {
            val restored = app.unbraid.vpn.FakePool.restoreInput(last, if (move) 4 else null, 3, 2 to "probe", null, null, false, false, move) { emptySet() }
            val blocked = app.unbraid.vpn.FakePool.blockedPlain(restored, saved)
            assertEquals(setOf(main.id), blocked.blocked)
            assertEquals(mapOf(other.id to live.getValue(other.id)), blocked.links)
            val route = Json.parseToJsonElement(Compiler.compile(blocked)).jsonObject.getValue("route").jsonObject
            val rule = route.getValue("rules").let { it as kotlinx.serialization.json.JsonArray }.map { it.jsonObject }.first {
                (it["package_name"] as? kotlinx.serialization.json.JsonArray)?.any { pkg -> pkg.jsonPrimitive.content == "org.example" } == true
            }
            assertEquals("reject", rule.getValue("action").jsonPrimitive.content)
            assertEquals(first, pickOwn(saved, blocked.links).links)
            assertEquals(first, pickOwn(before, blocked.links).links)
        }
    }

    @Test fun aServerLinkWithAPrivateNetworksNameIsRefusedAndNeverASpare() {
        val relay = app.unbraid.data.Manual.parseRelay("trojan://mockpass@relay.corp.example:443")
        val home = app.unbraid.data.Home(tailscale = true, tsControlUrl = "https://head.example", tsSuffixAllowed = "corp.example")
        val s = pair.copy(routes = listOf(Route("r", relay = relay, own = "a")), servers = listOf(OwnServer("a", relay = relay)))
        assertTrue("r" in pickOwn(s).links)
        val refused = pickOwn(s.copy(home = home))
        assertTrue(refused.links.isEmpty())
        assertTrue(refused.blocked.getValue("r").message!!.contains("in your private network"))
        assertTrue("r" in pickOwn(s.copy(home = home.copy(tsSuffixAllowed = "other.example"))).links)
        // The same for a name of a name rule, whose private server answers it.
        val ruled = s.copy(prefs = s.prefs.copy(dnsRules = listOf(app.unbraid.data.DnsRule("corp.example", "100.64.0.53", "ts"))))
        assertTrue(pickOwn(ruled).links.isEmpty())
        // On its spare when the main became one of those: nothing to go back to.
        val away = s.copy(home = home, routes = listOf(s.routes.single().copy(spare = spare.id)), servers = s.servers + spare)
        val live = LinkPicker.retryOwn(away.copy(home = app.unbraid.data.Home()), "r", pickOwn(s).links.getValue("r"))!!
        assertNull(LinkPicker.retryOwn(away, "r", live))
        val backup = pair.copy(servers = listOf(pair.servers.first(), OwnServer(spare.id, relay = relay)))
        assertEquals(spare.id, backup.spareRoute(main)?.own)
        assertNull(backup.copy(home = home).spareRoute(main))
    }

    @Test fun aSavedShadowsocksServerOnThisPhoneOrATailnetIsRefusedAsMainSpareAndInACheck() = kotlinx.coroutines.runBlocking {
        fun ss(host: String) = app.unbraid.data.SsProfile("Mock", host, 443, "aes-256-gcm", "mockpass")
        for (host in listOf("127.0.0.1", "localhost.", "100.64.0.1", "nas.tail1234.ts.net")) {
            val own = OwnServer("a", ss = ss(host))
            // A setup saved or backed up before this check still loads; only the route is stopped.
            val saved = Setup(routes = listOf(Route("r", own = "a", ss = own.ss)), servers = listOf(own), defaultRoute = DIRECT, apps = mapOf("org.example" to "r"))
            val s = app.unbraid.data.Backup.read(app.unbraid.data.Backup.export(saved, "3.9.3", 0)).setup
            assertEquals(host, s.servers.single().ss?.server)
            val picked = pickOwn(s)
            assertTrue(host, picked.links.isEmpty())
            assertTrue(picked.blocked.getValue("r").message!!.contains("this phone's own address or a tailnet address"))
            assertNull(pair.copy(servers = listOf(pair.servers.first(), OwnServer(spare.id, ss = ss(host)))).spareRoute(main))
            val answers = mutableListOf<String>()
            app.unbraid.vpn.Probe.checkServers(listOf(own), Compiler.Input(pair, emptyMap(), "app.unbraid", true, "", ""), { error("Not asked") }) { _, r -> answers += r.text }
            assertEquals(listOf("A server link can't use this phone's own address or a tailnet address"), answers)
        }
    }

    @Test fun aSavedShadowsocksServerAtHomeKeepsWorking() {
        val rule = app.unbraid.data.DnsRule("corp.example", "192.168.1.1", "ts")
        for (host in listOf("192.168.1.9", "nas.corp.example", "nas.lan", "relay.example")) {
            val ss = app.unbraid.data.SsProfile("Mock", host, 443, "aes-256-gcm", "mockpass")
            val s = Setup(routes = listOf(Route("r", own = "a", ss = ss)), servers = listOf(OwnServer("a", ss = ss)), defaultRoute = DIRECT,
                apps = mapOf("org.example" to "r"), prefs = app.unbraid.data.Prefs(dnsRules = listOf(rule)))
            assertTrue(host, "r" in pickOwn(s).links)
            assertEquals(spare.id, pair.copy(prefs = s.prefs, servers = listOf(pair.servers.first(), OwnServer(spare.id, ss = ss))).spareRoute(main)?.own)
        }
    }

    @Test fun aSpareNeverTakesAnotherRoutesTunnelInEitherOrder() {
        val first = pickOwn().links.getValue("r")
        val peer = wg.copy(name = "Second", publicKey = "another")
        val other = Route("other", own = "b", wg = peer, via = "in")
        val entry = Route("in", ovpn = ovpn)
        val s = pair.copy(servers = listOf(OwnServer("b", wg = peer)), defaultRoute = other.id)
        for (order in listOf(listOf(main, other, entry), listOf(entry, other, main))) {
            val conflict = s.copy(routes = order)
            assertNull(conflict.spareRoute(main))
            assertNull(LinkPicker.retryOwn(conflict, "r", first))
            val shared = conflict.copy(routes = order.map { it.copy(via = null) })
            val moved = LinkPicker.retryOwn(shared, "r", first)!!
            val sharedLinks = pickOwn(shared, mapOf("r" to moved)).links
            assertEquals(2, sharedLinks.size)
            assertEquals(1, Compiler.shared(shared, sharedLinks).values.distinct().size)
            var why = ""
            assertEquals(shared, shared.withVia(other.id, entry.id, false) { why = it })
            assertEquals("Clear the spare server for Main before changing this Via.", why)
            assertEquals(first, pickOwn(conflict, mapOf("r" to moved)).links["r"])
        }
        // Nor one that is another route's spare by another path.
        val pairs = s.copy(routes = listOf(main, other.copy(own = "c", wg = wg.copy(publicKey = "third"), spare = "b"), entry))
        assertNull(pairs.spareRoute(main))
        assertNull(pairs.spareRoute(pairs.route("other")!!))
        assertEquals("b", pairs.copy(routes = pairs.routes.map { it.copy(via = null) }).spareRoute(main)?.own)
        // Two routes with one spare by one path: neither leaves that path alone, not even to go straight.
        val both = pairs.copy(routes = pairs.routes.map { if (it.id == "r") it.copy(via = "in") else it })
        assertEquals("b", both.spareRoute(both.route("r")!!)?.own)
        var refusal = ""
        assertEquals(both, both.withVia("r", null, false) { refusal = it })
        assertTrue("spare server" in refusal)
    }

    @Test fun aSpareCannotReuseAnOwnOrHomePeerAtAnotherAddress() {
        val peer = wg.copy(name = "Second", publicKey = "second")
        val other = Route("other", wg = peer.copy(endpoint = "192.0.2.2:51820"))
        val s = pair.copy(servers = listOf(OwnServer("b", wg = peer)))
        val both = s.copy(routes = listOf(main, other), defaultRoute = other.id)
        assertNull(both.spareRoute(main))
        assertNull(s.copy(home = s.home.copy(wg = other.wg)).spareRoute(main))
        val mains = both.copy(routes = listOf(main.copy(wg = peer, spare = null), other))
        assertEquals(setOf(main.id, other.id), pickOwn(mains).links.keys)
    }

    @Test fun aClashOnTheProvidersCurrentPortSkipsToTheNextSpare() {
        val provider = Route("provider", Location("fake"))
        val running = link(a).copy(ports = listOf(51820, 443))
        val peer = OwnServer("b", wg = running.peer.copy(endpoint = "${a.ip}:443"))
        val r = main.copy(moreSpares = listOf("c"))
        val s = pair.copy(routes = listOf(provider, r), defaultRoute = provider.id,
            servers = listOf(OwnServer("a", wg = wg), peer, spare.copy(id = "c")))
        val live = mapOf(r.id to pickOwn().links.getValue(r.id), provider.id to running)
        val trials = Health.OwnTrials()
        fun next(step: Int): String? {
            trials.round(s, 1, live, mapOf(ka to step))
            return trials.replacements(s, listOf(r.id), live, 0).getValue(r.id).server.spare
        }
        assertEquals("c", next(0))
        assertEquals("b", next(1))
    }

    @Test fun aNewOrKeptSpareLeavesTheProvidersTunnelAloneInEitherOrder() {
        val provider = Route("provider", Location("fake"))
        val running = link(a).copy(ports = listOf(51820, 443, 53))
        val second = OwnServer("b", wg = running.peer.copy(endpoint = "${a.ip}:443"), junkPackets = true)
        val other = main.copy(id = "other", spare = "c")
        val third = OwnServer("c", wg = wg.copy(publicKey = "third", endpoint = "192.0.2.3:51820"))
        val first = pickOwn().links.getValue("r")
        for (order in listOf(listOf(main, provider), listOf(provider, main))) {
            val s = pair.copy(routes = order + other, defaultRoute = provider.id, apps = pair.apps + ("app" to other.id),
                servers = listOf(OwnServer("a", wg = wg), second, third))
            val move = LinkPicker.retryOwn(s, "r", first)!!
            val held = LinkPicker.retryOwn(s, other.id, first)!!
            val proposed = mapOf("r" to move, provider.id to running, other.id to held)
            fun pick(setup: Setup, links: Map<String, Link>, step: Int) =
                LinkPicker.pick(setup, links, s, emptyMap(), emptyMap(), emptyMap(), offline = true, step = mapOf(ka to step)) { null }
            val shared = s.copy(servers = s.servers.map { it.copy(junkPackets = false) })
            val kept = pick(shared, proposed, 1).links
            assertEquals("b", kept.getValue("r").server.spare)
            val tags = Compiler.shared(shared, LinkPicker.ported(shared, kept, mapOf(ka to 1)))
            assertEquals(tags.getValue(provider.id), tags.getValue("r"))
            fun staysOnMain(setup: Setup, links: Map<String, Link>, step: Int) {
                val picked = pick(setup, links, step)
                assertTrue(picked.blocked.isEmpty())
                assertEquals(proposed + ("r" to first), picked.links)
                assertEquals(mapOf("r" to "r-r", provider.id to "r-provider", other.id to "r-other"),
                    Compiler.shared(setup, LinkPicker.ported(setup, picked.links, mapOf(ka to step))))
            }
            staysOnMain(s, proposed, 0)
            staysOnMain(s, proposed, 1)
            staysOnMain(s, kept, 1)
            staysOnMain(shared, kept, 2)
            val padded = second.copy(wg = running.peer.copy(endpoint = "${a.ip}:051820"))
            staysOnMain(s.copy(servers = s.servers.map { if (it.id == second.id) padded else it }), proposed, 0)
        }
    }

    @Test fun aStraightSpareLeavesTheProvidersMultiHopRunning() {
        val entry = Route("in", Location("ivpn", countryCode = "NL", pinned = a))
        val exit = Route("out", Location("ivpn", countryCode = "SE", pinned = b), via = entry.id, viaNative = true)
        val peer = link(b).peer
        val running = link(b).copy(peer = peer.copy(endpoint = "${a.ip}:2049"), hopPort = 2049, hopEntry = a.ip)
        val s = pair.copy(routes = listOf(entry, exit, main), defaultRoute = exit.id, servers = listOf(OwnServer("b", wg = peer)))
        val first = pickOwn().links.getValue("r")
        val keep = mapOf(exit.id to running, "r" to LinkPicker.retryOwn(s, "r", first)!!)
        val picked = LinkPicker.pick(s, keep, s, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertTrue(picked.blocked.isEmpty())
        assertEquals(mapOf(exit.id to running, "r" to first), picked.links)
    }

    @Test fun aViaCannotSplitTwoRoutesFromTheirSharedSpareInTheViewedProfile() {
        val entry = Route("in", ovpn = ovpn)
        val other = main.copy(id = "other", own = "c", wg = wg.copy(endpoint = "192.0.2.3:51820"))
        val travel = Profile("Travel", main.id, apps = mapOf("app" to other.id), added = listOf(entry.id))
        val s = pair.copy(routes = listOf(main, other, entry), apps = emptyMap(),
            servers = listOf(OwnServer("b", wg = wg.copy(publicKey = "second", endpoint = "192.0.2.2:51820"))),
            profile = "Home", profiles = listOf(Profile("Home", DIRECT), travel))
        var refusal = ""
        assertEquals(s, s.withVia(main.id, entry.id, false, travel.name) { refusal = it })
        assertTrue("spare server" in refusal)
    }

    @Test fun aCopyInAnotherProfileCanUseItsOwnViaWithTheSameSpare() {
        val entry = Route("in", ovpn = ovpn)
        val copy = main.copy(id = "copy")
        val travel = Profile("Travel", copy.id, added = listOf(entry.id))
        val s = pair.copy(routes = listOf(main, entry, copy), defaultRoute = main.id, apps = emptyMap(),
            servers = listOf(OwnServer("b", wg = wg.copy(endpoint = "192.0.2.2:51820"))),
            profile = "Home", profiles = listOf(Profile("Home", main.id), travel))
        val changed = s.withVia(copy.id, entry.id, false, travel.name) { fail(it) }
        assertEquals(s.copy(routes = listOf(main, entry, copy.copy(via = entry.id))), changed)
        assertEquals("b", changed.viewAs(travel.name).spareRoute(changed.route(copy.id)!!)?.own)
    }

    @Test fun bothHopsMustAllowTheSpare() {
        val via = main.copy(via = "in")
        val entry = Route("in", own = "b", ovpn = ovpn)
        val s = pair.copy(routes = listOf(via, entry))
        assertNull(s.spareRoute(via))
        val before = pair.copy(routes = listOf(main, entry))
        var refusal = ""
        assertEquals(before, before.withVia("r", "in", false) { refusal = it })
        assertTrue("spare server" in refusal)
        val peer = wg.copy(endpoint = "192.0.2.2:51820")
        val alt = s.copy(servers = listOf(OwnServer("b", wg = peer, junkPackets = true)))
        val next = LinkPicker.retryOwn(alt, "r", pickOwn().links.getValue("r")) as WgLink
        assertTrue(next.peer.junk > 0)
        assertEquals("in", alt.spareRoute(via)?.via)
        val relay = OwnServer("b", relay = app.unbraid.data.Manual.parseRelay("trojan://private-pass@203.0.113.1:443"))
        val ss = OwnServer("b", ss = SsProfile("SS", "192.0.2.3", 443, "method", "pass", plugin = "obfs-local"))
        val other = main.copy(id = "out", via = main.id, spare = null)
        for (server in listOf(relay, ss)) {
            val direct = pair.copy(servers = listOf(server))
            val link = LinkPicker.retryOwn(direct, "r", pickOwn().links.getValue("r"))
            assertTrue(if (server == ss) link is SsLink else link is RelayLink)
            assertNull(direct.copy(routes = listOf(main, other)).spareRoute(main))
        }
        assertNull(pair.spareRoute(main, "a"))
        // A route through it that doesn't work anyway doesn't hold its spare back.
        assertEquals("b", pair.copy(routes = listOf(main, other.copy(wg = null, ovpn = ovpn))).spareRoute(main)?.own)
        val proxy = OwnServer("b", socks5 = Socks5Profile("Proxy", "127.0.0.1", 1080, "org.proxy", "app"))
        assertNull(pair.copy(servers = listOf(proxy)).spareRoute(main))
    }

    @Test fun aServerLinkAndAmneziaWorkInEitherOrder() {
        val relay = app.unbraid.data.Manual.parseRelay("trojan://private-pass@203.0.113.1:443")
        val peer = wg.copy(amnezia = mapOf("S4" to "19"))
        val a = Route("r", own = "a", wg = peer, spare = "b")
        val b = Route("r", own = "b", relay = relay, spare = "a")
        for (r in listOf(a, b)) {
            val s = pair.copy(routes = listOf(r), servers = listOf(OwnServer("a", wg = peer), OwnServer("b", relay = relay)))
            val first = pickOwn(s).links.getValue("r")
            val next = LinkPicker.retryOwn(s, "r", first)!!
            val live = pickOwn(s, mapOf("r" to next)).links.getValue("r")
            assertEquals(r.spare, live.server.spare)
            assertEquals(peer, ((if (r == a) first else live) as WgLink).peer)
            assertEquals(relay, ((if (r == b) first else live) as RelayLink).profile)
            assertEquals(first, LinkPicker.retryOwn(s, "r", live, tried = true))
            assertNull(LinkPicker.retryOwn(s, "r", first, tried = true))
        }
    }
}
