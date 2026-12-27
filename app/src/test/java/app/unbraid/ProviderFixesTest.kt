package app.unbraid

import android.os.SystemClock
import app.unbraid.data.AirVpn
import app.unbraid.data.Catalog
import app.unbraid.data.City
import app.unbraid.data.Country
import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.ExpressVpn
import app.unbraid.data.Http
import app.unbraid.data.Ivpn
import app.unbraid.data.KeyProvider
import app.unbraid.data.Location
import app.unbraid.data.Mullvad
import app.unbraid.data.Nord
import app.unbraid.data.NordApi
import app.unbraid.data.OvpnLink
import app.unbraid.data.OvpnProfile
import app.unbraid.data.Pia
import app.unbraid.data.Proton
import app.unbraid.data.ProtonFree
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.SsHop
import app.unbraid.data.Surfshark
import app.unbraid.data.Windscribe
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.data.asFavourite
import app.unbraid.data.favKey
import app.unbraid.ui.matchesNordGroup
import app.unbraid.ui.savedP2pPins
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.blockedText
import app.unbraid.vpn.retryNeeded
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.URL
import java.net.URLConnection
import java.time.LocalDateTime

class ProviderFixesTest {
    private val priv = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
    private val psk = "dW5icmFpZC10ZXN0LXByZXNoYXJlZC1rZXktMDAwMDE="
    private val key1 = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="
    private val key2 = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="
    private val account = KeyProvider.Account(priv, listOf("10.2.0.2/32"), listOf("10.2.0.1"), 51820, 1420)

    @Test fun keySetupUsesOnlyElapsedTime() {
        val previous = Providers.signedInAt.toMap()
        try {
            SystemClock.overrideElapsedRealtime(5_000L)
            Providers.keyChanged(Mullvad.id)
            Providers.keyChanged(Ivpn.id)
            assertFalse(Mullvad.id in Providers.settingUp())
            SystemClock.overrideElapsedRealtime(94_999L)
            assertTrue(Ivpn.id in Providers.settingUp())
            SystemClock.overrideElapsedRealtime(95_000L)
            assertFalse(Ivpn.id in Providers.settingUp())
        } finally {
            SystemClock.clearElapsedRealtime()
            Providers.signedInAt.clear()
            Providers.signedInAt.putAll(previous)
        }
    }

    // ---- load is shown only where it is real

    @Test fun onlyProvidersWithRealLoadSayFastest() {
        assertEquals(setOf("nord", "ivpn", "surfshark", "airvpn"), listOf(Nord, Ivpn, Surfshark, AirVpn).filter { it.hasLoad }.map { it.id }.toSet())
        assertTrue(listOf(Mullvad, Pia, Proton, ProtonFree, ExpressVpn, Windscribe).none { it.hasLoad })
    }

    @Test fun liveLoadIsIngestedAndRanksTheCatalogue() {
        val clusters = Surfshark.parse(
            """[{"country":"Netherlands","location":"Amsterdam","connectionName":"nl-ams.prod.surfshark.com","pubKey":"$key1","load":41},
                {"country":"Netherlands","location":"Amsterdam","connectionName":"nl-ams2.prod.surfshark.com","pubKey":"$key1","load":6},
                {"country":"Netherlands","location":"Amsterdam","connectionName":"nl-ams3.prod.surfshark.com","pubKey":"$key1"}]""",
        )
        assertEquals(listOf(41, 6, -1), clusters.map { it.load })
        surfsharkAt(clusters)
        val l = Surfshark.link(Location("surfshark", country = "Netherlands"), account) { clusters }
        assertEquals("nl-ams2.prod.surfshark.com", l.server.host)
        assertEquals(6, l.server.load)

        val air = AirVpn.parse(
            """{"servers":[{"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.4","health":"ok","currentload":70},
                {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.5","health":"ok","currentload":12}]}""",
            key1,
        )
        assertEquals(listOf(70, 12), air.map { it.load })
        val sv = AirVpn.link(Location("airvpn", country = "Austria"), account) { air }.server
        assertEquals("B", sv.name)
        assertEquals(12, sv.load)
        assertEquals(-1, Catalog.server(Catalog.Entry("wireguard", "Austria", ips = listOf("1.2.3.4"))).load)
    }

    // ---- pinned servers are refreshed

    private val relays = """{"locations":{"se-got":{"country":"Sweden","city":"Gothenburg"}},"wireguard":{"relays":[
        {"hostname":"se-got-wg-001","location":"se-got","active":true,"ipv4_addr_in":"185.65.135.9","public_key":"$key2","weight":1},
        {"hostname":"se-got-wg-002","location":"se-got","active":false,"ipv4_addr_in":"185.65.135.10","public_key":"$key2","weight":1}]}}"""
    private val mullvad = Mullvad.Account("1234567890123456", priv, "10.66.12.34/32", "dev-1")

    @Test fun mullvadPinnedServerUsesTheFreshAddressAndKey() {
        val stale = Server("se-got-wg-001", "se-got-wg-001", "10.0.0.1", key1, 0, "Gothenburg")
        val l = Mullvad.link(Mullvad.parse(relays), Location("mullvad", pinned = stale), mullvad)
        assertEquals("185.65.135.9:51820", l.peer.endpoint)
        assertEquals(key2, l.peer.publicKey)
        assertEquals(key2, l.server.publicKey)
        // The list is down: the pinned values stand in, if the saved address is a public one.
        assertEquals("185.65.135.7:51820", Mullvad.link(null, Location("mullvad", pinned = stale.copy(ip = "185.65.135.7")), mullvad).peer.endpoint)
        // Saved before addresses were checked: refused with a clear reason, never dialled.
        for (saved in listOf("10.0.0.1", "vpn.example")) {
            try { Mullvad.link(null, Location("mullvad", pinned = stale.copy(ip = saved)), mullvad); fail(saved) }
            catch (e: app.unbraid.vpn.Fail) { assertEquals("se-got-wg-001 has a saved address that can't be used. Pick the server again", e.message) }
        }
    }

    @Test fun anOfflineMullvadPinWaitsForItsOwnRelayToReturn() {
        val pin = Server("se-got-wg-002", "se-got-wg-002", "185.65.135.9", key1, 0) // match the relay by hostname
        val route = Route("se", Location("mullvad", country = "Sweden", pinned = pin))
        val setup = Setup(routes = listOf(route), defaultRoute = route.id)
        val accounts = mapOf("mullvad" to NordApi.json.encodeToString(Mullvad.Account.serializer(), mullvad))
        val saved = Mullvad.link(null, route.loc, mullvad)
        fun pick(config: Setup = setup, peer: WgLink = saved): LinkPicker.Result {
            Providers.opt = config::opt
            val cache = mapOf(LinkPicker.cacheKey(route) to peer)
            return LinkPicker.pick(config, emptyMap(), null, emptyMap(), accounts, cache) { Mullvad }
        }
        val original = Http.open
        val options = Providers.opt
        var status = 200
        var body = relays.replace(pin.ip, "185.65.135.8")
        Http.open = { u: URL -> FakeHttps(u, status, body) as URLConnection }
        try {
            val offline = pick()
            assertTrue(offline.links.isEmpty())
            assertTrue(retryNeeded(setup, offline.blocked) { true })
            assertEquals("Traffic via Sweden is blocked. se-got-wg-002 is offline. Trying again soon", blockedText(setup, offline.blocked))
            body = relays
            assertTrue(pick().links.isEmpty())
            status = 503
            val disguised = setup.copy(opts = mapOf("mullvad" to mapOf(DISGUISE_OPT to "shadowsocks")))
            val cached = saved.copy(ss = SsHop(pin.ip, 443, "aes-256-gcm", "mullvad"))
            for (outage in listOf(pick(), pick(disguised, cached))) {
                assertTrue(outage.links.isEmpty())
                assertTrue(retryNeeded(setup, outage.blocked) { true })
                assertEquals(blockedText(setup, offline.blocked), blockedText(setup, outage.blocked))
            }
            status = 200
            body = relays.replace("\"active\":false", "\"active\":true")
            val back = pick().links.getValue(route.id) as WgLink
            assertEquals(pin.host, back.server.host)
            assertEquals("185.65.135.10", back.server.ip)
            status = 503
            assertEquals(back.server, pick(peer = back).links.getValue(route.id).server)
            status = 200
            body = relays.replace(pin.host, "se-got-wg-003")
            val gone = pick()
            assertTrue(gone.links.isEmpty())
            assertFalse(retryNeeded(setup, gone.blocked) { true })
            assertEquals("Traffic via Sweden is blocked. se-got-wg-002 is no longer offered. Pick another server", blockedText(setup, gone.blocked))
        } finally { Http.open = original; Providers.opt = options }
    }

    @Test fun protonRoutesShareOneSuccessfulListRead() {
        val original = Http.open; var reads = 0
        val blob = NordApi.json.encodeToString(KeyProvider.Account.serializer(), account.copy(protonCatalogue = true))
        val body = """{"servers":[{"vpn":"wireguard","country":"Germany","server_name":"DE#1","hostname":"one.example","wgpubkey":"$key1","ips":["203.0.113.1"]}]}"""
        Http.open = { u -> FakeHttps(u, if (++reads == 1) 503 else 200, body) }
        try {
            assertEquals(listOf(null, 1, 0, 1), listOf(Proton, Proton, ProtonFree, Proton).map { runCatching { it.countries(blob).size }.getOrNull() })
            assertEquals(2, reads)
        } finally { Http.open = original; Catalog.recentProton = null }
    }
    @Test fun protonRejectsUnverifiedPinsAndCache() {
        val pin = Server("DE#1", "node-de-01.protonvpn.net", "1.1.1.1", key2, 0, "Berlin", "DE")
        for (p in listOf(Proton, ProtonFree)) {
            val a = account.copy(publicKey = key1)
            val loc = Location(p.id, pinned = pin)
            val blob = NordApi.json.encodeToString(KeyProvider.Account.serializer(), a)
            val prior = WgLink(pin, WgPeer(pin.name, priv, a.address, key2, endpoint = "1.1.1.1:51820", allowedIps = listOf("0.0.0.0/0")))
            assertFalse(p.trusts(prior, blob))
            try { p.link(loc, a) { throw IOException("offline") }; fail("unverified pin") } catch (_: IOException) { }
        }
    }

    @Test fun protonPickerHonoursTheConfigAfterRestartAndAccountChanges() {
        for (p in listOf(Proton, ProtonFree)) {
            val blob = p.signIn(mapOf("key" to "[Interface]\nPrivateKey=$priv\nAddress=10.2.0.2\n[Peer]\n# UK#665\nPublicKey=$key1\nEndpoint=1.1.1.1:443\nAllowedIPs=0.0.0.0/0"))
            val loc = Location(p.id, countryCode = "GB", country = "United Kingdom")
            val link = p.connect(loc, blob) as WgLink
            assertEquals("GB", p.countries(blob).single().code)
            assertEquals("UK#665", link.server.name)
            val wrongCity = loc.copy(region = "London", city = "London")
            val oldMetadata = link.copy(server = link.server.copy(city = "London", country = "US"))
            val otherPeer = link.copy(peer = link.peer.copy(endpoint = "2.2.2.2:443"))
            val route = app.unbraid.data.Route("chosen", loc)
            val setting = app.unbraid.data.Setup(routes = listOf(route), defaultRoute = route.id,
                opts = mapOf(p.id to mapOf("port" to "9999", "entry" to "2")))
            fun pick(testLoc: Location, stored: WgLink, account: String?, offline: Boolean): LinkPicker.Result {
                val r = route.copy(loc = testLoc)
                val setup = setting.copy(routes = listOf(r))
                val accounts = account?.let { mapOf(p.id to it) }.orEmpty()
                return LinkPicker.pick(setup, mapOf(r.id to stored), setup, accounts, accounts,
                    mapOf(LinkPicker.cacheKey(r) to stored), offline = offline) { p }
            }
            val saved = LinkPicker.ported(setting, pick(loc, link, blob, false).links, emptyMap())[route.id] as WgLink
            assertEquals("1.1.1.1:443", saved.peer.endpoint)
            for (duringOutage in listOf(false, true)) {
                assertTrue(route.id in pick(wrongCity, oldMetadata, blob, duringOutage).blocked)
                assertTrue(route.id in pick(loc.copy(countryCode = "US"), oldMetadata, blob, duringOutage).blocked)
                assertTrue(route.id in pick(loc, link, null, duringOutage).blocked)
                val naked = NordApi.json.encodeToString(KeyProvider.Account.serializer(), this.account)
                assertTrue(route.id in pick(loc, link, naked, duringOutage).blocked)
            }
            assertFalse(p.trusts(otherPeer, blob))
            assertFalse(p.trusts(link.copy(entries = listOf("2.2.2.2")), blob))
            assertFalse(p.trusts(link.copy(peer = link.peer.copy(presharedKey = psk)), blob))
            val restored = loc.copy(pinned = link.server.copy(ip = "", publicKey = ""))
            assertEquals(link, p.connect(restored, blob))
            val wrongPin = loc.copy(pinned = link.server.copy(name = "UK#666"))
            assertTrue(route.id in pick(wrongPin, link, blob, false).blocked)
            val legacy = NordApi.json.encodeToString(KeyProvider.Account.serializer(), account.copy(publicKey = key1, port = 443))
            assertTrue(route.id in pick(wrongCity, oldMetadata, legacy, true).blocked)
        }
    }

    @Test fun unrestrictedProtonLabelsNameTheConfiguredServer() {
        for (p in listOf(Proton, ProtonFree)) {
            val unrestricted = Location(p.id)
            assertEquals("Configured server", unrestricted.label)
            assertEquals("Configured server", app.unbraid.data.Route("chosen", unrestricted).name)
            val country = unrestricted.copy(country = "Germany", countryCode = "DE")
            assertEquals("Germany", country.label)
            val pin = Server("DE#1", "de.protonvpn.net", "1.1.1.1", key1, -1)
            assertEquals("DE#1", country.copy(pinned = pin).label)
        }
        assertEquals("Fastest", Location("surfshark").label)
    }

    @Test fun protonLegacyPinKeepsItsConfigKeyAndEndpoint() {
        val old = Catalog.Entry("wireguard", "Germany", city = "Berlin", serverName = "DE#1", hostname = "node-de-01.protonvpn.net", wgpubkey = key1, ips = listOf("1.1.1.1"))
        val fresh = old.copy(wgpubkey = key2, ips = listOf("2.2.2.2"))
        val pinned = Catalog.server(old)
        val anchored = account.copy(publicKey = key1)
        val l = Proton.link(Location("proton", pinned = pinned), anchored) { listOf(fresh) }
        assertEquals("1.1.1.1:51820", l.peer.endpoint)
        assertEquals(key1, l.peer.publicKey)
        assertEquals("DE#1", l.server.name)
        // A bare-key 3.2.2 account has no authoritative key, even offline with a previously saved pin.
        try { Proton.link(Location("proton", pinned = pinned), account) { listOf(fresh) }; fail() }
        catch (e: IOException) { assertTrue(e.message.orEmpty().contains(".conf")) }
    }

    @Test fun airvpnPinnedServerIsFoundByNameBecauseHostNamesAreShared() {
        val body = """{"servers":[{"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.4","health":"ok"},
            {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.5","health":"ok"}]}"""
        val list = AirVpn.parse(body, key1)
        val pinned = Server("B", "at.vpn.airdns.org", "9.9.9.9", key1, 0)
        assertEquals("1.2.3.5:1637", AirVpn.link(Location("airvpn", pinned = pinned), account.copy(port = 1637)) { list }.peer.endpoint)
        // A server the list no longer has is gone, even when a namesake on its host now has its old address.
        val onlyB = list.filter { it.serverName == "B" }
        try { AirVpn.link(Location("airvpn", pinned = Server("A", "at.vpn.airdns.org", "1.2.3.5", key1, 0)), account.copy(port = 1637)) { onlyB }; fail() }
        catch (e: app.unbraid.data.NoLongerOffered) {}
    }

    // ---- NordVPN

    @Test fun groupCountriesAreReadFromTheFullServerList() {
        val body = """[{"hostname":"a","locations":[{"country":{"code":"US","city":{"name":"East"}}}]},
            {"hostname":"b","locations":[{"country":{"code":"NL"}}]},
            {"hostname":"c","locations":[{"country":{"code":"US","city":{"name":"West"}}}]}]"""
        val group = NordApi.parseGroup(body)
        val us = Country(1, "USA", "US", 3, listOf(City(1, "East"), City(2, "West"), City(3, "North")))
        val nl = Country(2, "Netherlands", "NL", 1)
        assertEquals(listOf(us.copy(cities = us.cities.take(2)), nl), group.countries(listOf(us, nl, us.copy(code = "CA"))))
        val loc = Location("nord", countryCode = "US", city = "East")
        assertTrue(matchesNordGroup(loc, "legacy_double_vpn", group))
        assertFalse(matchesNordGroup(loc.copy(city = "North"), "legacy_double_vpn", group))
        assertFalse(matchesNordGroup(loc.copy(countryCode = "NL"), "legacy_double_vpn", group))
        val old = loc.copy(pinned = Server("Old", "a", "", "", 0))
        assertTrue(matchesNordGroup(old, "legacy_double_vpn", group))
        assertFalse(matchesNordGroup(old.copy(pinned = Server("Other", "d", "", "", 0)), "legacy_double_vpn", group))
    }

    @Test fun nordGroupCitiesAndStarsFollowTheChosenProtocol() {
        val original = Http.open
        try {
            Http.open = { u ->
                val city = if (u.query.contains("openvpn_tcp")) "West" else "East"
                FakeHttps(u, 200, """[{"hostname":"$city","locations":[{"country":{"code":"US","city":{"name":"$city"}}}]}]""")
            }
            val us = Country(1, "USA", "US", 2, listOf(City(1, "East"), City(2, "West")))
            for (group in Nord.openVpnOnly + "legacy_p2p") {
                val star = Location("nord", countryCode = "US", group = group, pinned = Server("Test", "West", "", "", 0))
                val default = Nord.groupKey(group, null)
                val tcp = Nord.groupKey(group, "openvpn_tcp")
                assertEquals(group to if (group in Nord.openVpnOnly) "openvpn_udp" else "wireguard_udp", default)
                assertEquals(group to "openvpn_tcp", tcp)
                for (key in listOf(default, tcp)) {
                    val places = NordApi.groupPlaces(key.first, key.second)
                    assertEquals(if (key == tcp) "West" else "East", places.countries(listOf(us)).single().cities.single().name)
                    assertEquals(key == tcp, matchesNordGroup(star, group, places))
                }
            }
        } finally { Http.open = original }
    }

    @Test fun aSavedCityNeedsAServerInTheSelectedNordGroup() {
        val original = Http.open
        Http.open = { u -> FakeHttps(u, 200, "[]") }
        try {
            val loc = Location("nord", 1, "US", "USA", 2, "West", group = "legacy_double_vpn")
            val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
            try { Nord.connect(loc, blob); fail() } catch (e: app.unbraid.data.Unsupported) {
                assertTrue("West" in e.message.orEmpty())
            }
        } finally { Http.open = original }
    }

    @Test fun aNordGroupCanKeepItsTunnelWhenNoRecommendationIsUsable() {
        val route = Route("p2p", Location("nord", 1, "US", "USA", 2, "West", group = "legacy_p2p"))
        val setup = Setup(routes = listOf(route), defaultRoute = route.id)
        val server = Server("Test", "test1.nordvpn.com", "203.0.113.1", key1, 0)
        val cached = WgLink(server, Nord.peer(server, priv))
        val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
        fun pick() = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), mapOf("nord" to blob),
            mapOf(LinkPicker.cacheKey(route) to cached)) { Nord }
        val original = Http.open
        try {
            Http.open = { u -> FakeHttps(u, 200, """[{"name":"Test","hostname":"test1.nordvpn.com","station":"203.0.113.1"}]""") }
            assertEquals(cached, pick().links[route.id])
            Http.open = { u -> FakeHttps(u, 200, "[ ]") }
            assertTrue(pick().blocked[route.id] is app.unbraid.data.Unsupported)
        } finally { Http.open = original }
    }

    @Test fun dedicatedServersComeFromTheAccountsOwnService() {
        val services = """[{"ID":1,"expires_at":"2099-01-01 00:00:00","service":{"id":1,"name":"VPN"},"details":{}},
            {"ID":2,"expires_at":"2099-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":947235},{"id":947238}]}},
            {"ID":3,"expires_at":"2020-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":111}]}},
            {"ID":4,"expires_at":"2099-01-01 00:00:00","service":{"id":33,"name":"Dedicated server"},"details":{"servers":[{"id":222}]}}]"""
        val ids = NordApi.dedicatedIds(services, LocalDateTime.of(2026, 10, 18, 12, 0))
        assertEquals(setOf(947235L, 947238L), ids)
        assertTrue(NordApi.dedicatedIds("[]").isEmpty())

        fun sv(id: Long, host: String) = """{"id":$id,"name":"United States #$id","hostname":"$host.nordvpn.com","station":"89.187.175.${id % 250}","load":3,
            "locations":[{"country":{"code":"US","city":{"name":"Dallas"}}}],
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"$key1"}]}]}"""
        val all = "[${sv(947235, "us2943")},${sv(947238, "us2944")},${sv(5, "us1")}]"
        val mine = NordApi.withIds(all, ids, true)
        assertEquals(listOf("us2943.nordvpn.com", "us2944.nordvpn.com"), mine.map { it.host })
        assertEquals("Dallas", mine.first().city)
        assertEquals(key1, mine.first().publicKey)
    }

    @Test fun aConfirmedNordGroupPinCanReuseItsTunnelWhileTheListIsUnavailable() {
        val pin = Server("Test", "test1.nordvpn.com", "203.0.113.1", "", 0)
        val accounts = mapOf("nord" to NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv, "u", "p")))
        val original = Http.open
        try {
            for (group in Nord.openVpnOnly) {
                val r = Route("pin", Location("nord", 153, "NL", group = group, protocol = "openvpn_udp", pinned = pin))
                val setup = Setup(routes = listOf(r), defaultRoute = r.id)
                fun pick(last: Map<String, app.unbraid.data.Link>) =
                    LinkPicker.pick(setup, emptyMap(), null, emptyMap(), accounts, last) { Nord }
                Http.open = { u ->
                    if (u.path == "/v1/servers") FakeHttps(u, 200, """[{"name":"Test","hostname":"${pin.host}","station":"203.0.113.2"}]""")
                    else FakeHttps(u, 200, "client\ndev tun\nremote 203.0.113.2 1194\npeer-fingerprint ${"a".repeat(64)}\n")
                }
                val first = pick(emptyMap())
                assertEquals("203.0.113.2", first.links.getValue(r.id).server.ip)
                Http.open = { u -> FakeHttps(u, 503) }
                assertEquals(first.links, pick(first.remember).links)
                assertTrue(pick(emptyMap()).blocked.getValue(r.id).message.orEmpty().contains("server group"))
                Http.open = { u -> FakeHttps(u, 200, "[]") }
                assertTrue(pick(first.remember).blocked[r.id] is app.unbraid.data.NoLongerOffered)
            }
        } finally { Http.open = original }
    }

    @Test fun aNordP2pPinCanUseItsSavedServerWhenTheListIsUnavailable() {
        val pin = Server("Test", "test1.nordvpn.com", "203.0.113.1", key1, 0)
        val loc = Location("nord", 153, "NL", group = "legacy_p2p", pinned = pin)
        val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
        val original = Http.open
        Http.open = { u -> FakeHttps(u, 503) }
        try {
            assertEquals(pin, Nord.connect(loc, blob).server)
            Http.open = { u -> FakeHttps(u, 200, "[]") }
            try { Nord.connect(loc, blob); fail() } catch (_: app.unbraid.data.NoLongerOffered) { }
        } finally { Http.open = original }
    }

    @Test fun knownP2pStarsStayAvailableWhenTheGroupListIsDown() {
        fun star(name: String) = Location("nord", group = "legacy_p2p",
            pinned = Server(name, "$name.nordvpn.com", "203.0.113.1", key1, 0))
        val tagged = star("one")
        val route = star("two")
        val old = route.copy(group = null)
        val tcp = tagged.copy(pinned = Server("tcp", "tcp.nordvpn.com", "203.0.113.2", "", 0))
        val s = Setup(routes = listOf(Route("r", route)), favorites = listOf(tagged, old, tcp, star("unknown").copy(group = null),
            route.copy(group = "legacy_standard"), app.unbraid.data.Backup.bare(star("bare")), tagged.copy(pinned = null)))
        assertEquals(listOf(tagged, old), savedP2pPins(s, null))
        assertEquals(listOf(tagged, old, tcp), savedP2pPins(s, "openvpn_tcp"))
        assertEquals(listOf(tagged), savedP2pPins(s.copy(routes = emptyList()), null))
        val empty = NordApi.parseGroup("[]")
        assertFalse(matchesNordGroup(tagged, "legacy_p2p", empty))
        assertFalse(matchesNordGroup(old, "legacy_p2p", empty))
    }

    @Test fun nordPinnedFavouritesUseTheGroupFilter() {
        val pin = Server("Test", "test1.nordvpn.com", "203.0.113.1", "", 0)
        val standard = Location("nord", 153, "NL", protocol = "openvpn_udp", pinned = pin)
        val saved = standard.asFavourite()
        assertTrue(matchesNordGroup(saved, null, null))
        assertEquals(standard.favKey(), saved.favKey())
        val original = Http.open
        try {
            for (group in Nord.openVpnOnly) {
                val loc = standard.copy(group = group)
                val fav = loc.asFavourite()
                val places = NordApi.GroupPlaces(emptyMap(), setOf(pin.host))
                assertFalse(matchesNordGroup(saved, group, places))
                assertFalse(matchesNordGroup(fav, null, null))
                assertTrue(matchesNordGroup(fav, group, places))
                assertTrue(saved.favKey() != fav.favKey())
                assertTrue(LinkPicker.goneKey(standard) != LinkPicker.goneKey(loc))
                val r = Route("pin", loc)
                val setup = Setup(routes = listOf(r), defaultRoute = r.id)
                val accounts = mapOf("nord" to NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv, "u", "p")))
                val previous = "nord|${loc.copy(pinned = null)}|${pin.ip}"
                val cache = mapOf(previous to OvpnLink(pin, OvpnProfile("Test", "remote ${pin.ip} 1194")))
                for (status in listOf(200, 503)) {
                    Http.open = { u ->
                        assertEquals("/v1/servers", u.path)
                        assertTrue(u.query.contains("filters%5Bservers_groups%5D%5Bidentifier%5D=$group"))
                        FakeHttps(u, status, """[{"name":"Other","hostname":"other.nordvpn.com","station":"203.0.113.2"}]""")
                    }
                    val result = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), accounts, cache) { Nord }
                    assertTrue(result.links.isEmpty())
                    val error = result.blocked.getValue(r.id)
                    if (status == 200) assertTrue(error is app.unbraid.data.NoLongerOffered)
                    else {
                        assertFalse(error is app.unbraid.data.Unsupported)
                        assertTrue(retryNeeded(setup, result.blocked) { false })
                    }
                    assertTrue(blockedText(setup, result.blocked).orEmpty().contains("server group"))
                }
            }
        } finally { Http.open = original }
    }

    /**
     * A pin made from Fastest anywhere has no country; restored without its address, its server's country finds it in
     * Nord's list, or without one the whole list by its exact host name.
     */
    @Test fun nordPinWithoutACountryIsFoundAgainAfterARestore() {
        val original = Http.open
        val lists = mutableListOf<String>()
        var countriesDown = false
        Http.open = { u: URL ->
            if (u.path == "/v1/servers") lists += u.query.orEmpty()
            val body = when (u.path) {
                "/v1/servers/countries" -> """[{"id":81,"name":"Germany","code":"DE"},{"id":228,"name":"United States","code":"US"}]"""
                "/v1/servers" -> if ("country_id%5D=228" in u.query.orEmpty() || "country_id" !in u.query.orEmpty()) """[{"name":"United States #1234","hostname":"us1234.nordvpn.com","station":"89.187.175.235","load":3,
                    "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"$key1"}]}]}]""" else "[]"
                else -> "[]"
            }
            FakeHttps(u, if (countriesDown && u.path == "/v1/servers/countries") 500 else 200, body) as URLConnection
        }
        try {
            val pin = app.unbraid.data.Backup.bare(Location("nord", pinned = Server("United States #1234", "us1234.nordvpn.com", "89.187.175.1", key2, 5, "Dallas", "US"))).pinned
            val acc = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
            val l = Nord.connect(Location("nord", pinned = pin), acc) as WgLink
            assertEquals("89.187.175.235:51820", l.peer.endpoint)
            assertEquals(key1, l.peer.publicKey)
            assertTrue(lists.single().contains("country_id%5D=228"))
            // The server as Nord's list returned it, without a country (no locations), then restored: no id, code or address.
            val bare = pin!!.copy(country = "")
            assertEquals("89.187.175.235:51820", (Nord.connect(Location("nord", pinned = bare), acc) as WgLink).peer.endpoint)
            assertFalse(lists.last().contains("country_id"))
            // With its country code but Nord's countries unreadable, the whole list still finds it.
            countriesDown = true
            assertEquals("89.187.175.235:51820", (Nord.connect(Location("nord", pinned = pin), acc) as WgLink).peer.endpoint)
            assertFalse(lists.last().contains("country_id"))
        } finally { Http.open = original }
    }

    /**
     * One relay whose WireGuard key can't be used is left out of the list, as one without an address is: kept, it would
     * reach the compiler, which requires a valid key for the whole config, and every route would fail to start.
     */
    @Test fun nordServersWithoutAUsableKeyAreLeftOut() {
        fun sv(host: String, key: String) = """{"name":"$host","hostname":"$host.nordvpn.com","station":"89.187.175.1","load":3,
            "locations":[{"country":{"code":"US"}}],
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"$key"}]}]}"""
        val body = "[${sv("us1", key1)},${sv("us2", "")},${sv("us3", "not-a-key")},${sv("us4", key2)}]"
        assertEquals(listOf("us1.nordvpn.com", "us4.nordvpn.com"), NordApi.parseServers(body).map { it.host })
        // OpenVPN's servers carry no key at all, so nothing is dropped for them.
        assertEquals(4, NordApi.parseServers(body, needKey = false).size)
    }


    // ---- Windscribe, AirVPN

    private val wsConf = { endpoint: String -> """
        [Interface]
        PrivateKey = $priv
        Address = 100.96.12.34/32
        DNS = 10.255.255.1

        [Peer]
        PublicKey = $key1
        PresharedKey = $psk
        AllowedIPs = 0.0.0.0/0
        Endpoint = $endpoint
    """.trimIndent() }

    @Test fun windscribeStaticIpConfigsAreRefused() {
        Windscribe.nodeHosts = { setOf("us-central-117.whiskergalaxy.com") }
        Windscribe.signIn(mapOf("config" to wsConf("us-central-117.whiskergalaxy.com:443")))
        for (endpoint in listOf("203.0.113.5:443", "static-1.whiskergalaxy.com:443", "unlisted-1.whiskergalaxy.com:443")) {
            try { Windscribe.signIn(mapOf("config" to wsConf(endpoint))); fail(endpoint) } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("Your own servers")); assertFalse(e.message!!.contains(priv))
            }
        }
        // The list can't be read: only the endpoint's shape is checked.
        Windscribe.nodeHosts = { null }
        Windscribe.signIn(mapOf("config" to wsConf("unlisted-1.whiskergalaxy.com:443")))
    }

    /** Generated configs name the location's WireGuard host (wg_endpoint), not a node: those are ordinary configs. */
    @Test fun windscribeAcceptsTheLocationsWireGuardHost() {
        val hosts = Windscribe.hosts(Windscribe.parse(javaClass.getResource("/windscribe_serverlist.json")!!.readText()))
        assertTrue("dfw-86-wg.whiskergalaxy.com" in hosts && "us-central-117.whiskergalaxy.com" in hosts)
        Windscribe.nodeHosts = { hosts }
        val blob = Windscribe.signIn(mapOf("config" to wsConf("DFW-86-WG.whiskergalaxy.com:443")))
        assertTrue(blob.contains(psk))
        // A byte-order mark in front (some editors write one) changes nothing.
        assertEquals(blob, Windscribe.signIn(mapOf("config" to "\uFEFF" + wsConf("dfw-86-wg.whiskergalaxy.com:443").replace("\n", "\r\n"))))
        Windscribe.nodeHosts = { null }
    }

    @Test fun airvpnRefusesAmneziaConfigs() {
        val conf = { extra: String -> """
            [Interface]
            PrivateKey = $priv
            Address = 10.164.20.6/32
            DNS = 10.128.0.1
            $extra

            [Peer]
            PublicKey = $key1
            PresharedKey = $psk
            AllowedIPs = 0.0.0.0/0
            Endpoint = at.vpn.airdns.org:1637
        """.trimIndent() }
        AirVpn.signIn(mapOf("key" to conf("")))
        for (line in listOf("Jc = 4", "Jmin = 8", "Jmax=80", "S1 = 15", "S2 = 18", "H1 = 123456", "H4 = 5", "I1 = <b 0x00>", "i5 = x")) {
            try { AirVpn.signIn(mapOf("key" to conf(line))); fail(line) } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.contains("Amnezia")); assertFalse(e.message!!.contains(priv))
            }
        }
    }
}
