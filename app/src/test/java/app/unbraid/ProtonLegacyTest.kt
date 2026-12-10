package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Catalog
import app.unbraid.data.Location
import app.unbraid.data.Proton
import app.unbraid.data.ProtonFree
import app.unbraid.data.ProtonVpn
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Unsupported
import app.unbraid.data.PROTON_CONFIGURED
import app.unbraid.data.PROTON_CATALOGUE
import app.unbraid.data.PROTON_DIRECT
import app.unbraid.data.asFavourite
import app.unbraid.data.favKey
import app.unbraid.ui.favouriteForPicker
import app.unbraid.ui.pickerGroup
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.blockedText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/**
 * A Proton account saved before its config's endpoint was kept holds the peer key but no
 * [app.unbraid.data.KeyProvider.Account.configIp] or configName, so it cannot say which server it authorizes. A route
 * that names a place can only be kept by importing the whole .conf again: it must say so, in a refusal short enough for
 * the one line Routes shows, and it must never fall back to a key from the server list. A config that does know its
 * server keeps the ordinary refusal for any other place.
 */
class ProtonLegacyTest {
    private val priv = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
    private val serverKey = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="
    /** A key that is not this account's: a row of the list that never matches it. */
    private val otherKey = "aW5jb3JyZWN0LXNlcnZlci1rZXktMDAwMDAwMDAwMDAwMDAwMDA9"

    /** What a build before the endpoint was kept saved for a Proton account: the peer key, no configIp and no configName. */
    private val legacy = """{"privateKey":"$priv","address":["10.2.0.2/32"],"dns":["10.2.0.1"],"port":51820,"mtu":1420,"publicKey":"$serverKey"}"""

    /** What a bare key saved: no peer key and no endpoint either, as [app.unbraid.data.KeyProvider.signIn] writes one. */
    private val bare = """{"privateKey":"$priv","address":["10.2.0.2/32"],"dns":["10.2.0.1"],"port":51820,"mtu":1420}"""

    @Test fun optInAcceptsABareKeyAndFindsASecondServer() {
        assertTrue(runCatching { Proton.signIn(mapOf("key" to priv)) }.isFailure)
        for (p in listOf(Proton, ProtonFree)) {
            val blob = p.signIn(mapOf("key" to priv, "protonCatalogue" to "true"))
            val a = p.account(blob)
            val germany = Catalog.Entry(vpn = "wireguard", country = "Germany", city = "Berlin", serverName = "DE-FREE#1",
                hostname = "vpn.example.com", wgpubkey = serverKey, ips = listOf("1.1.1.1"), free = true)
            val rows = listOf(germany, germany.copy(country = "Norway", city = "Oslo", serverName = "NO-FREE#1", ips = listOf("1.1.1.2")))
            val de = Location(p.id, countryCode = "DE", city = "Berlin")
            val no = Location(p.id, countryCode = "NO")
            assertEquals("1.1.1.1:51820", p.link(de, a) { rows }.peer.endpoint)
            val link = p.link(no, a) { rows }
            assertEquals("1.1.1.2:51820", link.peer.endpoint)
            assertTrue(p.trustsRoute(link, blob, no))
            assertTrue(!p.trustsRoute(link, blob, de))
            val paid = rows.last().copy(free = false, serverName = "NO#1")
            assertEquals(p === Proton, runCatching { p.link(no, a) { listOf(paid) } }.isSuccess)
        }
    }

    @Test fun configuredAndCatalogueFavouritesKeepSeparateIdentities() {
        for (provider in listOf(Proton, ProtonFree)) {
            val configured = Location(provider.id, countryCode = "DE", country = "Germany")
            val listed = configured.copy(group = PROTON_CATALOGUE)
            assertNotEquals(configured.favKey(), listed.favKey())
        }
    }

    @Test fun directPickerKeepsItsSourceWhileTheAuthenticatedListIsMissing() {
        for (provider in listOf(Proton, ProtonFree)) {
            val both = provider.account(legacy).copy(protonCatalogue = true, protonDirect = "cold-session")
            assertEquals(null, provider.directCountries(both))
            assertEquals(PROTON_DIRECT, both.pickerGroup(PROTON_DIRECT))
            assertEquals(PROTON_DIRECT, both.pickerGroup(null))
            assertEquals(PROTON_CATALOGUE, both.pickerGroup(PROTON_CATALOGUE))
            val signedOut = both.copy(protonDirect = null)
            assertEquals(PROTON_DIRECT, signedOut.pickerGroup(PROTON_DIRECT))
            assertEquals(PROTON_CATALOGUE, signedOut.pickerGroup(null))
            assertEquals(null, signedOut.copy(protonCatalogue = false).pickerGroup(null))
        }
    }

    @Test fun restoredDirectRouteAndFavouritesKeepTheirSourceWithoutALiveSession() {
        val direct = Location(Proton.id, countryCode = "DE", country = "Germany", group = PROTON_DIRECT)
        val thirdParty = direct.copy(group = PROTON_CATALOGUE)
        val configured = direct.copy(group = null)
        val setup = Setup(routes = listOf(Route("nl", direct)), defaultRoute = "nl",
            favorites = listOf(direct, thirdParty, configured).map { it.asFavourite() })
        val account = Proton.account(legacy).copy(protonCatalogue = true)
        for (keys in listOf(false, true)) {
            val restored = Backup.read(Backup.export(setup, "3.5.3", 1, keys)).setup
            val group = account.pickerGroup(restored.route(restored.defaultRoute)?.loc?.group)
            assertEquals(PROTON_DIRECT, group)
            assertEquals(listOf(PROTON_DIRECT, PROTON_CATALOGUE, PROTON_CONFIGURED), restored.favorites.map { it.group })
            assertTrue(restored.favorites.none { Proton.favouriteAvailable(it, account, group) })
            assertTrue(Proton.favouriteAvailable(thirdParty, account, PROTON_CATALOGUE))
        }
    }

    @Test fun anUntaggedFavouriteFrom352UsesTheOpenGluetunListEvenInTheFilesCountry() {
        val file = conf("1.1.1.1:51820", "DE#1")
        val enabled = Proton.account(Proton.signIn(mapOf("key" to file, PROTON_CATALOGUE to "true")))
        val old = Location(Proton.id, countryCode = "DE", country = "Germany")
        val listed = Catalog.Entry(vpn = "wireguard", country = "Germany", serverName = "DE#2",
            hostname = "vpn.example.com", wgpubkey = serverKey, ips = listOf("1.1.1.2"))
        val picked = favouriteForPicker(old, PROTON_CATALOGUE, null)
        assertEquals(PROTON_CATALOGUE, picked.group)
        assertEquals("DE#2", Proton.link(picked, enabled) { listOf(listed) }.server.name)
        assertFalse(Proton.favouriteAvailable(old, enabled, PROTON_DIRECT))
        val configured = old.asFavourite()
        assertNotEquals(old.favKey(), configured.favKey())
        val fromFile = favouriteForPicker(configured, PROTON_CATALOGUE, null)
        assertEquals("DE#1", Proton.link(fromFile, enabled) { error("Configured favourite requested a list") }.server.name)
        val off = enabled.copy(protonCatalogue = false)
        val beforeConsent = favouriteForPicker(old, null, null)
        assertTrue(Proton.favouriteAvailable(old, off, null))
        assertEquals("DE#1", Proton.link(beforeConsent, off) { error("Legacy favourite requested a list") }.server.name)
    }

    @Test fun signingOutOfTheDirectListDoesNotFallBackToGluetun() {
        val p = Proton
        val before = p.signIn(mapOf("key" to conf("1.1.1.1:51820", "DE#1"), PROTON_CATALOGUE to "true"))
        val row = Catalog.Entry(vpn = "wireguard", country = "Germany", serverName = "DE#2",
            hostname = "vpn.example.com", wgpubkey = serverKey, ips = listOf("1.1.1.2"))
        val thirdParty = Location(p.id, countryCode = "DE", group = PROTON_CATALOGUE, pinned = Catalog.server(row))
        val direct = thirdParty.copy(group = PROTON_DIRECT)
        val file = Location(p.id)
        val listed = p.link(thirdParty, p.account(before)) { listOf(row) }
        val pinned = p.connect(file, before)

        assertNotEquals(thirdParty.favKey(), direct.favKey())
        assertNotEquals(LinkPicker.goneKey(thirdParty), LinkPicker.goneKey(direct))
        assertEquals(direct, favouriteForPicker(direct.asFavourite(), PROTON_CATALOGUE, null))
        assertFalse(p.favouriteAvailable(direct, p.account(before)))
        assertTrue(p.trustsRoute(listed, before, thirdParty))
        assertFalse(p.trustsRoute(listed, before, direct))
        assertTrue(runCatching { p.link(direct, p.account(before)) { error("Direct may not request the third-party list") } }
            .exceptionOrNull() is Unsupported)
        val setup = Setup(routes = listOf(Route("direct", direct), Route("configured", file), Route("listed", thirdParty)),
            defaultRoute = "direct", apps = mapOf("app.configured" to "configured", "app.listed" to "listed"))
        assertEquals(setOf("direct"), app.unbraid.vpn.FakePool.revokedProtonRoutes(setup,
            mapOf("direct" to listed, "configured" to pinned), mapOf(p.id to before), mapOf(p.id to before)))
        val kept = mapOf("configured" to pinned, "listed" to listed)
        val accounts = mapOf(p.id to before)
        val picked = LinkPicker.pick(setup, kept, setup, accounts, accounts, emptyMap()) { if (it == p.id) p else null }
        assertEquals(kept, picked.links)
        assertTrue(picked.blocked["direct"] is Unsupported)
    }

    @Test fun enablingTheListDoesNotChangeTheConfiguredFavourite() {
        val config = conf("1.1.1.1:51999", "DE#1")
        val on = Proton.account(Proton.signIn(mapOf("key" to config, PROTON_CATALOGUE to "true")))
        val off = Proton.account(Proton.signIn(mapOf("key" to config)))
        val configured = Location(Proton.id, countryCode = "DE", country = "Germany")
        val listed = configured.copy(group = PROTON_CATALOGUE)
        val server = Proton.link(configured, off) { error("The configured server needs no catalogue") }.server
        for (favourite in listOf(configured, configured.copy(pinned = server))) {
            val picked = favouriteForPicker(favourite.asFavourite(), PROTON_CATALOGUE, null)
            assertEquals(favourite, picked)
            assertEquals("1.1.1.1:51999", Proton.link(picked, on) { error("A configured favourite needs no catalogue") }.peer.endpoint)
            assertTrue(Proton.favouriteAvailable(favourite, off))
        }
        assertEquals(listed, favouriteForPicker(listed.asFavourite(), null, null))
        assertFalse(Proton.favouriteAvailable(listed, off))
        assertTrue(Proton.favouriteAvailable(listed, on))
        assertFalse(Proton.favouriteAvailable(configured.copy(countryCode = "NO", country = "Norway"), off))
    }

    @Test fun cataloguePinRefusesAChangedPeerKey() {
        val p = Proton
        val a = p.account(p.signIn(mapOf("key" to conf("1.1.1.1:51999", "DE#1"), "protonCatalogue" to "true")))
        val row = Catalog.Entry(vpn = "wireguard", country = "Norway", serverName = "NO#1", hostname = "vpn.example.com",
            wgpubkey = serverKey, ips = listOf("1.1.1.2"))
        val pin = Catalog.server(row)
        val loc = Location(p.id, countryCode = "NO", pinned = pin)
        assertEquals(pin.publicKey, p.link(loc, a) { listOf(row) }.peer.publicKey)
        refusal { p.link(loc, a) { listOf(row.copy(wgpubkey = priv)) } }
        refusal { p.link(loc.copy(pinned = pin.copy(publicKey = "", ip = "")), a) { listOf(row) } }
    }

    @Test fun turningOffTheCatalogueDropsTheRunningLinkBeforeNetworkWork() {
        val p = Proton
        val config = conf("1.1.1.1:51999", "DE#1")
        val on = p.signIn(mapOf("key" to config, "protonCatalogue" to "true"))
        val off = p.signIn(mapOf("key" to config))
        val route = Route("1", Location(p.id, countryCode = "NO"))
        val configured = Route("2", Location(p.id))
        val setup = Setup(routes = listOf(route, configured), defaultRoute = "1", apps = mapOf("app.configured" to "2"))
        val row = Catalog.Entry(vpn = "wireguard", country = "Norway", serverName = "NO#1", hostname = "vpn.example.com",
            wgpubkey = serverKey, ips = listOf("1.1.1.2"))
        val running = p.link(route.loc, p.account(on)) { listOf(row) }
        val file = p.connect(configured.loc, on)
        assertTrue(p.trustsRoute(running, on, route.loc))
        assertTrue(!p.trustsRoute(running, off, route.loc))
        val result = LinkPicker.pick(setup, mapOf("1" to running, "2" to file), setup,
            mapOf(p.id to on), mapOf(p.id to off), emptyMap(), offline = true) { if (it == p.id) p else null }
        assertTrue(result.blocked.getValue("1") is LinkPicker.Unsuited)
        assertEquals(mapOf("2" to file), result.links)
    }

    @Test fun freshBareKeySignInGetsAnAutomaticRoute() {
        val p = ProtonFree
        val bare = p.signIn(mapOf("key" to priv, "protonCatalogue" to "true"))
        val file = p.signIn(mapOf("key" to conf("1.1.1.1:51820", "DE-FREE#1"), "protonCatalogue" to "true"))
        val fresh = Setup(pristine = true)
        assertEquals("Automatic", fresh.signedIn(p.initialLocation(bare), emptySet()).routes.single().loc.label)
        assertEquals("Configured server", fresh.signedIn(p.initialLocation(file), emptySet()).routes.single().loc.label)
        val existing = fresh.copy(pristine = false)
        assertEquals(existing, existing.signedIn(p.initialLocation(bare), emptySet()))
    }

    @Test fun recoveryBlocksRevokedProtonAndItsViaExit() {
        val p = Proton
        val config = conf("1.1.1.1:51999", "DE#1")
        val before = p.signIn(mapOf("key" to config, "protonCatalogue" to "true"))
        val after = p.withCatalogue(before, false)
        assertEquals(p.signIn(mapOf("key" to config)), after)
        val entry = Route("entry", Location(p.id, group = "protonCatalogue", countryCode = "DE"))
        val via = Route("via", Location("nord"), via = entry.id)
        val configured = Route("configured", Location(p.id))
        val other = Route("other", Location("nord"), via = configured.id)
        val setup = Setup(routes = listOf(entry, via, configured, other), defaultRoute = via.id, apps = mapOf("app.other" to other.id))
        val row = Catalog.Entry(vpn = "wireguard", country = "Germany", serverName = "DE#2", hostname = "vpn.example.com",
            wgpubkey = serverKey, ips = listOf("1.1.1.2"))
        val listed = p.link(entry.loc, p.account(before)) { listOf(row) }
        assertEquals("DE#2", listed.server.name)
        assertEquals("DE#2", p.link(entry.loc.copy(countryCode = null), p.account(before)) { listOf(row) }.server.name)
        val file = p.connect(configured.loc, before) as WgLink
        val links = mapOf(entry.id to listed, via.id to listed, configured.id to file, other.id to file)
        val tuned = links + (configured.id to file.copy(peer = file.peer.copy(mtu = 1280, junk = 1)))
        val input = app.unbraid.vpn.Compiler.Input(setup, tuned, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db",
            null, null, 3, emptySet(), false, emptySet())
        val kept = app.unbraid.vpn.FakePool.blockedProton(input, links, mapOf(p.id to before), mapOf(p.id to before))
        assertTrue(kept === input)
        val restored = app.unbraid.vpn.FakePool.blockedProton(input, links, mapOf(p.id to before), mapOf(p.id to after))
        assertEquals(setOf(entry.id, via.id), restored.blocked)
        assertEquals(setOf(configured.id, other.id), restored.links.keys)
    }

    private fun conf(endpoint: String, label: String) = """
        [Interface]
        PrivateKey = $priv
        Address = 10.2.0.2/32
        DNS = 10.2.0.1

        [Peer]
        # $label
        PublicKey = $serverKey
        AllowedIPs = 0.0.0.0/0
        Endpoint = $endpoint
    """.trimIndent()

    /** The same downloaded file without its `[Peer]` label: its endpoint is kept, its country is not. */
    private fun unlabeled(endpoint: String) =
        conf(endpoint, "").lines().filterNot { it.trimStart().startsWith("#") }.joinToString("\n")

    /** What an older account on a route naming a country reads: the file must identify that country. */
    private fun older(p: ProtonVpn) = "This older ${p.name} config has no saved location. " +
        "Re-import the .conf in Settings: it must name this route's country, or choose Configured server."

    /** The same on a city, region or group route: the file names a country only, so the place must change too. */
    private fun olderPlace(p: ProtonVpn) = "This older ${p.name} config has no saved location. " +
        "Re-import the .conf, then change this route to the country it names, or to Configured server."

    /** The ordinary refusal: what any config that cannot verify the route's place reads. */
    private fun cannotVerify(p: ProtonVpn, loc: Location) = "This ${p.name} config cannot verify ${loc.label}. " +
        "Choose Configured server, or sign in again with an .conf that names the country."

    /** The reason [block] gives, whatever kind it is, or null when it gives none. */
    private fun why(block: () -> Unit): Exception? = try { block(); null } catch (e: IOException) { e }

    /** The refusal [block] gives, which must be an [Unsupported]: a plain Fail carrying the same words fails here. */
    private fun refusal(block: () -> Unit): Unsupported {
        val e = why(block) ?: throw AssertionError("nothing was refused")
        assertTrue("${e.javaClass.simpleName} instead of Unsupported: ${e.message}", e is Unsupported)
        return e as Unsupported
    }

    /** What Routes shows for [loc] keeps [e] whole: [app.unbraid.vpn.Redact.message] keeps only 160 characters, cuts the rest. */
    private fun assertFits(p: ProtonVpn, loc: Location, e: Exception) {
        val text = e.message.orEmpty()
        assertTrue("${p.name} ${loc.label}: ${text.length} characters: $text", text.length <= 160)
        val setup = Setup(routes = listOf(Route("1", loc)), defaultRoute = "1")
        val shown = blockedText(setup, mapOf("1" to e))!!
        assertTrue("${p.name} ${loc.label}, cut off: $shown", shown.endsWith(text))
    }

    @Test fun olderConfigOnItsOwnCountryAsksForItsWholeConf() {
        for (p in listOf(Proton, ProtonFree)) {
            val a = p.account(legacy)
            var calls = 0
            val entries: () -> List<Catalog.Entry> = { calls++; emptyList() }
            for (loc in listOf(Location(p.id, countryCode = "DE", country = "Germany"), Location(p.id, country = "Germany"))) {
                assertEquals(older(p), refusal { p.link(loc, a, entries) }.message)
            }
            assertEquals(0, calls)
            // Re-importing the whole config gives the route its own country back, and only that one, at its own address.
            val blob = p.signIn(mapOf("key" to conf("1.1.1.1:51999", "DE-FREE#1")))
            assertEquals("DE", p.countries(blob).single().code)
            val l = p.connect(Location(p.id, countryCode = "DE", country = "Germany"), blob) as WgLink
            assertEquals("1.1.1.1:51999", l.peer.endpoint)
            assertEquals(serverKey, l.peer.publicKey)
            // An account that does know its server keeps the ordinary refusal for another country: never "re-import".
            for (other in listOf(Location(p.id, countryCode = "AT", country = "Austria"),
                Location(p.id, countryCode = "DE", country = "Germany", city = "Berlin", cityId = 1))) {
                assertEquals(cannotVerify(p, other), refusal { p.connect(other, blob) }.message)
            }
        }
    }

    @Test fun olderConfigOnAnotherCountryAsksForItsWholeConf() {
        for (p in listOf(Proton, ProtonFree)) {
            val a = p.account(legacy)
            var calls = 0
            val entries: () -> List<Catalog.Entry> = { calls++; emptyList() }
            assertEquals(older(p), refusal { p.link(Location(p.id, countryCode = "AT", country = "Austria"), a, entries) }.message)
            // A city route: the imported file can only give this account a country.
            assertEquals(olderPlace(p),
                refusal { p.link(Location(p.id, countryCode = "US", country = "United States", city = "New York", cityId = 7), a, entries) }.message)
            assertEquals(0, calls)
        }
    }

    /** A city, region or group route never comes back after a re-import alone: the route's own place must change too. */
    @Test fun olderConfigOnACityRegionOrGroupRouteIsToldToChangeTheRoute() {
        for (p in listOf(Proton, ProtonFree)) {
            val a = p.account(legacy)
            var calls = 0
            val entries: () -> List<Catalog.Entry> = { calls++; emptyList() }
            val routes = listOf(Location(p.id, countryCode = "DE", country = "Germany", city = "Berlin", cityId = 1),
                Location(p.id, region = "de-frankfurt"), Location(p.id, group = "eu"))
            for (loc in routes) assertEquals(olderPlace(p), refusal { p.link(loc, a, entries) }.message)
            assertEquals(0, calls)
            // The same country alone keeps the shorter guidance: importing the file is enough there.
            assertEquals(older(p), refusal { p.link(Location(p.id, countryCode = "DE", country = "Germany"), a, entries) }.message)
        }
    }

    @Test fun olderConfigOnACountryRouteWithItsPinAsksForItsWholeConf() {
        for (p in listOf(Proton, ProtonFree)) {
            val a = p.account(legacy)
            val pin = Server("DE-FREE#1", "de.protonvpn.net", "1.1.1.1", serverKey, -1)
            var calls = 0
            val entries: () -> List<Catalog.Entry> = { calls++; emptyList() }
            assertEquals(older(p), refusal { p.link(Location(p.id, countryCode = "DE", country = "Germany", pinned = pin), a, entries) }.message)
            // The same pin with no place on the route is still this config's own server: no list, no re-import.
            assertEquals("1.1.1.1:51820", p.link(Location(p.id, pinned = pin), a, entries).peer.endpoint)
            assertEquals(0, calls)
            // Unpinned Configured server, the list read and no row of this key: the ordinary refusal, not the migration one.
            val row = Catalog.Entry(vpn = "protonvpn", serverName = "DE-FREE#9", hostname = "de.protonvpn.net",
                wgpubkey = otherKey, ips = listOf("1.1.1.9"), free = true)
            var looked = 0
            assertEquals(cannotVerify(p, Location(p.id)), refusal { p.link(Location(p.id), a) { looked++; listOf(row) } }.message)
            assertEquals(1, looked)
        }
    }

    /**
     * On a restart [LinkPicker] considers a tunnel that was working before asking the provider. An older account's
     * Germany route takes neither it nor the saved copy: the route has no link, and says why.
     */
    @Test fun olderConfigOnAGermanyRouteIsNotKeptByItsOldTunnel() {
        for (p in listOf(Proton, ProtonFree)) {
            val a = p.account(legacy)
            val route = Route("1", Location(p.id, countryCode = "DE", country = "Germany"))
            val setup = Setup(routes = listOf(route), defaultRoute = "1")
            // Last session's tunnel at this config's own key: one an unpinned Configured server route is still trusted with.
            val tunnel = WgLink(Server("DE-FREE#1", "de.protonvpn.net", "1.1.1.1", serverKey, -1),
                WgPeer("DE-FREE#1", a.privateKey, a.address, serverKey, endpoint = "1.1.1.1:${a.port}",
                    allowedIps = listOf("0.0.0.0/0"), dns = a.dns, mtu = a.mtu))
            assertTrue(p.trustsRoute(tunnel, legacy, Location(p.id)))
            val accounts = mapOf(p.id to legacy)
            val out = LinkPicker.pick(setup, mapOf("1" to tunnel), setup, accounts, accounts,
                mapOf(LinkPicker.cacheKey(route) to tunnel)) { if (it == p.id) p else null }
            assertTrue("${p.name}: an older account kept a Germany tunnel", out.links.isEmpty())
            // The reason is an Unsupported, the only kind Routes keeps off its transient-error path, and it reads whole.
            val refused = out.blocked.getValue("1")
            assertTrue("${p.name}: refused with ${refused.javaClass.simpleName}", refused is Unsupported)
            assertEquals(older(p), refused.message)
        }
    }

    /**
     * Issue 15: a place route saved before Proton sign-in existed (3.2.2 saved Proton cities with no list) is not on
     * Proton's list after signing in. Its refusal says to pick the location again from that list, not to import a file
     * and not to delete the route, whether the account's key came from a whole .conf, from an older build that kept no
     * location, or from a bare key with no server of its own at all.
     */
    @Test fun anOldPlaceRouteAfterProtonSignInIsToldToPickItAgainFromProtonsList() {
        for (p in listOf(Proton, ProtonFree)) {
            // A bare key alone can't name a server, so signing in with one is refused: only a saved account remains.
            assertTrue("${p.name}: a bare key signed in", runCatching { p.signIn(mapOf("key" to priv)) }.isFailure)
            val milan = Location(p.id, countryCode = "IT", country = "Italy", city = "Milan", cityId = 3, region = "it-milan")
            val germany = Location(p.id, countryCode = "DE", country = "Germany")
            val far = Location(p.id, countryCode = "BA", country = "Bosnia and Herzegovina", city = "Sarajevo", cityId = 9)
            for (key in listOf(p.signIn(mapOf("key" to conf("1.1.1.1:51820", "IT#12"))), legacy, bare)) {
                val a = p.account(p.withDirect(key, "session"))
                for (loc in listOf(milan, germany, far)) {
                    val e = refusal { p.link(loc, a) { emptyList() } }
                    assertEquals(pickAgain, e.message)
                    assertFits(p, loc, e)
                }
            }
        }
    }

    /** Keep: signed in to Proton, the file's own server still connects, and without sign-in the old words stay. */
    @Test fun afterProtonSignInTheConfiguredServerStillConnectsAndUnsignedRefusalsKeepTheirWords() {
        for (p in listOf(Proton, ProtonFree)) {
            val blob = p.signIn(mapOf("key" to conf("1.1.1.1:51820", "IT#12")))
            val signedIn = p.account(p.withDirect(blob, "session"))
            assertEquals("1.1.1.1:51820", p.link(Location(p.id), signedIn) { emptyList() }.peer.endpoint)
            assertEquals("1.1.1.1:51820", p.link(Location(p.id, countryCode = "IT", country = "Italy"), signedIn) { emptyList() }.peer.endpoint)
            val milan = Location(p.id, countryCode = "IT", country = "Italy", city = "Milan")
            assertEquals(cannotVerify(p, milan), refusal { p.link(milan, p.account(blob)) { emptyList() } }.message)
            assertEquals(olderPlace(p), refusal { p.link(milan, p.account(legacy)) { emptyList() } }.message)
            // A route that names no place is not an older place route: on Configured server, with the list read and no row
            // of this key, even a signed-in account keeps the ordinary refusal. Its place is its own server.
            val row = Catalog.Entry(vpn = "protonvpn", serverName = "IT#12", hostname = "it.protonvpn.net",
                wgpubkey = otherKey, ips = listOf("1.1.1.9"), free = true)
            var looked = 0
            val e = refusal { p.link(Location(p.id), p.account(p.withDirect(legacy, "session"))) { looked++; listOf(row) } }
            assertEquals(cannotVerify(p, Location(p.id)), e.message)
            assertEquals(1, looked)
            assertFits(p, Location(p.id), e)
            // The same route with a row of this key still links, as it did before sign-in.
            val mine = row.copy(wgpubkey = serverKey, ips = listOf("1.1.1.10"))
            assertEquals("1.1.1.10:51820", p.link(Location(p.id), p.account(p.withDirect(legacy, "session"))) { listOf(mine) }.peer.endpoint)
        }
    }

    private val pickAgain = "This route was made by an older version. Open it, tap Change location and pick a location from Proton's list."

    /** The third-party list off, on one of its own routes: what the route reads without a Proton sign-in, and with one. */
    @Test fun aCatalogueRouteWithTheListOffSendsASignedInAccountToProtonsList() {
        for (p in listOf(Proton, ProtonFree)) {
            val blob = p.signIn(mapOf("key" to conf("1.1.1.1:51820", "IT#12")))
            val loc = Location(p.id, countryCode = "IT", country = "Italy", group = PROTON_CATALOGUE)
            val unsigned = refusal { p.link(loc, p.account(blob)) { error("a route with the list off may not read it") } }
            assertEquals("The third-party ${p.name} list is off. Choose Configured server or turn the list back on.", unsigned.message)
            assertFits(p, loc, unsigned)
            val signedIn = refusal { p.link(loc, p.account(p.withDirect(blob, "session"))) { error("a route with the list off may not read it") } }
            assertEquals("The third-party ${p.name} list is off. " +
                "Tap Change location and pick a location from Proton's list, or turn the list back on.", signedIn.message)
            assertFits(p, loc, signedIn)
        }
    }

    /** Routes keeps 160 characters of a refusal: every one of them must fit, or an action the user needs is cut off. */
    @Test fun everyRefusalFitsTheLineRoutesShows() {
        for (p in listOf(Proton, ProtonFree)) {
            val a = p.account(legacy)
            // An older account, on each kind of place it cannot check: country, city, region, group.
            for (loc in listOf(Location(p.id, countryCode = "DE", country = "Germany"),
                Location(p.id, countryCode = "US", country = "United States", city = "New York", cityId = 7),
                Location(p.id, region = "de-frankfurt"), Location(p.id, group = "eu"))) {
                assertFits(p, loc, refusal { p.link(loc, a) { emptyList() } })
            }
            // The same on Configured server, with the server list unreadable: its own refusal, also one line.
            assertFits(p, Location(p.id), why { p.link(Location(p.id), a) { throw IOException("offline") } }!!)
            // A config that does know its server, refusing the longest place a route can name.
            val blob = p.signIn(mapOf("key" to conf("1.1.1.1:51999", "DE-FREE#1")))
            val far = Location(p.id, countryCode = "BA", country = "Bosnia and Herzegovina", city = "Sarajevo", cityId = 9)
            assertFits(p, far, refusal { p.link(far, p.account(blob)) { emptyList() } })
        }
    }

    /**
     * The whole .conf imported again may carry no `[Peer]` label: its endpoint is then saved but no country is, so the
     * Germany route still refuses. The refusal names what the file must do, and Configured server as the other way.
     */
    @Test fun olderConfigReimportedWithoutItsLabelIsToldWhatTheFileMustName() {
        for (p in listOf(Proton, ProtonFree)) {
            val germany = Location(p.id, countryCode = "DE", country = "Germany")
            // Before the re-import: the refusal itself says the file must identify the route's country.
            val before = refusal { p.link(germany, p.account(legacy)) { throw IOException("offline") } }
            assertEquals(older(p), before.message)
            assertTrue("names the country: ${before.message}", "must name this route's country" in before.message!!)
            // The whole .conf imported again, its `[Peer]` label left out: the endpoint is kept, no country is.
            val blob = p.signIn(mapOf("key" to unlabeled("1.1.1.1:51999")))
            assertTrue("${p.name}: an unlabeled file named a country", p.countries(blob).isEmpty())
            // The Germany route still refuses, in the ordinary words, which offer Configured server rather than another file.
            assertEquals(cannotVerify(p, germany), refusal { p.link(germany, p.account(blob)) { throw IOException("offline") } }.message)
            // Configured server keeps that file's own address, so the way out the refusal names really works.
            assertEquals("1.1.1.1:51999", p.link(Location(p.id), p.account(blob)) { throw IOException("offline") }.peer.endpoint)
        }
    }
}
