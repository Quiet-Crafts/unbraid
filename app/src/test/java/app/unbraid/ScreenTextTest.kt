package app.unbraid

import app.unbraid.ui.*
import app.unbraid.data.DIRECT
import app.unbraid.data.AutoProtocol
import app.unbraid.data.Ivpn
import app.unbraid.data.JUNK_OPT
import app.unbraid.data.MTU_OPT
import app.unbraid.data.PORT_OPT
import app.unbraid.data.NordApi
import app.unbraid.ui.ivpnKeyNote
import app.unbraid.ui.disguiseIdle
import app.unbraid.ui.disguiseLabel
import app.unbraid.ui.directPingSub
import app.unbraid.ui.viaLabels
import app.unbraid.ui.viaEntries
import app.unbraid.ui.ivpnKeyPending
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.runningNoticeText
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.OwnServer
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.ui.FOLLOW
import app.unbraid.ui.TAILNET_REVERSE
import app.unbraid.ui.TAILNET_ROW
import app.unbraid.ui.TAILNET_SIGN_IN
import app.unbraid.ui.tailnetSummary
import app.unbraid.ui.defaultLabel
import app.unbraid.ui.defaultApps
import app.unbraid.ui.dropText
import app.unbraid.ui.dropLabel
import app.unbraid.ui.keepName
import app.unbraid.ui.blockingToApply
import app.unbraid.ui.blockingFor
import app.unbraid.ui.pendingNote
import app.unbraid.ui.importTarget
import app.unbraid.ui.emptyApps
import app.unbraid.ui.systemLine
import app.unbraid.ui.noLocations
import app.unbraid.ui.nordLabels
import app.unbraid.ui.nordOpening
import app.unbraid.ui.ticked
import app.unbraid.ui.toSave
import app.unbraid.ui.RouteAlternative
import app.unbraid.ui.routeAlternative
import app.unbraid.ui.routeWarning
import app.unbraid.ui.connectedLabel
import app.unbraid.ui.homeLine
import app.unbraid.ui.homeRows
import app.unbraid.ui.nbHomeLine
import app.unbraid.ui.nbDevicesWait
import app.unbraid.ui.missingAppsText
import app.unbraid.ui.summary
import app.unbraid.ui.pausedLabel
import app.unbraid.ui.serverId
import app.unbraid.ui.place
import app.unbraid.ui.pickerTargetExists
import app.unbraid.ui.viaSpoken
import app.unbraid.ui.viaTag
import app.unbraid.data.Server
import app.unbraid.data.WgPeer
import app.unbraid.ui.Fetch
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Profile
import app.unbraid.ui.removeText
import app.unbraid.ui.moveText
import app.unbraid.ui.routeState
import app.unbraid.ui.routeTiles
import app.unbraid.ui.siteAddLabels
import app.unbraid.ui.siteState
import app.unbraid.ui.tickedTile
import app.unbraid.ui.followSub
import app.unbraid.ui.directSheetNote
import app.unbraid.ui.outsideNote
import app.unbraid.ui.keptWith
import app.unbraid.ui.lookupsSub
import app.unbraid.ui.AppInfo
import app.unbraid.ui.AppRoutes
import app.unbraid.data.Filter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** What the main screens say and tick, from the setup alone. */
class ScreenTextTest {
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val us = Route("us", Location("nord", 228, "US", "United States"))
    private val setup = Setup(routes = listOf(nl, us), defaultRoute = "nl", apps = mapOf("chose.nl" to "nl", "chose.us" to "us", "chose.direct" to DIRECT))

    /** An app that chose the default is told apart from one that follows it, in the menu and for TalkBack. */
    @Test fun chosenAndFollowingAppsAreToldApart() {
        assertEquals(FOLLOW, tickedTile(setup, "follows"))
        assertEquals("nl", tickedTile(setup, "chose.nl"))
        assertEquals("us", tickedTile(setup, "chose.us"))
        assertEquals("Route Netherlands, follows default", routeState(setup, "follows"))
        assertEquals("Route Netherlands, chosen", routeState(setup, "chose.nl"))
        assertEquals("Direct, chosen", routeState(setup, "chose.direct"))
        assertEquals("Block, no internet, chosen", routeState(setup.copy(apps = mapOf("x" to app.unbraid.data.BLOCK)), "x"))
        assertEquals("A route that no longer exists, chosen", routeState(setup.copy(apps = mapOf("x" to "gone")), "x"))
    }

    @Test fun twoServersInOneCountryHaveTheirOwnNames() {
        fun pin(n: Int) = Route("nl$n", nl.loc.copy(pinned = Server("Netherlands #$n", "nl$n.example", "", "", 0)))
        val s = Setup(routes = listOf(pin(1), pin(2)), defaultRoute = "nl1", apps = mapOf("app" to "nl2"), sites = mapOf("example.com" to "nl2"))
        assertEquals(listOf("Netherlands #1", "Netherlands #2"), routeTiles(s, s.routes).take(2).map { it.label })
        assertEquals("Netherlands #1", followSub(s))
        assertEquals("Route Netherlands #1, follows default", routeState(s, "other"))
        assertEquals("Route Netherlands #2, chosen", routeState(s, "app"))
        assertEquals("Netherlands #2", siteState(s, "example.com"))
    }

    @Test fun choicesWithTheSameMainShowWhichRouteHasASpare() {
        val wg = WgPeer("Atlas", "", emptyList(), "", endpoint = "192.0.2.1:51820", allowedIps = emptyList())
        val paired = Route("pair", own = "a", wg = wg, spare = "b")
        val plain = paired.copy(id = "plain", spare = null)
        val s = Setup(routes = listOf(paired, plain), defaultRoute = paired.id, apps = mapOf("app" to plain.id),
            sites = mapOf("example.com" to paired.id), servers = listOf(OwnServer("a", wg = wg), OwnServer("b", wg = wg.copy(name = "Second"))))
        val names = mapOf("pair" to "Atlas · spare Second", "plain" to "Atlas · no spare")
        val tiles = routeTiles(s, s.routes).take(2)
        assertEquals(names, tiles.associate { it.id to it.label })
        assertTrue(tiles.all { it.wrap })
        assertEquals(names, s.viaLabels(s.routes))
        assertEquals(", via Atlas · spare Second", s.viaSpoken(us.copy(via = paired.id)))
        assertEquals(", via Atlas · no spare", s.viaSpoken(us.copy(via = plain.id)))
        assertEquals("Atlas · spare Second", followSub(s))
        assertEquals("Route Atlas · no spare, chosen", routeState(s, "app"))
        assertEquals("Atlas · spare Second", siteState(s, "example.com"))
        assertEquals("Add" to "Route Atlas · no spare", siteAddLabels(tiles, plain.id))
        assertEquals("Atlas", routeTiles(s, listOf(paired)).first().label)
        assertEquals("Atlas", s.viaLabels(listOf(plain))[plain.id])
        val alone = s.copy(apps = emptyMap(), profiles = listOf(Profile("Other", plain.id)))
        assertEquals("Atlas", followSub(alone))
        assertEquals("Route Atlas, follows default", routeState(alone, "other"))
    }

    @Test fun piaPinsShowTheirCitiesInFavouritesAndRouteChoices() {
        val server = Server("shared", "shared", "203.0.113.3", "", 0, "East")
        val east = Location("pia", countryCode = "US", country = "United States", pinned = server)
        val west = east.copy(pinned = server.copy(city = "West", ip = "203.0.113.2"))
        val s = Setup(routes = listOf(Route("e", east), Route("w", west)), defaultRoute = "e",
            apps = mapOf("app" to "w"), sites = mapOf("example.com" to "w"))
        val names = listOf("East · shared", "West · shared")
        assertEquals(names, s.routes.map { it.loc.label })
        assertEquals(names, s.routes.map { it.choiceName })
        assertEquals(names, routeTiles(s, s.routes).take(2).map { it.label })
        assertEquals(names.map { "PIA · $it" }, s.routes.map { place(it, emptyMap()) })
        assertEquals(names.first(), followSub(s))
        assertTrue(routeState(s, "app").endsWith("${names.last()}, chosen"))
        assertEquals(names.last(), siteState(s, "example.com"))
        assertEquals("shared", east.copy(pinned = server.copy(city = " ")).label)
        assertEquals("shared", east.copy(provider = "nord").label)
        val longName = "shared".repeat(6)
        val long = Route("long", east.copy(pinned = server.copy(name = longName)))
        val tile = routeTiles(s, listOf(long)).first()
        assertTrue(tile.wrap)
        assertEquals("East · $longName", tile.label)
    }

    @Test fun defaultCardCountsChosenApart() {
        assertEquals("All other apps", defaultLabel(null, 0)) // the app list isn't read yet: no made-up 0
        assertEquals("All other apps · 12", defaultLabel(12, 0))
        assertEquals("12 apps · 2 chosen", defaultLabel(12, 2))
        assertEquals("1 app · 1 chosen", defaultLabel(1, 1))
        // Hidden system parts (no icon) that follow the default aren't counted, as the Apps list hides them; one given a route is.
        val list = listOf(
            app.unbraid.ui.AppInfo("a.user", "User", false, 1), app.unbraid.ui.AppInfo("a.part", "Part", true, 2),
            app.unbraid.ui.AppInfo("a.chosen", "Chosen part", true, 3), app.unbraid.ui.AppInfo("a.away", "Away", false, 4),
        )
        val setup = Setup(defaultRoute = DIRECT, apps = mapOf("a.chosen" to DIRECT, "a.away" to "r1"))
        assertEquals(listOf("a.user", "a.chosen"), defaultApps(list, setup))
    }

    /** Removing a route says what is lost before it goes. */
    @Test fun removalSaysWhatIsLost() {
        assertEquals("No app chose it.", removeText(0, emptyList()))
        assertEquals(
            "2 apps chose it and follow the default route from now on. It also goes from Work, Trip. You can add the route again, but not those choices.",
            removeText(2, listOf("Work", "Trip")),
        )
        assertEquals("No app in Work chose it. The route stays for other profiles.", dropText("Work", 0))
        assertEquals("No app in Work chose it. No other profile uses it.", dropText("Work", 0, elsewhere = false))
        assertEquals("In Work, 1 app that chose it follows Work's default route from now on. The route stays for other profiles.", dropText("Work", 1))
        // No other profile lists it: the route itself goes, and the action says so.
        assertEquals("No app in Work chose it. No other profile lists this route, so it is removed.", dropText("Work", 0, elsewhere = false, removes = true))
        assertEquals("Remove route", dropLabel("Work", removes = true))
        assertEquals("Remove from Work", dropLabel("Work", removes = false))
    }

    /** "Save your current setup first?": blank keeps it as Previous; a taken name or the target itself is refused with a reason. */
    @Test fun setupKeptBeforeASwitch() {
        val s = setup.copy(profiles = listOf(Profile("Work", "us"), Profile(PREVIOUS, "us")))
        assertEquals(PREVIOUS to null, keepName(s, "  ", "Work"))
        assertEquals("Home" to null, keepName(s, " Home ", "Work"))
        assertEquals(null, keepName(s, "work", "Work").first)
        assertEquals(null, keepName(s, "", PREVIOUS).first)
        // What the switch then does with that name: the setup in use is kept and the target is in use.
        val after = s.use("Work", keepName(s, "Home", "Work").first)
        assertEquals("Work", after.profile)
        assertEquals(setup.apps, after.profiles.first { it.name == "Home" }.apps)
    }

    /** Picker: protocol and blocking wait for a location tap, which applies only a real change; Close drops them. */
    @Test fun pickerAppliesPendingChoicesOnlyOnATap() {
        assertEquals(null, blockingToApply(null, true)) // nothing chosen here
        assertEquals(null, blockingToApply(true, true)) // chosen back to what the route has
        assertEquals(false, blockingToApply(false, true))
        // Sent with the location only while the route stays with its provider.
        assertEquals(false, blockingFor(nl, Location("nord", 81, "DE", "Germany"), false, true))
        assertEquals(null, blockingFor(nl, Location("mullvad", 81, "DE", "Germany"), false, true))
        assertEquals(null, blockingFor(nl.copy(tsExit = "100.64.0.9"), nl.loc, false, true))
        assertEquals(null, pendingNote(null, null))
        assertEquals("OpenVPN TCP: tap a location to use it. Close keeps the route as it is.", pendingNote("OpenVPN TCP", null))
        assertEquals(
            "OpenVPN TCP and NordVPN blocking off: tap a location to use them. Close keeps the route as it is.",
            pendingNote("OpenVPN TCP", "NordVPN" to false),
        )
    }

    /** A file imported from Add provider, opened in an app's or a route's picker, goes to that app or route. */
    @Test fun importFromThePickerKeepsItsTarget() {
        assertEquals("app:org.mozilla.firefox", importTarget("app:org.mozilla.firefox", setup))
        assertEquals("us", importTarget("us", setup))
        assertEquals("", importTarget("default", setup))
        assertEquals("", importTarget("", setup))
        assertEquals("", importTarget(null, setup))
    }

    /** An empty Apps list says why and offers the way back, instead of "No apps match". */
    @Test fun systemLineSaysHowManyAndFlips() {
        assertEquals("14 system apps hidden" to "Show", systemLine(14, shown = false))
        assertEquals("Showing 14 system apps" to "Hide", systemLine(14, shown = true))
        assertEquals("1 system app hidden" to "Show", systemLine(1, shown = false))
        assertEquals(null, systemLine(0, shown = false))
        assertEquals(null, systemLine(0, shown = true))
    }

    @Test fun emptyAppsListSaysWhy() {
        assertEquals("2 system apps match. System apps are hidden." to "Show system apps", emptyApps("play", null, 2))
        assertEquals("1 system app matches. System apps are hidden." to "Show system apps", emptyApps("webview", "Direct", 1))
        assertEquals("No apps use Direct." to "Show all", emptyApps("", "Direct", 0))
        assertEquals("No apps on Direct match \"chr\"." to "Show all", emptyApps("chr", "Direct", 0))
        assertEquals("No apps match \"chr\"." to null, emptyApps("chr", null, 0))
    }

    /** The picker says it is loading, or why the list failed (with Retry), or that a server type narrowed it to nothing. */
    @Test fun emptyPickerSaysWhy() {
        assertEquals("Loading locations…" to false, noLocations(false, null, "Standard"))
        assertEquals("Loading locations…" to false, noLocations(false, Fetch.Loading, "Standard"))
        assertEquals("NordVPN didn't answer." to true, noLocations(false, Fetch.Failed("NordVPN didn't answer."), "Standard"))
        assertEquals("No country offers P2P right now. Choose another server type in Route options." to false, noLocations(true, null, "P2P"))
    }

    /** A restored Nord route naming NordLynx or the standard servers as Nord's API does opens on them; anything else shows as Other. */
    @Test fun pickerOpensOnRestoredNordChoices() {
        val restored = nordOpening(Location("nord", 153, "NL", "Netherlands", group = "legacy_standard", protocol = "wireguard_udp"))
        assertEquals(null to null, restored)
        assertEquals("Standard" to "NordLynx", nordLabels(restored.first, restored.second))
        assertEquals("legacy_p2p" to "openvpn_tcp", nordOpening(Location("nord", group = "legacy_p2p", protocol = "openvpn_tcp")))
        assertEquals("Other" to "Other", nordLabels("legacy_obfuscated_servers", "openvpn_xor_udp"))
        assertEquals(null to null, nordOpening(null))
        // The place stays ticked however the file names the standard servers.
        assertTrue(ticked(Location("nord", 153, "NL", "Netherlands", group = "legacy_standard", protocol = "wireguard_udp"), Location("nord", 153, "NL", "Netherlands")))
        assertFalse(ticked(Location("nord", 153, "NL", "Netherlands", group = "legacy_p2p"), Location("nord", 153, "NL", "Netherlands")))
        // A restored favourite's pin (no address or key yet) is kept under NordLynx; a listed server without a NordLynx key is not.
        val restoredPin = Server("Germany #1", "de1.nordvpn.com", "", "", -1)
        assertEquals(restoredPin, toSave(Location("nord", 81, "DE", "Germany", pinned = restoredPin)).pinned)
        assertEquals(null, toSave(Location("nord", 81, "DE", "Germany", pinned = restoredPin.copy(ip = "89.187.175.235", load = 3))).pinned)
    }

    @Test fun pendingIvpnKeyHasItsOwnRouteMessage() {
        val route = Route("managed", Location("ivpn"))
        val vpn = app.unbraid.vpn.VpnState(phase = app.unbraid.vpn.VpnState.Phase.On)
        // Compare the pending caption to what older builds displayed for the same route: only a health warning.
        val presenter = Class.forName("app.unbraid.ui.RoutesScreenKt").declaredMethods
            .firstOrNull { it.name == "ivpnKeyNote" }
        val note = presenter?.invoke(null, route, true, true, vpn) ?: routeWarning(false, false)
        assertEquals("IVPN key change pending. unbraid will retry if needed.", note)
    }

    @Test fun pendingKeyNoteFollowsOnlyActiveManagedIvpnRoutes() {
        val managed = Route("managed", Location("ivpn"))
        val server = Server("one", "one.example", "", "", 0)
        val on = VpnState(phase = VpnState.Phase.On, servers = mapOf(managed.id to server))
        fun note(route: Route? = managed, active: Boolean = true, pending: Boolean = true, vpn: VpnState = on) =
            ivpnKeyNote(route, active, pending, vpn)
        assertEquals("IVPN key change pending. unbraid will retry if needed.", note())
        assertEquals(note(), note(vpn = on.copy(stuck = mapOf("ivpn" to false))))
        assertEquals(null, note(vpn = on.copy(stuck = mapOf("ivpn" to false), servers = emptyMap())))
        assertEquals(null, note(vpn = on.copy(stuck = mapOf("ivpn" to true))))
        assertEquals(null, note(vpn = on.copy(stalled = setOf(managed.id))))
        assertEquals(null, note(vpn = on.copy(notAnswering = setOf(managed.id))))
        assertEquals(null, note(vpn = on.copy(phase = VpnState.Phase.Paused)))
        assertEquals(null, note(active = false))
        assertEquals(null, note(pending = false))
        assertEquals(null, note(route = null))
        assertEquals(null, note(route = managed.copy(loc = Location("mullvad"))))
        assertEquals(null, note(route = managed.copy(tsExit = "100.64.0.1")))
        assertEquals(null, note(route = managed.copy(wg = WgPeer("import", "private", listOf("10.0.0.1/32"), "peer", endpoint = "localhost:1", allowedIps = listOf("0.0.0.0/0")))))
    }

    @Test fun keyStatusReadsOnlyAnUnfinishedSavedIvpnChange() {
        val pending = Ivpn.Pending("new", "public", "kemPub", "kemPriv")
        val account = Ivpn.Account("account", "token", "old", "10.0.0.1", psk = "current")
        fun encoded(a: Ivpn.Account) = NordApi.json.encodeToString(Ivpn.Account.serializer(), a)
        assertTrue(ivpnKeyPending(encoded(account.copy(pending = pending))))
        assertFalse(ivpnKeyPending(encoded(account)))
        assertFalse(ivpnKeyPending(encoded(account.copy(psk = null, keyAt = 0))))
        assertFalse(ivpnKeyPending("""{"pending":true}"""))
        assertFalse(ivpnKeyPending(null))
    }

    @Test fun onlySignedInRoutesWithoutViaOfferAnotherWayToConnect() {
        fun offer(r: Route?, draft: Boolean = false, signedIn: Set<String> = setOf("nord", "pia")) =
            setup.routeAlternative(r, draft, signedIn, airOpenVpn = false)
        assertEquals(RouteAlternative.OpenVpnTcp, offer(nl))
        assertNull(offer(nl, draft = true))
        assertNull(offer(nl, signedIn = emptySet()))
        assertNull(offer(nl.copy(via = us.id)))
        assertNull(offer(nl.copy(wg = tunnel, own = "home")))
        assertNull(offer(nl.copy(tsExit = "100.64.0.1")))
        assertNull(offer(nl.copy(loc = Location("pia"))))
        assertNull(offer(null))
    }

    @Test fun disguiseIsOfferedWhileItIsOff() {
        val mullvad = Route("m", Location("mullvad"))
        val ivpn = Route("i", Location("ivpn"))
        fun offer(r: Route, s: Setup = setup) =
            s.routeAlternative(r, false, setOf("mullvad", "ivpn"), airOpenVpn = false)
        assertEquals(RouteAlternative.Disguise, offer(mullvad))
        assertEquals(RouteAlternative.Disguise, offer(mullvad.copy(loc = mullvad.loc.copy(pinned = Server("one", "one", "", "", 0)))))
        assertEquals(RouteAlternative.Disguise, offer(ivpn))
        val on = setup.copy(opts = mapOf("mullvad" to mapOf("disguise" to "shadowsocks"), "ivpn" to mapOf("disguise" to "v2ray")))
        assertNull(offer(mullvad, on))
        assertNull(offer(ivpn, on))
        val chained = Setup(routes = listOf(mullvad, Route("out", wg = tunnel, via = mullvad.id)), defaultRoute = "out")
        assertNull(offer(mullvad, chained))
        assertEquals(RouteAlternative.Disguise, offer(ivpn, chained))
    }

    @Test fun openVpnTcpNeedsAnEligibleRouteThatIsNotAlreadyOnTcp() {
        fun offer(r: Route, api: Boolean = false) =
            setup.routeAlternative(r, false, setOf("airvpn", "nord"), airOpenVpn = api)
        assertEquals(RouteAlternative.OpenVpnTcp, offer(nl.copy(loc = nl.loc.copy(protocol = "openvpn_udp"))))
        assertNull(offer(nl.copy(loc = nl.loc.copy(protocol = "openvpn_tcp"))))
        val air = Route("air", Location("airvpn"))
        assertNull(offer(air))
        assertEquals(RouteAlternative.OpenVpnTcp, offer(air, api = true))
        assertNull(offer(air.copy(loc = air.loc.copy(protocol = "openvpn_tcp")), api = true))
        val auto = air.copy(loc = air.loc.copy(protocol = app.unbraid.data.AUTO_PROTOCOL))
        try {
            assertEquals(RouteAlternative.OpenVpnTcp, offer(auto, api = true))
            AutoProtocol.toTcp(auto.id)
            assertNull(offer(auto, api = true))
        } finally { AutoProtocol.reset() }
    }

    @Test fun routeCardWarnings() {
        assertEquals("Doesn't work on this network. Tap for another way to connect.", routeWarning(true, false, alternative = true))
        assertNull(routeWarning(false, false, alternative = true))
        assertEquals("Doesn't work on this network", routeWarning(stalled = true, notAnswering = true))
        assertEquals("Not answering. Check that its proxy app is running.", routeWarning(stalled = false, notAnswering = true, proxy = true))
        assertEquals("Not answering. Check this server or choose Change location.", routeWarning(stalled = false, notAnswering = true))
        assertEquals(null, routeWarning(stalled = false, notAnswering = false))
        assertEquals("home-mac is offline. Tap to choose another exit for this route.", routeWarning(stalled = false, notAnswering = false, offline = "home-mac"))
        assertEquals("Connected · 00:01:02", connectedLabel("00:01:02", 0))
        assertEquals("Connected · 1 route waiting", connectedLabel("00:01:02", 1))
        assertEquals("Connected · 2 routes waiting", connectedLabel("00:01:02", 2))
        assertEquals("1 app uses a route that no longer exists, so it's offline. Choose a route for it.", missingAppsText(1))
        assertEquals("3 apps use a route that no longer exists, so they're offline. Choose a route for them.", missingAppsText(3))
    }

    /** A profile's summary counts apps on other routes, not routes, and names a default that is gone. */
    @Test fun profileSummaryCountsApps() {
        assertEquals("Netherlands · 2 apps elsewhere", summary(setup, Profile("Work", "nl", setup.apps)))
        assertEquals("United States · 1 app elsewhere", summary(setup, Profile("Work", "us", mapOf("a" to "us", "b" to "nl"))))
        assertEquals("Direct · no apps elsewhere", summary(setup, Profile("Work", DIRECT)))
        assertEquals("Default route no longer exists · no apps elsewhere", summary(setup, Profile("Work", "gone")))
    }

    /** The pause's end leads the status line, so a narrow screen cuts nothing that matters. */
    @Test fun pauseLineLeadsWithTheTime() {
        assertEquals("Resumes about 1:00 AM", pausedLabel("1:00 AM", about = true))
        assertEquals("Resumes at 13:00", pausedLabel("13:00", about = false))
        assertEquals("Paused", pausedLabel(null, about = false))
    }

    /** An imported server is not labelled like a provider's ("192 · 0% load"): its route's name says it all. */
    @Test fun ownServerHasNoProviderServerLabel() {
        val live = Server("192.0.2.1", "192.0.2.1", "192.0.2.1", "", 0)
        val wg = Route("w", wg = WgPeer("Home VPS", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")))
        assertEquals(null, serverId(wg, live))
        assertEquals("nl1256 · 9% load", serverId(nl, Server("nl1256", "nl1256.nordvpn.com", "", "", 9)))
    }

    @Test fun aPickerCanReturnOnlyForAnExistingRouteOrANewChoice() {
        assertTrue(setup.pickerTargetExists(nl.id))
        val removed = setup.copy(routes = listOf(us))
        assertFalse(removed.pickerTargetExists(nl.id))
        for (target in listOf("", "default", "app:reader")) assertTrue(removed.pickerTargetExists(target))
    }

    @Test fun newDefaultSaysWhoMoves() {
        assertEquals("12 apps that follow the default will use Direct. Website and local rules can override Direct.", moveText(12, null))
        assertEquals("1 app that follows the default will move to Italy.", moveText(1, "Italy"))
    }

    /** A Direct default still runs through unbraid. Lockdown keeps explicitly chosen apps inside too. */
    @Test fun directOutsideIsToldApart() {
        val direct = setup.copy(defaultRoute = DIRECT)
        assertEquals("Direct, through unbraid", followSub(direct))
        assertEquals("Netherlands", followSub(setup))
        val note = "Outside unbraid: no filter, no home network"
        assertEquals(note, outsideNote(direct, "chose.direct", lockdown = false))
        val locked = "With ‘Block connections without VPN’ on, this app can still see a VPN. Website and local rules can override Direct."
        assertEquals(locked, outsideNote(direct, "chose.direct", lockdown = true))
        assertEquals(locked, outsideNote(setup, "chose.direct", lockdown = true))
        assertEquals("$locked Its lookups use the phone's DNS.", outsideNote(direct, "chose.direct", lockdown = true, filterName = "NextDNS"))
        assertNull(outsideNote(direct, "chose.direct", lockdown = true, draft = true))
        assertEquals(note, outsideNote(direct, "chose.direct", lockdown = false, draft = true))
        assertEquals(null, outsideNote(direct, "follows", lockdown = false))
        assertNull(outsideNote(direct, "follows", lockdown = true))
        val held = AppRoutes(direct) { null }
        assertTrue(held.held("chose.direct"))
        assertNull(outsideNote(held.effective, "chose.direct", lockdown = true))
        // Passed through for the filter: in the app, so not outside.
        val through = direct.copy(prefs = direct.prefs.copy(filter = Filter(id = "nextdns", value = "abc123", directApps = true)))
        assertEquals(null, outsideNote(through, "chose.direct", lockdown = false))
        assertNull(outsideNote(through, "chose.direct", lockdown = true))
        val unfiltered = direct.copy(prefs = Prefs(filter = Filter(id = "quad9")))
        assertEquals(locked, outsideNote(unfiltered, "chose.direct", lockdown = true))
        // Sharing its Android user id with an app on a VPN route, it stays inside with it (also under lockdown, where
        // its own Direct rule would take that app along): said, naming the app. With another Direct app it is outside.
        val kept = "Shares its Android user id with US app, so it can't be Direct on its own: it goes as that app does."
        val usApp = listOf(AppInfo("chose.us", "US app", false, 10123))
        assertEquals(listOf("US app"), keptWith(direct, "chose.direct", usApp))
        assertEquals(kept, outsideNote(direct, "chose.direct", lockdown = false, keptBy = keptWith(direct, "chose.direct", usApp)))
        assertEquals(kept, outsideNote(direct, "chose.direct", lockdown = true, keptBy = keptWith(direct, "chose.direct", usApp)))
        assertEquals(emptyList<String>(), keptWith(direct, "chose.us", listOf(AppInfo("chose.direct", "Files", false, 10123))))
        val twoDirect = direct.copy(apps = direct.apps + ("other.direct" to DIRECT))
        assertEquals(emptyList<String>(), keptWith(twoDirect, "chose.direct", listOf(AppInfo("other.direct", "Files", false, 10123))))
        assertEquals(listOf("US app"), keptWith(through, "chose.direct", usApp))
        assertEquals(kept, outsideNote(through, "chose.direct", true, listOf("US app"), "NextDNS"))
        assertEquals("Through unbraid, with NextDNS. The app can see a VPN is on. Website and local rules can override Direct.", outsideNote(through, "chose.direct", false, filterName = "NextDNS"))
    }

    @Test fun directLookupSwitchDescribesTheFirstAndLastChoice() {
        val pkg = "chose.direct"
        val filter = Filter(id = "quad9", direct = true)
        val off = setup.copy(prefs = setup.prefs.copy(filter = filter))
        val on = off.copy(prefs = off.prefs.copy(filter = filter.copy(apps = mapOf(pkg to true))))
        val shared = "Direct sites stay filtered across unbraid either way."
        assertEquals("Turning this on filters Direct sites across unbraid too.", lookupsSub(off, pkg))
        assertEquals("Turning this off stops filtering Direct sites across unbraid.", lookupsSub(on, pkg))
        assertEquals(shared, lookupsSub(on.copy(defaultRoute = DIRECT), pkg))
        assertEquals(shared, lookupsSub(on.copy(apps = on.apps + ("other" to DIRECT), prefs = on.prefs.copy(filter = filter.copy(directApps = true))), pkg))
    }

    @Test fun directSheetExplainsWhatAppsCanSeeUnderLockdown() {
        assertEquals("Direct apps usually skip the VPN. Apps using the DNS filter stay in unbraid. Website and local rules can override Direct. Choose Direct in Rules.", directSheetNote(lockdown = false))
        assertEquals("With ‘Block connections without VPN’ on, apps here can still see a VPN. Website and local rules can override Direct. Choose Direct in Rules.",
            directSheetNote(lockdown = true))
    }

    @Test fun activeProxyAppIsDirectInTheRouteNote() {
        val pkg = "chose.direct"
        val proxy = Socks5Profile("Proxy", "127.0.0.1", 1080, pkg, "aa".repeat(32))
        val route = Route("local", own = "p", socks5 = proxy)
        val idle = setup.copy(servers = listOf(OwnServer("p", socks5 = proxy)), routes = setup.routes + route,
            prefs = setup.prefs.copy(filter = Filter(id = "quad9")))
        val active = idle.copy(defaultRoute = route.id, apps = idle.apps + ("other.direct" to DIRECT))
        val note = "Proxy app · Direct, without the DNS filter"
        for (s in listOf(active, idle.copy(apps = idle.apps + ("browser" to route.id)))) {
            assertEquals(note, outsideNote(s, pkg, lockdown = false))
            assertEquals(note, outsideNote(s, pkg, false, filterName = "Quad9"))
        }
        assertEquals("Outside unbraid: no filter, no home network", outsideNote(idle, pkg, lockdown = false))
        assertEquals(outsideNote(idle, pkg, false), outsideNote(active, "other.direct", false))
        assertEquals("Outside unbraid: phone's DNS, no home network", outsideNote(idle, pkg, false, filterName = "Quad9"))
        assertNull(outsideNote(active, pkg, lockdown = true))
        assertEquals(outsideNote(idle, pkg, false, listOf("Mail")), outsideNote(active, pkg, false, listOf("Mail")))
        assertNull(outsideNote(active, pkg, true, filterName = "Quad9"))
    }

    @Test fun anExitNodeNeedsTheEntryClearedFirst() {
        for (network in listOf("NetBird", "Tailscale")) {
            val route = Route("r", via = "entry")
            val note = app.unbraid.ui.exitViaNote(route, network).orEmpty()
            assertTrue(network in note && "Straight to the server" in note)
            assertNull(app.unbraid.ui.exitViaNote(route.copy(via = null), network))
            assertNull(app.unbraid.ui.exitViaNote(null, network))
        }
    }

    /** A Via route's chip has two slashes and its line carries the entry route's code as a tag, never "via" words. */
    @Test fun viaRouteShowsEntryTag() {
        val v = us.copy(via = "nl")
        val unknown = Route("zz", Location("nord"))
        val bolt = unknown.copy(id = "e")
        assertEquals(1, nl.hops)
        assertEquals(2, v.hops)
        assertEquals(2, v.copy(viaNative = true).hops)
        assertEquals(null, viaTag(nl, setup.routes))
        assertEquals("NL", viaTag(v, setup.routes))
        assertEquals("··", viaTag(v.copy(via = "e"), setup.routes + bolt))
        assertEquals("?", viaTag(v.copy(via = "gone"), setup.routes))
        assertEquals("Entry route removed", place(v.copy(via = "gone"), emptyMap(), setup.routes))
        assertFalse(place(v, emptyMap(), setup.routes).contains("via"))
        assertEquals(", via Netherlands", setup.viaSpoken(v))
        assertEquals(", via Netherlands, one tunnel", setup.viaSpoken(v.copy(viaNative = true)))
        assertEquals("", setup.viaSpoken(nl))
    }

    @Test fun twoEntriesWithOneNameAreToldApart() {
        val ams = Route("a", Location("nord", countryCode = "NL", country = "Netherlands", city = "Amsterdam"))
        val fast = Route("f", Location("nord", countryCode = "NL", country = "Netherlands"))
        val ita = Route("i", Location("nord", countryCode = "IT", country = "Italy", city = "Milan"))
        val names = setup.viaLabels(listOf(ams, fast, ita))
        assertEquals("Netherlands · Nord · Amsterdam", names["a"])
        assertEquals("Netherlands · Nord · ${fast.loc.automaticLabel}", names["f"])
        assertEquals("Italy · Nord", names["i"])
        assertEquals("Netherlands · Nord", setup.viaLabels(listOf(ams, ita))["a"])
        // Same place too: the profiles that list them tell them apart.
        val fast2 = fast.copy(id = "g")
        val both = setup.viaLabels(listOf(fast, fast2, ita), listOf(Profile("Home", "f"), Profile("Mobile", "x", added = listOf("g"))))
        assertEquals("Netherlands · Nord · Home", both["f"])
        assertEquals("Netherlands · Nord · Mobile", both["g"])
        assertEquals("Italy · Nord", both["i"])
    }

    @Test fun viaOffersOnlyRoutesAProfileLists() {
        // As on the owner's phone: one Netherlands route in Home and Mobile, a second one no profile lists.
        val shared = Route("n1", Location("nord", 153, "NL", "Netherlands"))
        val orphan = Route("n2", Location("nord", 153, "NL", "Netherlands"))
        val af = Route("af", Location("nord", 3, "AF", "Afghanistan"), via = "n1")
        val home = Profile("Home", DIRECT, apps = mapOf("sym" to "n1"), added = listOf("af"))
        val s = Setup(routes = listOf(shared, orphan, af), defaultRoute = DIRECT, apps = home.apps, added = home.added,
            profile = "Home", profiles = listOf(home, Profile("Mobile", "n1")))
        val entries = viaEntries(s, af)
        assertEquals(listOf("n1"), entries.map { it.id })
        assertEquals("Netherlands · Nord", s.viaLabels(entries, s.saved)["n1"])
        // A route already going through an unlisted one keeps it on offer, so the menu can show and clear it.
        assertEquals(listOf("n1", "n2"), viaEntries(s, af.copy(via = "n2")).map { it.id })
        // The profile in use deleted: the routes the setup in use lists stay on offer.
        val loose = s.copy(profile = null, profiles = listOf(Profile("Mobile", "x")))
        assertEquals(listOf("n1"), viaEntries(loose, af.copy(via = null)).map { it.id })
        // Without profiles every route is offered.
        assertEquals(listOf("n1", "n2"), viaEntries(Setup(routes = listOf(shared, orphan, af)), af).map { it.id })
        // A Tailscale or NetBird exit is never an entry.
        val mesh = listOf(Route("t", tsExit = "100.101.102.103"), Route("nb", nbExit = "exit-home"))
        assertEquals(listOf("n1", "n2"), viaEntries(Setup(routes = listOf(shared, orphan, af) + mesh), af).map { it.id })
    }

    @Test fun disguiseGreysPortAndJunkOnly() {
        assertTrue(disguiseIdle(PORT_OPT, "shadowsocks"))
        assertTrue(disguiseIdle(JUNK_OPT, "v2ray"))
        assertFalse(disguiseIdle(PORT_OPT, null))
        assertFalse(disguiseIdle(JUNK_OPT, null))
        assertFalse(disguiseIdle(MTU_OPT, "shadowsocks"))
    }

    private val tunnel = WgPeer("Home", "private", listOf("10.0.0.2/32"), "peer", endpoint = "home.example.org:51820", allowedIps = listOf("192.168.1.0/24"))

    /** The home network's row says where it goes, and what tapping it opens: the sign-in, its devices, or the tailnet. */
    @Test fun homeRowSaysWhereATapGoes() {
        assertEquals("WireGuard · home.example.org", homeLine(tailscale = false, wg = tunnel, signIn = false, devices = null))
        val awg = tunnel.copy(amnezia = mapOf("I1" to "<t>"))
        assertEquals("AmneziaWG · home.example.org", homeLine(false, awg, false, null))
        assertEquals("Home tunnel paused · Direct on trusted Wi-Fi", homeLine(false, awg, false, null, paused = true))
        assertEquals("Tailscale · Sign-in needed ›", homeLine(tailscale = true, wg = null, signIn = true, devices = null))
        assertEquals("Tailscale · 0 devices ›", homeLine(tailscale = true, wg = null, signIn = false, devices = 0))
        assertEquals("Tailscale · 1 device ›", homeLine(tailscale = true, wg = null, signIn = false, devices = 1))
        assertEquals("Tailscale · 5 devices ›", homeLine(tailscale = true, wg = null, signIn = false, devices = 5))
        // Nothing reported yet (or not connected): the row still says where it goes.
        assertEquals("Tailscale ›", homeLine(tailscale = true, wg = null, signIn = false, devices = null))
        // Signed in, waiting for the server to approve this phone: no sign-in to offer.
        assertEquals("Tailscale · Waiting for approval ›", homeLine(true, null, true, null, approval = true))
        assertEquals("Tailscale · 5 devices ›", homeLine(true, null, false, 5, approval = true))
    }

    /** NetBird's row reads the same way, and a failure is named before its devices. */
    @Test fun netbirdsHomeRowSaysWhereATapGoes() {
        val peer = app.unbraid.vpn.NbStatus.Peer("nas.netbird.cloud", "100.101.0.7")
        val runs = app.unbraid.vpn.NbStatus("running", peers = listOf(peer))
        assertEquals("NetBird · Sign-in needed ›", nbHomeLine(true, null))
        assertEquals("NetBird ›", nbHomeLine(false, null))
        assertEquals("NetBird · Connecting ›", nbHomeLine(false, app.unbraid.vpn.NbStatus("starting")))
        assertEquals("NetBird · 1 device ›", nbHomeLine(false, runs))
        assertEquals("NetBird · 0 devices ›", nbHomeLine(false, runs.copy(peers = emptyList())))
        assertEquals("NetBird · Couldn't connect ›", nbHomeLine(false, app.unbraid.vpn.NbStatus("failed")))
        assertEquals("NetBird · Couldn't connect ›", nbHomeLine(false, app.unbraid.vpn.NbStatus("starting", error = "no route")))
        // The Devices page while it has none to show: what to do, and whether Connect is offered.
        val on = app.unbraid.vpn.VpnState.Phase.On
        assertEquals("Sign in to NetBird first" to false, nbDevicesWait(false, on, null))
        assertEquals("Sign in to NetBird first" to false, nbDevicesWait(true, on, app.unbraid.vpn.NbStatus("failed", needsLogin = true)))
        assertEquals("Connect to load devices" to true, nbDevicesWait(true, app.unbraid.vpn.VpnState.Phase.Off, null))
        assertEquals("NetBird couldn't connect" to false, nbDevicesWait(true, on, app.unbraid.vpn.NbStatus("failed")))
        assertEquals("Waiting for NetBird…" to false, nbDevicesWait(true, on, null))
    }

    /** Paused on a trusted Wi-Fi, the home row says where its traffic goes instead, and names the Wi-Fi it is paused on. */
    @Test fun homeRowSaysWhenTheHomeTunnelIsPaused() {
        assertEquals(
            "Home tunnel paused · Direct on Home-5G",
            homeLine(tailscale = false, wg = tunnel, signIn = false, devices = null, paused = true, wifiName = "Home-5G"),
        )
        // Android didn't let the name be read: the row still says where the traffic goes.
        assertEquals(
            "Home tunnel paused · Direct on trusted Wi-Fi",
            homeLine(tailscale = false, wg = tunnel, signIn = false, devices = null, paused = true, wifiName = null),
        )
        // Not paused, whatever Wi-Fi was last read: the line is the one it always was.
        assertEquals(
            "WireGuard · home.example.org",
            homeLine(tailscale = false, wg = tunnel, signIn = false, devices = null, paused = false, wifiName = "Home-5G"),
        )
        // A Tailscale home is never paused by the Wi-Fi: its own lines stay as they are.
        assertEquals("Tailscale · 3 devices ›", homeLine(true, null, false, 3, paused = true, wifiName = "Home-5G"))
        assertEquals("Tailscale · Sign-in needed ›", homeLine(true, null, true, null, paused = true, wifiName = "Home-5G"))
    }

    /**
     * One home is one row, both homes are two: Tailscale's row first, then the Home tunnel's, which names the ranges
     * it reaches instead of the tailnet's LANs. A home alone keeps the single row and title it always had.
     */
    @Test fun homeRowsShowEachHomeTheSetupHas() {
        // Tailscale alone: the one row it always had, titled with the LANs behind its subnet router or the tailnet.
        assertEquals(listOf(true to "Your tailnet"), homeRows(Home(tailscale = true)))
        assertEquals(listOf(true to "192.168.178.0/24"), homeRows(Home(tailscale = true, subnets = listOf("192.168.178.0/24"))))
        // The Home tunnel alone: its row, titled as it always was (its own ranges don't title it).
        assertEquals(listOf(false to "Home tunnel"), homeRows(Home(wg = tunnel)))
        assertEquals(listOf(false to "Home tunnel"), homeRows(Home(wg = tunnel.copy(allowedIps = listOf("0.0.0.0/0"), address = listOf("10.0.0.5/24")))))
        // Both: two rows, Tailscale first, then the tunnel's own ranges.
        assertEquals(listOf(true to "Your tailnet", false to "192.168.1.0/24"), homeRows(Home(tailscale = true, wg = tunnel)))
        // A tunnel with no private range to name falls back to its own name, beside a titled Tailscale row.
        assertEquals(listOf(true to "192.168.178.0/24", false to "Home tunnel"), homeRows(Home(tailscale = true, subnets = listOf("192.168.178.0/24"), wg = tunnel.copy(allowedIps = listOf("0.0.0.0/0"), address = emptyList()))))
        // No home set up: no section, no row.
        assertEquals(emptyList<Pair<Boolean, String>>(), homeRows(Home()))
    }

    /** The running notice says the Home tunnel is paused, in the route list's own separator, and never names the Wi-Fi. */
    @Test fun runningNoticeSaysOnlyThatTheHomeTunnelIsPaused() {
        val home = Setup(profile = "Home")
        assertEquals("Home  ·  NL default  ·  US 3", runningNoticeText(home, listOf("NL default", "US 3"), homePaused = false))
        assertEquals("Home  ·  NL default  ·  US 3  ·  Home tunnel paused", runningNoticeText(home, listOf("NL default", "US 3"), homePaused = true))
        val direct = Setup(defaultRoute = DIRECT, routes = emptyList())
        assertEquals("Direct default", runningNoticeText(direct, emptyList(), homePaused = false))
        assertEquals("Direct default  ·  Home tunnel paused", runningNoticeText(direct, emptyList(), homePaused = true))
    }

    @Test fun theRunningNoticeNamesTheHomeNetworkWithoutAnExitRoute() {
        val nb = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        fun notice(h: Home) = runningNoticeText(Setup(defaultRoute = DIRECT, routes = emptyList(), home = h), emptyList(), false)
        assertEquals("Direct default  ·  NetBird", notice(nb))
        assertEquals("Direct default  ·  Tailscale", notice(Home(tailscale = true)))
        assertEquals("Direct default  ·  Tailscale  ·  NetBird", notice(nb.copy(tailscale = true)))
    }

    @Test fun usedByRowsSayHowTheTunnelGoes() {
        assertEquals("through Shadowsocks", disguiseLabel("shadowsocks"))
        assertEquals("through V2Ray", disguiseLabel("v2ray"))
        assertNull(disguiseLabel(null))
        assertNull(disguiseLabel("off"))
    }

    /** Ping on the normal connection says what it gives away and that Block still holds, without dashes. */
    @Test fun thePingSettingSaysWhatItGivesAway() {
        assertEquals("On · may show your IP", directPingSub(true))
        assertEquals("Off · may block internet ping", directPingSub(false))
        val (on, off) = listOf(true, false).map { with(app.unbraid.ui.directPingInfo(it)) { "$lead ${points.joinToString(" ")}" } }
        for (fact in listOf("normal connection", "real IP address", "looked up outside the VPN", "Block")) assertTrue(fact, fact in on)
        for (fact in listOf("ping to the internet is refused", "home devices still answer while no app is blocked", "Blocking any app also blocks local pings")) assertTrue(fact, fact in off)
        assertFalse((on + off).any { it == '–' || it == '—' })
    }

    /** Whatever is short on VPN behaviour, the sheet still says who loses internet, and when apps go out unprotected. */
    @Test fun theBlockingSheetKeepsEveryWarning() {
        val all = with(app.unbraid.ui.BLOCKING_INFO) { "$lead ${points.joinToString(" ")}" }
        for (fact in listOf("Without blocking, apps can use your normal connection", "before you first connect", "is paused", "if unbraid stops", "including Direct apps, loses internet whenever unbraid is paused or off",
            "Direct apps stay in unbraid", "Website and local rules can override Direct", "can only open their page")) assertTrue(fact, fact in all)
        assertTrue("Devices on your hotspot" in app.unbraid.ui.SCOPE_INFO.points.single())
        assertTrue("InfoNote(\"Not for Private Space, work apps or hotspot devices\", SCOPE_INFO)" in java.io.File("src/main/java/app/unbraid/ui/SettingsScreen.kt").readText())
    }

    /** "From your tailnet" texts say what happens without dashes. */
    @Test fun theWaitingTailnetLineSaysWhatItWaitsFor() {
        assertEquals("Waiting for Tailscale to sign in again. Until then these names are refused.", TAILNET_SIGN_IN)
        assertEquals("Refused until Tailscale signs in again", TAILNET_ROW)
        assertEquals("Not supported: reverse lookups for these addresses are refused", TAILNET_REVERSE)
        val official = "https://controlplane.tailscale.com"
        val ok = TsDnsRoute("a.example", listOf(TsDnsServer("10.1.0.53", true, false)))
        val rev = TsDnsRoute("10.in-addr.arpa", listOf(TsDnsServer("10.1.0.53", true, false)), applies = false)
        fun withRoutes(vararg routes: TsDnsRoute) = Setup(
            routes = listOf(nl), defaultRoute = "nl",
            home = Home(tailscale = true, tsDns = TailnetDns(official, "example.com", "userid:1", routes.toList())),
            prefs = Prefs(tailnetDns = true),
        )
        val vpn = VpnState(phase = VpnState.Phase.On, tsState = "Running")
        val texts = listOf(
            TAILNET_SIGN_IN,
            TAILNET_ROW,
            TAILNET_REVERSE,
            tailnetSummary(withRoutes(ok), vpn)!!,
            tailnetSummary(withRoutes(ok, rev), vpn)!!,
        )
        for (t in texts) assertFalse(t, t.contains('-') || t.contains('–') || t.contains('—'))
    }
}

/** Where a screen says a few words, the sheet behind its ⓘ still holds every fact. */
class ShortNotesTest {
    private fun src(name: String) = File("src/main/java/app/unbraid/$name").readText()
    private fun Info.all() = "$lead ${points.joinToString(" ")}"
    private fun holds(info: Info, vararg facts: String) = facts.forEach { assertTrue("${info.title}: $it", it in info.all()) }

    @Test fun protectionSheetsKeepEveryFact() {
        holds(DIRECT_FILTER_INFO, "Direct default", "also filters Direct sites in all apps")
        holds(FILTER_ROUTES_INFO, "inside each route's own tunnel")
        holds(DIRECT_DNS_INFO, "phone's DNS", "stay in unbraid if Android blocking is on")
        holds(SEEN_INFO, "can see a VPN is on", "banking and streaming apps refuse")
        holds(KEPT_IN_INFO, "every app in this profile passes through unbraid")
        holds(otherDnsInfo("dns.example"), "dns.example", "applies to every app", "copy it")
        // Turned on for the other apps, it does all that the warning about it says.
        assertTrue(otherDnsInfo("h").points.containsAll(privateDnsInfo("h").points.dropLast(1)))
        holds(privateDnsInfo("dns.example"), "Android uses dns.example for name lookups across all apps", "website routes and website blocks don't apply",
            "Blocked apps can still look names up, though not connect", "Automatic")
        val page = src("ui/SettingsScreen.kt").substringAfter("p == \"dns\" -> ").substringBefore("p == \"stats\" -> ")
        for (part in listOf("if (filter.directApps) note(\"Apps can see the VPN\", SEEN_INFO)", "info = FILTER_ROUTES_INFO.takeIf { filter.routes && !atHome }",
            "if (vpn.lockdown && running) note(\"Android keeps Direct apps in \$APP\", KEPT_IN_INFO)")) assertTrue(part, part in page)
    }

    @Test fun localNamesHomeAndBackupSheetsKeepEveryFact() {
        holds(LOCAL_NAMES_INFO, "answer their own domains first", "your rules come before theirs", "unbraid never asks another server", "skip unbraid's filter", "only when unbraid handles the name lookup", "phone's DNS")
        holds(NAMES_INFO, "only your home network", "printer.lan")
        holds(LAN_INFO, "printers, casting, network drives and your router can be reached", "Nearby devices permission")
        holds(BACKUP_INFO, BACKUP_HOLDS, BACKUP_LEAVES, "profiles assigned to networks but omit your list of trusted networks", "same version of unbraid or a newer one", "passphrase")
        holds(HISTORY_INFO, "only on this phone, never uploaded", "keeps what's saved")
        holds(UPDATE_INFO, "unbraid.app", "about once a day", "not your VPN, so the site sees your own IP address", "retry after an hour")
        assertTrue("note(\"The check bypasses your VPN\", UPDATE_INFO, warn = true)" in src("ui/SettingsScreen.kt"))
    }

    /** The Block sheet keeps its sentences; the settings row says the same in a few words. */
    @Test fun theLocalBlockRowIsShortAndItsSheetIsNot() {
        assertEquals("Blocked apps may still reach devices on your Wi-Fi.", blockLanLine(false, false))
        assertEquals("Blocked apps: no local devices", blockLanLine(false, true))
        for (lockdown in listOf(true, false)) {
            assertEquals("Casting and printing may fail", blockLanLine(true, lockdown))
            // The sheet's sentence is what happens now; what the switch would change is said as an "if".
            for (on in listOf(true, false)) assertEquals(blockLanSub(on, lockdown), blockLanInfo(on, lockdown).lead)
            assertTrue(blockLanInfo(false, lockdown).points.single().startsWith("If you turn this on, "))
        }
        assertTrue("blockLanSub(setup.prefs.blockLan, vpn.lockdown)" in src("ui/RoutesScreen.kt"))
    }

    @Test fun blockAndProxyTextsKeepEveryFact() {
        holds(PORT_INFO, "only checks if the port answers", "login is used when you connect")
        assertTrue("InfoNote(\"Checks the port only\", PORT_INFO" in src("ui/ProxyScreen.kt"))
        assertTrue("only when it handles the name lookup" in BLOCK_SHEET && "Paused or off, unbraid blocks nothing." in BLOCK_SHEET)
        // A blocked app's own ways out are said on its row, in full.
        assertTrue(blockNote(BLOCK_NOTE, true, app.unbraid.data.Prefs(blockLan = false), false).contains("Some local addresses may bypass this block. Some Tailscale devices may still connect."))
    }

    @Test fun statsSpeedTestAndCallingSheetsKeepEveryFact() {
        holds(COUNT_INFO, "passes through unbraid", "unless connections without VPN are blocked or they pass through for the Protection filter", "follow a Direct default route are counted", "Flows")
        holds(FASTEST_INFO, "fastest speed test in this period", "measured apart")
        holds(TEST_INFO, "M-Lab", "in the route's country, or a nearby one", "Ten seconds each way, with real data")
        holds(TOGETHER_INFO, "finds a test server for every route", "all upload together: ten seconds each", "At most 10 routes", "not in use yet connects just for the test", "the VPN then restarts for a moment before and after")
        holds(CARRIER_INFO, "real address of your carrier's server", "already recognises most carriers", "stops working with unbraid on", "ePDG")
        holds(NORD_INFO, "10 connections per account", "each active location uses one")
        holds(EARLIER_INFO, "offline until you sign in again or choose other routes")
        holds(EXITS_INFO, "on their own pages in Settings")
    }

    @Test fun theCopiedNameSheetsKeepTheWholeWarning() {
        holds(COPIED_TRUST_INFO, TRUSTED_WIFI_COPIED_NOTE)
        holds(COPIED_PROFILE_INFO, WIFI_PROFILES_COPIED_NOTE)
    }

    /** A sheet is short, without dashes, and names a guide by its page. */
    @Test fun everySheetIsShort() {
        for (i in listOf(NB_INFO, NB_LINK_INFO, TS_PAGE_INFO, HEADSCALE_INFO, SUBNETS_INFO, BLOCKING_INFO, SCOPE_INFO, LAN_INFO, blockLanInfo(true, true), DIRECT_FILTER_INFO,
            FILTER_ROUTES_INFO, DIRECT_DNS_INFO, SEEN_INFO, KEPT_IN_INFO, otherDnsInfo("h"), BACKUP_INFO, HISTORY_INFO, UPDATE_INFO, LOCAL_NAMES_INFO, NAMES_INFO, privateDnsInfo("h"),
            directPingInfo(true), directPingInfo(false), inboundInfo(null), sitesInfo(true), PORT_INFO,
            COUNT_INFO, FASTEST_INFO, TEST_INFO, TOGETHER_INFO, CARRIER_INFO, NORD_INFO, EARLIER_INFO, EXITS_INFO, COPIED_TRUST_INFO,
            COPIED_PROFILE_INFO, WIFI_NAMES_INFO, PROFILES_INFO, switchingInfo(true), switchingInfo(false))) {
            assertTrue(i.title, i.points.size <= 3)
            assertFalse(i.title, (i.title + i.all()).any { it == '–' || it == '—' })
            i.learnMore?.let { assertTrue(it, Regex("[a-z0-9]+(-[a-z0-9]+)+").matches(it)) }
        }
    }
}
