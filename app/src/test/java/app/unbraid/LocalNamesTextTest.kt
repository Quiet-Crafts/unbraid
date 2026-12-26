package app.unbraid

import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Home
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.WgPeer
import app.unbraid.ui.NAME_TYPED
import app.unbraid.ui.SERVER_TYPED
import app.unbraid.ui.homeTunnels
import app.unbraid.ui.localNamesHub
import app.unbraid.ui.localNamesSummary
import app.unbraid.ui.namesError
import app.unbraid.ui.ruleLine
import app.unbraid.ui.ruleReady
import app.unbraid.ui.ruleState
import app.unbraid.ui.saveError
import app.unbraid.ui.serverError
import app.unbraid.ui.tunnelNote
import app.unbraid.ui.viaName
import app.unbraid.vpn.NbStatus
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.VpnState.Phase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The words of Local names: each row state, what the entrances sum up, and what the Add and Edit sheets refuse. */
class LocalNamesTextTest {
    /** unbraid on, with the tailnet's node running; and unbraid off. */
    private val on = VpnState(phase = Phase.On, tsState = "Running")
    private val off = VpnState(phase = Phase.Off)

    /** A home WireGuard tunnel to a router that answers its own network. */
    private val router = WgPeer("Home", "private", listOf("192.168.1.201/24"), "public", null, "router.example:51820", listOf("192.168.1.0/24"))

    private val tsHome = Setup(home = Home(tailscale = true, subnets = listOf("192.168.1.0/24")))
    private val wgHome = Setup(home = Home(wg = router))
    private val both = Setup(home = Home(tailscale = true, subnets = listOf("192.168.1.0/24"), wg = router))
    private val lan = DnsRule("lan", "192.168.1.1", "ts")
    private val office = DnsRule("office", "192.168.1.2", "ts")
    private val homeLan = DnsRule("lan", "192.168.1.1", "wg")

    private fun with(vararg rules: DnsRule, setup: Setup = tsHome) = setup.copy(prefs = Prefs(dnsRules = rules.toList()))

    @Test fun aRuleSaysWhatAnswersItAndWhetherItApplies() {
        assertEquals("Applied", ruleState(lan, tsHome, on))
        assertEquals("Answered by 192.168.1.1 through Tailscale · Applied", ruleLine(lan, tsHome, on))
        assertEquals("Answered by 192.168.1.1 through Home WireGuard · Applied", ruleLine(homeLan, wgHome, on))
    }

    @Test fun aRuleUnderNetbirdsDomainLeavesTheNamesToNetbird() {
        val rule = homeLan.copy(names = "office.mesh.example")
        val home = wgHome.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        val s = with(rule, setup = Setup(home = home))
        assertEquals(" · 1 local name", localNamesHub(s, on))
        val allowed = s.copy(home = home.copy(nbSuffixAllowed = "mesh.example"))
        assertEquals("Not applied: NetBird answers these names itself", ruleLine(rule, allowed, on))
        assertEquals("", localNamesHub(allowed, on))
        // A tailnet's domain further inside NetBird's stays the tailnet's.
        val both = allowed.copy(home = allowed.home.copy(tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = rule.names))
        assertEquals("Not applied: your tailnet's names are answered through Tailscale already", ruleLine(rule, both, on.copy(tsSuffix = rule.names)))
    }

    @Test fun aTunnelThatIsOffSaysItsNamesDoNotResolve() {
        assertEquals("Tailscale is off, these names won't resolve", ruleState(lan, tsHome, VpnState(phase = Phase.On, tsState = "Stopped")))
        assertEquals("Tailscale is off, these names won't resolve", ruleState(lan, tsHome, VpnState(phase = Phase.On, tsState = "NeedsMachineAuth")))
        // Home WireGuard has no state of its own: it runs while unbraid does, and is gone from the phone otherwise.
        assertEquals("Applied when unbraid is on", ruleState(homeLan, wgHome, off))
    }

    @Test fun aTunnelGoneFromThisPhoneIsNotSetUp() {
        assertEquals("Tailscale isn't set up, these names won't resolve", ruleState(lan, wgHome, on))
        assertEquals("Home WireGuard isn't set up, these names won't resolve", ruleState(homeLan, tsHome, on))
        assertEquals("Answered by 192.168.1.1 through Tailscale · Tailscale isn't set up, these names won't resolve", ruleLine(lan, wgHome, on))
    }

    @Test fun whileUnbraidIsOffNothingAboutTheNamesIsWrong() {
        // The row waits for unbraid instead of claiming its tunnel is off; a tunnel the phone lost still says so.
        assertEquals("Applied when unbraid is on", ruleState(lan, tsHome, off))
        assertEquals("Applied when unbraid is on", ruleState(lan, tsHome, VpnState(phase = Phase.Connecting)))
        assertEquals("Tailscale isn't set up, these names won't resolve", ruleState(lan, wgHome, off))
        // Nothing is counted as not working, however many rules would fail once unbraid is on: the entrance just counts.
        val broken = DnsRule("printer", "192.168.50.1", "ts")
        assertEquals("2 of yours · 1 not working", localNamesSummary(with(lan, broken), on))
        assertEquals("2 of yours", localNamesSummary(with(lan, broken), off))
        assertEquals("1 of yours", localNamesSummary(with(lan), off))
    }

    @Test fun anAddressItsTunnelDoesNotReachSaysSo() {
        assertEquals("Not applied: 192.168.50.1 isn't reached through Tailscale", ruleState(DnsRule("lan", "192.168.50.1", "ts"), tsHome, on))
        assertEquals("Not applied: 10.0.0.53 isn't reached through Home WireGuard", ruleState(DnsRule("lan", "10.0.0.53", "wg"), wgHome, on))
        // A peer that routes every address reaches any of them.
        val all = Setup(home = Home(wg = router.copy(allowedIps = listOf("0.0.0.0/0"))))
        assertEquals("Applied", ruleState(DnsRule("lan", "10.0.0.53", "wg"), all, on))
    }

    @Test fun aNetbirdExitDoesNotReachAPrivateServerOutsideItsNetworks() {
        val rule = DnsRule("lan", "192.168.1.1", "nb")
        val s = with(rule, setup = Setup(home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k"),
            routes = listOf(Route("nb", nbExit = "exit")), apps = mapOf("com.browser" to "nb")))
        val nb = NbStatus("running", network = "100.101.0.0/16")
        assertEquals("exit", s.nbExit)
        assertEquals("Not applied: 192.168.1.1 isn't reached through NetBird", ruleState(rule, s, on.copy(nb = nb)))
        assertEquals("", localNamesHub(s, on.copy(nb = nb)))
        assertEquals("Applied", ruleState(rule, s, on.copy(nb = nb.copy(routes = listOf("192.168.1.0/24")))))
    }

    @Test fun theEditSheetSaysWhyNamesEndingInThisWontResolve() {
        assertNull(tunnelNote("ts", "lan", tsHome, on))
        assertEquals(
            "Tailscale is off. Names ending in office won't resolve until it is on again.",
            tunnelNote("ts", "office", tsHome, VpnState(phase = Phase.On, tsState = "Stopped")),
        )
        // A tunnel this phone no longer has won't answer until it is set up again.
        assertEquals("Tailscale isn't set up. Names ending in office won't resolve.", tunnelNote("ts", "office", wgHome, on))
        assertEquals("Home WireGuard isn't set up. Names ending in office won't resolve.", tunnelNote("wg", "office", tsHome, on))
        // The line is about the tunnel picked in THROUGH, not the saved rule's own.
        assertNull(tunnelNote("wg", "office", both, on))
        assertNull(tunnelNote("ts", "office", both, on))
        // While unbraid itself isn't on the names wait for it, so the tunnel is not said to be off.
        assertNull(tunnelNote("ts", "office", tsHome, off))
        assertNull(tunnelNote("ts", "office", tsHome, VpnState(phase = Phase.Connecting)))
    }

    @Test fun aTunnelStillComingUpSaysStartingNotOff() {
        // Every rule change restarts the engine: for a few seconds unbraid is on and Tailscale reports no state yet.
        for (state in listOf(null, "", "NoState", "Starting")) {
            val coming = VpnState(phase = Phase.On, tsState = state)
            assertEquals(state, "Tailscale is starting", ruleState(lan, tsHome, coming))
            assertEquals(state, "Answered by 192.168.1.1 through Tailscale · Tailscale is starting", ruleLine(lan, tsHome, coming))
            // Nothing to warn about in the sheet: the names resolve again on their own.
            assertNull(state, tunnelNote("ts", "office", tsHome, coming))
            // Nor does the entrance line count the rule as not working meanwhile.
            assertFalse(state, localNamesSummary(tsHome.copy(prefs = tsHome.prefs.copy(dnsRules = listOf(lan))), coming).contains("not working"))
            // A WireGuard rule's own problem still counts: its server lies outside what the home tunnel reaches.
            val stray = DnsRule("nas", "10.9.9.9", "wg")
            assertTrue(state, localNamesSummary(both.copy(prefs = both.prefs.copy(dnsRules = listOf(stray))), coming).endsWith("1 not working"))
        }
        // Gone, signed out, waiting for approval: the row still says the tunnel is off.
        for (state in listOf("NeedsLogin", "NeedsMachineAuth", "Stopped", "InUseOtherUser")) {
            val away = VpnState(phase = Phase.On, tsState = state)
            assertEquals(state, "Tailscale is off, these names won't resolve", ruleState(lan, tsHome, away))
            assertEquals(state, "Tailscale is off. Names ending in office won't resolve until it is on again.", tunnelNote("ts", "office", tsHome, away))
        }
        // Running means answered, and the home WireGuard has no state of its own: neither starts.
        assertEquals("Applied", ruleState(lan, tsHome, on))
        assertEquals("Applied", ruleState(homeLan, wgHome, VpnState(phase = Phase.On, tsState = null)))
        // A tunnel this phone lost is not starting, and while unbraid is off the names wait for it.
        assertEquals("Tailscale isn't set up, these names won't resolve", ruleState(lan, wgHome, VpnState(phase = Phase.On, tsState = "Starting")))
        assertEquals("Applied when unbraid is on", ruleState(lan, tsHome, VpnState(phase = Phase.Off, tsState = "Starting")))
    }

    @Test fun aPublicEndingWarnsButStillSaves() {
        val com = "Every name ending in .com would be answered by this server. Use a longer ending, such as example.com, unless that is what you want."
        assertEquals(com, DnsRules.publicEnding("com"))
        // The names typed are read as the rule keeps them, and a save that works is never blocked by the warning.
        for ((typed, want) in listOf("com" to com, "NL" to com.replace("com", "nl"), "io" to com.replace("com", "io"), "Bank" to com.replace("com", "bank"))) {
            assertEquals(typed, want, DnsRules.canonical(typed)?.let(DnsRules::publicEnding))
            assertNull(typed, namesError(tsHome, typed))
            assertTrue(typed, ruleReady(tsHome, typed, "192.168.1.1", "ts"))
        }
        // The home's own endings answer its names: nothing to say.
        for (local in listOf("lan", "home", "internal", "corp.example", "home.arpa")) assertNull(local, DnsRules.canonical(local)?.let(DnsRules::publicEnding))
        // Said without a dash anywhere, as the rest of the page is.
        assertFalse(com, com.any { it == '-' || it == '\u2013' || it == '\u2014' })
    }

    @Test fun theEntranceSaysHowManyRulesThereAreAndHowManyFail() {
        assertEquals("None yet", localNamesSummary(tsHome, on))
        assertEquals("1 of yours", localNamesSummary(with(lan), on))
        assertEquals("2 of yours · 1 not working", localNamesSummary(with(lan, DnsRule("printer", "192.168.50.1", "ts")), on))
        val tsRules = TailnetDns("https://controlplane.tailscale.com", "", "", listOf(
            TsDnsRoute("a.example", listOf(TsDnsServer("10.1.0.53", true, false))),
            TsDnsRoute("b.example", listOf(TsDnsServer("10.1.0.53", true, false))),
            TsDnsRoute("c.example", listOf(TsDnsServer("8.8.8.8", false, false))),
        ))
        val withTailnet = with(lan, office, setup = tsHome.copy(home = tsHome.home.copy(tsDns = tsRules)))
        val withEmptyTailnet = with(lan, office, setup = tsHome.copy(home = tsHome.home.copy(tsDns = tsRules.copy(routes = emptyList()))))
        assertEquals("2 of yours · 3 from your tailnet", localNamesSummary(withTailnet, on))
        assertEquals("2 of yours", localNamesSummary(withEmptyTailnet, on))
    }

    @Test fun theHubCountsTheNamesThatApply() {
        assertEquals("", localNamesHub(tsHome, on))
        assertEquals(" · 1 local name", localNamesHub(with(lan), on))
        assertEquals(" · 2 local names", localNamesHub(with(lan, office), on))
        // Nothing applies while the tunnel is off, so the hub says nothing about names.
        assertEquals("", localNamesHub(with(lan, office), off))
    }

    @Test fun theSheetsOfferOnlyTunnelsThisPhoneHas() {
        assertEquals(emptyList<String>(), homeTunnels(Setup()))
        assertEquals(listOf("ts"), homeTunnels(tsHome))
        assertEquals(listOf("ts", "wg"), homeTunnels(both))
        assertEquals(listOf("wg"), homeTunnels(wgHome))
        assertEquals("Tailscale", viaName("ts")); assertEquals("NetBird", viaName("nb"))
        val nb = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        assertEquals(listOf("nb"), homeTunnels(Setup(home = nb)))
        assertEquals(emptyList<String>(), homeTunnels(Setup(home = nb.copy(netbird = false))))
        assertEquals(emptyList<String>(), homeTunnels(Setup(home = nb.copy(nbPrivateKey = null))))
        assertEquals("Home WireGuard", viaName("wg"))
    }

    @Test fun aNameNoRuleCanHaveSaysWhy() {
        assertNull(namesError(tsHome, ""))
        assertNull(namesError(tsHome, "  "))
        assertEquals("Use a name ending like lan or home.arpa", namesError(tsHome, "la n"))
        assertEquals("Your tailnet's names are answered through Tailscale already", namesError(tsHome, "box.ts.net"))
        assertEquals("You already have a rule for lan. Edit that one instead.", namesError(with(lan), "LAN"))
        // The rule being edited is not a duplicate of itself.
        assertNull(namesError(with(lan), "lan", editing = "lan"))
        assertEquals("You already have a rule for lan. Edit that one instead.", namesError(with(lan, office), "lan", editing = "office"))
    }

    @Test fun theFieldsTakeAPastedValueWhole() {
        // 255 characters of name, 40 of address: past anything a rule can hold, so nothing is silently cut into a shape
        // that happens to be valid. What arrives is judged by the fields' errors, not shortened.
        assertEquals(255, NAME_TYPED)
        val long = "department.user-services.integration.cluster-01.corp.example.internal"
        assertEquals(long, app.unbraid.data.DnsRules.canonical(long.take(NAME_TYPED)))
        // Cut right after a dot, what is left is still too long to be a name.
        val longest = "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + "." + "d".repeat(61)
        assertEquals(longest, app.unbraid.data.DnsRules.canonical(longest))
        assertEquals(null, app.unbraid.data.DnsRules.canonical("$longest.example".take(NAME_TYPED)))
        assertEquals(40, SERVER_TYPED)
        assertEquals("Use a name ending like lan or home.arpa", namesError(tsHome, "a".repeat(NAME_TYPED)))
        assertEquals("Use an address like 192.168.1.1", serverError(tsHome, "lan", "192.168.1.1000", "ts"))
        assertEquals("Use an address like 192.168.1.1", serverError(tsHome, "lan", "192.168.1.1 192.168.1.1", "ts"))
        assertEquals("Use an address like 192.168.1.1", serverError(tsHome, "lan", "1".repeat(SERVER_TYPED), "ts"))
    }

    @Test fun anAddressASheetCannotUseSaysWhy() {
        assertNull(serverError(tsHome, "lan", "", "ts"))
        assertEquals("Use an address like 192.168.1.1", serverError(tsHome, "lan", "1.1.1", "ts"))
        // Tailscale's own resolver may never answer a rule.
        assertEquals("Use an address like 192.168.1.1", serverError(tsHome, "lan", "100.100.100.100", "ts"))
        assertNull(serverError(tsHome, "lan", "192.168.1.1", "ts"))
        assertNull(serverError(tsHome, "lan", "100.64.0.5", "ts"))
        assertEquals("Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard.", serverError(tsHome, "lan", "8.8.8.8", "ts"))
        assertEquals("Can't be reached through Home WireGuard. Use a server on your home network.", serverError(wgHome, "lan", "10.0.0.53", "wg"))
        // The names come first: without one there is no rule to check the address against.
        assertNull(serverError(tsHome, "", "8.8.8.8", "ts"))
    }

    @Test fun aRenameIsLeftAloneButAnyOtherChangeIsChecked() {
        // Its tunnel is gone from this phone: renaming it (the same address, the same tunnel) is never refused.
        assertNull(serverError(wgHome, "printer", "192.168.1.1", "ts", before = lan))
        // Another address, or another tunnel, is checked like a new rule's, also on a rule that doesn't work today.
        assertEquals(
            "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard.",
            serverError(wgHome, "lan", "8.8.8.8", "ts", before = lan),
        )
        assertEquals(
            "Can't be reached through Home WireGuard. Use a server on your home network.",
            serverError(tsHome, "lan", "192.168.1.1", "wg", before = lan),
        )
        // A rule that works today is checked as usual, also while it is being edited.
        assertEquals(
            "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard.",
            serverError(tsHome, "lan", "8.8.8.8", "ts", before = lan),
        )
    }

    @Test fun aSheetSavesOnlyWithANameAnAddressAndNoError() {
        assertTrue(ruleReady(tsHome, "lan", "192.168.1.1", "ts"))
        assertFalse(ruleReady(tsHome, "", "192.168.1.1", "ts"))
        assertFalse(ruleReady(tsHome, "lan", "", "ts"))
        assertFalse(ruleReady(tsHome, "lan", "8.8.8.8", "ts"))
        assertFalse(ruleReady(with(lan), "lan", "192.168.1.1", "ts"))
        assertTrue(ruleReady(with(lan), "lan", "192.168.1.1", "ts", editing = "lan", before = lan))
        // A dead rule can be renamed, not moved: its address is only unchecked while it stays the same.
        assertTrue(ruleReady(wgHome, "printer", "192.168.1.1", "ts", editing = "lan", before = lan))
        assertFalse(ruleReady(wgHome, "lan", "8.8.8.8", "ts", editing = "lan", before = lan))
    }

    @Test fun aSheetChecksTheSavedRulesAgainWhenItSaves() {
        assertNull(saveError(lan, emptyList()))
        // A rule that arrived while the sheet was open (a restore, another window): nothing is written, the sheet says why.
        assertEquals("You already have a rule for lan. Edit that one instead.", saveError(lan, listOf(lan)))
        assertEquals("You already have a rule for lan. Edit that one instead.", saveError(lan, listOf(homeLan, DnsRule("lan", "192.168.1.2", "ts"))))
        // The rule being edited replaces itself, so it is not a duplicate of itself.
        assertNull(saveError(lan, listOf(lan), editing = "lan"))
        assertNull(saveError(office, listOf(lan, office), editing = office.names))
        // A full list takes no more; an edit keeps the list the same length, so the rules there can still be changed.
        val full = (1..DnsRules.MAX).map { DnsRule("name$it", "192.168.1.1", "ts") }
        assertEquals("You can keep up to ${DnsRules.MAX} rules.", saveError(DnsRule("extra", "192.168.1.1", "ts"), full))
        assertNull(saveError(full.first(), full, editing = full.first().names))
    }
}
