package app.unbraid

import app.unbraid.data.DIRECT
import app.unbraid.data.Filter
import app.unbraid.ui.filterChosen
import app.unbraid.ui.filterSummary
import app.unbraid.ui.defaultHolder
import app.unbraid.ui.removeServerText
import app.unbraid.ui.nbServerName
import app.unbraid.ui.nbSignedIn
import app.unbraid.ui.netbirdHubSub
import app.unbraid.ui.netbirdSub
import app.unbraid.ui.tailscaleHomeSub
import app.unbraid.ui.tailscaleHubSub
import app.unbraid.ui.taildropRow
import app.unbraid.data.CarriesDefault
import kotlinx.coroutines.launch
import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

class SettingsTextsTest {
    @Test fun aReplacementKeyGetsItsOwnFullWarningDelay() = kotlinx.coroutines.runBlocking {
        val src = java.io.File("src/main/java/app/unbraid/ui/SettingsScreen.kt").readText()
        val warning = src.substringAfter("val tsKeyStuck =").substringBefore("LaunchedEffect(tsWant)")
        assertTrue(warning.contains("LaunchedEffect(tsTrying, tsKeyStuck)"))
        assertTrue(warning.contains("remember(tsTrying)"))
        var now = 0L
        var current = Any()
        val first = current
        val timers = mutableMapOf<Long, kotlin.coroutines.Continuation<Unit>>()
        suspend fun wait(ms: Long) = kotlinx.coroutines.suspendCancellableCoroutine<Unit> { timers[now + ms] = it }
        val shown = mutableListOf<Any>()
        launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            if (app.unbraid.ui.tsKeyWarning({ current === first }, ::wait)) shown += first
        }
        now = 19_000
        val replacement = Any()
        current = replacement
        launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            if (app.unbraid.ui.tsKeyWarning({ current === replacement }, ::wait)) shown += replacement
        }
        assertEquals(setOf(20_000L, 39_000L), timers.keys)
        timers.getValue(20_000).resumeWith(Result.success(Unit))
        kotlinx.coroutines.yield()
        assertTrue(shown.isEmpty())
        timers.getValue(39_000).resumeWith(Result.success(Unit))
        kotlinx.coroutines.yield()
        assertEquals(listOf(replacement), shown)
    }

    /** The own DNS server's line says how a server at home is reached, or what it still needs. */
    @Test fun ownDnsServerLine() {
        fun line(v: String, home: app.unbraid.data.Home = app.unbraid.data.Home(tailscale = true)) =
            app.unbraid.ui.ownDnsSub(app.unbraid.data.Setup(home = home, prefs = app.unbraid.data.Prefs(filter = Filter(app.unbraid.data.Filters.OWN, v))))
        assertEquals("100.101.1.2 · through Tailscale", line("100.101.1.2"))
        assertEquals("tls://box.tail1234.ts.net · through Tailscale", line("tls://box.tail1234.ts.net"))
        assertEquals("100.101.1.2 · needs Reach your tailnet on, under Tailscale", line("100.101.1.2", app.unbraid.data.Home()))
        assertEquals("1.1.1.1 · not encrypted", line("1.1.1.1"))
        assertEquals("tls://dns.corp.example · through Tailscale", line("tls://dns.corp.example", app.unbraid.data.Home(tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example")))
        assertEquals("tls://dns.example.org", line("tls://dns.example.org"))
        assertEquals("nonsense · not encrypted", line("nonsense"))
        // A server in NetBird's network: through NetBird with its home toggle on, else that toggle is what it needs.
        val nb = app.unbraid.vpn.NbStatus(state = "running", network = "100.101.0.0/16")
        fun nbLine(home: Boolean, exit: Boolean = true) = app.unbraid.ui.ownDnsSub(app.unbraid.data.Setup(
            home = app.unbraid.data.Home(netbird = home, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k"),
            routes = listOfNotNull(app.unbraid.data.Route("nbx", nbExit = "exit-home").takeIf { exit }), defaultRoute = if (exit) "nbx" else app.unbraid.data.DIRECT,
            prefs = app.unbraid.data.Prefs(filter = Filter(app.unbraid.data.Filters.OWN, "100.101.0.53"))), nb = nb)
        assertEquals("100.101.0.53 · through NetBird", nbLine(true))
        assertEquals("100.101.0.53 · needs Reach your NetBird network on, under NetBird", nbLine(false))
        // Signed in with home access off and no exit route: still NetBird's toggle, not the tailnet's.
        assertEquals("100.101.0.53 · needs Reach your NetBird network on, under NetBird", nbLine(false, exit = false))
    }

    @Test fun ownDnsServerSaysWhenNetbirdLosesItsRoute() {
        val ip = "192.168.1.53"
        val s = app.unbraid.data.Setup(
            home = app.unbraid.data.Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbFilter = ip),
            prefs = app.unbraid.data.Prefs(filter = Filter(app.unbraid.data.Filters.OWN, ip)))
        val nb = app.unbraid.vpn.NbStatus("running", network = "100.101.0.0/16")
        assertEquals("$ip · through NetBird", app.unbraid.ui.ownDnsSub(s, nb = nb.copy(routes = listOf("192.168.1.0/24"))))
        assertEquals("$ip · through NetBird only · the route is gone, so choose another server or turn off Reach your NetBird network",
            app.unbraid.ui.ownDnsSub(s, nb = nb))
        assertEquals("$ip · not encrypted", app.unbraid.ui.ownDnsSub(s.copy(home = s.home.copy(nbFilter = null)), nb = nb))
    }

    @Test fun netbirdSaysItsStateAndItsSignIn() {
        val runs = app.unbraid.vpn.NbStatus("running", management = true)
        assertEquals("Sign-in needed", netbirdSub(false, true, null))
        assertEquals("Sign-in needed", netbirdSub(true, true, app.unbraid.vpn.NbStatus("failed", "x", needsLogin = true)))
        val retry = app.unbraid.vpn.NbStatus("failed", "sign in: setup key is invalid")
        assertEquals("Couldn't connect: the server refused this setup key", netbirdSub(false, true, retry))
        assertEquals("Sign-in needed", netbirdSub(false, true, retry.copy(needsLogin = true)))
        assertEquals("Sign-in needed", netbirdSub(false, false, null))
        assertEquals("Connects with unbraid", netbirdSub(true, false, null))
        assertEquals("Starting", netbirdSub(true, true, null))
        assertEquals("Connected", netbirdSub(true, true, runs))
        assertEquals("Connected · management server unreachable", netbirdSub(true, true, runs.copy(management = false)))
        assertEquals("Can't reach its server yet, trying again", netbirdSub(true, true, app.unbraid.vpn.NbStatus("starting", "dial tcp: timeout")))
        assertEquals("This server's certificate isn't trusted. unbraid needs one from a public certificate authority.",
            netbirdSub(true, true, app.unbraid.vpn.NbStatus("starting", "dial context: certificate not trusted: x509: certificate signed by unknown authority")))
        assertEquals("Couldn't connect: the server refused this setup key", netbirdSub(true, true, app.unbraid.vpn.NbStatus("failed", "login: rpc error: code = PermissionDenied desc = setup key is invalid")))
        assertEquals("NetBird stopped. Connect again.", netbirdSub(true, true, app.unbraid.vpn.NbStatus("failed", "NetBird stopped. Connect again.")))
        assertEquals("Couldn't connect: no route", netbirdSub(true, true, app.unbraid.vpn.NbStatus("failed", "no route")))
        assertEquals("Connected", netbirdHubSub(true, false, true, "Connected"))
        assertEquals("Exit node only · Connected", netbirdHubSub(false, true, true, "Connected"))
        assertEquals("Off", netbirdHubSub(false, false, true, "Connected"))
        assertEquals("Not signed in", netbirdHubSub(false, false, false, "Sign-in needed"))
        assertEquals("NetBird", nbServerName(null))
        assertEquals("NetBird", nbServerName("https://api.netbird.io/"))
        assertEquals("nb.example.org", nbServerName("https://nb.example.org:8443"))
        val home = app.unbraid.data.Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        val s = app.unbraid.data.Setup(home = home)
        assertEquals("Signed in with your browser" to "nb.example.org", nbSignedIn(s.copy(home = home.copy(nbBrowserSignIn = 1))))
        assertEquals("Signed in with a setup key" to "nb.example.org · the key was erased after sign-in", nbSignedIn(s))
    }

    @Test fun aReplacementKeyWaitsForReachOrAnExit() {
        val key = app.unbraid.data.Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbSetupKey = "K")
        val exit = app.unbraid.data.Route("nb", nbExit = "home")
        val s = app.unbraid.data.Setup(home = key, routes = listOf(exit), defaultRoute = DIRECT)
        assertNull(app.unbraid.ui.nbKeyWait(s.copy(home = key.withoutNetbird()))) // a first key
        assertTrue("Reach your NetBird network" in nbSignedIn(s).second)
        val ready = "Setup key saved" to "Signs in to nb.example.org when unbraid connects"
        assertEquals(ready, nbSignedIn(s.copy(home = key.copy(netbird = true))))
        assertEquals(ready, nbSignedIn(s.copy(defaultRoute = exit.id)))
        assertTrue("Reach your NetBird network" in nbSignedIn(s.copy(defaultRoute = exit.id, routes = listOf(exit.copy(via = "entry")))).second)
    }

    /** A name a rule of yours answers is reached as that rule goes, or not at all while the rule can't run. */
    @Test fun aFilterARuleNamesSaysHowItIsReached() {
        fun ruled(via: String, home: app.unbraid.data.Home) = app.unbraid.ui.ownDnsSub(app.unbraid.data.Setup(home = home, prefs = app.unbraid.data.Prefs(
            filter = Filter(app.unbraid.data.Filters.OWN, "tls://dns.corp.example"), dnsRules = listOf(app.unbraid.data.DnsRule("corp.example", "100.101.1.2", via)))))
        assertEquals("tls://dns.corp.example · through Tailscale", ruled("ts", app.unbraid.data.Home(tailscale = true)))
        assertEquals("tls://dns.corp.example · needs Reach your tailnet on, under Tailscale", ruled("ts", app.unbraid.data.Home()))
        assertEquals("tls://dns.corp.example · its rule in Local names can't run now", ruled("wg", app.unbraid.data.Home()))
    }

    /** The tailnet moved to another domain than the one allowed: it no longer answers the filter's name, so the rule does. */
    @Test fun aFilterUnderAFormerTailnetDomainIsTheRules() {
        val moved = app.unbraid.data.Setup(home = app.unbraid.data.Home(tailscale = true, tsControlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example",
            wg = app.unbraid.data.WgPeer(name = "Home", privateKey = "", address = listOf("10.0.0.2/32"), publicKey = "", endpoint = "", allowedIps = listOf("10.0.0.0/24"))),
            prefs = app.unbraid.data.Prefs(filter = Filter(app.unbraid.data.Filters.OWN, "tls://dns.corp.example"), dnsRules = listOf(app.unbraid.data.DnsRule("corp.example", "10.0.0.1", "wg"))))
        assertEquals("tls://dns.corp.example · through Tailscale", app.unbraid.ui.ownDnsSub(moved, "corp.example"))
        assertEquals("tls://dns.corp.example · through your home tunnel", app.unbraid.ui.ownDnsSub(moved, "new.example"))
    }

    @Test fun firstChoiceSwitchesVpnRoutesOn() {
        val f = filterChosen(Filter(), "quad9")
        assertEquals("quad9", f.id); assertTrue(f.routes)
    }

    @Test fun laterChoiceKeepsTheUsersSwitch() {
        val f = filterChosen(Filter(id = "quad9", routes = false), "adguard")
        assertEquals("adguard", f.id); assertTrue(!f.routes)
    }

    @Test fun nothingAppliesSaysNotApplied() {
        assertEquals("Quad9 · not applied", filterSummary(Filter(id = "quad9"), "nl", emptyMap()))
        // "Direct traffic" is on but the default route is not Direct, and no app is set to Direct.
        assertEquals("Quad9 · not applied", filterSummary(Filter(id = "quad9", direct = true, directApps = true), "nl", emptyMap()))
    }

    @Test fun directShowsOnlyWhenItReallyApplies() {
        assertEquals("Quad9 · Direct", filterSummary(Filter(id = "quad9", direct = true), DIRECT, emptyMap()))
        assertEquals("Quad9 · Direct", filterSummary(Filter(id = "quad9", directApps = true), "nl", mapOf("a.b" to DIRECT)))
        assertEquals("Quad9 · not applied", filterSummary(Filter(id = "quad9", directApps = true), "nl", mapOf("a.b" to "nl")))
    }

    @Test fun routesAndDirectTogether() {
        assertEquals("Quad9 · VPN routes · Direct", filterSummary(Filter(id = "quad9", routes = true, direct = true), DIRECT, emptyMap()))
    }

    @Test fun noFilterNoSummary() = assertNull(filterSummary(Filter(), "nl", emptyMap()))

    @Test fun removingTheServerThatCarriesTheDefaultSaysSo() {
        assertEquals("Home carries your default route. Choose another default route first.", CarriesDefault("Home", true, emptyList()).text)
        assertEquals("It isn't used by any route.", removeServerText(0))
        assertEquals("Routes that use it as a spare keep their main servers.", removeServerText(0, spare = true))
        assertEquals("Routes that use it as their main server are removed. Their apps follow the default route. Routes that use it as a spare keep their main servers.",
            removeServerText(1, spare = true))
        assertEquals("Its routes are removed. Their apps follow the default route.", removeServerText(1))
        assertEquals("Its routes are removed. Their apps follow the default route. 2 website rules are removed. A broader website rule or a list can take over. Otherwise the app's route applies.",
            removeServerText(2, sites = 2))
        assertEquals("Its routes are removed. Their apps follow the default route. 1 list rule is removed. What the list holds then follows the rules after it and each app's route.",
            removeServerText(1, lists = 1))
        assertEquals("Japan goes through it and will be blocked until you change Via. Its routes are removed. Their apps follow the default route.",
            removeServerText(1, through = listOf("Japan")))
    }

    /** A refused removal leads to the default picker of the setup that carries it: the one in use, or the saved profile named. */
    @Test fun refusedRemovalChoosesTheRightDefault() {
        assertNull(defaultHolder(CarriesDefault("Home", true, listOf("Trip"))))
        assertEquals("Trip", defaultHolder(CarriesDefault("Home", false, listOf("Trip", "Work"))))
    }

    @Test fun tailscaleOverviewNamesExitOnlyUse() {
        assertEquals("Connected", tailscaleHubSub(true, false, "Connected"))
        assertEquals("Exit node only · Sign-in needed", tailscaleHubSub(false, true, "Sign-in needed"))
        assertEquals("Off", tailscaleHubSub(false, false, "Reach your tailnet from every app"))
    }

    @Test fun savedHomeSubnetsAreCountedEvenWithTailscaleOff() {
        assertEquals("Off", tailscaleHomeSub("Off", 0))
        assertEquals("Off · 1 home subnet saved", tailscaleHomeSub("Off", 1))
        assertEquals("Connected · 2 home subnets saved", tailscaleHomeSub("Connected", 2))
    }

    /** File sharing needs Reach your tailnet; an exit node alone never turns it on, and the text says nothing of transfers until the switch is on. */
    @Test fun taildropNeedsReachEvenWithATailscaleExit() {
        val on = taildropRow(reach = true, exitNode = false, signedIn = true, choice = false, saveFailed = false)!!
        assertTrue(on.enabled); assertEquals(false, on.checked)
        assertTrue(taildropRow(true, false, true, true, false)!!.checked)
        val exit = taildropRow(reach = false, exitNode = true, signedIn = true, choice = true, saveFailed = false)!!
        assertEquals(false, exit.enabled); assertEquals(false, exit.checked)
        assertEquals("Off while Reach your tailnet is off. An exit node alone does not turn this on.", exit.sub)
        val none = taildropRow(reach = false, exitNode = false, signedIn = true, choice = true, saveFailed = false)!!
        assertEquals(false, none.enabled); assertEquals("Off while Reach your tailnet is off.", none.sub)
        assertNull(taildropRow(true, false, signedIn = false, choice = false, saveFailed = false))
        assertEquals("Couldn't save this choice. Try again.", taildropRow(true, false, true, false, true)!!.sub)
        assertTrue(taildropRow(true, false, true, true, false)!!.sub.contains("arrive in Downloads"))
        assertTrue(taildropRow(true, false, true, false, false)!!.sub.contains("Send and receive"))
    }

    /** The switch for a self-hosted network's own domain says what it does ([app.unbraid.vpn.Compiler.nbSuffixAsk] says when there is one). */
    @Test fun netbirdsDomainSwitchSaysWhatItDoes() {
        assertEquals("Device names under corp.example.com · Off", app.unbraid.ui.nbDomainSummary("corp.example.com", false))
        assertEquals("Device names under corp.example.com · On", app.unbraid.ui.nbDomainSummary("corp.example.com", true))
        assertTrue(app.unbraid.ui.nbDomainSub("corp.example.com", false) == "Off · if on, your NetBird server sees corp.example.com lookups")
        assertTrue(app.unbraid.ui.nbDomainSub("corp.example.com", true) == "On · server handles every corp.example.com lookup")
        assertEquals("Allowed · used while NetBird is on", app.unbraid.ui.nbDomainSub("corp.example.com", true, active = false))
    }

    /** What the NetBird page said in full is behind its marks. */
    @Test fun netbirdsNotesKeepEveryFact() {
        val all = with(app.unbraid.ui.NB_INFO) { "$lead ${points.joinToString(" ")}" }
        for (fact in listOf("new and experimental", "own NetBird devices and networks", "exit node in Routes", "select it before signing in", "publicly trusted certificate",
            "setup key skips the browser", "shared by website name or with public addresses", "can't reach this phone")) assertTrue(fact, fact in all)
        assertTrue(app.unbraid.ui.NB_LINK_INFO.lead.endsWith("Until then it shows Not connected."))
    }

    /** The code's note names the browser only when it was let out. */
    @Test fun netbirdCodeNotes() {
        assertEquals("If the page asks for a code, enter this one. If it shows a different code, cancel the sign-in.", app.unbraid.ui.nbCodeNote(false))
        assertTrue(app.unbraid.ui.nbCodeNote(true).endsWith("connects directly until you're signed in."))
    }

    /** Only a different server removes the exit routes, and only when there are any. */
    @Test fun changingTheNetbirdServerDropsItsExitRoutes() {
        val own = "https://nb.example.org"
        assertFalse(app.unbraid.ui.nbServerChanges(null, null))
        assertFalse(app.unbraid.ui.nbServerChanges("$own/", own))
        assertFalse(app.unbraid.ui.nbServerChanges("https://NB.example.org/", own))
        assertTrue(app.unbraid.ui.nbServerChanges("https://NB.example.org:8443", own))
        assertEquals("NetBird", nbServerName("https://API.netbird.io"))
        assertTrue(app.unbraid.ui.nbServerChanges(own, null))
        assertTrue(app.unbraid.ui.nbServerChanges(null, own))
        val home = app.unbraid.data.Home(nbManagementUrl = own, nbPrivateKey = "k", nbNew = true, nbSetupKey = "K")
        assertTrue(app.unbraid.ui.nbServerDropsRoutes(null, home, setOf("nbx")))
        assertFalse(app.unbraid.ui.nbServerDropsRoutes(null, home, emptySet()))
        assertFalse(app.unbraid.ui.nbServerDropsRoutes(own, home.withoutNetbird(), setOf("nbx")))
        assertFalse(app.unbraid.ui.nbServerDropsRoutes(null, home.withoutNetbird().copy(nbManagementUrl = own), setOf("nbx")))
        assertFalse(app.unbraid.ui.nbServerDropsRoutes(own, home, setOf("nbx")))
    }

    /** A route on a NetBird exit says why its apps are offline. */
    @Test fun netbirdRouteCardSaysSignedOutOrRefused() {
        val exit = app.unbraid.data.Route("nbx", nbExit = "exit-home")
        val signed = app.unbraid.data.Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbSetupKey = "K")
        assertNull(app.unbraid.ui.nbSignInWarning(app.unbraid.data.Home(), null))
        assertNull(app.unbraid.ui.nbSignInWarning(app.unbraid.data.Home(), app.unbraid.data.Route("x")))
        assertNull(app.unbraid.ui.nbSignInWarning(signed, exit))
        assertTrue(app.unbraid.ui.nbSignInWarning(app.unbraid.data.Home(), exit)!!.startsWith("This phone isn't signed in"))
        assertTrue(app.unbraid.ui.nbSignInWarning(signed, exit, app.unbraid.vpn.NbStatus("failed", needsLogin = true))!!.startsWith("NetBird's server refused"))
        val previous = signed.copy(nbRefused = true, nbSetupKey = null)
        assertTrue(app.unbraid.ui.nbSignInWarning(previous, exit)!!.startsWith("NetBird's server refused"))
        val accepted = app.unbraid.vpn.NbStatus("starting", registered = true)
        assertNull(app.unbraid.ui.nbSignInWarning(previous, exit, accepted))
        assertNull(app.unbraid.ui.nbExitSignIn(previous, accepted, exit))
        for (nb in listOf(accepted.copy(registered = false), accepted.copy(state = "failed", needsLogin = true))) {
            assertTrue(app.unbraid.ui.nbSignInWarning(previous, exit, nb)!!.startsWith("NetBird's server refused"))
            assertTrue("Sign in again" in app.unbraid.ui.nbExitSignIn(previous, nb, exit).orEmpty())
        }
    }
}
