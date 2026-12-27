package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.Prefs
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.WgPeer
import app.unbraid.ui.TAILNET_REVERSE
import app.unbraid.ui.TAILNET_ROW
import app.unbraid.ui.TAILNET_SIGN_IN
import app.unbraid.ui.deleteTakeoverNote
import app.unbraid.ui.localNamesHub
import app.unbraid.ui.localNamesSummary
import app.unbraid.ui.netbirdRuleKey
import app.unbraid.ui.netbirdRuleLine
import app.unbraid.ui.ruleState
import app.unbraid.ui.tailnetCopy
import app.unbraid.ui.tailnetEmptyText
import app.unbraid.ui.tailnetRoutes
import app.unbraid.ui.tailnetRuleLine
import app.unbraid.ui.tailnetSetUp
import app.unbraid.ui.tailnetSignInDue
import app.unbraid.ui.tailnetSummary
import app.unbraid.ui.tailnetSwitchSub
import app.unbraid.ui.unusableRoutes
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.VpnState.Phase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The words and decisions of Local names' "From your tailnet" group: every row state in the spec, the
 * switch sub line, empty states, summary and hub counts, delete takeover note, unusable default routes, and sign-out.
 */
class LocalNamesTailnetTextTest {
    private val official = "https://controlplane.tailscale.com"
    private val on = VpnState(phase = Phase.On, tsState = "Running")
    private val off = VpnState(phase = Phase.Off)
    private val tsStopped = VpnState(phase = Phase.On, tsState = "Stopped")
    private val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val homeVps = Route("vps", wg = WgPeer("Home VPS", "k", listOf("10.0.0.2/32"), "p", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0")))
    private val tsExit = Route("ts-exit", tsExit = "100.64.0.9", tsName = "office-exit")

    private fun srv(addr: String, tailnet: Boolean = false) = TsDnsServer(addr, tailnet, false)
    private fun copy(vararg routes: TsDnsRoute, controlUrl: String = official) = TailnetDns(controlUrl, "example.com", "userid:1", routes.toList())
    private fun setupWith(
        vararg tsRoutes: TsDnsRoute,
        own: List<DnsRule> = emptyList(),
        tailscale: Boolean = true,
        tailnetDns: Boolean = true,
        defaultRoute: String = "nl",
        routes: List<Route> = listOf(nl),
        controlUrl: String? = null,
        copyControlUrl: String = controlUrl ?: official,
        tsSuffixAllowed: String? = null,
    ) = Setup(
        routes = routes,
        defaultRoute = defaultRoute,
        home = Home(
            tailscale = tailscale,
            tsControlUrl = controlUrl,
            subnets = listOf("192.168.1.0/24"),
            tsSuffixAllowed = tsSuffixAllowed,
            tsDns = copy(*tsRoutes, controlUrl = copyControlUrl),
        ),
        prefs = Prefs(dnsRules = own, tailnetDns = tailnetDns),
    )

    @Test fun tailnetServerSaysAppliedWaitingOrTailscaleOff() {
        val route = TsDnsRoute("internal.example.net", listOf(srv("10.1.0.53", tailnet = true)))
        val withPort = TsDnsRoute("port.example.net", listOf(srv("100.64.0.53:53", tailnet = true)))
        val s = setupWith(route, withPort)
        assertEquals("Answered by 10.1.0.53 · Applied", tailnetRuleLine(route, s, on))
        assertEquals("Answered by 100.64.0.53 · Applied", tailnetRuleLine(withPort, s, on))
        assertEquals("Answered by 10.1.0.53 · Applied when unbraid is on", tailnetRuleLine(route, s, off))
        assertEquals("Answered by 10.1.0.53 · Tailscale is off, these names won't resolve", tailnetRuleLine(route, s, tsStopped))
    }

    @Test fun aNetbirdRecordAndAGroupForTheSameNameHaveDifferentRowKeys() {
        val record = TsDnsRoute("corp.example", emptyList())
        val group = TsDnsRoute("corp.example", listOf(srv("100.101.0.53:53", tailnet = true)))
        assertNotEquals(netbirdRuleKey(record), netbirdRuleKey(group))
    }

    /** NetBird's rows say who answers and through what, or why the names don't resolve, as the tailnet's do. */
    @Test fun netbirdsRulesSayHowTheyRun() {
        val inside = TsDnsRoute("a.example", listOf(srv("100.101.0.53:53", tailnet = true)))
        val itself = TsDnsRoute("b.example", emptyList())
        val lost = TsDnsRoute("c.example", listOf(srv("10.0.0.53:53")))
        val s = Setup(routes = listOf(nl), defaultRoute = "nl", home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = listOf(inside, itself, lost)))
        val runs = VpnState(phase = Phase.On, nb = app.unbraid.vpn.NbStatus("running"))
        assertEquals("Answered by 100.101.0.53 · Applied", netbirdRuleLine(inside, s, runs))
        assertEquals("Answered by NetBird · Applied", netbirdRuleLine(itself, s, runs))
        assertEquals("Answered by NetBird · Applied when unbraid is on", netbirdRuleLine(itself, s, off))
        assertEquals("Answered by NetBird · NetBird is starting", netbirdRuleLine(itself, s, VpnState(phase = Phase.On)))
        assertEquals("Answered by NetBird · NetBird is off, these names won't resolve", netbirdRuleLine(itself, s, VpnState(phase = Phase.On, nb = app.unbraid.vpn.NbStatus("failed"))))
        assertEquals("Answered by NetBird · NetBird can't reach its server yet, these names won't resolve",
            netbirdRuleLine(itself, s, VpnState(phase = Phase.On, nb = app.unbraid.vpn.NbStatus("starting", error = "x"))))
        val refused = s.copy(home = s.home.copy(nbRefused = true))
        assertEquals("Refused until you sign in to NetBird again", netbirdRuleLine(itself, refused, runs))
        assertEquals("Refused until NetBird connects", netbirdRuleLine(itself, refused, runs.copy(nb = app.unbraid.vpn.NbStatus("starting", registered = true))))
        assertEquals("These names won't resolve: 10.0.0.53 isn't reached through NetBird", netbirdRuleLine(lost, s, runs))
        val lines = app.unbraid.ui.netbirdLines(s, runs)
        assertEquals(s.home.nbDns.map { netbirdRuleLine(it, s, runs) }, lines)
        assertEquals("3 rules from your NetBird network, 1 not used", app.unbraid.ui.netbirdSummary(s, lines))
        assertEquals(TAILNET_REVERSE, netbirdRuleLine(TsDnsRoute("10.in-addr.arpa", listOf(srv("100.101.0.53:53", tailnet = true)), applies = false), s, runs))
        assertEquals("Not applied: your tailnet's names are answered through Tailscale already", netbirdRuleLine(TsDnsRoute("x.ts.net", listOf(srv("9.9.9.9:53")), applies = false), s, runs))
        assertEquals("Not used: the switch is off", netbirdRuleLine(inside, s.copy(prefs = Prefs(netbirdDns = false)), runs))
        assertEquals("Not used while Reach your NetBird network is off", netbirdRuleLine(inside, s.copy(home = s.home.copy(netbird = false)), runs))
        val mine = DnsRule("a.example", "192.168.1.1", "nb")
        val own = s.copy(prefs = Prefs(dnsRules = listOf(mine)))
        assertEquals("Your rule for a.example is used instead", netbirdRuleLine(inside, own, runs))
        assertEquals("3 from NetBird · 1 not working", localNamesSummary(s, runs))
        assertEquals("3 from NetBird", localNamesSummary(s, off))
        assertEquals(" · 2 local names", localNamesHub(s, runs))
        assertEquals("NetBird's rule (100.101.0.53) will be used instead.", deleteTakeoverNote(mine, own, null))
        // The same names from both networks: the tailnet's rule is the one used, and NetBird's row says so.
        val both = setupWith(inside).let { it.copy(home = it.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = listOf(inside))) }
        assertEquals("Your tailnet's rule for a.example is used instead", netbirdRuleLine(inside, both, runs))
        assertTrue(tailnetRuleLine(inside, both, on).startsWith("Answered by "))
    }

    @Test fun aTailnetSplitRuleWaitsWhileNetbirdAnswersTheWholeDomain() {
        val route = TsDnsRoute("apps.mesh.example", listOf(srv("100.100.0.53", tailnet = true)))
        val base = setupWith(route)
        val home = base.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        val vpn = on.copy(nb = app.unbraid.vpn.NbStatus("running"))
        val allowed = base.copy(home = home.copy(nbSuffixAllowed = "mesh.example"))
        assertEquals("Not applied: NetBird answers these names itself", tailnetRuleLine(route, allowed, vpn))
        assertEquals("1 rule from your tailnet, 1 not used", tailnetSummary(allowed, vpn))
        assertEquals("", localNamesHub(allowed, vpn))
        assertEquals("None yet", localNamesSummary(allowed, vpn))
        for (partial in listOf(
            allowed.home.copy(nbManagementUrl = "https://nb.apps.mesh.example"),
            allowed.home.copy(nbSignInHost = "login.apps.mesh.example"),
        )) {
            val split = allowed.copy(home = partial)
            assertEquals("Answered by 100.100.0.53 · Applied", tailnetRuleLine(route, split, vpn))
            assertEquals("1 rule from your tailnet, all used", tailnetSummary(split, vpn))
            assertEquals(" · 1 local name", localNamesHub(split, vpn))
            assertEquals("1 from your tailnet", localNamesSummary(split, vpn))
        }
        // A rule of yours for that one server leaves the tailnet's with no name to answer.
        val mine = allowed.copy(home = allowed.home.copy(nbManagementUrl = "https://nb.apps.mesh.example"),
            prefs = allowed.prefs.copy(dnsRules = listOf(DnsRule("nb.apps.mesh.example", "100.100.0.54", "ts"))))
        assertEquals("Not applied: NetBird answers these names itself", tailnetRuleLine(route, mine, vpn))
        assertEquals("1 rule from your tailnet, 1 not used", tailnetSummary(mine, vpn))
        assertEquals(" · 1 local name", localNamesHub(mine, vpn))
        assertEquals("1 of yours", localNamesSummary(mine, vpn))
        val revoked = allowed.copy(home = home)
        assertEquals("Answered by 100.100.0.53 · Applied", tailnetRuleLine(route, revoked, vpn))
        assertEquals(" · 1 local name", localNamesHub(revoked, vpn))

        val nested = setupWith(route, controlUrl = "https://hs.example.org", tsSuffixAllowed = route.names)
        val both = nested.copy(home = nested.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbSuffixAllowed = "mesh.example"))
        assertEquals("Not applied: your tailnet's names are answered through Tailscale already", tailnetRuleLine(route, both, vpn.copy(tsSuffix = route.names)))
    }

    @Test fun netbirdCountsRecordsAndResolverGroupsSeparately() {
        val group = TsDnsRoute("apps.mesh.example", listOf(srv("100.101.0.53", tailnet = true)))
        val base = setupWith(group.copy(servers = listOf(srv("100.100.0.53", tailnet = true))))
        val home = base.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k",
            nbDns = listOf(group), nbSuffixAllowed = "mesh.example")
        val vpn = on.copy(nb = app.unbraid.vpn.NbStatus("running"))
        val both = base.copy(home = home)
        assertEquals("Not applied: NetBird answers these names itself", netbirdRuleLine(group, both, vpn))
        assertEquals("1 rule from your NetBird network, 1 not used", app.unbraid.ui.netbirdSummary(both, app.unbraid.ui.netbirdLines(both, vpn)))
        assertEquals("", localNamesHub(both, vpn))
        val revoked = base.copy(home = home.copy(nbSuffixAllowed = null))
        assertEquals("Your tailnet's rule for apps.mesh.example is used instead", netbirdRuleLine(group, revoked, vpn))
        assertEquals("1 from your tailnet", localNamesSummary(revoked, vpn))

        val record = group.copy(servers = emptyList())
        val nb = base.copy(home = home.copy(tsDns = null, nbDns = listOf(record, group)))
        assertEquals("Answered by NetBird · Applied", netbirdRuleLine(record, nb, vpn))
        assertEquals("2 rules from your NetBird network, 1 not used", app.unbraid.ui.netbirdSummary(nb, app.unbraid.ui.netbirdLines(nb, vpn)))
        assertEquals("1 from NetBird", localNamesSummary(nb, vpn))
        assertEquals(" · 1 local name", localNamesHub(nb, vpn))
        val active = nb.copy(home = nb.home.copy(nbSuffixAllowed = null))
        assertEquals("Answered by 100.101.0.53 · Applied", netbirdRuleLine(group, active, vpn))
        assertEquals(" · 2 local names", localNamesHub(active, vpn))
    }

    @Test fun netbirdsRuleUnderAHeadscaleDomainLeftOffIsUsed() {
        val parent = TsDnsRoute("corp.example", listOf(srv("100.100.0.53", tailnet = true)))
        val inside = TsDnsRoute("office.devices.corp.example", listOf(srv("100.101.0.53", tailnet = true)))
        val outside = inside.copy(names = "other.corp.example")
        val hs = setupWith(parent, controlUrl = "https://hs.example.org")
        val s = hs.copy(home = hs.home.copy(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = listOf(inside, outside)))
        val runs = on.copy(tsSuffix = "devices.corp.example", nb = app.unbraid.vpn.NbStatus("running"))
        assertEquals("Answered by 100.101.0.53 · Applied", netbirdRuleLine(inside, s, runs))
        assertEquals("Your tailnet's rule for corp.example is used instead", netbirdRuleLine(outside, s, runs))
        assertEquals("2 rules from your NetBird network, 1 not used", app.unbraid.ui.netbirdSummary(s, app.unbraid.ui.netbirdLines(s, runs)))
    }

    @Test fun aRestartingTailscaleSaysStartingNotOff() {
        // Every rule change restarts the engine: while Tailscale comes back up its rows don't say it is off.
        val server = TsDnsRoute("internal.example.net", listOf(srv("10.1.0.53", tailnet = true)))
        val magic = TsDnsRoute("corp.example", emptyList())
        val s = setupWith(server, magic)
        for (state in listOf(null, "NoState", "Starting")) {
            val coming = VpnState(phase = Phase.On, tsState = state)
            assertEquals(state, "Answered by 10.1.0.53 · Tailscale is starting", tailnetRuleLine(server, s, coming))
            assertEquals(state, "Answered by Tailscale · Tailscale is starting", tailnetRuleLine(magic, s, coming))
        }
        // Signed out: the rows keep the words they had for a tunnel that is off.
        assertEquals(
            "Answered by 10.1.0.53 · Tailscale is off, these names won't resolve",
            tailnetRuleLine(server, s, VpnState(phase = Phase.On, tsState = "NeedsLogin")),
        )
    }

    @Test fun netbirdsSharedEndingsSayWhyTheyAreOnlyListed() {
        val nb = app.unbraid.vpn.NbStatus("running", dns = listOf(
            app.unbraid.vpn.NbStatus.Dns("co.uk", listOf("100.101.0.53:53")), app.unbraid.vpn.NbStatus.Dns("*.bank"),
        ))
        val s = Setup(home = Home(netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k", nbDns = nb.dnsRoutes))
        assertEquals(2, s.home.nbDns.size)
        for (r in s.home.nbDns) assertEquals("Not applied: many unrelated websites share this ending", netbirdRuleLine(r, s, on.copy(nb = nb)))
    }

    @Test fun emptyResolversAreAnsweredByTailscaleItself() {
        val route = TsDnsRoute("corp.example", emptyList())
        val s = setupWith(route)
        assertEquals("Answered by Tailscale · Applied", tailnetRuleLine(route, s, on))
        assertEquals("Answered by Tailscale · Applied when unbraid is on", tailnetRuleLine(route, s, off))
        assertEquals("Answered by Tailscale · Tailscale is off, these names won't resolve", tailnetRuleLine(route, s, tsStopped))
    }

    @Test fun publicServerSaysAskedThroughTheDefaultRouteNameNeverAProvider() {
        val route = TsDnsRoute("corp.example", listOf(srv("8.8.8.8")))
        // Provider route: uses route name "Netherlands", never "Nord" / "NordVPN".
        val viaNl = setupWith(route)
        assertEquals("Answered by 8.8.8.8 · asked through Netherlands", tailnetRuleLine(route, viaNl, on))
        assertEquals("Answered by 8.8.8.8 · asked through Netherlands · Applied when unbraid is on", tailnetRuleLine(route, viaNl, off))
        // Public server via Netherlands still goes through Netherlands even if Tailscale's node is stopped.
        assertEquals("Answered by 8.8.8.8 · asked through Netherlands", tailnetRuleLine(route, viaNl, tsStopped))
        // Own WireGuard route: uses its route name.
        val viaVps = setupWith(route, routes = listOf(homeVps), defaultRoute = "vps")
        assertEquals("Answered by 8.8.8.8 · asked through Home VPS", tailnetRuleLine(route, viaVps, on))
        // Tailscale exit node default: uses exit node name when Running, says Tailscale is off when stopped.
        val viaExit = setupWith(route, routes = listOf(tsExit), defaultRoute = "ts-exit")
        assertEquals("Answered by 8.8.8.8 · asked through office-exit", tailnetRuleLine(route, viaExit, on))
        assertEquals("Answered by 8.8.8.8 · Tailscale is off, these names won't resolve", tailnetRuleLine(route, viaExit, tsStopped))
        // Skips a public IPv6 first resolver and uses the next usable public IPv4 server in the admin's order.
        val fallback = TsDnsRoute("dual.example", listOf(srv("2001:db8::53"), srv("9.9.9.9")))
        assertEquals("Answered by 9.9.9.9 · asked through Netherlands", tailnetRuleLine(fallback, setupWith(fallback), on))
    }

    @Test fun defaultRouteDirectBlockOrUnusableRefusesPublicServers() {
        val route = TsDnsRoute("corp.example", listOf(srv("8.8.8.8")))
        assertEquals(
            "These names won't resolve: your default route is Direct",
            tailnetRuleLine(route, setupWith(route, defaultRoute = DIRECT), on),
        )
        assertEquals(
            "These names won't resolve: your default route is Block",
            tailnetRuleLine(route, setupWith(route, defaultRoute = BLOCK), on),
        )
        assertEquals(
            "These names won't resolve: Netherlands has no tunnel right now",
            tailnetRuleLine(route, setupWith(route), on, unusable = setOf("nl")),
        )
        assertEquals(
            "These names won't resolve: your default route has no tunnel right now",
            tailnetRuleLine(route, setupWith(route, defaultRoute = "gone"), on),
        )
        // A tailnet server does not depend on the default route: it still applies with Direct default.
        val tsServer = TsDnsRoute("internal.example.net", listOf(srv("10.1.0.53", tailnet = true)))
        assertEquals(
            "Answered by 10.1.0.53 · Applied",
            tailnetRuleLine(tsServer, setupWith(tsServer, defaultRoute = DIRECT), on),
        )
    }

    @Test fun unsupportedAndUnreachableServersSayWhy() {
        val doh = TsDnsRoute("doh.example", listOf(srv("https://dns.example.com/dns-query")))
        val ipv6 = TsDnsRoute("v6.example", listOf(srv("fd7a:115c:a1e0::53", tailnet = true)))
        val oddPort = TsDnsRoute("port.example", listOf(srv("10.1.0.53:5353", tailnet = true)))
        val damaged = TsDnsRoute("bad.example", listOf(srv(""), srv("100.64.0.53", tailnet = true)))
        val privOutside = TsDnsRoute("priv.example", listOf(srv("10.0.0.53", tailnet = false)))
        val s = setupWith(doh, ipv6, oddPort, damaged, privOutside)
        assertEquals("These names won't resolve: unbraid can't use this kind of server", tailnetRuleLine(doh, s, on))
        assertEquals("These names won't resolve: unbraid can't use this kind of server", tailnetRuleLine(ipv6, s, on))
        assertEquals("These names won't resolve: unbraid can't use this kind of server", tailnetRuleLine(oddPort, s, on))
        assertEquals("These names won't resolve: unbraid can't use this kind of server", tailnetRuleLine(damaged, s, on))
        assertEquals("These names won't resolve: 10.0.0.53 isn't reached through Tailscale", tailnetRuleLine(privOutside, s, on))
    }

    /** The reason is the compiler's own ([DnsRules.all]): a tailnet server it can't use refuses the names before any later server. */
    @Test fun aRefusedRowSaysWhatTheCompilerRefusedItFor() {
        val v6First = TsDnsRoute("v6.example", listOf(srv("fd7a:115c:a1e0::53", tailnet = true), srv("8.8.8.8")))
        val portFirst = TsDnsRoute("port.example", listOf(srv("10.1.0.53:5353", tailnet = true), srv("10.0.0.9")))
        val kind = "These names won't resolve: unbraid can't use this kind of server"
        assertEquals(kind, tailnetRuleLine(v6First, setupWith(v6First), on))
        assertEquals(kind, tailnetRuleLine(v6First, setupWith(v6First, defaultRoute = DIRECT), on))
        assertEquals(kind, tailnetRuleLine(portFirst, setupWith(portFirst), on))
        // Met before the unusable one, the public server's missing tunnel is still the reason.
        val publicFirst = TsDnsRoute("pub.example", listOf(srv("8.8.8.8"), srv("fd7a:115c:a1e0::53", tailnet = true)))
        assertEquals("These names won't resolve: your default route is Direct", tailnetRuleLine(publicFirst, setupWith(publicFirst, defaultRoute = DIRECT), on))
    }

    @Test fun yourOwnRuleWinsForTheSameOrBroaderNames() {
        val ownLan = DnsRule("lan", "192.168.1.1", "ts")
        val ownOffice = DnsRule("office.lan", "192.168.1.2", "ts")
        val same = TsDnsRoute("lan", listOf(srv("10.1.0.53", tailnet = true)))
        val narrower = TsDnsRoute("printer.lan", listOf(srv("10.1.0.53", tailnet = true)))
        val mostSpecific = TsDnsRoute("nas.office.lan", listOf(srv("10.1.0.53", tailnet = true)))
        val s = setupWith(same, narrower, mostSpecific, own = listOf(ownLan, ownOffice))
        assertEquals("Your rule for lan is used instead", tailnetRuleLine(same, s, on))
        assertEquals("Your rule for lan is used instead", tailnetRuleLine(narrower, s, on))
        assertEquals("Your rule for office.lan is used instead", tailnetRuleLine(mostSpecific, s, on))
    }

    @Test fun switchOffAndReachYourTailnetOffSaySo() {
        val route = TsDnsRoute("internal.example.net", listOf(srv("10.1.0.53", tailnet = true)))
        val switchOff = setupWith(route, tailnetDns = false)
        assertEquals("Set by your tailnet's admin. Read here, changed in Tailscale", tailnetSwitchSub(switchOff))
        assertEquals("Not used: the switch is off", tailnetRuleLine(route, switchOff, on))

        val reachOff = setupWith(route, tailscale = false, tailnetDns = true)
        assertEquals("Off while Reach your tailnet is off", tailnetSwitchSub(reachOff))
        assertEquals("Not used while Reach your tailnet is off", tailnetRuleLine(route, reachOff, on))

        // Reach your tailnet off takes precedence over the switch being off.
        val bothOff = setupWith(route, tailscale = false, tailnetDns = false)
        assertEquals("Off while Reach your tailnet is off", tailnetSwitchSub(bothOff))
        assertEquals("Not used while Reach your tailnet is off", tailnetRuleLine(route, bothOff, on))
    }

    @Test fun listedOnlyAndMagicDnsRoutesSayWhyTheyDoNotApply() {
        val root = TsDnsRoute(".", listOf(srv("8.8.8.8")), applies = false)
        val localhost = TsDnsRoute("localhost", listOf(srv("10.1.0.53", tailnet = true)), applies = false)
        val otherTs = TsDnsRoute("other.ts.net", listOf(srv("10.1.0.53", tailnet = true)), applies = false)
        val magicEmpty = TsDnsRoute("tail1234.ts.net", emptyList(), applies = true)
        val s = setupWith(root, localhost, otherTs, magicEmpty)
        assertEquals("Not applied: unbraid doesn't override all DNS", tailnetRuleLine(root, s, on))
        assertEquals("Not applied: this phone's own names are never looked up, so no rule can answer them", tailnetRuleLine(localhost, s, on))
        assertEquals("Not applied: your tailnet's names are answered through Tailscale already", tailnetRuleLine(otherTs, s, on))
        assertEquals("Answered by Tailscale · Applied", tailnetRuleLine(magicEmpty, s, on, reported = "tail1234.ts.net"))

        // Headscale MagicDNS suffix: allowed -> Tailscale answers; not allowed -> points to Tailscale › Advanced.
        val hsDomain = TsDnsRoute("corp.example", emptyList(), applies = true)
        val hsWithSrv = TsDnsRoute("corp.example", listOf(srv("10.1.0.53", tailnet = true)), applies = false)
        val hsOff = setupWith(hsDomain, controlUrl = "https://hs.example.org")
        assertEquals(
            "Not applied: device names under corp.example are off in Tailscale › Advanced",
            tailnetRuleLine(hsDomain, hsOff, on, reported = "corp.example"),
        )
        val hsAllowed = setupWith(hsDomain, controlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example")
        assertEquals("Answered by Tailscale · Applied", tailnetRuleLine(hsDomain, hsAllowed, on, reported = "corp.example"))
        val hsRefused = setupWith(hsWithSrv, controlUrl = "https://hs.example.org", tsSuffixAllowed = "corp.example")
        assertEquals("Not applied: your tailnet's names are answered through Tailscale already", tailnetRuleLine(hsWithSrv, hsRefused, on, reported = "corp.example"))
    }

    @Test fun emptyTextTellsNoRulesFromNotReadYet() {
        assertEquals("Your tailnet hasn't set any.", tailnetEmptyText(Setup(home = Home(tailscale = true, tsDns = copy()))))
        assertEquals("Not read from Tailscale yet.", tailnetEmptyText(Setup(home = Home(tailscale = true))))
        assertEquals("Not read from Tailscale yet.", tailnetEmptyText(Setup(home = Home(tailscale = false))))
        // A copy from another control server was never read for this one.
        assertEquals("Not read from Tailscale yet.", tailnetEmptyText(setupWith(controlUrl = "https://hs.example.org", copyControlUrl = official)))
    }

    @Test fun summaryAndHubCountOwnAndTailnetRulesFromCompiler() {
        val own1 = DnsRule("lan", "192.168.1.1", "ts")
        val own2 = DnsRule("office", "192.168.1.2", "ts")
        val r1 = TsDnsRoute("a.example", listOf(srv("10.1.0.53", tailnet = true)))
        val r2 = TsDnsRoute("b.example", listOf(srv("10.1.0.53", tailnet = true)))
        val r3 = TsDnsRoute("c.example", listOf(srv("8.8.8.8")))
        val rDup = TsDnsRoute("lan", listOf(srv("10.1.0.53", tailnet = true))) // covered by own1
        val rBad = TsDnsRoute("bad.example", listOf(srv("https://dns.example/dns-query")))
        val rRoot = TsDnsRoute(".", listOf(srv("8.8.8.8")), applies = false)

        // 2 own + 3 tailnet all working -> "2 of yours · 3 from your tailnet" and " · 5 local names".
        val full = setupWith(r1, r2, r3, rDup, rRoot, own = listOf(own1, own2))
        assertEquals("2 of yours · 3 from your tailnet", localNamesSummary(full, on))
        assertEquals(" · 5 local names", localNamesHub(full, on))
        assertEquals("", localNamesHub(full, off))

        // Tailnet rules only (0 own): never "None yet · 3 from your tailnet".
        val tailnetOnly = setupWith(r1, r2, r3)
        assertEquals("3 from your tailnet", localNamesSummary(tailnetOnly, on))
        assertEquals(" · 3 local names", localNamesHub(tailnetOnly, on))

        // One failing tailnet rule (unsupported server) counts as 1 not working while connected, not when off.
        val withBad = setupWith(r1, rBad, own = listOf(own1))
        assertEquals("1 of yours · 2 from your tailnet · 1 not working", localNamesSummary(withBad, on))
        assertEquals(" · 2 local names", localNamesHub(withBad, on))
        assertEquals("1 of yours · 2 from your tailnet", localNamesSummary(withBad, off))

        // Switch off or Reach your tailnet off: tailnet rules are not counted as active or failing.
        assertEquals("2 of yours", localNamesSummary(full.copy(prefs = full.prefs.copy(tailnetDns = false)), on))
        assertEquals(" · 2 local names", localNamesHub(full.copy(prefs = full.prefs.copy(tailnetDns = false)), on))
        assertEquals("None yet", localNamesSummary(tailnetOnly.copy(prefs = tailnetOnly.prefs.copy(tailnetDns = false)), on))
        assertEquals("", localNamesHub(tailnetOnly.copy(prefs = tailnetOnly.prefs.copy(tailnetDns = false)), on))
        assertEquals("None yet", localNamesSummary(tailnetOnly.copy(home = tailnetOnly.home.copy(tailscale = false)), on))
    }

    @Test fun deleteConfirmMentionsTailnetRuleTakingOverOnlyWhenItWill() {
        val ownLan = DnsRule("lan", "192.168.1.1", "ts")
        val ownSub = DnsRule("printer.lan", "192.168.1.2", "ts")
        val tsLan = TsDnsRoute("lan", listOf(srv("10.1.0.53", tailnet = true)))
        val tsPublic = TsDnsRoute("corp.example", listOf(srv("8.8.8.8")))
        val tsSelf = TsDnsRoute("self.example", emptyList())
        val tsBad = TsDnsRoute("bad.example", listOf(srv("https://dns.example/dns-query")))
        val tsNarrow = TsDnsRoute("office.lan", listOf(srv("10.1.0.54", tailnet = true)))

        // Exact match -> spec's exact wording.
        assertEquals(
            "Your tailnet's rule (10.1.0.53) will be used instead.",
            deleteTakeoverNote(ownLan, setupWith(tsLan, own = listOf(ownLan))),
        )
        // Public server via default route.
        val ownCorp = DnsRule("corp.example", "192.168.1.1", "ts")
        assertEquals(
            "Your tailnet's rule (8.8.8.8) will be used instead.",
            deleteTakeoverNote(ownCorp, setupWith(tsPublic, own = listOf(ownCorp))),
        )
        // Empty resolvers (Tailscale answers itself).
        val ownSelf = DnsRule("self.example", "192.168.1.1", "ts")
        assertEquals(
            "Your tailnet's rule (Tailscale) will be used instead.",
            deleteTakeoverNote(ownSelf, setupWith(tsSelf, own = listOf(ownSelf))),
        )
        // A refused tailnet rule (no usable server) never takes over: its names won't resolve at all.
        val ownBad = DnsRule("bad.example", "192.168.1.1", "ts")
        assertNull(deleteTakeoverNote(ownBad, setupWith(tsBad, own = listOf(ownBad))))
        val ownExample = DnsRule("example", "192.168.1.1", "ts")
        assertNull(deleteTakeoverNote(ownExample, setupWith(tsBad, own = listOf(ownExample))))
        assertEquals(
            "Your tailnet's rule for self.example (Tailscale) will be used instead.",
            deleteTakeoverNote(ownExample, setupWith(tsBad, tsSelf, own = listOf(ownExample))),
        )
        // Broader tailnet rule covers deleted narrower own rule.
        assertEquals(
            "Your tailnet's rule (10.1.0.53) will be used instead.",
            deleteTakeoverNote(ownSub, setupWith(tsLan, own = listOf(ownSub))),
        )
        // Narrower tailnet rule previously hidden under broader own rule activates on delete.
        assertEquals(
            "Your tailnet's rule for office.lan (10.1.0.54) will be used instead.",
            deleteTakeoverNote(ownLan, setupWith(tsNarrow, own = listOf(ownLan))),
        )
        // Another own rule still covers the deleted rule -> tailnet does NOT take over.
        assertNull(deleteTakeoverNote(ownSub, setupWith(tsLan, own = listOf(ownLan, ownSub))))
        // Switch off -> tailnet rule will NOT take over.
        assertNull(deleteTakeoverNote(ownLan, setupWith(tsLan, own = listOf(ownLan), tailnetDns = false)))
        // Reach your tailnet off -> tailnet rule will NOT take over.
        assertNull(deleteTakeoverNote(ownLan, setupWith(tsLan, own = listOf(ownLan), tailscale = false)))
        // No matching tailnet rule.
        assertNull(deleteTakeoverNote(ownLan, setupWith(tsPublic, own = listOf(ownLan))))
    }

    @Test fun signOutClearsTailnetGroupAndKeepsOwnRulesAsNotWorking() {
        val ownLan = DnsRule("lan", "192.168.1.1", "ts")
        val tsRoute = TsDnsRoute("internal.example.net", listOf(srv("10.1.0.53", tailnet = true)))
        val signedIn = setupWith(tsRoute, own = listOf(ownLan))
        assertTrue(tailnetSetUp(signedIn, tsStored = true))
        assertEquals(1, tailnetRoutes(signedIn).size)
        assertEquals("1 of yours · 1 from your tailnet", localNamesSummary(signedIn, on))
        assertEquals(" · 2 local names", localNamesHub(signedIn, on))

        // Reach your tailnet turned off while still signed in: group stays visible so user sees why it is off.
        val reachOff = signedIn.copy(home = signedIn.home.copy(tailscale = false))
        assertTrue(tailnetSetUp(reachOff, tsStored = true))
        assertEquals("Off while Reach your tailnet is off", tailnetSwitchSub(reachOff))
        assertEquals("Not used while Reach your tailnet is off", tailnetRuleLine(tsRoute, reachOff, on))

        // Tailscale sign-out (Ui.signOutTailscale): tailscale = false, tsDns = null, tsStored = false; own rules stay.
        val signedOut = signedIn.copy(home = signedIn.home.copy(tailscale = false, tsAuthKey = null, tsDns = null))
        assertFalse(tailnetSetUp(signedOut, tsStored = false))
        assertNull(tailnetCopy(signedOut))
        assertEquals(emptyList<TsDnsRoute>(), tailnetRoutes(signedOut))
        assertEquals("Tailscale isn't set up, these names won't resolve", ruleState(ownLan, signedOut, on))
        assertEquals("1 of yours · 1 not working", localNamesSummary(signedOut, on))
        assertEquals("", localNamesHub(signedOut, on))
    }

    /**
     * A copy whose sign-in is in doubt says so in one line, and the rows it stands for say their names are refused. The
     * line is for refused routes only: a switch that is off, a route your own rule covers, and a route that never applies
     * say nothing about the sign-in, so no line and no such row appear. A row the switch already keeps off says that
     * instead, as it did.
     */
    @Test fun anUnconfirmedCopySaysTheSignInIsWantedAgain() {
        val route = TsDnsRoute("corp.example", listOf(srv("10.1.0.53", tailnet = true)))
        val confirmed = setupWith(route)
        val doubt = confirmed.copy(home = confirmed.home.copy(tsDns = confirmed.home.tsDns!!.copy(confirmed = false)))
        assertEquals("Waiting for Tailscale to sign in again. Until then these names are refused.", TAILNET_SIGN_IN)
        assertEquals("Answered by 10.1.0.53 · Applied", tailnetRuleLine(route, confirmed, on))
        assertEquals("Refused until Tailscale signs in again", tailnetRuleLine(route, doubt, on))
        assertEquals("Refused until Tailscale signs in again", TAILNET_ROW)
        assertTrue(tailnetSignInDue(doubt, on))
        assertEquals("1 from your tailnet · 1 not working", localNamesSummary(doubt, on))
        assertEquals("", localNamesHub(doubt, on))
        // A confirmed copy says nothing of a sign-in.
        assertFalse(tailnetSignInDue(confirmed, on))
        // Yours for the same names still answers, as it did over a confirmed copy, and then no route is refused for it.
        val own = DnsRule("corp.example", "192.168.1.1", "ts")
        val yours = doubt.copy(prefs = doubt.prefs.copy(dnsRules = listOf(own)))
        assertEquals("Your rule for corp.example is used instead", tailnetRuleLine(route, yours, on))
        assertFalse(tailnetSignInDue(yours, on))
        // Deleting your rule never claims a refused tailnet rule takes over.
        assertNull(deleteTakeoverNote(own, yours))
        // The switch off says so, whatever the sign-in: the names were never applied, so none is refused.
        val switchedOff = doubt.copy(prefs = doubt.prefs.copy(tailnetDns = false))
        assertEquals("Not used: the switch is off", tailnetRuleLine(route, switchedOff, on))
        assertFalse(tailnetSignInDue(switchedOff, on))
        // Reach your tailnet off says so too.
        assertFalse(tailnetSignInDue(doubt.copy(home = doubt.home.copy(tailscale = false)), on))
        // A route that never applies (listed only) says nothing about the sign-in, and neither do no routes at all.
        val listed = TsDnsRoute("other.ts.net", listOf(srv("192.0.2.1")), applies = false)
        val listedOnly = setupWith(listed).let { s -> s.copy(home = s.home.copy(tsDns = s.home.tsDns!!.copy(confirmed = false))) }
        assertEquals("Not applied: your tailnet's names are answered through Tailscale already", tailnetRuleLine(listed, listedOnly, on))
        assertFalse(tailnetSignInDue(listedOnly, on))
        assertFalse(tailnetSignInDue(setupWith().let { s -> s.copy(home = s.home.copy(tsDns = s.home.tsDns!!.copy(confirmed = false))) }, on))
    }

    @Test fun mismatchedServerCopyAndReverseRoutesAreIgnored() {
        val rev = TsDnsRoute("64.100.in-addr.arpa", emptyList())
        val real = TsDnsRoute("corp.example", listOf(srv("10.1.0.53", tailnet = true)))
        val same = setupWith(rev, real)
        assertEquals(listOf(real), tailnetRoutes(same))
        val mismatched = setupWith(real, controlUrl = "https://hs.example.org", copyControlUrl = official)
        assertNull(tailnetCopy(mismatched))
        assertEquals(emptyList<TsDnsRoute>(), tailnetRoutes(mismatched))
    }

    @Test fun unusableRoutesDetectsRoutesWithoutATunnel() {
        val keyless = nl.copy(id = "k", keyless = true)
        val stuck = Route("st", Location("mullvad", 1, "SE", "Sweden"))
        val proxy = Route("px", socks5 = Socks5Profile("Box", "127.0.0.1", 1080, "org.example.box", "aa".repeat(32), needsConfirmation = true))
        val hop = Route("hop", Location("nord", 81, "DE", "Germany"), via = "st")
        val s = Setup(routes = listOf(nl, keyless, stuck, proxy, hop), defaultRoute = "st")
        val stuckVpn = on.copy(stuck = mapOf("mullvad" to true))
        assertEquals(setOf("k", "st", "px", "hop"), unusableRoutes(s, stuckVpn))
        // While VPN is off, stuck provider map is ignored; keyless and unconfirmed proxy stay unusable.
        assertEquals(setOf("k", "px"), unusableRoutes(s, off.copy(stuck = mapOf("mullvad" to true))))
    }

    @Test fun explicitReverseLookupRouteSaysNotSupportedAndRefused() {
        val revV4 = TsDnsRoute("10.in-addr.arpa", listOf(srv("10.1.0.53", tailnet = true)), applies = false)
        val revV6 = TsDnsRoute("8.b.d.0.1.0.0.2.ip6.arpa", listOf(srv("8.8.8.8")), applies = false)
        val autoRev = TsDnsRoute("64.100.in-addr.arpa", emptyList())
        val s = setupWith(revV4, revV6, autoRev)
        assertEquals(listOf(revV4, revV6), tailnetRoutes(s))
        assertEquals("Not supported: reverse lookups for these addresses are refused", TAILNET_REVERSE)
        assertEquals(TAILNET_REVERSE, tailnetRuleLine(revV4, s, on))
        assertEquals(TAILNET_REVERSE, tailnetRuleLine(revV6, s, on))
        assertEquals("Not used: the switch is off", tailnetRuleLine(revV4, s.copy(prefs = s.prefs.copy(tailnetDns = false)), on))
        assertEquals("Not used while Reach your tailnet is off", tailnetRuleLine(revV4, s.copy(home = s.home.copy(tailscale = false)), on))
        // Even while the copy is unconfirmed, an explicit reverse route stays refused as unsupported, not waiting for sign-in.
        val unconfirmed = s.copy(home = s.home.copy(tsDns = s.home.tsDns!!.copy(confirmed = false)))
        assertEquals(TAILNET_REVERSE, tailnetRuleLine(revV4, unconfirmed, on))
        assertFalse(tailnetSignInDue(unconfirmed, on))
    }

    @Test fun tailnetSummaryCountsListedAndNotUsedRoutes() {
        val ok1 = TsDnsRoute("a.example", listOf(srv("10.1.0.53", tailnet = true)))
        val ok2 = TsDnsRoute("b.example", listOf(srv("8.8.8.8")))
        val refused = TsDnsRoute("v6.example", listOf(srv("fd7a:115c:a1e0::53", tailnet = true)))
        val reverse = TsDnsRoute("10.in-addr.arpa", listOf(srv("10.1.0.53", tailnet = true)), applies = false)
        val listedOnly = TsDnsRoute(".", listOf(srv("8.8.8.8")), applies = false)
        val overridden = TsDnsRoute("lan", listOf(srv("10.1.0.53", tailnet = true)))
        val ownLan = DnsRule("lan", "192.168.1.1", "ts")

        // All used (plural and singular), whether unbraid is on or off.
        assertEquals("2 rules from your tailnet, all used", tailnetSummary(setupWith(ok1, ok2), on))
        assertEquals("2 rules from your tailnet, all used", tailnetSummary(setupWith(ok1, ok2), off))
        assertEquals("1 rule from your tailnet, all used", tailnetSummary(setupWith(ok1), on))
        // Singular not used.
        assertEquals("1 rule from your tailnet, 1 not used", tailnetSummary(setupWith(refused), on))
        assertEquals("1 rule from your tailnet, 1 not used", tailnetSummary(setupWith(reverse), on))
        // Mix: 1 used, 4 not used (refused, explicit reverse, listed-only, overridden by your own rule).
        assertEquals(
            "5 rules from your tailnet, 4 not used",
            tailnetSummary(setupWith(ok1, refused, reverse, listedOnly, overridden, own = listOf(ownLan)), on),
        )
        // Public server refused because default route is Direct -> counted as not used.
        assertEquals("2 rules from your tailnet, 1 not used", tailnetSummary(setupWith(ok1, ok2, defaultRoute = DIRECT), on))
        // Unconfirmed copy refuses both routes -> both counted as not used.
        val unconfirmed = setupWith(ok1, ok2).let { s -> s.copy(home = s.home.copy(tsDns = s.home.tsDns!!.copy(confirmed = false))) }
        assertEquals("2 rules from your tailnet, 2 not used", tailnetSummary(unconfirmed, on))
        // MagicDNS empty-resolver route applies on official Tailscale; unallowed Headscale MagicDNS does not.
        val magic = TsDnsRoute("tail1234.ts.net", emptyList())
        assertEquals("1 rule from your tailnet, all used", tailnetSummary(setupWith(magic), on, reported = "tail1234.ts.net"))
        val hsMagic = TsDnsRoute("corp.example", emptyList())
        assertEquals(
            "1 rule from your tailnet, 1 not used",
            tailnetSummary(setupWith(hsMagic, controlUrl = "https://hs.example.org"), on, reported = "corp.example"),
        )
        // No summary line when the switch is off, Reach your tailnet is off, or there are no listed routes.
        assertNull(tailnetSummary(setupWith(ok1, tailnetDns = false), on))
        assertNull(tailnetSummary(setupWith(ok1, tailscale = false), on))
        assertNull(tailnetSummary(setupWith(), on))
        assertNull(tailnetSummary(Setup(home = Home(tailscale = true)), on))
        assertNull(tailnetSummary(setupWith(TsDnsRoute("64.100.in-addr.arpa", emptyList())), on))
        assertNull(tailnetSummary(setupWith(ok1, controlUrl = "https://hs.example.org", copyControlUrl = official), on))

        // The summary can't disagree with the rows: a route counts as used exactly when its own row says it is answered.
        fun assertSummaryFollowsTheRows(s: Setup, vpn: VpnState, reported: String? = vpn.tsSuffix) {
            val routes = tailnetRoutes(s)
            val summary = tailnetSummary(s, vpn, reported = reported)!!
            val notUsed = Regex("""(\d+) not used""").find(summary)?.groupValues?.get(1)?.toInt() ?: 0
            val answered = routes.count { tailnetRuleLine(it, s, vpn, reported = reported).startsWith("Answered by ") }
            assertEquals(summary, routes.size - notUsed, answered)
        }
        assertSummaryFollowsTheRows(setupWith(ok1, ok2), on)
        assertSummaryFollowsTheRows(setupWith(ok1, ok2), off)
        assertSummaryFollowsTheRows(setupWith(ok1, ok2), tsStopped)
        assertSummaryFollowsTheRows(setupWith(ok1, refused, reverse, listedOnly, overridden, own = listOf(ownLan)), on)
        assertSummaryFollowsTheRows(setupWith(ok1, ok2, defaultRoute = DIRECT), on)
        assertSummaryFollowsTheRows(unconfirmed, on)
        assertSummaryFollowsTheRows(setupWith(magic), on, "tail1234.ts.net")
        val magicWithServer = TsDnsRoute("tail1234.ts.net", listOf(srv("10.1.0.53", tailnet = true)))
        assertSummaryFollowsTheRows(setupWith(ok1, magicWithServer), on, "tail1234.ts.net")
    }

    @Test fun unusableTailnetServerIsListedOrOverriddenByOwnRule() {
        val v6 = TsDnsRoute("ipv6.example", listOf(srv("fd7a:115c:a1e0::53", tailnet = true)))
        val alone = setupWith(v6)
        assertEquals(listOf(v6), tailnetRoutes(alone))
        assertEquals("These names won't resolve: unbraid can't use this kind of server", tailnetRuleLine(v6, alone, on))

        val covered = setupWith(v6, own = listOf(DnsRule("ipv6.example", "192.168.1.1", "ts")))
        assertEquals(listOf(v6), tailnetRoutes(covered))
        assertEquals("Your rule for ipv6.example is used instead", tailnetRuleLine(v6, covered, on))

        // A tailnet server on another port than 53: the same row.
        val port = TsDnsRoute("port.example", listOf(srv("100.64.0.53:5353", tailnet = true)))
        assertEquals("These names won't resolve: unbraid can't use this kind of server", tailnetRuleLine(port, setupWith(port), on))
    }
}
