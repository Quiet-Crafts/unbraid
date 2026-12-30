package app.unbraid

import app.unbraid.data.Home
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.ui.deviceState
import app.unbraid.vpn.NbReloads
import app.unbraid.vpn.NbSignIn
import app.unbraid.vpn.NbStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NbStatusTest {
    @Test fun oneWarningPerBrowserDeadline() {
        val home = app.unbraid.data.Home(netbird = true, nbManagementUrl = "https://nb.example", nbPrivateKey = "k", nbBrowserSignIn = 1)
        val setup = app.unbraid.data.Setup(home = home)
        val notes = mutableListOf<Long?>()
        val expiry = app.unbraid.vpn.NbExpiry { notes.add(it) }
        val st = NbStatus.parse("""{"state":"running","session_expires_at":3600}""")
        expiry.poll("a", setup, NbStatus("running"), 3000)
        expiry.poll("a", setup.copy(home = home.copy(nbBrowserSignIn = null)), st, 3000)
        expiry.poll("a", setup, st, 2999)
        assertTrue(notes.isEmpty())
        repeat(120) { expiry.poll("a", setup, if (it == 2) NbStatus("starting") else st, 3000L + it * 5) }
        expiry.poll("b", setup, st, 3596)
        expiry.poll("b", setup, st.copy(sessionExpiresAt = 7200), 3597)
        expiry.poll("b", setup, st, 3599)
        expiry.poll("b", setup, st, 3600)
        assertEquals(listOf(3600L, 3600L, null, 3600L, null), notes)
    }

    @Test fun readsTheEngineStatus() {
        val s = NbStatus.parse("""{"state":"running","ip":"100.101.0.9","fqdn":"phone.netbird.cloud","network":"100.101.0.0/16","management":true,
            "routes":["192.168.1.0/24"],"peers":[{"fqdn":"nas.netbird.cloud","ip":"100.101.0.7","connected":true,"relayed":false},{"fqdn":"","ip":"100.101.0.8"}],
            "exit_nodes":[{"id":"exit-home","name":"box.netbird.cloud","selected":true,"online":true},{"id":"exit-2"}],"extra":1}""")
        assertTrue(s.running)
        assertTrue(s.registered) // an engine before this field
        assertEquals(app.unbraid.vpn.Compiler.NbNets("100.101.0.0/16", listOf("192.168.1.0/24")), s.networks)
        assertEquals("netbird.cloud", s.domain)
        assertEquals(listOf("box", "exit-2"), s.exitNodes.map { it.label })
        assertEquals(listOf(true, false), s.exitNodes.map { it.online }) // an engine before this field: not known online
    }

    @Test fun registrationDoesNotWaitForSignal() {
        val s = NbStatus.parse("""{"state":"starting","error":"signal unavailable","registered":true}""")
        assertTrue(s.registered)
        assertTrue(s.retrying)
        assertFalse(s.running)
        assertNull(s.directory())
        assertFalse(NbStatus.parse("""{"state":"starting"}""").registered)
        assertFalse(NbStatus.parse("""{"state":"failed","needs_login":true}""").registered)
        assertFalse(NbStatus.parse(null).registered)
    }

    @Test fun newNetworksDontWaitForOnesThatAreGone() {
        val reloads = NbReloads()
        fun map(n: Int) = NbStatus("running", routes = (1..n).map { "192.168.$it.0/24" }).networks
        val t = 1_000_000L
        for (n in 1..4) assertTrue(reloads.due(map(n - 1), map(n), t + n * 30_000L))
        // One gone waits after the first. Another reload may leave it out before that: back again, it is new.
        assertTrue(reloads.due(map(4), map(3), t + 145_000L))
        assertTrue(reloads.due(map(3), map(4), t + 146_000L))
        assertFalse(reloads.due(map(4), map(3), t + 150_000L))
        assertTrue(reloads.due(map(3), map(4), t + 151_000L))
    }

    @Test fun onlyAnExitNodeInUseRestartsTheEngine() {
        val moves = app.unbraid.vpn.NbExitMoves(); val t = 1_000_000L
        assertFalse(moves.due(lost = false, back = false, t)) // another exit node came or went
        assertFalse(moves.due(lost = true, back = false, t + 5_000)) // perhaps a map that isn't complete yet
        assertTrue(moves.due(lost = true, back = false, t + 10_000))
        assertFalse(moves.due(lost = true, back = false, t + 15_000)) // its restart is still under way
        assertFalse(moves.due(lost = false, back = true, t + 20_000))
        assertTrue(moves.due(lost = false, back = true, t + 40_000))
        // Missing for one poll after every start: no restart at all.
        val start = app.unbraid.vpn.NbExitMoves()
        for (n in 0 until 20) assertFalse(start.due(lost = n % 2 == 0, back = false, t + n * 5_000L))
    }

    @Test fun anExitNodeThatKeepsChangingRestartsLessAndLess() {
        val moves = app.unbraid.vpn.NbExitMoves()
        val asked = (0 until 240).count { moves.due(lost = false, back = true, 1_000_000L + it * 5_000L) }
        assertTrue("$asked in 20 minutes", asked in 4..7)
    }

    /** A null from Android's builder is a refusal too: the next way to keep apps offline must still be tried. */
    @Test fun aRefusedBlockingTunnelTriesTheNextWay() {
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        val block = vpn.substringAfter("private fun block(): Boolean {").substringBefore("The engine is gone and what ran before")
        assertFalse("getOrNull()" in block)
        assertTrue("|| runCatching { put(listOf(packageName)) }.getOrDefault(false)" in block)
        assertTrue("|| (tun != null && !taken && runCatching { setUnderlyingNetworks(null) }.getOrDefault(false))" in block)
    }

    @Test fun aNetworkThatKeepsGrowingRestartsLessAndLess() {
        fun map(n: Int) = NbStatus("running", routes = (1..n).map { "192.168.$it.0/24" }).networks
        val reloads = NbReloads()
        var running = 0
        val asked = (0 until 60).filter { n -> reloads.due(map(running), map(n + 1), 1_000_000L + n * 5_000L).also { if (it) running = n + 1 } }.map { it * 5 }
        assertEquals(listOf(0, 5, 10, 20, 40, 80, 140, 200, 260), asked)
        // Ten quiet minutes: at once again.
        assertTrue(reloads.due(map(1), map(2), 1_000_000L + 860_000L))
        assertTrue(reloads.due(map(2), map(3), 1_000_000L + 865_000L))
    }

    @Test fun dnsAnswersThatKeepChangingRestartLessAndLess() {
        val same = NbStatus("running", routes = listOf("192.168.1.0/24")).networks
        val reloads = NbReloads()
        val asked = (0 until 20).count { reloads.due(same, same, 1_000_000L + it * 5_000L, dns = true) }
        assertTrue("$asked", asked in 3..9)
    }

    @Test fun networksThatGoOneByOneWaitLongerEachTime() {
        fun map(n: Int) = NbStatus("running", routes = (1..n).map { "192.168.$it.0/24" }).networks
        val reloads = NbReloads()
        var left = 20
        val asked = (0 until 1_000 step 5).filter { s -> reloads.due(map(left), map(left - 1), 1_000_000L + s * 1_000L).also { if (it) left-- } }
        assertEquals(listOf(0, 10, 30, 70, 150, 310, 610, 910), asked)
    }

    @Test fun aSignInThatEndsNeverLeavesTheBrowserOut() {
        val began = Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "old")
        val open = began.copy(nbSignInHost = "login.example.org", nbSignInApp = "com.browser")
        for (other in listOf(open.copy(nbPrivateKey = "restored"), open.copy(nbManagementUrl = "https://other.example.org"), open.copy(nbManagementUrl = null)))
            assertEquals(other.copy(nbSignInHost = null, nbSignInApp = null), NbSignIn.signedIn(began, other, "new", 7))
    }

    @Test fun aPageOfAnotherServersSignInLetsNoBrowserOut() {
        val began = Home(nbManagementUrl = "https://nb.example.org", nbPrivateKey = "old")
        fun out(now: Home) = NbSignIn.wayOut(began, now, "login.example.org", "com.browser").nbSignIn
        assertEquals("login.example.org" to "com.browser", out(began))
        assertEquals(null to null, out(began.copy(nbPrivateKey = "restored")))
        assertEquals(null to null, out(began.copy(nbManagementUrl = "https://other.example.org")))
    }

    @Test fun aSignInOnTheSameServerIsKept() {
        val began = Home(nbSetupKey = "setup", nbRefused = true)
        val now = NbSignIn.signedIn(began, began.copy(nbSignInHost = "login.netbird.io", nbSignInApp = "com.browser"), "new", 7)
        assertEquals(Home(netbird = true, nbManagementUrl = NbSignIn.CLOUD, nbPrivateKey = "new", nbBrowserSignIn = 7), now)
    }

    @Test fun aRoutingPeerThatComesAndGoesRestartsLessAndLess() {
        val reloads = NbReloads()
        val on = NbStatus("running", routes = listOf("192.168.1.0/24")).networks
        val off = NbStatus("running").networks
        var running = on
        // Gone for 15 seconds, back for 15, for an hour.
        val asked = (1_000_000L until 4_600_000L step 5_000L).filter { now ->
            val reported = if (now / 15_000L % 2 == 0L) off else on
            (reported != running && reloads.due(running, reported, now)).also { if (it) running = reported }
        }
        assertEquals(1_000_000L, asked.first())
        assertTrue("${asked.size}", asked.size < 40)
        // Quiet for a while: the next change is applied at once again.
        running = on
        assertTrue(reloads.due(running, off, 6_000_000L))
    }

    @Test fun aFailedStartKeepsItsError() {
        val s = NbStatus.parse("""{"state":"failed","error":"login: rpc error: code = PermissionDenied","management":false,"peers":null,"exit_nodes":null,"routes":null}""")
        assertEquals("failed", s.state)
        assertEquals("login: rpc error: code = PermissionDenied", s.error)
        assertTrue(s.peers.isEmpty() && s.exitNodes.isEmpty() && s.routes.isEmpty())
    }

    /** NetBird's DNS as the setup keeps it: a server only counts as reached through NetBird inside its private networks. */
    @Test fun itsDnsRulesSayWhichServersNetbirdReaches() {
        val s = NbStatus.parse("""{"state":"running","network":"100.101.0.0/16","routes":["192.168.1.0/24","8.8.8.0/24"],"dns":[
            {"names":"Corp.Example.","servers":["100.101.0.53:53"]},{"names":"lan","servers":["192.168.1.1:53","10.9.0.1:53"]},{"names":"pub.example","servers":["8.8.8.8:53"]},
            {"names":"own.example"},{"names":"corp.example","servers":["1.1.1.1:53"]},{"names":"corp.example"},{"names":""},
            {"names":"com","servers":["100.101.0.53:53"]},{"names":"co.uk","servers":["100.101.0.53:53"]},{"names":"*.bank","servers":[]}]}""")
        fun srv(a: String, inside: Boolean) = TsDnsServer(a, inside, false)
        assertEquals(listOf(
            TsDnsRoute("*.bank", emptyList(), applies = false), TsDnsRoute("co.uk", listOf(srv("100.101.0.53:53", true)), applies = false), TsDnsRoute("com", listOf(srv("100.101.0.53:53", true)), applies = false),
            // A record of the very name a group answers is kept beside it.
            TsDnsRoute("corp.example", emptyList()), TsDnsRoute("corp.example", listOf(srv("100.101.0.53:53", true))),
            TsDnsRoute("lan", listOf(srv("192.168.1.1:53", true), srv("10.9.0.1:53", false))),
            TsDnsRoute("own.example", emptyList()),
            TsDnsRoute("pub.example", listOf(srv("8.8.8.8:53", false))),
        ), s.dnsRoutes)
    }

    @Test fun sharedResolversAreClassifiedOncePerStatus() {
        val peer = TsDnsServer("100.101.0.53:53", true, false)
        val lan = TsDnsServer("192.168.1.1:5353", false, false)
        val s = NbStatus("running", network = "100.101.0.0/16", dns = listOf(
            NbStatus.Dns("b.example", listOf(lan.addr, peer.addr)),
            NbStatus.Dns("a.example", listOf(peer.addr, lan.addr)),
        ))
        val routes = s.dnsRoutes
        assertEquals(listOf(TsDnsRoute("a.example", listOf(peer, lan)), TsDnsRoute("b.example", listOf(lan, peer))), routes)
        assertSame(routes[0].servers[0], routes[1].servers[1])
        assertSame(routes[0].servers[1], routes[1].servers[0])
        assertTrue(s.copy(routes = listOf("192.168.1.0/24")).dnsRoutes.first().servers[1].tailnet)
    }

    /** What a rule can't do is kept, so its names are refused or listed: never dropped, which would leave them to another resolver. */
    @Test fun itsDnsRulesLoseNothing() {
        val s = NbStatus.parse("""{"state":"running","network":"100.101.0.0/16","dns":[
            {"names":"a.example","servers":["100.101.0.53:5353","8.8.8.8:53"]},{"names":"10.in-addr.arpa","servers":["100.101.0.53:53"]},
            {"names":"1.0.101.100.in-addr.arpa"},{"names":"x.ts.net","servers":["9.9.9.9:53"]}]}""")
        val inside = TsDnsServer("100.101.0.53:53", true, false)
        assertEquals(listOf(
            TsDnsRoute("10.in-addr.arpa", listOf(inside), applies = false),
            TsDnsRoute("a.example", listOf(TsDnsServer("100.101.0.53:5353", true, false), TsDnsServer("8.8.8.8:53", false, false))),
            TsDnsRoute("x.ts.net", listOf(TsDnsServer("9.9.9.9:53", false, false)), applies = false),
        ), s.dnsRoutes)
        assertEquals(100, NbStatus("running", dns = (1..100).map { NbStatus.Dns("n$it.example") }).dnsRoutes.size)
    }

    /** The Devices page: this phone, then its peers, connected ones first; one it isn't connected to is never called offline. */
    @Test fun itsPeersAreListedAsDevices() {
        val s = NbStatus.parse("""{"state":"running","ip":"100.101.0.9","ipv6":"fd00::9","fqdn":"phone.netbird.cloud","management":true,"peers":[
            {"fqdn":"zed.netbird.cloud","ip":"100.101.0.6","key":"Z","handshake":0},{"fqdn":"nas.netbird.cloud","ip":"100.101.0.7","key":"N","connected":true,"exit":true},
            {"fqdn":"","ip":"100.101.0.8","key":"X","connected":true,"relayed":true},{"fqdn":"gone.netbird.cloud","ip":""}]}""")
        val d = s.directory()!!
        assertEquals("phone", d.self!!.name); assertEquals("fd00::9", d.self!!.ipv6); assertEquals("netbird.cloud", d.tailnet)
        val devices = d.owners.single().devices
        assertEquals(listOf("100.101.0.8", "nas", "zed"), devices.map { it.name })
        assertEquals(listOf("Connected · relayed", "Connected · direct", "Not connected"), devices.map { it.status })
        assertEquals(listOf(false, true, false), devices.map { it.exitOption })
        assertEquals("nas.netbird.cloud", devices[1].dns)
        assertEquals(3, d.others); assertEquals(2, d.online)
        assertEquals("Not connected", deviceState(devices.last(), 1_000))
        assertEquals("Connected · management server unreachable", s.copy(management = false).directory()!!.self!!.status)
        assertNull(s.copy(state = "starting").directory())
    }

    @Test fun theSameDirectoryShowsTheAgeWhenOpened() {
        val peer = NbStatus.Peer(ip = "100.101.0.6", handshake = 1_000)
        val device = NbStatus("running", peers = listOf(peer)).directory()!!.owners.single().devices.single()
        assertEquals("Not connected · seen just now", deviceState(device, 1_060))
        assertEquals("Not connected · seen 6 min ago", deviceState(device, 1_360))
    }

    /** A record's wildcard stays one: it answers the names under it, not its own. */
    @Test fun aWildcardRecordStaysOne() {
        val s = NbStatus.parse("""{"state":"running","network":"100.101.0.0/16","dns":[{"names":"*.dev.example"},{"names":"app.example"}]}""")
        assertEquals(listOf(TsDnsRoute("*.dev.example", emptyList()), TsDnsRoute("app.example", emptyList())), s.dnsRoutes)
    }

    /** A restored backup may hold a server that was never typed in here: nothing is sent to it over plain HTTP. */
    @Test fun aSignInNeverGoesOverPlainHttp() {
        for (bad in listOf("http://nb.example.org", "nb.example.org", "")) assertEquals(bad, false, NbSignIn.refused(bad) == null)
        for (good in listOf(NbSignIn.CLOUD, "https://nb.example.org:8443", "HTTPS://nb.example.org/")) assertNull(good, NbSignIn.refused(good))
        val start = java.io.File("src/main/java/app/unbraid/vpn/NbSignIn.kt").readText().substringAfter("fun start() {")
        assertEquals("checked before anything is sent", true, start.indexOf("refused(url)") in 0 until start.indexOf("run.run("))
    }

    @Test fun itsServersAddressHasNoPath() {
        assertEquals("https://nb.example.org:8443", NbSignIn.server("https://nb.example.org:8443"))
        assertEquals("https://nb.example.org/", NbSignIn.server(" https://nb.example.org/ "))
        for (bad in listOf("https://nb.example.org/netbird", "http://nb.example.org", "nb.example.org", "")) assertNull(bad, NbSignIn.server(bad))
    }

    @Test fun aServerThatWantsANewSignInSaysSo() {
        assertTrue(NbStatus.parse("""{"state":"failed","needs_login":true,"error":"x"}""").needsLogin)
        assertFalse(NbStatus.parse("""{"state":"failed","error":"x"}""").needsLogin)
    }

    /** What the server said, not the engine's own words around it. */
    @Test fun aFailedBrowserSignInSaysWhy() {
        assertEquals("Couldn't sign in: peer limit reached", NbSignIn.said("register: rpc error: code = PermissionDenied desc = peer limit reached"))
        assertEquals("Couldn't sign in", NbSignIn.said(null))
        assertEquals("Couldn't sign in", NbSignIn.said(" "))
        // Refused in the browser: some sign-in services give no reason.
        assertEquals("Couldn't sign in", NbSignIn.said("sign in: "))
        assertEquals("Couldn't sign in: access denied", NbSignIn.said("sign in: access denied"))
        assertEquals("The sign-in page expired. Start again.", NbSignIn.said("the sign-in page expired: start again"))
        assertEquals("This server's certificate isn't trusted. unbraid needs one from a public certificate authority.",
            NbSignIn.said("reach the management server: dial context: certificate not trusted: x509: certificate signed by unknown authority"))
        assertEquals("Couldn't reach the server. Check its address and your connection.", NbSignIn.said("reach the management server: dial context: context deadline exceeded"))
        assertEquals("This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on.",
            NbSignIn.said("ask the management server: NetBird needs HTTPS for the device code and token"))
        assertEquals("This phone belongs to another NetBird user. Sign out of NetBird first.", NbSignIn.said("register: rpc error: code = PermissionDenied desc = peer is already registered by a different User or a Setup Key"))
    }

    @Test fun unreadableIsOff() {
        for (raw in listOf(null, "", "nonsense", "{\"state\":")) assertFalse(NbStatus.parse(raw).running)
        assertEquals("off", NbStatus.parse(null).state)
    }
}
