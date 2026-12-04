package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Home
import app.unbraid.data.Prefs
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.VERSION
import app.unbraid.data.newSetup
import app.unbraid.vpn.TsDns
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** The tailnet's split DNS settings: how the engine's report is read, and when the app's last known copy changes. */
class TsDnsTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val official = "https://controlplane.tailscale.com"

    private fun res(addr: String, tailnet: Boolean = false, exit: Boolean = false) =
        """{"addr":"$addr","tailnet":$tailnet,"bootstrap":[],"useWithExitNode":$exit}"""
    private fun route(domain: String, vararg resolvers: String) = """{"domain":"$domain","resolvers":[${resolvers.joinToString(",")}]}"""
    private fun report(vararg routes: String, control: String = official, user: String = "userid:42", suffix: String = "tail1234.ts.net") =
        """{"available":true,"controlURL":"$control","tailnet":"example.com","selfUser":"$user","magicDNS":true,""" +
            """"magicDNSSuffix":"$suffix","routes":[${routes.joinToString(",")}],"searchDomains":["corp.example"]}"""

    /** The copy kept after a status, starting from [stored]; [Unchanged] when publish hands back the same setup. */
    private object Unchanged
    private fun pub(stored: TailnetDns?, parsed: TailnetDns?, state: String, control: String?, live: Boolean = true, lost: Boolean = false): Any? {
        val s = Setup(home = Home(tailscale = true, tsControlUrl = control, tsDns = stored))
        return TsDns.publish(s, parsed, state, live, lost).let { if (it === s) Unchanged else it.home.tsDns }
    }

    private val corp = report(route("corp.example", res("100.64.0.2:53", true), res("192.0.2.53")))

    @Test fun anUnavailableOrDamagedReportIsNoAnswer() {
        assertNull(TsDns.parse(null))
        assertNull(TsDns.parse(""))
        assertNull(TsDns.parse("""{"available":false}"""))
        assertNull(TsDns.parse("{"))
        assertNull(TsDns.parse("[]"))
        // Available but without its routes or its server: never read as "no rules".
        assertNull(TsDns.parse("""{"available":true,"controlURL":"$official","tailnet":"t","selfUser":"u"}"""))
        assertNull(TsDns.parse("""{"available":true,"controlURL":"","tailnet":"t","selfUser":"u","routes":[]}"""))
        assertNull(TsDns.parse("""{"available":true,"controlURL":"$official","routes":[{"domain":"a.test","resolvers":[{"addr":5}]}]}"""))
    }

    @Test fun aReportIsKeptWithItsIdentityAndTheAdminsOrder() {
        val t = TsDns.parse(report(route("Corp.Example.", res("100.64.0.2:53", true, exit = true), res("192.0.2.53")), route("a.test", res("192.0.2.1"))))!!
        assertEquals(official, t.controlUrl); assertEquals("example.com", t.tailnet); assertEquals("userid:42", t.user)
        assertEquals(listOf(
            TsDnsRoute("a.test", listOf(TsDnsServer("192.0.2.1", false, false))),
            TsDnsRoute("corp.example", listOf(TsDnsServer("100.64.0.2:53", true, true), TsDnsServer("192.0.2.53", false, false))),
        ), t.routes)
        // An empty report is an answer too: the tailnet has no rules.
        assertEquals(emptyList<TsDnsRoute>(), TsDns.parse(report())!!.routes)
    }

    @Test fun aDamagedResolverStaysAsAnUnusableEntry() {
        val t = TsDns.parse(report(route("m.test", res(""), res("100.64.0.3", true)), route("long.test", res("1".repeat(300)))))!!
        assertEquals(listOf(TsDnsServer("", false, false), TsDnsServer("100.64.0.3", true, false)), t.routes.single { it.names == "m.test" }.servers)
        assertEquals(listOf(TsDnsServer("", false, false)), t.routes.single { it.names == "long.test" }.servers)
    }

    @Test fun routesWithoutResolversApplyAndTheMagicDnsSuffixIsOnlyListed() {
        val t = TsDns.parse(report(route("tail1234.ts.net"), route("100.100.in-addr.arpa"), route("other.ts.net", res("192.0.2.1")),
            route("tail1234.ts.net.", res("192.0.2.2")), route("corp.example", res("192.0.2.3")), route("tail1234.ts.net", res("192.0.2.4")).replace("tail1234", "TAIL1234")))!!
        // The MagicDNS suffix appears once (the first, with no resolvers: Tailscale answers it); another ts.net name with a
        // resolver is listed, never applied.
        // D14: the reverse lookup is dropped (it keeps its usual lookup).
        assertEquals(listOf(TsDnsRoute("corp.example", listOf(TsDnsServer("192.0.2.3", false, false))),
            TsDnsRoute("other.ts.net", listOf(TsDnsServer("192.0.2.1", false, false)), applies = false), TsDnsRoute("tail1234.ts.net", emptyList())), t.routes)
        val magic = TsDns.parse(report(route("tail1234.ts.net", res("192.0.2.4"))))!!
        assertEquals(listOf(TsDnsRoute("tail1234.ts.net", listOf(TsDnsServer("192.0.2.4", false, false)), applies = false)), magic.routes)
    }

    /** Changed in the B7 fix round: the root and refused names were dropped; they are now listed, never applied (X10). */
    @Test fun theRootAndRefusedNamesAreListedButNotAppliedAndInvalidNamesDropped() {
        val t = TsDns.parse(report(route("localhost", res("192.0.2.1")), route("10.in-addr.arpa", res("192.0.2.1")), route("home.arpa", res("192.0.2.1")),
            route("bad_name", res("192.0.2.1")), route(".", res("192.0.2.1")), route("LAN", res("192.0.2.1")), route("lan.", res("192.0.2.9"))))!!
        val s = listOf(TsDnsServer("192.0.2.1", false, false))
        // D14: the reverse lookup 10.in-addr.arpa is dropped, not listed.
        assertEquals(listOf(TsDnsRoute(".", s, applies = false), TsDnsRoute("home.arpa", s),
            TsDnsRoute("lan", s), TsDnsRoute("localhost", s, applies = false)), t.routes)
        // The root without resolvers too: listed, never applied.
        assertEquals(listOf(TsDnsRoute(".", emptyList(), applies = false)), TsDns.parse(report(route(".")))!!.routes)
    }

    /**
     * D14: a Headscale's own reverse-lookup routes (one per /16 of the tailnet range, and its IPv6 one) are dropped before
     * the cap, so the admin's real route, which sorts after them, survives and applies.
     */
    @Test fun reverseLookupRoutesNeverCrowdOutTheAdminsRoutes() {
        val reverse = (64..127).map { route("$it.100.in-addr.arpa") } + route("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa")
        val t = TsDns.parse(report(*(reverse + route("corp.example", res("100.64.0.53", true))).toTypedArray()))!!
        assertEquals(listOf(TsDnsRoute("corp.example", listOf(TsDnsServer("100.64.0.53", true, false)))), t.routes) // applies (the default)
        assertTrue(t.routes.single().applies)
    }

    /** The same rules in another order, duplicates too, give the same copy: a reordered report is no change. */
    @Test fun aReorderedReportEqualsTheStoredCopy() {
        val a = listOf(route("b.test", res("192.0.2.1")), route("a.test"), route("A.test.", res("192.0.2.2")), route("c.test", res("192.0.2.3"), res("192.0.2.4")))
        val stored = TsDns.parse(report(*a.toTypedArray()))!!
        for (order in listOf(a.reversed(), a.drop(2) + a.take(2))) assertSame(Unchanged, pub(stored, TsDns.parse(report(*order.toTypedArray())), "Running", null))
        assertEquals(listOf("a.test", "b.test", "c.test"), stored.routes.map { it.names })
        assertEquals(emptyList<TsDnsServer>(), stored.routes.first().servers)
    }

    /** Only while this connection runs: a late status of a stopped one changes nothing, and can't bring back a cleared copy. */
    @Test fun aDeadConnectionChangesNothing() {
        val t = TsDns.parse(corp)!!
        assertSame(Unchanged, pub(null, t, "Running", null, live = false))
        assertSame(Unchanged, pub(t, null, "NeedsLogin", null, live = false, lost = true))
        // Lost: cleared once; a late answer of the stopped connection after that leaves it cleared.
        assertNull(pub(t, null, "NeedsLogin", null, lost = true))
        assertSame(Unchanged, pub(null, null, "NeedsLogin", null, lost = true))
        assertSame(Unchanged, pub(null, t, "Running", null, live = false))
    }

    @Test fun aReportIsCapped() {
        val many = (1..TsDns.MAX_ROUTES + 6).map { route("n%03d.test".format(it), res("192.0.2.1")) }
        assertEquals(TsDns.MAX_ROUTES, TsDns.parse(report(*many.toTypedArray()))!!.routes.size)
        val wide = TsDns.parse(report(route("w.test", *(1..TsDns.MAX_SERVERS + 2).map { res("192.0.2.$it") }.toTypedArray())))!!
        assertEquals((1..TsDns.MAX_SERVERS).map { TsDnsServer("192.0.2.$it", false, false) }, wide.routes.single().servers)
    }

    @Test fun aRestartChangesNothing() {
        val stored = TsDns.parse(corp)!!
        // Starting, signed out, unavailable, then the same rules again: the copy stays as it is, not once cleared.
        val statuses = listOf("Starting" to null, "NeedsLogin" to null, "Running" to null, "Running" to """{"available":false}""", "Starting" to corp, "Running" to corp)
        assertEquals(0, statuses.count { (state, json) -> pub(stored, TsDns.parse(json), state, null) != Unchanged })
    }

    @Test fun aChangedSetChangesOnce() {
        val stored = TsDns.parse(corp)!!
        val other = TsDns.parse(report(route("corp.example", res("192.0.2.53"), res("100.64.0.2:53", true))))!!
        assertEquals(other, pub(stored, other, "Running", null))
        assertSame(Unchanged, pub(other, other, "Running", null))
        // No rules any more is a change; an engine that can't tell is not.
        val none = TsDns.parse(report())!!
        assertEquals(none, pub(stored, none, "Running", null))
        assertSame(Unchanged, pub(stored, null, "Running", null))
        // The first copy, and another user of the same server.
        assertEquals(stored, pub(null, stored, "Running", null))
        val bob = TsDns.parse(report(route("corp.example", res("100.64.0.2:53", true), res("192.0.2.53")), user = "userid:7"))!!
        assertEquals(bob, pub(stored, bob, "Running", null))
    }

    @Test fun onlyTheConfiguredServersRulesAreKept() {
        val own = TsDns.parse(report(route("corp.example", res("192.0.2.53")), control = "https://hs.example:8443/base"))!!
        val ts = TsDns.parse(corp)!!
        assertSame(Unchanged, pub(null, own, "Running", null))
        assertSame(Unchanged, pub(null, ts, "Running", "https://hs.example:8443/base"))
        assertSame(Unchanged, pub(null, own, "Running", "https://hs.example/base"))
        assertSame(Unchanged, pub(null, own, "Running", "https://other.example:8443/base"))
        assertEquals(own, pub(null, own, "Running", "https://HS.example:8443/base/"))
        // Tailscale's own servers under any of their names.
        assertEquals(ts, pub(null, ts, "Running", "https://login.tailscale.com"))
        assertSame(Unchanged, pub(null, TsDns.parse(report(control = "https://tailscale.com.evil.example")), "Running", null))
    }

    /** X9: a resolver the copy had reached through the tailnet stays so when a report says otherwise (a withdrawn route). */
    @Test fun aWithdrawnRouteKeepsItsResolverOnTheTailnet() {
        val stored = TsDns.parse(report(route("corp.example", res("10.1.0.53", true), res("192.0.2.53"))))!!
        val withdrawn = TsDns.parse(report(route("corp.example", res("10.1.0.53"), res("192.0.2.53"))))!!
        assertSame(Unchanged, pub(stored, withdrawn, "Running", null))
        // The same address written another way ("10.1.0.53:53") is the same resolver.
        assertEquals(stored.routes.single().servers.first().copy(addr = "10.1.0.53:53"),
            (pub(stored, TsDns.parse(report(route("corp.example", res("10.1.0.53:53"), res("192.0.2.53"))))!!, "Running", null) as TailnetDns).routes.single().servers.first())
        // Another address, or the same one for other names, is read as reported.
        val moved = TsDns.parse(report(route("corp.example", res("10.1.0.54"), res("192.0.2.53")), route("other.example", res("10.1.0.53"))))!!
        assertEquals(moved, pub(stored, moved, "Running", null))
        // Cleared (sign-out, server change, loss), it starts again from the report.
        assertEquals(withdrawn, pub(null, withdrawn, "Running", null))
    }

    /** Tailscale's own servers under another name only on the same port and path: one on another port or path is not ours. */
    @Test fun anOfficialAliasMustMatchPortAndPath() {
        for (control in listOf("https://controlplane.tailscale.com:8443/other", "https://controlplane.tailscale.com/other", "https://login.tailscale.com:8443")) {
            val t = TsDns.parse(report(route("corp.example", res("192.0.2.53")), control = control))!!
            assertSame(control, Unchanged, pub(null, t, "Running", null))
            assertSame(control, Unchanged, pub(null, t, "Running", "https://login.tailscale.com"))
        }
        val alias = TsDns.parse(report(route("corp.example", res("192.0.2.53")), control = "https://login.tailscale.com/"))!!
        assertEquals(alias, pub(null, alias, "Running", null))
    }

    @Test fun nothingChangesUnlessRunning() {
        val t = TsDns.parse(corp)!!
        for (state in listOf("Starting", "NeedsLogin", "Stopped", "NeedsMachineAuth", "NoState", "")) assertSame(Unchanged, pub(null, t, state, null))
    }

    /** The tailnet's rules are this phone's: saved as format 11 while it has any, never in a backup; older files read as none. */
    @Test fun theCopyIsSavedButNeverBackedUp() {
        val t = TsDns.parse(corp)!!
        val plain = newSetup()
        val setup = plain.copy(home = Home(tailscale = true, tsDns = t))
        assertEquals(11, setup.stamped.version)
        assertEquals(2, plain.copy(home = Home(tailscale = true, tsDns = TsDns.parse(report())!!)).stamped.version)
        val dir = tmp.newFolder()
        assertTrue(Store(dir) { key }.update { setup })
        val saved = Store(dir) { key }.setup.value
        assertEquals(VERSION, saved.version)
        assertEquals(t, saved.home.tsDns)
        // Signing out of everything forgets it, on disk too.
        Store(dir) { key }.signOutAll()
        assertNull(Store(dir) { key }.setup.value.home.tsDns)
        val back = Backup.read(Backup.export(setup.copy(prefs = Prefs(tailnetDns = false)), "3.3.5", 0)).setup
        assertNull(back.home.tsDns)
        assertFalse(back.prefs.tailnetDns)
        // Files from before: no copy, and the switch on (D1).
        assertNull(Json.decodeFromString<Home>("{}").tsDns)
        assertTrue(Json.decodeFromString<Prefs>("{}").tailnetDns)
        assertTrue(Setup().prefs.tailnetDns)
    }

    /** Gone for good only when Tailscale was Running on the same engine start and then wants a sign-in; never at start. */
    @Test fun rulesAreLostOnlyAfterRunningOnTheSameEngineStart() {
        for (state in listOf("NoState", "Starting", "NeedsLogin", "NeedsMachineAuth", "Running", "Stopped", "")) {
            assertFalse(state, TsDns.lost(null, 1, state))
            assertFalse(state, TsDns.lost(1, 2, state))
            assertEquals(state, state == "NeedsLogin" || state == "NeedsMachineAuth", TsDns.lost(2, 2, state))
        }
        // Ran on start 1, the engine restarted (2) and wants a sign-in at first: kept. Ran on 2, then a sign-in: lost.
        var ranOn: Int? = null
        val seen = listOf(1 to "Starting", 1 to "NeedsLogin", 1 to "Running", 2 to "Starting", 2 to "NeedsLogin", 2 to "Running", 2 to "NeedsLogin")
        val lost = seen.map { (start, s) -> TsDns.lost(ranOn, start, s).also { if (s == "Running") ranOn = start } }
        assertEquals(listOf(false, false, false, false, false, false, true), lost)
    }
}
