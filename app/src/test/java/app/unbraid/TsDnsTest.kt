package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Home
import app.unbraid.data.Prefs
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.VERSION
import app.unbraid.data.newSetup
import app.unbraid.data.restoredFrom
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
    private fun report(vararg routes: String, control: String = official, user: String = "userid:42", suffix: String = "tail1234.ts.net",
                       tailnet: String = "example.com") =
        """{"available":true,"controlURL":"$control","tailnet":"$tailnet","selfUser":"$user","magicDNS":true,""" +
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
        // The reverse lookup is dropped (it keeps its usual lookup).
        assertEquals(listOf(TsDnsRoute("corp.example", listOf(TsDnsServer("192.0.2.3", false, false))),
            TsDnsRoute("other.ts.net", listOf(TsDnsServer("192.0.2.1", false, false)), applies = false), TsDnsRoute("tail1234.ts.net", emptyList())), t.routes)
        val magic = TsDns.parse(report(route("tail1234.ts.net", res("192.0.2.4"))))!!
        assertEquals(listOf(TsDnsRoute("tail1234.ts.net", listOf(TsDnsServer("192.0.2.4", false, false)), applies = false)), magic.routes)
    }

    /** The root and refused names were dropped; they are now listed, never applied. */
    @Test fun theRootAndRefusedNamesAreListedButNotAppliedAndInvalidNamesDropped() {
        val t = TsDns.parse(report(route("localhost", res("192.0.2.1")), route("10.in-addr.arpa", res("192.0.2.1")), route("home.arpa", res("192.0.2.1")),
            route("bad_name", res("192.0.2.1")), route(".", res("192.0.2.1")), route("LAN", res("192.0.2.1")), route("lan.", res("192.0.2.9"))))!!
        val s = listOf(TsDnsServer("192.0.2.1", false, false))
        // An explicit reverse lookup (with a resolver) is kept, not applied, and listed after the ordinary routes.
        assertEquals(listOf(TsDnsRoute(".", s, applies = false), TsDnsRoute("home.arpa", s),
            TsDnsRoute("lan", s), TsDnsRoute("localhost", s, applies = false), TsDnsRoute("10.in-addr.arpa", s, applies = false)), t.routes)
        // The root without resolvers too: listed, never applied.
        assertEquals(listOf(TsDnsRoute(".", emptyList(), applies = false)), TsDns.parse(report(route(".")))!!.routes)
    }

    /**
     * A Headscale's own reverse-lookup routes (no resolvers, one per /16 of the tailnet range and its IPv6 one) are
     * dropped before the cap, so the admin's real route, which sorts after them, survives and applies. An admin's
     * explicit reverse-lookup route (with a resolver) is kept in the copy, marked not applies.
     */
    @Test fun reverseLookupRoutesNeverCrowdOutTheAdminsRoutes() {
        val auto = (64..127).map { route("$it.100.in-addr.arpa") } + route("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa")
        val srv = listOf(TsDnsServer("100.64.0.53", true, false))
        val t = TsDns.parse(report(*(auto + route("corp.example", res("100.64.0.53", true))).toTypedArray()))!!
        assertEquals(listOf(TsDnsRoute("corp.example", srv)), t.routes) // applies (the default)
        assertTrue(t.routes.single().applies)

        // Explicit reverse-lookup routes (with resolvers) survive alongside the dropped auto ones, marked not applies,
        // and listed after the ordinary routes: they hold no place of the cap the ordinary ones share.
        val explicitV4 = route("168.192.in-addr.arpa", res("100.64.0.53", true))
        val explicitV6 = route("8.b.d.0.1.0.0.2.ip6.arpa", res("100.64.0.53", true))
        val mixed = TsDns.parse(report(*(auto + listOf(explicitV4, explicitV6, route("corp.example", res("100.64.0.53", true)))).toTypedArray()))!!
        assertEquals(listOf(
            TsDnsRoute("corp.example", srv, applies = true),
            TsDnsRoute("168.192.in-addr.arpa", srv, applies = false),
            TsDnsRoute("8.b.d.0.1.0.0.2.ip6.arpa", srv, applies = false),
        ), mixed.routes)
        assertFalse(mixed.routes[1].applies)
        assertFalse(mixed.routes[2].applies)
        // If both an auto (no resolvers) and explicit (with resolver) entry appear for the same zone, the explicit one stays.
        val dup = TsDns.parse(report(route("10.in-addr.arpa"), route("10.in-addr.arpa", res("100.64.0.53", true))))!!
        assertEquals(listOf(TsDnsRoute("10.in-addr.arpa", srv, applies = false)), dup.routes)
    }

    /** The same rules in another order, duplicates too, give the same copy: a reordered report is no change. */
    @Test fun aReorderedReportEqualsTheStoredCopy() {
        val a = listOf(route("b.test", res("192.0.2.1")), route("a.test"), route("A.test.", res("192.0.2.2")), route("c.test", res("192.0.2.3"), res("192.0.2.4")))
        val stored = TsDns.parse(report(*a.toTypedArray()))!!
        for (order in listOf(a.reversed(), a.drop(2) + a.take(2))) assertSame(Unchanged, pub(stored, TsDns.parse(report(*order.toTypedArray())), "Running", null))
        assertEquals(listOf("a.test", "b.test", "c.test"), stored.routes.map { it.names })
        assertEquals(emptyList<TsDnsServer>(), stored.routes.first().servers)
    }

    /**
     * Only while this connection runs: a late status of a stopped one changes nothing, neither doubts nor brings back a
     * copy. Lost, the copy is kept and marked unconfirmed, and its names are refused: a late Running status of an earlier
     * engine can make a sign-in at this start read as lost, and clearing then would ask the tailnet's names the usual way.
     */
    @Test fun aDeadConnectionChangesNothing() {
        val t = TsDns.parse(corp)!!
        assertSame(Unchanged, pub(null, t, "Running", null, live = false))
        assertSame(Unchanged, pub(t, null, "NeedsLogin", null, live = false, lost = true))
        // Lost: kept, unconfirmed, its names refused until a Running report replaces it.
        val doubt = pub(t, null, "NeedsLogin", null, lost = true) as TailnetDns
        assertEquals(t.copy(confirmed = false), doubt)
        assertEquals(listOf(DnsRule("corp.example", "", "")),
            DnsRules.all(TsDns.publish(Setup(home = Home(tailscale = true, tsDns = t)), null, "NeedsLogin", true, lost = true)))
        // Doubting it again, and a late answer of the stopped connection after that, both leave it as it is.
        assertSame(Unchanged, pub(doubt, null, "NeedsLogin", null, lost = true))
        assertSame(Unchanged, pub(null, null, "NeedsLogin", null, lost = true))
        assertSame(Unchanged, pub(null, t, "Running", null, live = false))
    }

    /** A tailnet with more than 64 domains still answers the last one, even if NetBird has a rule for it too. */
    @Test fun aLargeTailnetKeepsItsOwnNames() {
        val many = (1..64).map { route("n$it.test", res("100.64.0.53", true)) }
        val copy = TsDns.parse(report(*(many + route("z.test", res("100.64.0.53", true))).toTypedArray()))!!
        val h = Home(tailscale = true, tsDns = copy, netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k")
        val other = TsDnsRoute("z.test", listOf(TsDnsServer("100.101.0.53", true, false)))
        for (home in listOf(h, h.copy(nbDns = listOf(other))))
            assertEquals("100.64.0.53", DnsRules.answer("box.z.test", Setup(home = home))?.rule?.server)
    }

    @Test fun aReportIsCapped() {
        val many = (1..TsDns.MAX_ROUTES + 6).map { route("n%03d.test".format(it), res("192.0.2.1")) }
        assertEquals(TsDns.MAX_ROUTES, TsDns.parse(report(*many.toTypedArray()))!!.routes.size)
        val wide = TsDns.parse(report(route("w.test", *(1..TsDns.MAX_SERVERS + 2).map { res("192.0.2.$it") }.toTypedArray())))!!
        assertEquals((1..TsDns.MAX_SERVERS).map { TsDnsServer("192.0.2.$it", false, false) }, wide.routes.single().servers)
    }

    /**
     * The cap is the ordinary routes' own: an explicit reverse-lookup route keeps a list of its own, capped on its own and
     * listed after theirs, so a reverse one takes no place of theirs.
     */
    @Test fun anExplicitReverseRouteNeverTakesAnOrdinaryRoutesPlaceAtTheCap() {
        val srv = listOf(TsDnsServer("192.0.2.53", false, false))
        val many = (1..TsDns.MAX_ROUTES).map { route("n%03d.test".format(it), res("192.0.2.1")) }
        val t = TsDns.parse(report(*(many + route("168.192.in-addr.arpa", res("192.0.2.53"))).toTypedArray()))!!
        assertEquals(TsDns.MAX_ROUTES + 1, t.routes.size)
        assertEquals((1..TsDns.MAX_ROUTES).map { "n%03d.test".format(it) }, t.routes.dropLast(1).map { it.names })
        assertEquals(TsDnsRoute("168.192.in-addr.arpa", srv, applies = false), t.routes.last())

        // The reverse list is capped and sorted apart, and the whole copy stays the same whatever order it comes in.
        val reverses = (1..TsDns.MAX_ROUTES + 2).map { route("$it.10.in-addr.arpa", res("192.0.2.53")) }
        val capped = TsDns.parse(report(*(many + reverses).toTypedArray()))!!
        assertEquals(TsDns.MAX_ROUTES * 2, capped.routes.size)
        assertEquals((1..TsDns.MAX_ROUTES).map { "n%03d.test".format(it) }, capped.routes.take(TsDns.MAX_ROUTES).map { it.names })
        val kept = capped.routes.drop(TsDns.MAX_ROUTES).map { it.names }
        assertEquals(TsDns.MAX_ROUTES, kept.size)
        assertTrue(kept.all { TsDns.isReverse(it) })
        assertEquals(kept.sorted(), kept)
        assertEquals(capped, TsDns.parse(report(*(many + reverses).reversed().toTypedArray()))!!)
    }

    /** Starting, signed out, unavailable, then the same rules again: the copy is kept, its rules never once cleared. */
    @Test fun aRestartKeepsTheCopy() {
        val stored = TsDns.parse(corp)!!
        val statuses = listOf("Starting" to null, "NeedsLogin" to null, "Running" to null, "Running" to """{"available":false}""", "Starting" to corp, "Running" to corp)
        var copy = stored
        val confirmed = statuses.map { (state, json) ->
            (pub(copy, TsDns.parse(json), state, null).let { if (it == Unchanged) copy else (it as TailnetDns) }).also { copy = it }
            assertEquals(state, stored.routes, copy.routes)
            copy.confirmed
        }
        // Only the sign-in it wanted in doubt left it unconfirmed: the next Running report confirmed it again.
        assertEquals(listOf(true, false, false, false, false, true), confirmed)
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

    /** A resolver the copy had reached through the tailnet stays so when a report says otherwise (a withdrawn route). */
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
        // Cleared (sign-out, server change), it starts again from the report.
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

    /**
     * A sign-in wanted after a restart is a doubt about whose rules these are, not a loss: the copy is kept, unconfirmed,
     * and refused until a Running Tailscale reports it again. The user may sign in on the same server as another account,
     * which a tailnet with no name and no user (a Headscale's) can't be told apart by.
     */
    @Test fun aSignInWantedAfterARestartLeavesTheCopyUnconfirmed() {
        val stored = TsDns.parse(report(route("corp.example", res("100.64.0.2:53", true), res("192.0.2.53")), route("old.example", res("192.0.2.1"))))!!
        assertTrue(stored.confirmed)
        val doubt = pub(stored, null, "NeedsLogin", null) as TailnetDns
        assertFalse(doubt.confirmed)
        assertEquals(stored.routes, doubt.routes)
        // A status that can't tell, and one that doubts it again, both leave it as it is.
        assertSame(Unchanged, pub(doubt, null, "Starting", null))
        assertSame(Unchanged, pub(doubt, null, "NeedsMachineAuth", null))
        // Another account on the same server, with no tailnet name and no user to tell it by: replaced, confirmed, and
        // the route only the old copy had is gone.
        val other = report(route("corp.example", res("100.64.0.2:53")), user = "", tailnet = "")
        val fresh = pub(doubt, TsDns.parse(other), "Running", null) as TailnetDns
        assertEquals(TsDns.parse(other), fresh)
        assertTrue(fresh.confirmed)
        assertEquals(listOf("corp.example"), fresh.routes.map { it.names })
        assertEquals(listOf(TsDnsServer("100.64.0.2:53", false, false)), fresh.routes.single().servers)
        // An unconfirmed copy carries no hint of which of its servers went through the tailnet; a confirmed one still does.
        val kept = pub(stored, TsDns.parse(other), "Running", null) as TailnetDns
        assertEquals(listOf(TsDnsServer("100.64.0.2:53", true, false)), kept.routes.single().servers)
    }

    /**
     * A copy whose sign-in was in doubt still says which of its servers went through the tailnet when the report names the
     * same account: then a subnet route withdrawn stays reached through Tailscale. Blank on either side, or another
     * tailnet or user, and the report is read as it is.
     */
    @Test fun anUnconfirmedCopyCarriesItsTailnetResolversOnlyForTheSameAccount() {
        val stored = TsDns.parse(report(route("corp.example", res("10.1.0.53", true), res("192.0.2.53"))))!!
        val doubt = pub(stored, null, "NeedsLogin", null) as TailnetDns
        assertFalse(doubt.confirmed)
        val withdrawn = report(route("corp.example", res("10.1.0.53"), res("192.0.2.53")))
        // The same account (the same tailnet and user): the withdrawn route's resolver stays on the tailnet.
        val kept = pub(doubt, TsDns.parse(withdrawn), "Running", null) as TailnetDns
        assertTrue(kept.confirmed)
        assertEquals(listOf(TsDnsServer("10.1.0.53", true, false), TsDnsServer("192.0.2.53", false, false)), kept.routes.single().servers)
        // Blank on either side: no account to check, so the report is read as it is.
        val blankNew = report(route("corp.example", res("10.1.0.53"), res("192.0.2.53")), user = "", tailnet = "")
        val outside = listOf(TsDnsServer("10.1.0.53", false, false), TsDnsServer("192.0.2.53", false, false))
        for ((old, new) in listOf(doubt.copy(tailnet = "", user = "") to withdrawn, doubt to blankNew)) {
            val read = pub(old, TsDns.parse(new), "Running", null) as TailnetDns
            assertEquals(TsDns.parse(new), read)
            assertEquals(outside, read.routes.single().servers)
        }
        // Another user of the same tailnet, and another tailnet of the same user: read as it is too.
        for (other in listOf(report(route("corp.example", res("10.1.0.53"), res("192.0.2.53")), user = "userid:7"),
                report(route("corp.example", res("10.1.0.53"), res("192.0.2.53")), tailnet = "other.example"))) {
            val read = pub(doubt, TsDns.parse(other), "Running", null) as TailnetDns
            assertEquals(TsDns.parse(other), read)
            assertEquals(outside, read.routes.single().servers)
        }
    }

    /** A sign-in wanted with no copy to doubt changes nothing, and doubting the same copy twice changes nothing either. */
    @Test fun aSignInWantedWithoutACopyChangesNothing() {
        for (state in listOf("NeedsLogin", "NeedsMachineAuth")) {
            assertSame(state, Unchanged, pub(null, null, state, null))
            assertSame(state, Unchanged, pub(null, TsDns.parse(corp), state, null))
        }
        val doubt = pub(TsDns.parse(corp)!!, null, "NeedsLogin", null) as TailnetDns
        assertSame(Unchanged, pub(doubt, null, "NeedsLogin", null))
    }

    /**
     * The copy is saved as it is, doubted or not, and signing out of everything forgets it, unconfirmed too. A backup never
     * carries it: a restored setup keeps this phone's, so an unconfirmed one is dropped on export like any other.
     */
    @Test fun anUnconfirmedCopyIsSavedAndDroppedBySignOutAndBackups() {
        val t = TsDns.parse(corp)!!.copy(confirmed = false)
        val setup = newSetup().copy(home = Home(tailscale = true, tsDns = t))
        val dir = tmp.newFolder()
        assertTrue(Store(dir) { key }.update { setup })
        assertEquals(t, Store(dir) { key }.setup.value.home.tsDns)
        assertFalse(Store(dir) { key }.setup.value.home.tsDns!!.confirmed)
        Store(dir) { key }.signOutAll()
        assertNull(Store(dir) { key }.setup.value.home.tsDns)
        // Never in a backup, with the switch either way, and a restore keeps this phone's copy rather than a file's.
        for (s in listOf(setup, setup.copy(prefs = setup.prefs.copy(tailnetDns = false)))) {
            val back = Backup.read(Backup.export(s, "3.3.5", 0)).setup
            assertNull(back.home.tsDns)
            assertEquals(setup.home.tsDns, setup.restoredFrom(back, null, 1000)!!.home.tsDns)
        }
        // A saved copy from before the flag came from a Running report: confirmed.
        val older = """{"controlUrl":"$official","tailnet":"example.com","user":"userid:42","routes":[]}"""
        assertTrue(Json.decodeFromString<TailnetDns>(older).confirmed)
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
        // Files from before: no copy, and the switch on.
        assertNull(Json.decodeFromString<Home>("{}").tsDns)
        assertTrue(Json.decodeFromString<Prefs>("{}").tailnetDns)
        assertTrue(Setup().prefs.tailnetDns)
    }

    /** In doubt only when Tailscale was Running on the same engine start and then wants a sign-in; never at start. */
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
