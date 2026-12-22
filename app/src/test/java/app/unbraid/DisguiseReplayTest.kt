package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.Disguise
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Link
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.SsHop
import app.unbraid.data.Vmess
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.FakePool
import app.unbraid.vpn.LinkPicker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The promise: with Disguise on, a provider's route never runs plain WireGuard. These are the pure pieces the
 * service wires up so a failed Disguise change, a last-good restore or a fake-IP pool move can't keep or replay a plain
 * tunnel, and so traffic moved onto a still-waiting disguised route is blocked before the provider is asked.
 */
class DisguiseReplayTest {
    private val one = Server("one #1", "one.example", "198.51.100.1", "pub", 0)
    private val two = Server("two #1", "two.example", "203.0.113.7", "pub", 0)
    private fun plain(s: Server) = WgLink(s, WgPeer(s.name, "priv", listOf("10.5.0.2/32"), s.publicKey, endpoint = "${s.ip}:51820", allowedIps = listOf("0.0.0.0/0")))
    private fun v2ray(s: Server) = plain(s).copy(disguise = Disguise(Vmess(s.ip, 443, "00000000-0000-0000-0000-000000000000"), 2049))
    private fun ss(s: Server) = plain(s).copy(ss = SsHop(s.ip, 8388, "aes-256-gcm", "a-password"))

    private fun routes() = listOf(Route("disguised", Location("one", countryCode = "NL")), Route("healthy", Location("two", countryCode = "DE")))
    private fun saved(mode: String? = null) = Setup(routes = routes(), defaultRoute = "disguised",
        apps = mapOf("app.healthy" to "healthy"), opts = if (mode == null) emptyMap() else mapOf("one" to mapOf(DISGUISE_OPT to mode)))

    /** Failure before restart: the engine kept the old plain input; the saved setup now requires a disguise. */
    @Test fun aKeptEngineBlocksAPlainPeerOnceDisguiseIsOn() {
        val links: Map<String, Link> = mapOf("disguised" to plain(one), "healthy" to plain(two))
        assertEquals(setOf("disguised"), LinkPicker.plainRoutes(saved("v2ray"), saved(), links))
        assertEquals(setOf("disguised"), LinkPicker.plainRoutes(saved("shadowsocks"), saved(), links))
    }

    /** Failure after restart: the last-good input holds a plain peer; the healthy route of another provider stays. */
    @Test fun aRestoredInputBlocksAPlainPeerForEitherDisguise() {
        for (mode in listOf("v2ray", "shadowsocks")) {
            val drop = LinkPicker.plainRoutes(saved(mode), saved(), mapOf("disguised" to plain(one), "healthy" to plain(two)))
            assertEquals(mode, setOf("disguised"), drop)
        }
        // A disguised link of the right kind, compiled with that disguise on, is not plain.
        assertEquals(emptySet<String>(), LinkPicker.plainRoutes(saved("v2ray"), saved("v2ray"), mapOf("disguised" to v2ray(one), "healthy" to plain(two))))
        assertEquals(emptySet<String>(), LinkPicker.plainRoutes(saved("shadowsocks"), saved("shadowsocks"), mapOf("disguised" to ss(one), "healthy" to plain(two))))
        // A plain link when no disguise is required is fine.
        assertEquals(emptySet<String>(), LinkPicker.plainRoutes(saved(), saved(), mapOf("disguised" to plain(one), "healthy" to plain(two))))
    }

    /**
     * The gap: an IVPN link always carries its V2Ray or Shadowsocks data, so it still offers the disguise after the saved
     * setup turns it on. The input being kept or replayed was compiled with Disguise off, so it would run that link plain.
     */
    /** A failed change that turned Disguise on and added a local-name rule: recovery blocks the plain peer and refuses the rule's names. */
    @Test fun disguiseAndRuleRecoveryKeepBothReductions() {
        val rule = DnsRule("lan", "100.64.0.53", "ts")
        fun withRule(s: Setup, vararg r: DnsRule) = s.copy(home = s.home.copy(tailscale = true), prefs = s.prefs.copy(dnsRules = r.toList()))
        val last = Compiler.Input(withRule(saved()), mapOf("disguised" to plain(one) as Link, "healthy" to plain(two) as Link), "app.unbraid",
            false, "/tmp/ts", "/tmp/cache.db", null, 1 to "old", 3, emptySet(), true, emptySet())
        val now = withRule(saved("v2ray"), rule)
        val restored = FakePool.restoreInput(last, null, 3, 2 to "new", null, null, false, false, false) { emptySet() }
        val r = FakePool.ruled(FakePool.blockedPlain(restored, now), now)
        assertEquals(setOf("healthy"), r.links.keys)
        assertEquals(setOf("disguised"), r.blocked)
        assertFalse(DnsRules.placeable(r.setup.prefs.dnsRules.single(), r.setup))
        assertFalse(FakePool.unruled(r, now))
        assertTrue(LinkPicker.plainRoutes(now, r.setup, r.links).isEmpty())
    }

    @Test fun aLinkThatOffersTheDisguiseButRanWithoutItIsBlocked() {
        for (mode in listOf("v2ray", "shadowsocks")) {
            val links: Map<String, Link> = mapOf("disguised" to if (mode == "v2ray") v2ray(one) else ss(one), "healthy" to plain(two))
            // The link offers the disguise, but the setup it ran on had Disguise off: blocked.
            assertEquals(mode, setOf("disguised"), LinkPicker.plainRoutes(saved(mode), saved(), links))
            // The same link from an engine compiled with that disguise on complies.
            assertEquals(mode, emptySet<String>(), LinkPicker.plainRoutes(saved(mode), saved(mode), links))
            // A move or restore reduces it the same way: the healthy route still runs.
            val last = Compiler.Input(saved(), links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", null, 1 to "old", 3, emptySet(), true, emptySet())
            val reduced = FakePool.blockedPlain(last, saved(mode))
            assertEquals(mode, setOf("healthy"), reduced.links.keys)
            assertEquals(mode, setOf("disguised"), reduced.blocked)
        }
    }

    /** A restored or reduced engine keeps the name this phone ran with: the tailnet never sees it flip back to the default. */
    @Test fun theFallbackKeepsThePhoneName() {
        val links: Map<String, Link> = mapOf("disguised" to plain(one), "healthy" to plain(two))
        val last = Compiler.Input(saved(), links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db", null, 1 to "old", 3, emptySet(), true, emptySet(), tsName = "my-phone")
        for (move in listOf(true, false)) assertEquals("$move", "my-phone", FakePool.restoreInput(last, 4, 3, 2 to "new", null, null, false, false, move) { emptySet() }.tsName)
        assertEquals("my-phone", FakePool.blockedPlain(last, saved("v2ray")).tsName)
    }

    /** A pool move while the disguise edit is pending never replays the plain peer; a healthy route of another provider runs. */
    @Test fun aPoolMoveWhileTheEditIsPendingNeverReplaysAPlainPeer() {
        val last = Compiler.Input(saved(), mapOf("disguised" to plain(one) as Link, "healthy" to plain(two) as Link), "app.unbraid",
            false, "/tmp/ts", "/tmp/cache.db", null, 1 to "old", 3, emptySet(), true, emptySet())
        for (mode in listOf("v2ray", "shadowsocks")) for (move in listOf(true, false)) {
            val restored = FakePool.restoreInput(last, 4, 3, 2 to "new", null, null, false, false, move) { emptySet() }
            val reduced = FakePool.blockedPlain(restored, saved(mode))
            assertEquals("$mode/$move", setOf("healthy"), reduced.links.keys)
            assertEquals("$mode/$move", setOf("disguised"), reduced.blocked)
        }
        // With no disguise required the move replays what ran, unchanged.
        val restored = FakePool.restoreInput(last, 4, 3, 2 to "new", null, null, false, false, true) { emptySet() }
        assertSame(restored, FakePool.blockedPlain(restored, saved()))
    }

    /** A Via exit whose entry runs plain is blocked with it, never left to go through that plain tunnel. */
    @Test fun aViaExitWhoseEntryIsPlainIsBlockedWithIt() {
        val s = Setup(routes = listOf(Route("entry", Location("one", countryCode = "NL")), Route("exit", Location("two", countryCode = "DE"), via = "entry")),
            defaultRoute = "exit", opts = mapOf("one" to mapOf(DISGUISE_OPT to "v2ray")))
        assertEquals(setOf("entry", "exit"), LinkPicker.plainRoutes(s, saved(), mapOf("entry" to plain(one), "exit" to plain(two))))
    }

    /** Traffic moved onto a waiting disguised route is seen, so it is blocked before the provider is asked. */
    @Test fun movingOntoAWaitingDisguisedRouteIsSeen() {
        val old = Setup(routes = routes(), defaultRoute = "healthy", apps = mapOf("app.a" to "healthy"))
        val new = old.copy(defaultRoute = "disguised", opts = mapOf("one" to mapOf(DISGUISE_OPT to "shadowsocks")))
        assertTrue(LinkPicker.movedOntoDisguised(old, new, "disguised"))
        assertFalse(LinkPicker.movedOntoDisguised(old, new, "healthy"))
        // Turning the disguise on without moving anything isn't a move onto it.
        assertFalse(LinkPicker.movedOntoDisguised(old, old.copy(opts = mapOf("one" to mapOf(DISGUISE_OPT to "shadowsocks"))), "disguised"))
    }

    /** Turning Disguise on is a tightening edit: the watcher applies it at once, not after its 400 ms debounce. */
    @Test fun turningDisguiseOnIsTightening() {
        assertTrue(LinkPicker.tightensDisguise(saved(), saved("v2ray")))
        assertTrue(LinkPicker.tightensDisguise(saved(), saved("shadowsocks")))
        assertFalse(LinkPicker.tightensDisguise(saved("v2ray"), saved("v2ray")))
        assertFalse(LinkPicker.tightensDisguise(null, saved("v2ray")))
        assertFalse(LinkPicker.tightensDisguise(saved("v2ray"), saved("shadowsocks")))
        assertFalse(LinkPicker.tightensDisguise(saved("v2ray"), saved()))
    }

    /** The service wires the pieces above into every keep, restore and move path, and the two stop-now conditions. */
    @Test fun theServiceBlocksPlainOnKeepRestoreAndMove() {
        val vpn = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        assertTrue(vpn.contains("FakePool.blockedPlain(restored, store.setup.value)"))
        assertTrue(vpn.contains("restarted || LinkPicker.plainRoutes(store.setup.value, lastInput?.setup, lastInput?.links.orEmpty())"))
        assertTrue(vpn.contains("LinkPicker.movedOntoDisguised(it, setup, id)"))
        assertTrue(vpn.contains("LinkPicker.tightensDisguise(applied, s)"))
        // A restore that had to block plain routes is retried once Disguise is off again, never left blocked.
        assertTrue(vpn.contains("if (input.links.size != restored.links.size) policyRecovery.reduced()"))
        assertTrue(vpn.contains("policyRecovery.reloadNeeded(ranRestores != store.restoreGeneration, s != applied || a != appliedAccounts, rejected?.same(s, a) == true)"))
        assertTrue(vpn.contains("policyRecovery.applied()"))
    }
}
