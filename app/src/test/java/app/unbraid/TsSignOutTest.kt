package app.unbraid

import app.unbraid.ui.tsSignOutText
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsLogin
import app.unbraid.vpn.signOutStopsVpn
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What signing out of Tailscale does to the VPN, and what it says about it. */
class TsSignOutTest {
    private val engine = Compiler.TailscaleRouting(null, emptySet())

    @Test fun theVpnStaysUpWhereTailscaleIsInNoEngine() = assertFalse(signOutStopsVpn(false, null))

    @Test fun theVpnStopsWhileTailscaleIsInUseOrStillRuns() {
        assertTrue(signOutStopsVpn(true, engine))
        assertTrue(signOutStopsVpn(true, null))
        assertTrue(signOutStopsVpn(false, engine))
    }

    @Test fun theDialogSaysThatTheVpnTurnsOff() {
        assertTrue("turns off" in tsSignOutText(true, false) && "normal connection" in tsSignOutText(true, false))
        assertTrue("turns off" in tsSignOutText(true, true) && "no internet" in tsSignOutText(true, true))
    }

    @Test fun whileConnectingTheDialogExplainsBothAndroidSettings() {
        val text = tsSignOutText(true, null)
        assertTrue("Block connections without VPN" in text && "no internet" in text && "Otherwise" in text)
        assertFalse("normal connection" in tsSignOutText(false, null))
    }

    /** With another route, a home tunnel or a Block left, a connected VPN goes on without Tailscale; with nothing left, or paused, it stops as before. */
    @Test fun theVpnGoesOnForWhatIsLeft() {
        val on = app.unbraid.vpn.VpnState.Phase.On
        val exit = app.unbraid.data.Route("t", tsExit = "100.101.102.103")
        val nl = app.unbraid.data.Setup().routes.first().copy(id = "nl")
        val all = app.unbraid.data.Setup(routes = listOf(nl, exit), defaultRoute = "nl", apps = mapOf("a" to "t"), home = app.unbraid.data.Home(tailscale = true, tsAuthKey = "k"))
        val rest = app.unbraid.ui.withoutTailscale(all)
        assertTrue(rest.apps["a"] != "t" && rest.routes == listOf(nl) && !rest.tailscale && rest.home.tsAuthKey == null)
        assertTrue(app.unbraid.vpn.signOutKeepsVpn(on, rest))
        assertTrue(app.unbraid.vpn.signOutKeepsVpn(on, rest.copy(defaultRoute = app.unbraid.data.DIRECT, apps = mapOf("b" to app.unbraid.data.BLOCK))))
        assertFalse(app.unbraid.vpn.signOutKeepsVpn(on, app.unbraid.ui.withoutTailscale(all.copy(routes = listOf(exit), defaultRoute = app.unbraid.data.DIRECT))))
        assertFalse(app.unbraid.vpn.signOutKeepsVpn(app.unbraid.vpn.VpnState.Phase.Paused, rest))
        // A website whose only route was the exit leaves nothing to protect either.
        assertFalse(app.unbraid.vpn.signOutKeepsVpn(on, app.unbraid.ui.withoutTailscale(all.copy(apps = emptyMap(), defaultRoute = app.unbraid.data.DIRECT, sites = mapOf("a.example" to "t")))))
        assertTrue("stay on" in tsSignOutText(false, false, restarts = true) && "turns off" !in tsSignOutText(false, false, restarts = true))
    }

    @Test fun theDialogSaysNothingOfItWhereTheVpnStays() = assertFalse("turns off" in tsSignOutText(false, false))

    @Test fun aPhoneThatNeverSignedInIsNotSaidToBeListed() {
        assertFalse(TsLogin.mayBeListed(true, TsLogin.NONE, true, null))
        assertFalse(TsLogin.mayBeListed(false, null, false, null))
    }

    @Test fun aPhoneThatJoinedOnceMayStillBeListed() {
        assertTrue(TsLogin.mayBeListed(true, TsLogin.BROWSER, false, null))
        assertTrue(TsLogin.mayBeListed(true, null, false, null)) // an older version's node, never seen
        assertTrue(TsLogin.mayBeListed(true, TsLogin.NONE, false, null)) // its sign-in ran out, it waits for approval, or an older version made it
        assertTrue(TsLogin.mayBeListed(true, TsLogin.NONE, true, "tail1234.ts.net"))
        assertTrue(TsLogin.joined("Running", null))
        assertTrue(TsLogin.joined("NeedsMachineAuth", TsLogin.NONE))
        assertTrue(TsLogin.joined("NeedsLogin", TsLogin.KEY))
        assertFalse(TsLogin.joined("NeedsLogin", TsLogin.NONE))
        assertFalse(TsLogin.joined("NeedsLogin", null))
    }
}
