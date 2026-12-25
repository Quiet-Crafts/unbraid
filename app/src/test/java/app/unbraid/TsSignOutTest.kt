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
