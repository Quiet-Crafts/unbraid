package app.unbraid

import app.unbraid.vpn.TsLogin
import app.unbraid.vpn.TsLogin.Verdict.ASK
import app.unbraid.vpn.TsLogin.Verdict.OPEN
import app.unbraid.vpn.TsLogin.Verdict.REFUSE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TsLoginTest {
    private fun v(url: String, control: String? = null) = TsLogin.check(url, control).verdict

    @Test fun aSignInWaitsFromItsLinkUntilRunning() {
        assertEquals(true, TsLogin.pending("https://login.tailscale.com/a/1", "NeedsLogin", false))
        // A restarted engine: no link yet, not signed in. The sign-in still waits.
        assertEquals(true, TsLogin.pending("", "NoState", true))
        assertEquals(true, TsLogin.pending("", "Starting", true))
        assertEquals(false, TsLogin.pending("", "Running", true))
        assertEquals(false, TsLogin.pending("", "Starting", false))
    }

    @Test fun runningClearsTheLoginExceptionDespiteALingeringUrl() {
        assertEquals(false, TsLogin.pending("https://hs.example.net/login", "Running", true))
    }

    @Test fun onlyTheHostsCaseCanChangeWithoutChangingServers() {
        val own = "https://hs.example.net:8443/Team"
        assertEquals(true, TsLogin.sameServer(own, "https://HS.example.net:8443/Team"))
        assertEquals(false, TsLogin.sameServer(own, "https://hs.example.net:8443/team"))
        assertEquals(false, TsLogin.sameServer(own, "https://hs.example.net:9443/Team"))
    }

    @Test fun customLoginRequiresTheSameHttpsPortForAutomaticOpening() {
        val custom = "https://hs.example.net:8443/Team"
        assertEquals(OPEN, v("https://HS.example.net.:8443/login", custom))
        assertEquals(ASK, v("https://hs.example.net:9443/login", custom))
        assertEquals(ASK, v("https://hs.example.net/login", custom))
        assertEquals(OPEN, v("https://hs.example.net/login", "https://hs.example.net:443"))
        assertEquals(ASK, v("https://hs.example.net/login", "https://hs.example.net:/Team"))
    }

    @Test fun tailscaleLinksOpenWithTheDefaultServer() {
        assertEquals(OPEN, v("https://login.tailscale.com/a/1a2b3c"))
        assertEquals(OPEN, v("https://LOGIN.Tailscale.com./a/1a2b3c"))
        assertEquals(OPEN, v("https://login.tailscale.com/a/x", "https://controlplane.tailscale.com"))
    }

    @Test fun headscaleLinksOpenOnlyOnItsOwnHost() {
        assertEquals(OPEN, v("https://hs.example.net/register/nodekey:abc", "https://hs.example.net"))
        assertEquals(OPEN, v("https://hs.example.net:8443/oidc/register/x", "https://hs.example.net:8443/"))
        assertEquals(ASK, v("https://login.tailscale.com/a/x", "https://hs.example.net"))
        assertEquals(ASK, v("https://idp.example.org/auth", "https://hs.example.net"))
        assertEquals(ASK, v("https://login.tailscale.com/a/x", "https://other.tailscale.com"))
    }

    /** NetBird's own pages open for its cloud; a server of yours opens its own only, as with Headscale. */
    @Test fun netbirdLinksFollowTheSameRules() {
        fun nb(url: String, server: String? = null) = TsLogin.check(url, server, TsLogin::netbirdHost).verdict
        assertEquals(OPEN, nb("https://login.netbird.io/activate?user_code=AB-CD"))
        assertEquals(ASK, nb("https://login.tailscale.com/a/x"))
        assertEquals(ASK, nb("https://evilnetbird.io/a"))
        assertEquals(OPEN, nb("https://nb.example.org/oauth2/device", "https://nb.example.org"))
        assertEquals(ASK, nb("https://login.netbird.io/activate", "https://nb.example.org"))
        assertEquals(REFUSE, nb("http://login.netbird.io/activate"))
    }

    @Test fun aBlankSavedControlIsNotTheOfficialDefault() {
        assertEquals(ASK, v("https://login.tailscale.com/a/x", "  "))
    }

    @Test fun anUnreadableCustomServerTrustsNothing() {
        assertEquals(ASK, v("https://login.tailscale.com/a/x", "hs example net"))
        assertEquals(ASK, v("https://login.tailscale.com/a/x", "not-a-url"))
    }

    @Test fun lookalikeHostsAsk() {
        assertEquals(ASK, v("https://login.tailscale.com.evil.example/a/x"))
        assertEquals(ASK, v("https://eviltailscale.com/a/x"))
        assertEquals("evil.example", TsLogin.check("https://evil.example/a", null).host)
    }

    @Test fun theLaunchedLinkIsTheCleanedOne() {
        val r = TsLogin.check("  HTTPS://login.tailscale.com/a/x?y=1  ", null)
        assertEquals(OPEN, r.verdict)
        assertEquals("https://login.tailscale.com/a/x?y=1", r.url)
    }

    @Test fun nonWebOrMalformedLinksNeverOpen() {
        for (u in listOf(
            "http://login.tailscale.com/a/x", "intent://scan/#Intent;scheme=zxing;package=com.example;end",
            "javascript:alert(1)", "market://details?id=x", "https://user:pw@login.tailscale.com/a/x",
            "https:///a/x", "not a url", "https://login.tailscale.com:65536/a", "https://login.tailscale.com:0/a",
        )) {
            val r = TsLogin.check(u, null)
            assertEquals(u, REFUSE, r.verdict)
            assertNull(u, r.url)
        }
        assertEquals(OPEN, v("https://login.tailscale.com:443/a"))
        assertEquals(OPEN, v("https://login.tailscale.com:1/a"))
        assertEquals(OPEN, v("https://login.tailscale.com:65535/a"))
        // Internationalised hosts fail closed (java.net.URI gives no host); their punycode form works.
        assertEquals(REFUSE, v("https://bücher.example/auth", "https://bücher.example"))
        assertEquals(OPEN, v("https://xn--bcher-kva.example/auth", "https://xn--bcher-kva.example"))
    }

    @Test fun aPhoneNameIsCheckedBeforeItIsKept() {
        assertEquals("my-phone", TsLogin.phoneName("my-phone"))
        assertEquals("Pixel11", TsLogin.phoneName("Pixel11"))
        assertEquals("a", TsLogin.phoneName("  a  "))
        for (bad in listOf("", " ", "-a", "a-", "a b", "é", "a.b", "a".repeat(64))) assertNull(bad, TsLogin.phoneName(bad))
        assertEquals("a".repeat(63), TsLogin.phoneName("a".repeat(63)))
    }
}
