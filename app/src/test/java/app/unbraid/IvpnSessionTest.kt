package app.unbraid

import app.unbraid.data.DeviceLeftTaken
import app.unbraid.data.Http
import app.unbraid.data.Ivpn
import app.unbraid.data.Location
import app.unbraid.data.NoLongerOffered
import app.unbraid.data.NordApi
import app.unbraid.data.WgLink
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.URL
import java.net.URLConnection

/** IVPN sessions that can't be used are given back, and a pin missing from one list read is looked up again. */
class IvpnSessionTest {
    private val body = javaClass.getResource("/ivpn_servers.json")!!.readText()
    private val list = Ivpn.parse(body)
    private val acct = Ivpn.Account("i-ABCD-EFGH-IJKL", "session", "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", "172.16.34.56")

    /** Stands in for the engine's Kyber, which unit tests can't load (the same stand-in as IvpnTest's). */
    @org.junit.Before fun fakeKyber() {
        Ivpn.kyber = object : Ivpn.Kyber {
            override fun keyPair() = "pub" to "kem"
            override fun psk(private: String, cipher: String) = throw IllegalArgumentException("bad")
        }
    }

    /** A sign-in replying with a session but an address that can't be used, then whatever [delete] answers. */
    private fun signInWithBadAddress(delete: Int, paths: MutableList<String>) {
        Http.open = { u: URL ->
            paths += u.path
            val body = if (u.path == "/v4/session/new") """{"status":200,"token":"tok9","wireguard":{"ip_address":"172.16.1.2/8x"}}""" else "{}"
            FakeHttps(u, if (u.path == "/v4/session/delete") delete else 200, body) as URLConnection
        }
    }

    /**
     * IVPN opened a session and its reply carries a token, but the address in it can't be used: the session is given
     * back before the sign-in gives up, so the account doesn't lose a device slot to it.
     */
    @Test fun aSessionWithAnUnusableAddressIsGivenBack() {
        val original = Http.open
        val paths = mutableListOf<String>()
        signInWithBadAddress(200, paths)
        try {
            val e = try { Ivpn.signIn(mapOf("account" to acct.accountId)); null } catch (e: Exception) { e }
            assertTrue(paths.contains("/v4/session/delete"))
            assertTrue("Unexpected reply from IVPN" in e!!.message!!)
            assertFalse(e is DeviceLeftTaken)
        } finally { Http.open = original }
    }

    /** When that session can't be given back, the sign-in says so, as for one without a quantum-safe key. */
    @Test fun anUnusableSessionWhoseReleaseFailsSaysTheDeviceIsLeftTaken() {
        val original = Http.open
        val paths = mutableListOf<String>()
        signInWithBadAddress(503, paths)
        try {
            val e = try { Ivpn.signIn(mapOf("account" to acct.accountId)); null } catch (e: Exception) { e }
            assertTrue(paths.contains("/v4/session/delete"))
            assertTrue(e is DeviceLeftTaken)
            assertTrue("IVPN client area" in e!!.message!!)
        } finally { Http.open = original }
    }

    /**
     * A readable list that leaves the pinned host out once is read again: a glitch must not block the pin, which the
     * running VPN remembers for the rest of its session.
     */
    @Test fun aPinLeftOutOfOneListIsFoundAgainInTheNextRead() {
        val original = Http.open
        val sv = Ivpn.link(list, Location("ivpn", countryCode = "NL"), acct).server
        var reads = 0
        Http.open = { u: URL -> FakeHttps(u, 200, if (reads++ == 0) """{"wireguard":[]}""" else body) as URLConnection }
        try {
            val l = Ivpn.connect(Location("ivpn", pinned = sv), NordApi.json.encodeToString(Ivpn.Account.serializer(), acct)) as WgLink
            assertEquals(sv.host, l.server.host)
            assertEquals(2, reads)
        } finally { Http.open = original }
    }

    /**
     * Only a second read that came back without the host confirms it is gone. One that failed says nothing, so its
     * failure stands as it does when the list can't be read at all: a flaky network never blocks a pin for the whole
     * session of the running VPN.
     */
    @Test fun aPinLeftOutOfOneListWhoseReReadFailsIsNoAbsence() {
        val original = Http.open
        val sv = Ivpn.link(list, Location("ivpn", countryCode = "NL"), acct).server
        var reads = 0
        Http.open = { u: URL ->
            val first = reads++ == 0
            FakeHttps(u, if (first) 200 else 503, if (first) """{"wireguard":[]}""" else "") as URLConnection
        }
        try {
            val blob = NordApi.json.encodeToString(Ivpn.Account.serializer(), acct)
            val e = try { Ivpn.connect(Location("ivpn", pinned = sv), blob); null } catch (e: IOException) { e }
            assertEquals(2, reads)
            assertFalse(e is NoLongerOffered)
            assertTrue(e is Http.Status)
        } finally { Http.open = original }
    }
}
