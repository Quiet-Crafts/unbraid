package app.unbraid

import app.unbraid.data.DeviceLeftTaken
import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.MTU_MAX
import app.unbraid.data.Mullvad
import app.unbraid.data.NordApi
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.WgKeys
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.vpn.Compiler
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URL
import java.net.URLConnection
import java.security.cert.Certificate
import javax.net.ssl.HttpsURLConnection

/**
 * Mullvad device slots, Mullvad pins left out of one list read, and the MTU in the sharing key.
 * New file: the helpers and imports stay with the tests, and nothing here reads src/main.
 */
class MVAuditTest {
    private val acct = Mullvad.Account("1234567890123456", "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", "10.66.12.34/32", "dev-1")
    private val blob = NordApi.json.encodeToString(Mullvad.Account.serializer(), acct)

    /** Answers like a connection and keeps what the client wrote, so the registration's own key can be read back. */
    private class Recorded(private val target: URL, private val code: Int, private val body: String) : HttpsURLConnection(target) {
        val sent = ByteArrayOutputStream()
        var verb = ""
        val path get() = target.path
        override fun setRequestMethod(m: String?) { verb = m.orEmpty() }
        override fun getResponseCode() = code
        override fun getInputStream() = ByteArrayInputStream(body.toByteArray())
        override fun getErrorStream() = ByteArrayInputStream(body.toByteArray())
        override fun getOutputStream() = sent
        override fun setRequestProperty(key: String, value: String?) {}
        override fun connect() {}
        override fun disconnect() {}
        override fun usingProxy() = false
        override fun getCipherSuite() = ""
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getServerCertificates(): Array<Certificate> = emptyArray()
    }

    /** The public key a registration asked Mullvad to register. */
    private fun registeredKey(c: Recorded) = c.sent.toString(Charsets.UTF_8).substringAfter("\"pubkey\":\"").substringBefore("\"")

    /**
     * Mullvad made the device and answered 201, but the reply says nothing the app can use (no address). The slot is
     * taken by this sign-in's own key, so the device list is read for it and the device adopted, never stranded.
     */
    @Test fun aRegistrationWhoseReplyCannotBeUsedAdoptsTheDeviceItMade() {
        val original = Http.open
        val paths = mutableListOf<String>()
        var registered: Recorded? = null
        Http.open = { u: URL ->
            paths += u.path
            when {
                u.path == "/auth/v1/token" -> Recorded(u, 200, """{"access_token":"tok-1"}""")
                registered == null -> Recorded(u, 201, """{"id":"dev-9","name":"phone"}""").also { registered = it }
                else -> Recorded(u, 200, "[{\"id\":\"dev-9\",\"pubkey\":\"${registeredKey(registered!!)}\",\"ipv4_address\":\"10.66.1.2/32\",\"name\":\"phone\"}]")
            } as URLConnection
        }
        try {
            val saved = Mullvad.account(Mullvad.signIn(mapOf("account" to acct.account)))
            assertEquals("dev-9", saved.deviceId)
            assertEquals("10.66.1.2/32", saved.ipv4Address)
            // The device adopted is the one whose private key this sign-in kept: the key it registered is in the list.
            assertEquals(registeredKey(registered!!), WgKeys.publicOf(saved.privateKey))
            assertEquals(listOf("/auth/v1/token", "/accounts/v1/devices", "/accounts/v1/devices"), paths)
        } finally { Http.open = original }
    }

    /**
     * The same reply, and the device list can't be read either: the sign-in says the slot is left taken, as IVPN does,
     * never a plain "unexpected reply" that leaves the user with a device they can't see.
     */
    @Test fun aRegistrationWhoseDeviceCannotBeFoundSaysTheSlotIsLeftTaken() {
        val original = Http.open
        var registered: Recorded? = null
        val paths = mutableListOf<String>()
        Http.open = { u: URL ->
            paths += u.path
            when {
                u.path == "/auth/v1/token" -> Recorded(u, 200, """{"access_token":"tok-1"}""")
                registered == null -> Recorded(u, 201, """{"id":"dev-9","name":"phone"}""").also { registered = it }
                else -> Recorded(u, 503, "")
            } as URLConnection
        }
        try {
            val e = try { Mullvad.signIn(mapOf("account" to acct.account)); null } catch (e: Exception) { e }
            assertTrue(e is DeviceLeftTaken)
            assertTrue("Mullvad account page" in e!!.message!!)
            // The device the reply named is released first: a slot is only reported as left taken once that failed too.
            assertEquals("/accounts/v1/devices/dev-9", paths.last())
        } finally { Http.open = original }
    }

    /**
     * The same reply, and the device list has no such device either: the id the reply named is released on its own, so
     * the slot comes back and the sign-in says only that the reply couldn't be used, never that a slot is left taken.
     */
    @Test fun aRegistrationWhoseDeviceCannotBeFoundReleasesTheDeviceItNamed() {
        val original = Http.open
        val calls = mutableListOf<Recorded>()
        fun answer(u: URL, code: Int, body: String) = Recorded(u, code, body).also { calls += it } as URLConnection
        Http.open = { u: URL ->
            when {
                u.path == "/auth/v1/token" -> answer(u, 200, """{"access_token":"tok-1"}""")
                // The registration, then the device list read to adopt what it made: this one doesn't list it.
                u.path == "/accounts/v1/devices" && calls.size < 2 -> answer(u, 201, """{"id":"dev-9","name":"phone"}""")
                u.path == "/accounts/v1/devices" -> answer(u, 200, "[]")
                else -> answer(u, 204, "")
            }
        }
        try {
            val e = try { Mullvad.signIn(mapOf("account" to acct.account)); null } catch (e: Exception) { e }
            assertEquals(listOf("POST /auth/v1/token", "POST /accounts/v1/devices", "GET /accounts/v1/devices",
                "DELETE /accounts/v1/devices/dev-9"), calls.map { "${it.verb} ${it.path}" })
            assertFalse(e is DeviceLeftTaken)
            assertEquals("Unexpected reply from Mullvad. Try again later", e!!.message)
        } finally { Http.open = original }
    }

    /**
     * The same release, but the id the reply named is already gone: the device deletion's 404 means the slot is free,
     * so the sign-in says only that the reply couldn't be used, never that a slot is left taken.
     */
    @Test fun aRegistrationWhoseDeviceIsAlreadyGoneSaysOnlyTheReplyWasUnusable() {
        val original = Http.open
        val calls = mutableListOf<Recorded>()
        fun answer(u: URL, code: Int, body: String) = Recorded(u, code, body).also { calls += it } as URLConnection
        Http.open = { u: URL ->
            when {
                u.path == "/auth/v1/token" -> answer(u, 200, """{"access_token":"tok-1"}""")
                // The registration, then the device list read to adopt what it made: this one doesn't list it.
                u.path == "/accounts/v1/devices" && calls.size < 2 -> answer(u, 201, """{"id":"dev-9","name":"phone"}""")
                u.path == "/accounts/v1/devices" -> answer(u, 200, "[]")
                // Already deleted, by the account page or an earlier try: nothing is left to remove.
                else -> answer(u, 404, "")
            }
        }
        try {
            val e = try { Mullvad.signIn(mapOf("account" to acct.account)); null } catch (e: Exception) { e }
            assertEquals(listOf("POST /auth/v1/token", "POST /accounts/v1/devices", "GET /accounts/v1/devices",
                "DELETE /accounts/v1/devices/dev-9"), calls.map { "${it.verb} ${it.path}" })
            assertFalse(e is DeviceLeftTaken)
            assertEquals("Unexpected reply from Mullvad. Try again later", e!!.message)
        } finally { Http.open = original }
    }

    private val nl = """{"hostname":"nl-ams-wg-001","location":"nl-ams","active":true,"ipv4_addr_in":"185.65.135.7","public_key":"k1"}"""
    private val se = """{"hostname":"se-sto-wg-001","location":"se-sto","active":true,"ipv4_addr_in":"185.65.135.8","public_key":"k2"}"""
    private fun relays(vararg rs: String) = """{"locations":{"nl-ams":{"country":"Netherlands","city":"Amsterdam"},"se-sto":{"country":"Sweden","city":"Stockholm"}},"wireguard":{"relays":[${rs.joinToString(",")}]}}"""
    private val pinned = Server("nl-ams-wg-001", "nl-ams-wg-001", "185.65.135.7", "k1", 0)

    /** A readable list that leaves the pinned relay out once is read again: a glitch must not block the pin for the session. */
    @Test fun aMullvadPinLeftOutOfOneListIsFoundAgainInTheNextRead() {
        val original = Http.open
        var reads = 0
        Http.open = { u: URL -> FakeHttps(u, 200, if (reads++ == 0) relays(se) else relays(nl, se)) as URLConnection }
        try {
            val l = Mullvad.connect(Location("mullvad", pinned = pinned), blob) as WgLink
            assertEquals("nl-ams-wg-001", l.server.host)
            assertEquals(2, reads)
        } finally { Http.open = original }
    }

    /** Only a second read that came back without the relay confirms it is gone; one that failed is an unreadable list. */
    @Test fun aMullvadPinLeftOutOfOneListWhoseReReadFailsIsNoAbsence() {
        val original = Http.open
        var reads = 0
        Http.open = { u: URL -> if (reads++ == 0) FakeHttps(u, 200, relays(se)) as URLConnection else FakeHttps(u, 503, "") as URLConnection }
        try {
            val e = try { Mullvad.connect(Location("mullvad", pinned = pinned), blob); null } catch (e: IOException) { e }
            assertEquals(2, reads)
            assertFalse(e is app.unbraid.data.NoLongerOffered)
            assertTrue(e is Http.Status)
        } finally { Http.open = original }
    }

    /**
     * The sharing key caps MTU as the emitted endpoint does (1420), so two tunnels that differ only in an MTU above
     * 1280 are never joined into one device that carries only the first one's MTU.
     */
    @Test fun twoTunnelsDifferingOnlyInMtuAreNeverOneTunnel() {
        val peer = WgPeer(name = "nl-1", privateKey = "priv", address = listOf("10.5.0.2/32"), publicKey = "pub",
            endpoint = "185.65.135.7:51820", allowedIps = listOf("0.0.0.0/0"), mtu = 1280)
        val sv = Server("nl-1", "nl-1", "185.65.135.7", "pub", 0)
        fun clashes(second: WgPeer): Set<String> {
            val setup = Setup(routes = listOf(Route("a", wg = peer), Route("b", wg = second, hue = 1)), defaultRoute = "a", apps = mapOf("com.b" to "b"))
            return Compiler.clashes(setup, mapOf("a" to WgLink(sv, peer), "b" to WgLink(sv, second)))
        }
        // The engine would get two devices at two MTUs, so these are two tunnels, and the second gives way.
        assertEquals(setOf("b"), clashes(peer.copy(mtu = MTU_MAX)))
        // One MTU is still one tunnel: the routes share it as before.
        assertTrue(clashes(peer).isEmpty())
    }
}
