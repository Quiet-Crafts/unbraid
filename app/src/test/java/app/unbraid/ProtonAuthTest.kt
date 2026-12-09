package app.unbraid

import app.unbraid.data.Http
import app.unbraid.data.Proton
import app.unbraid.data.ProtonAuth
import app.unbraid.data.ProtonDirectory
import app.unbraid.data.ProtonFree
import app.unbraid.data.ProtonRefresh
import app.unbraid.data.Store
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.net.URL
import java.net.URLConnection
import java.util.UUID
import javax.crypto.KeyGenerator

/**
 * Proton's sign-in, its two-factor code and its server list, answered by a fake connection: what the app sends, what it
 * makes of each reply, and that no reply's own text or the user's password ever leaves the call.
 */
class ProtonAuthTest {
    @get:Rule val tmp = TemporaryFolder()
    private val original = Http.open
    private val opened = mutableListOf<FakeHttps>()
    private val seen = mutableListOf<String>()
    private val answers = mutableMapOf<String, ArrayDeque<Pair<Int, String>>>()

    @After fun restore() { Http.open = original }

    /** One answer for [path]; a second one is used after the first, and the last one stands for every later call. */
    private fun answer(path: String, body: String, status: Int = 200) { answers.getOrPut(path) { ArrayDeque() }.addLast(status to body) }

    private fun serve() {
        Http.open = { u: URL ->
            seen += u.file
            val queue = answers[u.file] ?: throw IllegalStateException("nothing answered ${u.file}")
            val (status, body) = if (queue.size > 1) queue.removeFirst() else queue.first()
            FakeHttps(u, status, body).also { opened += it } as URLConnection
        }
    }

    private fun auth(proof: String = PROOF) = ProtonAuth { _, _, _, _, _, _ -> proof }

    private fun thrown(f: () -> Unit): Exception = try { f(); fail("expected a failure"); IllegalStateException() } catch (e: Exception) { e }

    @Test fun onlyCompletedProtonSessionsAreStoredAndReopened() {
        val path = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val store = Store(path) { key }
        val id = UUID.randomUUID().toString()
        assertFalse(store.saveProtonSession(Proton, id, pending()))
        assertFalse(store.saveProtonSession(Proton, "../anything", issued()))
        assertFalse(store.saveProtonSession(Proton, id, ProtonAuth.Session("uid", "access", "refresh", "account")))
        assertNull(store.loadProtonSession(Proton, id))
        assertTrue(store.saveProtonSession(Proton, id, issued()))
        val bytes = path.listFiles()!!.single().readBytes()
        assertFalse(String(bytes).contains("access-1"))
        assertFalse(String(bytes).contains("refresh-1"))
        val reopened = Store(path) { key }
        assertEquals("refresh-1", reopened.loadProtonSession(Proton, id)?.refresh)
        assertNull(reopened.loadProtonSession(ProtonFree, id))
        val otherId = UUID.randomUUID().toString()
        path.resolve("proton-session-$otherId.bin").writeBytes(bytes)
        assertNull(reopened.loadProtonSession(Proton, otherId))
        reopened.pruneProtonSessions(setOf(id))
        assertEquals(1, path.listFiles()!!.size)
    }

    @Test fun setupPublishesConfigAndSessionOnlyForTheCurrentAttempt() {
        val path = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val store = Store(path) { key }
        val config = """
            [Interface]
            # NetShield = 2
            PrivateKey = $KEY_B
            Address = 10.77.0.2/32
            DNS = 10.77.0.1
            MTU = 1330
            [Peer]
            # NL#1
            PublicKey = $KEY_A
            PresharedKey = $KEY_B
            Endpoint = 8.8.8.8:51999
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val row = logical("NL#1", 0, listOf(peer("one", "8.8.8.8", KEY_A, "nl-1.proton.invalid")))
        answer("/vpn/v2", """{"Code":503}""", 503)
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer("/vpn/v1/logicals?WithIpV6=1", """{"Code":1000,"LogicalServers":[$row]}""")
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        val session = issued()
        assertTrue(runCatching { ProtonDirectory.connect(store, Proton, null, session, config) { true } }.isFailure)
        assertFalse("/auth/v4" in seen)
        assertNull(store.accounts.value[Proton.id])
        assertTrue(runCatching { ProtonDirectory.connect(store, Proton, null, issued(), config) { false } }.isFailure)
        assertNull(store.accounts.value[Proton.id])
        assertTrue(path.listFiles()!!.none { it.name.startsWith("proton-session-") })

        ProtonDirectory.connect(store, Proton, null, session, config) { true }
        val saved = store.accounts.value.getValue(Proton.id)
        val id = requireNotNull(Proton.account(saved).protonDirect)
        assertEquals(Proton.account(Proton.signIn(mapOf("key" to config))).copy(protonDirect = id), Proton.account(saved))
        assertEquals(app.unbraid.data.PROTON_DIRECT, Proton.initialLocation(saved).group)
        assertEquals("refresh-1", Store(path) { key }.loadProtonSession(Proton, id)?.refresh)
        assertTrue(ProtonDirectory.entries(id)?.isNotEmpty() == true)

        val other = ProtonAuth.Session("uid-other", "access-other", "refresh-other", "vpn")
        assertTrue(runCatching { ProtonDirectory.connect(store, Proton, null, other, config) { true } }.isFailure)
        assertEquals(saved, store.accounts.value[Proton.id])
        assertTrue(ProtonDirectory.disconnect(store, Proton, saved))
    }

    @Test fun verifiedSetupImportsAnExistingBareKeyWithoutThirdPartyConsent() {
        val path = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val store = Store(path) { key }
        val row = logical("NL#1", 0, listOf(peer("one", "8.8.8.8", KEY_A, "nl-1.proton.invalid")))
        answer("/auth/info", INFO)
        answer("/auth", needsCode())
        answer("/auth/2fa", codeAccepted())
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer("/vpn/v1/logicals?WithIpV6=1", """{"Code":1000,"LogicalServers":[$row]}""")
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        val client = auth()
        val pending = (client.signIn("user@example.com", "fixture".toByteArray()) as ProtonAuth.Step.NeedCode).session
        assertTrue(runCatching { ProtonDirectory.connect(store, Proton, null, pending, KEY_B) { true } }.isFailure)
        assertNull(store.accounts.value[Proton.id])
        val session = client.verifyCode(pending, "123456")
        assertTrue(runCatching { ProtonDirectory.connect(store, Proton, null, session, "bad key") { true } }.isFailure)
        assertNull(store.accounts.value[Proton.id])
        val initial = ProtonDirectory.connect(store, Proton, null, session, KEY_B) { true }
        val saved = store.accounts.value.getValue(Proton.id)
        val account = Proton.account(saved)
        assertEquals(KEY_B, account.privateKey)
        assertFalse(account.protonCatalogue)
        val id = requireNotNull(account.protonDirect)
        assertEquals(session.refresh, Store(path) { key }.loadProtonSession(Proton, id)?.refresh)
        assertEquals(initial, Proton.initialLocation(saved))
        assertEquals(app.unbraid.data.PROTON_DIRECT, initial.group)
        val pin = Proton.connect(initial, saved).server
        assertEquals("nl-1.proton.invalid", pin.host)
        assertEquals(initial.copy(pinned = pin), Proton.currentDirectPick(initial.copy(pinned = pin.copy(ip = "8.8.4.4")), account))
        for (old in listOf(pin.copy(publicKey = KEY_B), pin.copy(host = "old.proton.invalid"))) {
            assertNull(Proton.currentDirectPick(initial.copy(pinned = old), account))
            assertFalse(Proton.favouriteAvailable(initial.copy(pinned = old), account))
        }
        assertTrue(ProtonDirectory.disconnect(store, Proton, saved))
        assertTrue(runCatching { Proton.connect(initial, store.accounts.value.getValue(Proton.id)) }.isFailure)
    }

    @Test fun startupRestoresTheDirectListWithoutWaitingForAJob() {
        val path = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val original = Store(path) { key }
        val id = UUID.randomUUID().toString()
        val blob = Proton.withDirect("""{"privateKey":"test-wireguard","address":[],"dns":[],"port":51820,"mtu":1280}""", id)
        assertTrue(original.account(Proton.id, blob))
        assertTrue(original.saveProtonSession(Proton, id, issued()))
        val catalogue = "/vpn/v1/logicals?WithIpV6=1"
        val row = logical("NL#1", 0, listOf(peer("one", "8.8.8.8", KEY_A, "nl-1.proton.invalid")))
        answer("/vpn/v2", """{"Code":503}""", 503)
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer(catalogue, """{"Code":1000,"LogicalServers":[$row]}""")
        answer("/auth/v4", """{"Code":1000}""")
        serve()

        val reopened = Store(path) { key }
        val retries = mutableListOf<Boolean>()
        ProtonRefresh.onStartup(reopened, retries::add)
        assertEquals(listOf("/vpn/v2"), seen)
        assertEquals(listOf(true), retries)
        assertNull(ProtonDirectory.entries(id))
        assertEquals(id, Proton.account(reopened.accounts.value.getValue(Proton.id)).protonDirect)

        ProtonRefresh.onStartup(reopened, retries::add)
        val current = reopened.accounts.value.getValue(Proton.id)
        val restored = requireNotNull(Proton.account(current).protonDirect)
        assertEquals("nl-1.proton.invalid", ProtonDirectory.entries(restored)?.single()?.hostname)
        assertEquals(listOf("/vpn/v2", "/vpn/v2", catalogue), seen)
        assertEquals(listOf(true, false), retries)
        assertTrue(ProtonDirectory.disconnect(reopened, Proton, current))
        seen.clear()
        ProtonRefresh.onStartup(reopened, retries::add)
        assertTrue(seen.isEmpty())
        assertFalse(retries.last())
    }

    @Test fun refreshJobsReplaceTheOldNetworkConstraintAndPreserveCurrentJobs() {
        assertTrue("Install a missing job", ProtonRefresh.needsScheduling(null))
        assertTrue("Replace the previous version's network constraint", ProtonRefresh.needsScheduling(true))
        assertFalse("Keep Android's backoff and periodic window", ProtonRefresh.needsScheduling(false))
    }

    @Test fun aColdStartRenewsTheSavedSessionAndDisconnectErasesIt() {
        val path = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val start = Store(path) { key }
        val id = UUID.randomUUID().toString()
        val blob = Proton.withDirect("""{"privateKey":"test-wireguard","address":[],"dns":[],"port":51820,"mtu":1280}""", id)
        assertTrue(start.account(Proton.id, blob))
        assertTrue(start.saveProtonSession(Proton, id, issued()))
        val catalogue = "/vpn/v1/logicals?WithIpV6=1"
        answer("/vpn/v2", """{"Code":401}""", 401)
        answer("/auth/v4/refresh", """{"Code":1000,"UID":"uid-1","AccessToken":"access-new","RefreshToken":"refresh-new","Scopes":["vpn"]}""")
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer(catalogue, """{"Code":502}""", 502)
        val row = logical("NL#1", 0, listOf(peer("one", "8.8.8.8", KEY_A, "nl-1.proton.invalid")))
        answer(catalogue, """{"Code":1000,"LogicalServers":[$row]}""")
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        val restarted = Store(path) { key }
        assertNull(ProtonDirectory.entries(id))
        val blockedWrite = path.resolve("proton-session-$id.bin.tmp")
        assertTrue(blockedWrite.mkdir())
        blockedWrite.resolve("fixture").writeText("blocks replacement")
        assertFalse(ProtonDirectory.refresh(restarted))
        assertEquals("refresh-1", restarted.loadProtonSession(Proton, id)?.refresh)
        assertTrue(blockedWrite.deleteRecursively())
        assertFalse(ProtonDirectory.refresh(restarted))
        // The rotated credentials survive even if the request right after renewal failed.
        assertEquals("refresh-new", Store(path) { key }.loadProtonSession(Proton, id)?.refresh)
        assertTrue(ProtonDirectory.refresh(restarted))
        val current = restarted.accounts.value.getValue(Proton.id)
        val directoryId = requireNotNull(Proton.account(current).protonDirect)
        assertTrue(ProtonDirectory.entries(directoryId)?.isNotEmpty() == true)
        assertEquals(listOf("/vpn/v2", "/auth/v4/refresh", "/vpn/v2", catalogue, "/vpn/v2", catalogue), seen)
        assertNull(restarted.loadProtonSession(Proton, id))
        assertTrue(ProtonDirectory.disconnect(restarted, Proton, current))
        assertNull(restarted.loadProtonSession(Proton, directoryId))
        assertNull(ProtonDirectory.entries(directoryId))
        assertEquals("test-wireguard", Proton.account(restarted.accounts.value.getValue(Proton.id)).privateKey)
    }

    // The three standard-base64 lines the engine's SRP code returns: client ephemeral, client proof, expected server proof.
    private companion object {
        const val PROOF = "Y2xpZW50LWVwaGVtZXJhbA==\nY2xpZW50LXByb29m\naXMtc2VydmVyLXByb29m"
        const val SERVER_PROOF = "aXMtc2VydmVyLXByb29m"
        const val INFO = """{"Code":1000,"Version":4,"Username":"someone","Salt":"c2FsdA==","Modulus":"bW9kdWx1cw==","ServerEphemeral":"c2VydmVy","SRPSession":"srp-1"}"""
        const val KEY_A = "RY8jot0tZvug/zGd4SDBa5yFlMvhzYEto55QfMPSTG0="
        const val KEY_B = "KsZNPiyO6CgRBY80XmwHv1BmpBwCSBYk7/H/tCyx2Hc="

        fun signedIn(serverProof: String = SERVER_PROOF, scope: String = "vpn") =
            """{"Code":1000,"UID":"uid-1","AccessToken":"access-1","RefreshToken":"refresh-1","Scope":"$scope","ServerProof":"$serverProof"}"""

        fun needsCode(enabled: Int = 1) = """{"Code":1000,"UID":"uid-2","AccessToken":"restricted","RefreshToken":"refresh-2","Scopes":["twofactor"],"2FA":{"Enabled":$enabled},"ServerProof":"$SERVER_PROOF"}"""

        fun codeAccepted() = """{"Code":1000,"UID":"uid-2","AccessToken":"access-2","RefreshToken":"refresh-2","Scope":"vpn"}"""

        fun issued() = ProtonAuth.Session("uid-1", "access-1", "refresh-1", "vpn")
        fun pending() = ProtonAuth.Session("uid-2", "restricted", "refresh-2", "twofactor", pending = true)

        fun peer(name: String, ip: String, key: String, host: String, status: Int = 1) =
            """{"ID":"s-$name","Name":"$name","EntryIP":"$ip","ExitIP":"$ip","Domain":"$host","Status":$status,"X25519PublicKey":"$key"}"""

        fun logical(name: String, tier: Int?, servers: List<String>, status: Int = 1, features: Int = 0, country: String = "NL", city: String = "Amsterdam", load: Int = 12) =
            """{"ID":"l-$name","Name":"$name","Status":$status,"Load":$load,"Tier":${tier ?: "null"},"Features":$features,""" +
                """"City":"$city","ExitCountry":"$country","Servers":[${servers.joinToString(",")}]}"""
    }

    /** A plain sign-in, and what the session it gives back can do: list servers as this account, nobody else. */
    @Test fun aPlainSignInGivesASessionTheServerListAnswers() {
        answer("/auth/info", INFO)
        answer("/auth", signedIn())
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer("/vpn/v1/logicals?WithIpV6=1", """{"Code":1000,"LogicalServers":[]}""")
        serve()
        val step = auth().signIn("someone@example.com", "hunter2".toByteArray())
        assertTrue(step is ProtonAuth.Step.Authorized)
        val session = (step as ProtonAuth.Step.Authorized).session
        assertTrue(auth().catalogue(session, free = false).isEmpty())
        assertEquals(listOf("/auth/info", "/auth", "/vpn/v2", "/vpn/v1/logicals?WithIpV6=1"), seen)
        assertEquals("POST", opened[0].requestMethod)
        assertEquals("Bearer access-1", opened[3].headers["Authorization"])
        assertEquals("uid-1", opened[3].headers["x-pm-uid"])
        assertFalse(seen.contains("/auth/v4"))
    }

    /** The restricted token and session UID accompany the one-time code. */
    @Test fun twoFactorsGiveAPendingSessionAndTheCodeCompletesIt() {
        answer("/auth/info", INFO)
        answer("/auth", needsCode())
        answer("/auth/2fa", codeAccepted())
        serve()
        val step = auth().signIn("someone@example.com", "hunter2".toByteArray())
        assertTrue(step is ProtonAuth.Step.NeedCode)
        val session = (step as ProtonAuth.Step.NeedCode).session
        assertTrue(session.pending)
        assertEquals("uid-2", session.uid)
        assertEquals("access-2", auth().verifyCode(session, " 123456 ").token)
        assertEquals(listOf("/auth/info", "/auth", "/auth/2fa"), seen)
        assertEquals("POST", opened[2].requestMethod)
        assertEquals("uid-2", opened[2].headers["x-pm-uid"])
        assertEquals("Bearer restricted", opened[2].headers["Authorization"])
        assertFalse(seen.contains("/auth/v4"))
    }

    /**
     * A turned-down code keeps the pending session as it was, so the next code can be tried on it, and the message is
     * Unbraid's own: neither the code the user typed nor anything in Proton's reply reaches the screen.
     */
    @Test fun aCodeThatIsTurnedDownCanBeTriedAgainAndQuotesNothing() {
        answer("/auth/info", INFO)
        answer("/auth", needsCode())
        answer("/auth/2fa", """{"Code":8002,"Error":"Wrong code 123456 for uid-2, access-2"}""")
        answer("/auth/2fa", codeAccepted())
        serve()
        val session = (auth().signIn("someone@example.com", "hunter2".toByteArray()) as ProtonAuth.Step.NeedCode).session
        val e = thrown { auth().verifyCode(session, "123456") }
        assertEquals("That code didn't work. Enter the current 6-digit code from your authenticator app.", e.message)
        assertFalse("123456" in e.message.orEmpty())
        assertFalse("access-2" in e.message.orEmpty())
        assertEquals("access-2", auth().verifyCode(session, "654321").token)
        assertEquals(2, seen.count { it == "/auth/2fa" })
        assertFalse(seen.contains("/auth/v4"))
    }

    /** Proton's human check can't be done here: the user is told where it can, and nothing of the reply is echoed. */
    @Test fun aHumanCheckSaysWhereToFinishIt() {
        answer("/auth/info", INFO)
        answer("/auth", """{"Code":9001,"Error":"human verification required from 203.0.113.9"}""")
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertTrue("protonvpn.com" in e.message.orEmpty())
        assertTrue("browser" in e.message.orEmpty())
        assertFalse("203.0.113.9" in e.message.orEmpty())
        assertEquals(listOf("/auth/info", "/auth"), seen)
    }

    /** A security key is the only factor the account has: say what to add instead of asking for a code it lacks. */
    @Test fun aSecurityKeyIsSaidPlainlyInsteadOfAskingForACode() {
        answer("/auth/info", INFO)
        answer("/auth", needsCode(enabled = 2))
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertTrue("authenticator app" in e.message.orEmpty())
        assertTrue("account.protonvpn.com" in e.message.orEmpty())
        assertFalse(seen.contains("/auth/2fa"))
    }

    /** A reply whose server proof doesn't match is refused, and the token it offered is never used. */
    @Test fun aServerProofThatDoesNotMatchIsRefused() {
        answer("/auth/info", INFO)
        answer("/auth", signedIn(serverProof = "c29tZXRoaW5nLWVsc2U="))
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertEquals("Proton VPN's reply couldn't be verified. Try again later.", e.message)
        assertFalse("access-1" in e.message.orEmpty())
        assertFalse(seen.contains("/vpn/v2"))
    }

    /** Proton reports a refused password under a 4xx as well as under a 200: the code is answered, not the status. */
    @Test fun aRefusalUnderA4xxIsAnsweredByItsCode() {
        answer("/auth/info", INFO)
        answer("/auth", """{"Code":8002,"Error":"Provided password is incorrect"}""", status = 422)
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertEquals("Proton VPN didn't accept that username or password.", e.message)
        assertFalse("Provided password" in e.message.orEmpty())
    }

    /** A 4xx that names no code explains nothing: the status is what the app has to work with. */
    @Test fun aStatusThatNamesNoCodeStaysAStatus() {
        answer("/auth/info", INFO)
        answer("/auth", "<html>422</html>", status = 422)
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertTrue(e is Http.Status)
        assertEquals(422, (e as Http.Status).code)
        assertFalse("422</html>" in e.message.orEmpty())
    }

    /** The password bytes are wiped even when the proof never comes back, and even when the form was refused first. */
    @Test fun thePasswordBytesAreClearedWhicheverWayItGoes() {
        answer("/auth/info", INFO)
        serve()
        val password = "hunter2".toByteArray()
        val e = thrown { ProtonAuth { _, _, _, _, _, _ -> throw IllegalStateException("no engine") }.signIn("someone@example.com", password) }
        assertEquals("no engine", e.message)
        assertTrue(password.all { it == 0.toByte() })
        val refused = "hunter3".toByteArray()
        val client = auth()
        runCatching { client.signIn("   ", refused) }
        assertTrue(refused.all { it == 0.toByte() })
        assertTrue(seen.none { it == "/auth/2fa" })
    }

    /** The proof is asked for with exactly what Proton's first reply gave, under the account's own name. */
    @Test fun theProofIsAskedForWithTheSaltAndSessionProtonSent() {
        answer("/auth/info", INFO)
        answer("/auth", signedIn())
        serve()
        var asked: List<Any> = emptyList()
        ProtonAuth { version, username, password, salt, modulus, ephemeral ->
            asked = listOf(version, username, String(password), salt, modulus, ephemeral)
            PROOF
        }.signIn("someone@example.com", "hunter2".toByteArray())
        assertEquals(listOf(4, "someone", "hunter2", "c2FsdA==", "bW9kdWx1cw==", "c2VydmVy"), asked)
    }

    /** HTTPS at Proton's own host, named honestly as an outside client, and a redirect neither followed nor retried. */
    @Test fun requestsArePinnedHttpsAndNeverFollowARedirect() {
        answer("/auth/info", """{"Code":1000}""", status = 302)
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertTrue(e is Http.Status)
        assertEquals(302, (e as Http.Status).code)
        val c = opened.single()
        assertEquals("https", c.url.protocol)
        assertEquals("vpn-api.proton.me", c.url.host)
        assertFalse(c.instanceFollowRedirects)
        assertEquals("/auth/info", c.url.file)
        // The version the app ships under: this candidate is 3.5.2, and a build that moves on says its own.
        val identity = "external-vpn-unbraid@" + app.unbraid.BuildConfig.VERSION_NAME
        assertEquals(identity, c.headers["x-pm-appversion"])
        assertEquals(identity, c.headers["User-Agent"])
        assertEquals("application/json", c.headers["Accept"])
    }

    /** A reply that isn't Proton's own JSON is answered with a fixed sentence, never with what came back. */
    @Test fun aReplyThatIsNotJSONNeverQuotesItself() {
        answer("/auth/info", INFO)
        answer("/auth", "<html>502 token access-9</html>")
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertEquals("Unexpected reply from Proton VPN. Try again later", e.message)
        answer("/auth", """{"AccessToken":"access-9"}""")
        val other = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertEquals("Unexpected reply from Proton VPN. Try again later", other.message)
        assertFalse("access-9" in other.message.orEmpty())
    }

    /**
     * The list keeps one entry per WireGuard peer this plan can reach: Tor and Secure Core hops, offline servers,
     * private addresses, malformed key rows and rows with no readable tier or country are all left out, and each
     * entry's address and key come from the same physical server.
     */
    @Test fun theCatalogueKeepsOnlyPeersThisPlanCanReach() {
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2,"MaxConnect":10}}""")
        answer(
            "/vpn/v1/logicals?WithIpV6=1",
            """{"Code":1000,"LogicalServers":[""" +
                logical("NL#1", 0, listOf(peer("NL#1", "185.159.157.1", KEY_A, "node-nl-01.protonvpn.net"))) + "," +
                logical("SE#1", 2, listOf(peer("SE#1", "185.159.157.2", KEY_A, "node-se-01.protonvpn.net")), features = 1) + "," +
                logical("US-TOR#1", 2, listOf(peer("US-TOR#1", "185.159.157.3", KEY_A, "node-us-tor-01.protonvpn.net")), features = 2) + "," +
                logical("US#9", 3, listOf(peer("US#9", "185.159.157.4", KEY_A, "node-us-09.protonvpn.net"))) + "," +
                logical("NL#2", null, listOf(peer("NL#2", "185.159.157.5", KEY_A, "node-nl-02.protonvpn.net"))) + "," +
                logical("NL#3", 1, listOf(peer("NL#3", "185.159.157.6", KEY_A, "node-nl-03.protonvpn.net")), status = 0) + "," +
                logical("NL#4", 1, listOf(peer("NL#4", "185.159.157.7", KEY_A, "node-nl-04.protonvpn.net", status = 0))) + "," +
                logical("NL#5", 1, listOf(peer("NL#5", "10.2.0.9", KEY_A, "gateway-nl-05.protonvpn.net"))) + "," +
                logical("NL#6", 1, listOf(peer("NL#6", "185.159.157.8", "bm90LWEta2V5", "node-nl-06.protonvpn.net"))) + "," +
                logical("NL#7", 1, listOf(peer("NL#7", "185.159.157.9", KEY_A, "node-nl-07.protonvpn.net")), country = "") + "," +
                logical("NL#8", 2, listOf(peer("NL#8", "185.159.157.10", KEY_B, "node-nl-08.protonvpn.net")), city = "Rotterdam") +
                "]}",
        )
        serve()
        val entries = auth().catalogue(issued(), free = false)
        assertEquals(listOf("NL#1", "NL#8"), entries.map { it.serverName })
        val free = entries[0]
        assertEquals("wireguard", free.vpn)
        assertEquals("Netherlands", free.country)
        assertEquals("Amsterdam", free.city)
        assertEquals("node-nl-01.protonvpn.net", free.hostname)
        assertEquals(KEY_A, free.wgpubkey)
        assertEquals(listOf("185.159.157.1"), free.ips)
        assertEquals(12, free.load)
        assertTrue(free.free)
        val paid = entries[1]
        assertEquals("Rotterdam", paid.city)
        assertEquals(KEY_B, paid.wgpubkey)
        assertEquals(listOf("185.159.157.10"), paid.ips)
        assertFalse(paid.free)
        // The tier this plan reaches is read from /vpn/v2, before the list, and never taken from the list itself.
        assertEquals(listOf("/vpn/v2", "/vpn/v1/logicals?WithIpV6=1"), seen)
    }

    /** The free plan is offered tier 0 only, whatever the account's own reply says it may reach. */
    @Test fun theFreePlanIsOnlyOfferedTierZeroPeers() {
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer(
            "/vpn/v1/logicals?WithIpV6=1",
            """{"Code":1000,"LogicalServers":[""" +
                logical("NL-FREE#1", 0, listOf(peer("NL-FREE#1", "185.159.157.1", KEY_A, "node-nl-free-01.protonvpn.net"))) + "," +
                logical("NL#8", 2, listOf(peer("NL#8", "185.159.157.10", KEY_B, "node-nl-08.protonvpn.net"))) +
                "]}",
        )
        serve()
        assertEquals(listOf("NL-FREE#1"), auth().catalogue(issued(), free = true).map { it.serverName })
    }

    /** A plan reply that names no tier leaves the list empty rather than guessing which servers are paid. */
    @Test fun aPlanWithNoTierIsNotGuessed() {
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxConnect":10}}""")
        serve()
        val e = thrown { auth().catalogue(issued(), free = false) }
        assertEquals("Unexpected reply from Proton VPN. Try again later", e.message)
        assertEquals(listOf("/vpn/v2"), seen)
    }

    /** A list reply naming a code says only that the list couldn't be read, never what the reply said. */
    @Test fun aRefusedListQuotesNothingFromTheReply() {
        answer("/vpn/v2", """{"Code":1000,"VPN":{"MaxTier":2}}""")
        answer("/vpn/v1/logicals?WithIpV6=1", """{"Code":2500,"Error":"session access-1 is not vpn"}""")
        serve()
        val e = thrown { auth().catalogue(issued(), free = false) }
        assertEquals("Proton VPN couldn't list its servers. Try again later.", e.message)
        assertFalse("access-1" in e.message.orEmpty())
    }

    @Test fun aPendingSessionCannotListButCanBeRevoked() {
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        val e = thrown { auth().catalogue(pending(), free = false) }
        assertTrue("two-factor" in e.message.orEmpty())
        auth().revoke(pending())
        assertEquals(listOf("/auth/v4"), seen)
        assertEquals("Bearer restricted", opened.single().headers["Authorization"])
    }

    @Test fun sessionRenewalRotatesTheTokensWithoutUsingASignInRequest() {
        answer("/auth/v4/refresh", """{"Code":1000,"UID":"uid-1","AccessToken":"rotated","RefreshToken":"rotated-refresh","Scopes":["vpn"]}""")
        serve()
        val renewed = auth().renew(issued())
        assertEquals("rotated", renewed.token)
        assertEquals("rotated-refresh", renewed.refresh)
        assertEquals(listOf("/auth/v4/refresh"), seen)
        assertEquals("Bearer access-1", opened.single().headers["Authorization"])
    }

    /** Only a six-digit code is sent, and the one-time code is never repeated back to the user. */
    @Test fun aCodeThatIsNotSixDigitsNeverReachesProton() {
        serve()
        val e = thrown { auth().verifyCode(pending(), "12ab") }
        assertEquals("Enter the 6-digit code from the authenticator app.", e.message)
        assertTrue(seen.isEmpty())
    }

    /** A session gives back its own token, to its own account, and touches no other session. */
    @Test fun revokingGivesBackThatSessionsOwnToken() {
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        auth().revoke(issued())
        assertEquals(listOf("/auth/v4"), seen)
        assertEquals("DELETE", opened.single().requestMethod)
        assertEquals("Bearer access-1", opened.single().headers["Authorization"])
        assertEquals("uid-1", opened.single().headers["x-pm-uid"])
    }

    /** An account with no VPN scope keeps no session: the token it was handed is given straight back. */
    @Test fun anAccountWithoutVpnScopeIsNotKept() {
        answer("/auth/info", INFO)
        answer("/auth", signedIn(scope = "full mail"))
        answer("/auth/v4", """{"Code":1000}""")
        serve()
        val e = thrown { auth().signIn("someone@example.com", "hunter2".toByteArray()) }
        assertEquals("This Proton account doesn't include Proton VPN.", e.message)
        assertEquals(listOf("/auth/info", "/auth", "/auth/v4"), seen)
        assertEquals("Bearer access-1", opened[2].headers["Authorization"])
    }
}
