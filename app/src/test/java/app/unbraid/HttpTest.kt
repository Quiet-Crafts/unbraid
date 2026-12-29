package app.unbraid

import app.unbraid.data.Http
import app.unbraid.data.Manual
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URL
import java.net.URLConnection
import java.security.cert.Certificate
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/** A connection that answers [code] with [body] and records what the client asked of it. */
open class FakeHttps(url: URL, private val code: Int, private val body: String = "{}") : HttpsURLConnection(url) {
    val headers = mutableMapOf<String, String>()
    override fun getResponseCode() = code
    override fun getInputStream() = ByteArrayInputStream(body.toByteArray())
    override fun getErrorStream() = ByteArrayInputStream(body.toByteArray())
    override fun getOutputStream() = ByteArrayOutputStream()
    override fun setRequestProperty(key: String, value: String?) { headers[key] = value.orEmpty() }
    override fun connect() {}
    override fun disconnect() {}
    override fun usingProxy() = false
    override fun getCipherSuite() = ""
    override fun getLocalCertificates(): Array<Certificate>? = null
    override fun getServerCertificates(): Array<Certificate> = emptyArray()
}

class HttpTest {
    private val opened = mutableListOf<FakeHttps>()
    private val original = Http.open

    private fun answer(code: Int, body: String = "{}") {
        Http.open = { u: URL -> FakeHttps(u, code, body).also { opened += it } as URLConnection }
    }

    @After fun restore() { Http.open = original }

    private val address = checkNotNull(Manual.subscription("https://panel.test:8443/list%2Fone?key=private"))
    private val link = "trojan://test@one.test:443"

    @Test fun oneRequestGetsTheListWithoutNamingThePhone() = runBlocking {
        answer(200, "$link\ntrojan://test@two.test:443\n$link")
        val saved = Manual.parseServer("$link#Old")
        val lines = Manual.fetchSubscription(address, listOf(saved))
        assertEquals(listOf("Already saved", null, "Already saved"), lines.map { it.problem })
        assertEquals("two.test", lines[1].server?.relay?.server)
        val c = opened.single()
        assertEquals(address, c.url.toURI())
        assertEquals("GET", c.requestMethod)
        assertEquals(mapOf("User-Agent" to "unbraid", "Accept" to "text/plain"), c.headers)
        assertFalse(c.useCaches)
        assertFalse(c.instanceFollowRedirects)
    }

    @Test fun evenOneBase64LinkIsCheckedAgainstSavedServers() = runBlocking {
        answer(200, Base64.getEncoder().encodeToString(link.toByteArray()).chunked(12).joinToString("\r\n"))
        val lines = Manual.fetchSubscription(address, listOf(Manual.parseServer(link)))
        assertEquals("Already saved", lines.single().problem)
    }

    @Test fun aSubscriptionSkipsTheNotesPanelsAddToTheList() = runBlocking {
        val list = "#profile-title: Work\n//profile-update-interval: 12\n$link\n"
        for (body in listOf(list, Base64.getEncoder().encodeToString(list.toByteArray()))) {
            answer(200, body)
            val line = Manual.fetchSubscription(address, emptyList()).single()
            assertEquals("one.test", line.server?.relay?.server)
            assertEquals(3, line.number)
        }
    }

    @Test fun aSubscriptionAcceptsConfigsAndListsOfLinksWithinTheLimits() = runBlocking {
        suspend fun refused(body: String, why: String) {
            answer(200, body)
            assertEquals(why, runCatching { Manual.fetchSubscription(address, emptyList()) }.exceptionOrNull()?.message)
        }
        for (body in listOf("<html>private</html>", "[Interface]\nPrivateKey = private", "private")) {
            refused(body, "Expected a list of server links, one per line or in Base64.")
        }
        answer(200, "proxies:\n  - name: private")
        val row = Manual.fetchSubscription(address, emptyList()).single()
        assertTrue(row.server == null)
        assertEquals("Choose a supported server type.", row.problem)
        refused("""{"outbounds":[]}""", "This config has no servers.")
        refused("\r\n ", "The server list is empty.")
        refused("$link\n".repeat(201), "The server list has more than 200 links.")
        refused("x".repeat(2 * 50 * 8192 + 1), "The server list is too large.")
        answer(200, "$link\n".repeat(200))
        assertEquals(200, Manual.fetchSubscription(address, emptyList()).size)
    }

    @Test fun aSubscriptionNeverFollowsRedirectsOrNestedAddressesOrQuotesFailures() = runBlocking {
        answer(200, "$address\n$link?insecure=private")
        val rows = Manual.fetchSubscription(address, emptyList())
        assertEquals(listOf("Enter a subscription address on its own.", "insecure isn't supported. Use a link with certificate checks."), rows.map { it.problem })
        assertEquals(1, opened.size)
        suspend fun error() = runCatching { Manual.fetchSubscription(address, emptyList()) }.exceptionOrNull()?.message
        answer(302, "private")
        assertEquals("This address redirects. Use the final HTTPS address.", error())
        assertFalse(opened.last().instanceFollowRedirects)
        assertEquals(2, opened.size)
        answer(403, "private")
        assertEquals("Couldn't get the server list (error 403).", error())
        Http.open = { throw IllegalArgumentException(it.toString()) }
        assertEquals("Check the address and connection.", error())
    }

    @Test fun cancellingTheListDisconnectsWhileWaitingForTheReply() = runBlocking {
        val waiting = CompletableDeferred<Unit>()
        val closed = CountDownLatch(1)
        Http.open = { url -> object : FakeHttps(url, 200, link) {
            override fun getResponseCode(): Int {
                waiting.complete(Unit)
                check(closed.await(10, TimeUnit.SECONDS))
                return 200
            }
            override fun disconnect() { closed.countDown() }
        } }
        val job = launch { Manual.fetchSubscription(address, emptyList()); fail() }
        withTimeout(5_000) { waiting.await() }
        job.cancelAndJoin()
        assertTrue(closed.await(2, TimeUnit.SECONDS))
    }

    @Test fun aListThatKeepsTricklingInIsGivenUp() = runBlocking {
        val closed = CountDownLatch(1)
        Http.open = { url -> object : FakeHttps(url, 200, link) {
            override fun getResponseCode(): Int { closed.await(10, TimeUnit.SECONDS); return 200 }
            override fun disconnect() { closed.countDown() }
        } }
        val e = runCatching { Manual.fetchSubscription(address, emptyList(), limit = 100) }.exceptionOrNull()
        assertEquals("Check the address and connection.", e?.message)
        assertTrue(closed.await(2, TimeUnit.SECONDS))
    }

    /** A redirect is never followed, so a credential header can't travel to the host it names. */
    @Test fun redirectsAreNotFollowed() {
        answer(302)
        try { Http.get("https://api.example/x", mapOf("API-KEY" to "k")); fail() } catch (e: Http.Status) { assertEquals(302, e.code) }
        assertFalse(opened.single().instanceFollowRedirects)
        assertEquals(1, opened.size)
    }

    @Test fun ordinaryRepliesStillWork() {
        answer(200, "ok")
        assertEquals("ok", Http.get("https://api.example/x"))
        assertFalse(opened.single().instanceFollowRedirects)
    }

    @Test fun jsonPostsAndNordCallsDoNotFollowRedirectsEither() {
        answer(307)
        assertEquals(307, app.unbraid.data.postJsonRaw("https://api.example/x", "{}", mapOf("Authorization" to "Bearer t")).first)
        try { app.unbraid.data.NordApi.countries(); fail() } catch (e: Http.Status) { assertEquals(307, e.code) }
        assertEquals(2, opened.size)
        assertTrue(opened.none { it.instanceFollowRedirects })
    }

    /** A 401 means refused credentials only for a request that carried them; a public list's 401 is an ordinary failure. */
    @Test fun only401sToSignedRequestsAreRefusals() {
        answer(401)
        try { Http.get("https://api.example/public/list"); fail() } catch (e: Exception) { assertTrue(e is Http.Status && e.code == 401) }
        try { Http.get("https://api.example/me", mapOf("Authorization" to "Bearer t")); fail() } catch (e: Exception) { assertTrue(e is app.unbraid.data.AuthException) }
        try { Http.get("https://192.0.2.1:1337/addKey?pt=t", signed = true); fail() } catch (e: Exception) { assertTrue(e is app.unbraid.data.AuthException) }
        try { Http.postForm("https://api.example/token", mapOf("username" to "u")); fail() } catch (e: Exception) { assertTrue(e is app.unbraid.data.AuthException) }
        try { app.unbraid.data.NordApi.countries(); fail() } catch (e: Exception) { assertTrue(e is Http.Status && e.code == 401) }
    }

    /** A server list that fails to load says so, never that a sign-in failed. */
    @Test fun aFailedListIsNotASignIn() {
        assertEquals("Couldn't load NordVPN's servers (error 503). Try again later", Http.explainList(Http.Status(503, "x"), "NordVPN"))
        assertEquals("Couldn't reach NordVPN. Check the connection.", Http.explainList(java.io.IOException("x"), "NordVPN"))
        assertEquals("NordVPN has had too many attempts. Wait a few minutes and try again", Http.explainList(Http.Status(429, "x"), "NordVPN"))
        assertEquals("Couldn't load NordVPN's servers. Try again", Http.explainList(IllegalStateException("x"), "NordVPN"))
        for (code in listOf(400, 500, 503)) assertFalse(Http.explainList(Http.Status(code, "x"), "NordVPN").contains("sign"))
    }
}
