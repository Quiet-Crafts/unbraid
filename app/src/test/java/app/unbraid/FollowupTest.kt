package app.unbraid

import app.unbraid.data.Http
import app.unbraid.data.Location
import app.unbraid.data.Nord
import app.unbraid.data.NordApi
import app.unbraid.data.Server
import app.unbraid.stats.SpeedTest
import java.io.IOException
import java.lang.reflect.InvocationTargetException
import java.net.URL
import java.net.URLConnection
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Six follow-up fixes to the speed test and the providers: a pin Nord lists with a key this phone
 * can't use, a cancel that a newer test used to clear, a socket a cancel could miss while it was being opened, the
 * combined sheet opening with more routes ticked than the ten that run, a ping whose handshake a cancel couldn't reach,
 * and the same sheet letting its cap lapse when the routes change under it.
 *
 * The helpers these tests name are new in this batch, so the calls go through reflection: each test then also compiles
 * against the code before the fix, where it fails.
 */
class FollowupTest {
    private val priv = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
    private val key1 = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="
    private val key2 = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="

    /** A method by its name, with or without Kotlin's `$module` suffix on an internal one. */
    private fun method(c: Class<*>, name: String) = c.methods.first { it.name.substringBefore('$') == name }

    /** A helper only this batch adds: the test then fails with the reason, not a bare no-such-element. */
    private fun helper(c: String, name: String): java.lang.reflect.Method {
        val m = Class.forName(c).methods.firstOrNull { it.name.substringBefore('$') == name }
        assertTrue("$c.$name is not there: this batch's fix is missing", m != null)
        return m!!
    }

    private fun caused(e: Throwable?) = (e as? InvocationTargetException)?.targetException ?: e

    /**
     * A SOCKS5 proxy that answers its greeting and its login, then never answers the CONNECT: the client's handshake
     * waits from [stalled] on, and [ended] opens when the client's own socket goes away.
     */
    private class StallingSocks : java.io.Closeable {
        private val server = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val stalled = java.util.concurrent.CountDownLatch(1)
        val ended = java.util.concurrent.CountDownLatch(1)
        private val worker = Thread {
            try {
                server.accept().use { s ->
                    val input = java.io.DataInputStream(s.inputStream)
                    val out = s.outputStream
                    input.readFully(ByteArray(3)) // SOCKS5, one method: user name and password
                    out.write(byteArrayOf(5, 2)); out.flush()
                    input.readUnsignedByte() // the login's version
                    input.readFully(ByteArray(input.readUnsignedByte().toInt())) // the exit's tag
                    input.readFully(ByteArray(input.readUnsignedByte().toInt())) // the password
                    out.write(byteArrayOf(1, 0)); out.flush()
                    val connect = ByteArray(5).also { input.readFully(it) } // version, CONNECT, reserved, a domain name, its length
                    input.readFully(ByteArray(connect[4].toInt())) // the host
                    input.readFully(ByteArray(2)) // the port
                    stalled.countDown()
                    while (input.read() >= 0) { } // never answers: the client waits here until its socket goes
                }
            } catch (_: Exception) {
            } finally { ended.countDown() }
        }.apply { isDaemon = true; start() }

        override fun close() { runCatching { server.close() }; worker.join(1000) }
    }

    /**
     * Nord lists the pinned server but with a key this phone can't use. That is a server whose details are unusable
     * now, not one withdrawn: telling the person it is gone blocks the pin for the whole VPN session, even after Nord
     * publishes a usable key again.
     */
    @Test fun aPinnedServerNordNamesWithAnUnusableKeyIsRetryableNotGone() {
        fun sv(host: String, key: String) = """{"name":"$host","hostname":"$host","station":"89.187.175.1","load":3,
            "locations":[{"country":{"code":"US","city":{"name":"Dallas"}}}],
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"$key"}]}]}"""
        val original = Http.open
        Http.open = { u: URL ->
            val body = when (u.path) {
                "/v1/servers/countries" -> """[{"id":228,"name":"United States","code":"US"}]"""
                "/v1/servers" -> "[${sv("us9.nordvpn.com", "")},${sv("us2.nordvpn.com", key1)}]"
                else -> "[]"
            }
            FakeHttps(u, 200, body) as URLConnection
        }
        try {
            val pin = Server("United States #9", "us9.nordvpn.com", "89.187.175.9", key2, 3, "Dallas", "US")
            val blob = NordApi.json.encodeToString(Nord.Account.serializer(), Nord.Account("t", priv))
            val e = try { Nord.connect(Location("nord", pinned = pin), blob); null } catch (e: IOException) { e }
            assertTrue("it was taken as gone", e != null && e !is app.unbraid.data.NoLongerOffered)
            assertTrue(e!!.message.orEmpty(), e.message.orEmpty().contains("Try again later"))
        } finally { Http.open = original }
    }

    /**
     * A cancel belongs to the run that was cancelled. A new test's start must not clear it for the survivors of the
     * previous one: cancelled during a slow ping, they go on dialling the rest of their handshakes.
     */
    @Test fun aCancelledRunStaysCancelledWhenANewerOneBegins() {
        val fresh = method(Class.forName("app.unbraid.stats.Ndt7Kt"), "ndt7Run")
        val first = fresh.invoke(null)
        method(first.javaClass, "abort").invoke(first)
        val second = fresh.invoke(null) // a new test starts
        assertNotEquals(first, second)
        assertFalse("the newer run is not the cancelled one", method(second.javaClass, "cancelled").invoke(second) as Boolean)
        val ndt7 = Class.forName("app.unbraid.stats.Ndt7")
        val locate = ndt7.methods.first { it.name == "locate" }
        val e = caused(runCatching { locate.invoke(ndt7.getField("INSTANCE").get(null), first, "probe", null, true) }.exceptionOrNull())
        assertEquals("the cancel of the first run did not outlive the second", "Cancelled", e?.message)
    }

    /**
     * A socket is registered before it connects, and the registration is decided with a cancel in the same breath: a
     * cancel that lands while a lookup or a WebSocket handshake is being opened closes that socket, and one that landed
     * before refuses to hand out a new one.
     */
    @Test fun aCancelClosesASocketRegisteredBeforeItConnects() {
        val run = method(Class.forName("app.unbraid.stats.Ndt7Kt"), "ndt7Run").invoke(null)
        val socket = method(run.javaClass, "socket")
        val s = socket.invoke(run) as java.net.Socket
        assertFalse("a fresh run may dial", s.isClosed)
        method(run.javaClass, "abort").invoke(run)
        assertTrue("a cancel lost the socket the lookup was opening", s.isClosed)
        val e = caused(runCatching { socket.invoke(run) }.exceptionOrNull())
        assertEquals("a cancel that landed before the socket was registered must refuse it", "Cancelled", e?.message)
    }

    /**
     * Eleven routes in the setup, ten run together: the sheet opens with the eleventh unticked, so what the checkboxes
     * and GO promise is what a combined run takes.
     */
    @Test fun theCombinedSheetOpensWithTenOfElevenRoutesTicked() {
        val unticked = method(Class.forName("app.unbraid.ui.StatsScreenKt"), "untickedFirst")
        val eleven = (1..11).map { "r$it" }
        val off = unticked.invoke(null, eleven) as Set<*>
        assertEquals(setOf("r11"), off)
        assertEquals(SpeedTest.MAX_TOGETHER, eleven.count { it !in off })
        assertEquals("ten routes fit: none is unticked", emptySet<String>(), unticked.invoke(null, eleven.take(SpeedTest.MAX_TOGETHER)) as Set<*>)
    }

    /**
     * A cancel must end a ping that is waiting on its handshake, not its timeout: the handshake dials on a socket the
     * run registered, so a cancel closes it. The proxy answers the greeting and the login, then never answers the
     * CONNECT, so the ping waits there however long the test takes.
     */
    @Test fun aCancelEndsAPingStillWaitingOnItsHandshake() {
        StallingSocks().use { proxy ->
            val original = app.unbraid.vpn.UnbraidVpn.probe
            app.unbraid.vpn.UnbraidVpn.probe = proxy.port to "pw"
            try {
                val ndt7 = Class.forName("app.unbraid.stats.Ndt7")
                val inst = ndt7.getField("INSTANCE").get(null)
                // The run is this batch's; before it the ping obeys the one flag every test shares.
                val run = Class.forName("app.unbraid.stats.Ndt7Kt").methods.firstOrNull { it.name.substringBefore('$') == "ndt7Run" }?.invoke(null)
                val server = app.unbraid.stats.Ndt7.Server("ndt.example", "Amsterdam", "NL", "wss://ndt.example/v7/download", "wss://ndt.example/v7/upload")
                val ping = ndt7.methods.first { it.name == "ping" }
                val args: Array<Any?> = if (run != null) arrayOf(run, "probe", server) else arrayOf("probe", server)
                val worker = Thread { runCatching { ping.invoke(inst, *args) } }.apply { isDaemon = true; start() }
                assertTrue("the ping never reached the proxy's handshake", proxy.stalled.await(20, java.util.concurrent.TimeUnit.SECONDS))
                if (run != null) method(run.javaClass, "abort").invoke(run) else method(ndt7, "abort").invoke(inst)
                assertTrue("the cancel left the ping waiting on its handshake", proxy.ended.await(2, java.util.concurrent.TimeUnit.SECONDS))
                worker.join(2000)
                assertFalse("the cancelled ping was still waiting on its handshake", worker.isAlive)
            } finally { app.unbraid.vpn.UnbraidVpn.probe = original }
        }
    }

    /**
     * The cap holds after the routes change under the open sheet too: a route that appears while ten are ticked stays
     * unticked, a route that went away takes no room, and what the person unticked stays unticked.
     */
    @Test fun theSheetKeepsTenTickedWhenTheRoutesChangeUnderIt() {
        val reconciled = helper("app.unbraid.ui.StatsScreenKt", "reconciled")
        fun off(unticked: Set<String>, routes: List<String>) = reconciled.invoke(null, unticked, routes) as Set<*>
        val eleven = (1..11).map { "r$it" }
        val twelve = (1..12).map { "r$it" }
        // The sheet had every route ticked when it opened; two more appear: the last two are the ones unticked.
        assertEquals(setOf("r11", "r12"), off(emptySet(), twelve))
        assertEquals(SpeedTest.MAX_TOGETHER, twelve.count { it !in off(emptySet(), twelve) })
        // What the person unticked stays unticked, and ticks of their own are kept.
        assertEquals(setOf("r2", "r12"), off(setOf("r2"), twelve))
        // A route that went away takes no room, and one that is there again is ticked when there is room for it.
        assertEquals(emptySet<String>(), off(setOf("r11"), (1..10).map { "r$it" }))
        assertEquals(setOf("r11"), off(emptySet(), eleven))
        assertEquals(SpeedTest.MAX_TOGETHER, twelve.count { it !in off(setOf("r12"), twelve) })
    }
}
