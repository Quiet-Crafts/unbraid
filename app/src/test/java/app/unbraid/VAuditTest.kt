package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.DIRECT
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Socks5Profile
import app.unbraid.data.SsProfile
import app.unbraid.data.VERSION
import app.unbraid.vpn.Probe
import java.io.InputStream
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Small fixes in the probes, the restore's words and the Shadowsocks import. */
class VAuditTest {
    /** The SOCKS5 request carries the host name's length in one byte, so a longer name would wrap: refused before it is sent. */
    @Test fun aHostTooLongForTheSocks5RequestIsRefused() {
        val refused = try { Probe.handshakeMs("nl", "a".repeat(256)); null } catch (e: IllegalArgumentException) { e }
        assertTrue("256 bytes of host name must be refused", refused != null)
        // The longest name a SOCKS5 request can carry is still sent: only the missing connection stops it here.
        val longest = try { Probe.handshakeMs("nl", "a".repeat(255)); null } catch (e: Exception) { e }
        assertEquals(IllegalStateException::class.java, longest?.javaClass)
    }

    /** A socket's read timeout restarts with every byte: a head that trickles in needs a deadline of its own. */
    @Test fun aHeadThatTricklesInIsGivenUpAtAnOverallDeadline() {
        var reads = 0
        val trickle = object : InputStream() {
            // 30 bytes, one every half second: 15 s if nothing stops it.
            override fun read(): Int {
                if (reads >= 30) return -1
                Thread.sleep(500)
                reads++
                return 'a'.code
            }
        }
        val start = System.nanoTime()
        Probe.head(trickle)
        val ms = (System.nanoTime() - start) / 1_000_000
        assertTrue("$reads bytes read in $ms ms", reads < 30 && ms < 13_000)
        // A head that arrives at once is read whole, and not one byte past it.
        assertEquals(listOf("HTTP/1.1 101 Switching Protocols", "Upgrade: websocket"),
            Probe.head("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nleft over".byteInputStream()))
    }

    /**
     * A head cut off before its end — the stream ends, or a read times out — is no head: its lines are not a status, so a
     * reply cut off after "200" can't be read as a connected exit.
     */
    @Test fun aHeadCutOffBeforeItsEndIsNotAHead() {
        // The connection dies after the status line, the way a stream ending early does: not one line comes back.
        assertEquals(emptyList<String>(), Probe.head("HTTP/1.1 200 OK\r\n".byteInputStream()))
        // A socket whose read times out mid-head: the status line by itself is still not a head.
        val cut = object : InputStream() {
            private var left = 20
            override fun read(): Int {
                if (left-- <= 0) throw java.net.SocketTimeoutException("read timed out")
                return '2'.code
            }
        }
        assertEquals(emptyList<String>(), Probe.head(cut))
    }

    /** The restore check counts a proxy route as blocked because it can't test one: that is not "can't connect now". */
    @Test fun aProxyRouteCountedBlockedIsNotCalledUnableToConnect() {
        val proxy = Route("p", socks5 = Socks5Profile("Companion", "127.0.0.1", 10808, "com.proxy", "a".repeat(64), "u", "p"))
        val here = Setup(routes = listOf(proxy), defaultRoute = proxy.id, version = VERSION)
        val said = RestoreTraffic.notes(here, here.copy(defaultRoute = DIRECT))
        assertTrue("$said", said.any { "proxy route" in it })
        assertFalse("$said", said.any { "can't connect now" in it })
    }

    /** A long fragment is shortened to the length a name may have, so the name the user types still applies and imports. */
    @Test fun aLongFragmentIsShortenedInsteadOfRefusingTheImport() {
        val user = Base64.getEncoder().encodeToString("aes-128-gcm:s3cret".toByteArray())
        val link = "ss://$user@ss.example.net:8388#" + "N".repeat(200)
        val p = Manual.parseSs(link)
        assertEquals(128, p.name.length)
        assertEquals("ss.example.net:8388", "${p.server}:${p.port}")
        assertEquals("Mine", Manual.parseSs(link, "Mine").name)
    }

    /**
     * A name made of emoji counts two characters each where a backup's own check counts them: shortened by the measure
     * that check holds a saved name to, the name an import gives still reads back, so the backup holding it restores.
     */
    @Test fun aFragmentOfEmojiIsShortenedToWhatABackupHolds() {
        val user = Base64.getEncoder().encodeToString("aes-128-gcm:s3cret".toByteArray())
        val emoji = "\uD83D\uDE00".repeat(200) // 200 characters people see, 400 UTF-16 characters
        val p = Manual.parseSs("ss://$user@ss.example.net:8388#$emoji")
        assertTrue("${p.name.length} characters in the name", p.name.length <= 128)
        // What a restore does with it (Backup.server): the saved server read back through its own link.
        assertEquals(p, Manual.parseSs(Manual.ssLink(p), p.name))
    }

    /**
     * A fragment whose 128th character is the space before the rest loses that space when it is shortened: a name of it
     * ending in a space would not read back (a backup check reads a saved name trimmed), so a backup holding the server
     * it names would fail. No name typed, so the fragment is the only one there is.
     */
    @Test fun aFragmentCutAtASpaceLosesTheSpaceAndItsBackupRestores() {
        val user = Base64.getEncoder().encodeToString("aes-128-gcm:s3cret".toByteArray())
        val p = Manual.parseSs("ss://$user@ss.example.net:8388#" + "N".repeat(127) + " " + "M".repeat(40))
        assertEquals("N".repeat(127), p.name)
        assertTrue("${p.name.length} characters in the name", p.name.length <= 128)
        // What a restore does with it (Backup.server): the saved server in a setup, read back through its own link.
        assertEquals(p, Manual.parseSs(Manual.ssLink(p), p.name))
        Backup.valid(Setup(servers = listOf(OwnServer("s1", ss = p)), version = VERSION))
    }

    /**
     * A server saved under its own long host name — what a backup of such a server holds — still reads back, so a
     * backup written before this version restores.
     */
    @Test fun aServerNamedAfterItsOwnLongHostIsReadBack() {
        val host = "h".repeat(200) + ".example.net" // past a name's 128, within a host's 253
        val saved = SsProfile(host, host, 8388, "aes-128-gcm", "s3cret")
        assertEquals(saved, Manual.parseSs(Manual.ssLink(saved), saved.name))
    }

    /** A capture no launch waits for goes at app start; one a restored launch still needs is kept for its result. */
    @Test fun anAbandonedCaptureGoesAtAppStartAndAPendingOneStays() {
        val qr = java.io.File("src/main/java/app/unbraid/ui/Qr.kt").readText()
        val activity = java.io.File("src/main/java/app/unbraid/MainActivity.kt").readText()
        assertTrue("the cache's own picture is what goes", qr.contains("fun dropAbandonedCapture(context: Context): Boolean = cameraFile(context).delete()"))
        assertTrue("app start drops it when nothing was restored", activity.contains("if (savedInstanceState == null) dropAbandonedCapture(this)"))
        assertTrue("the picker keeps the picture a restored launch waits for", qr.contains("if (!cameraPending) cameraFile(context).delete()"))
    }
}
