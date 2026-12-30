package app.unbraid

import app.unbraid.stats.Ndt7
import app.unbraid.stats.downloadBody
import app.unbraid.stats.downloadEnd
import app.unbraid.vpn.AutoSwitch
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.IOException

class Ndt7FramesTest {
    @Test fun oneSecondOfDownloadDataThenEofFails() {
        val input = DataInputStream(byteArrayOf(42).inputStream())
        downloadBody(input, 1, ByteArray(1), { false }) {}
        val error = runCatching { downloadEnd(input, 0, true, 1_000) }.exceptionOrNull()
        assertTrue(error is IOException)
        downloadEnd(input, 0, true, 8_000)
        downloadEnd(DataInputStream(byteArrayOf(3, 1000.toByte()).inputStream()), 2, true, 1_000)
    }

    private val network = AutoSwitch.State(watched = true, here = AutoSwitch.Net(null, 1L))

    @Test fun onlyAStartedDownloadThatStoppedMovingStalls() {
        val progress = Ndt7.DownloadProgress(network)
        assertFalse(progress.stalled(15_000, false, network))
        progress.received(1, 150, 100) // a server report alone
        assertFalse(progress.stalled(15_000, false, network))
        progress.received(2, 1024, 200)
        progress.received(1, 150, 3100)
        assertFalse(progress.stalled(3199, false, network))
        assertTrue(progress.stalled(3200, false, network))
    }

    @Test fun evenOneByteAtATimeKeepsTheDownloadMoving() {
        val progress = Ndt7.DownloadProgress(network)
        progress.received(2, 1, 0)
        for (ms in 2000L..8000L step 2000L) progress.received(0, 1, ms)
        // The extra three seconds waiting for the close don't count.
        assertFalse(progress.stalled(13_000, false, network))
    }

    @Test fun stoppingTheTestOrLosingTheNetworkIsNotAStall() {
        val progress = Ndt7.DownloadProgress(network)
        progress.received(2, 1024, 0)
        assertTrue(progress.stalled(15_000, false, network))
        assertFalse(progress.stalled(15_000, true, network))
        val lost = AutoSwitch.step(network, AutoSwitch.Event.Lost(1L)).state
        assertFalse(progress.stalled(15_000, false, lost))
        assertFalse(progress.stalled(15_000, false, AutoSwitch.step(lost, AutoSwitch.Event.Seen(network.here)).state))
    }

    @Test fun onlyTheStatusCodeDecidesWhatAnHttpFailureMeans() {
        assertEquals(500, Ndt7.status("HTTP 500 Internal Server Error"))
        assertEquals(204, Ndt7.status("HTTP 204 No Content"))
        assertEquals(429, Ndt7.status("HTTP 429 Too Many Requests"))
        assertEquals(502, Ndt7.status("HTTP 502"))
        assertNull(Ndt7.status("HTTP"))
        assertNull(Ndt7.status("connect failed"))
        assertNull(Ndt7.status(null))
    }

    private fun header(vararg b: Int) = Ndt7.header(DataInputStream(b.map { it.toByte() }.toByteArray().inputStream()))

    @Test fun aShortDownloadFrameCountsItsBytesButFailsTheTest() {
        val scratch = ByteArray(4096)
        var got = 0L
        val input = DataInputStream(ByteArray(8192).inputStream())
        try {
            downloadBody(input, 16384, scratch, { false }) { got += it }
            fail("accepted a partial frame")
        } catch (_: java.io.EOFException) {}
        assertEquals(8192L, got)
        downloadBody(input, 1, scratch, { true }) { fail("read after cancellation") }
        got = 0
        downloadBody(DataInputStream(ByteArray(16384).inputStream()), 16384, scratch, { false }) { got += it }
        assertEquals(16384L, got)
    }

    @Test fun aDownloadNeedsDataAndANormalEnd() {
        fun end(data: Boolean, len: Long, vararg bytes: Int) =
            downloadEnd(DataInputStream(bytes.map { it.toByte() }.toByteArray().inputStream()), len, data)
        fun rejected(data: Boolean, len: Long, vararg bytes: Int) {
            try { end(data, len, *bytes); fail("accepted a failed download") } catch (_: IOException) {}
        }
        rejected(false, 0)
        rejected(false, 2, 3, 232) // 1000, no data
        rejected(true, 2, 3, 243) // 1011
        rejected(true, 1, 3)
        rejected(true, 3, 3, 232) // missing reason byte
        end(true, 0)
        end(true, 2, 3, 232)
    }

    /** The opcode and the 7, 16 or 64-bit length of a server frame; a masked frame's key is skipped; the end of the stream is null. */
    @Test fun headersCarryOpcodeAndLength() {
        assertEquals(2 to 5L, header(0x82, 5))
        assertEquals(1 to 300L, header(0x81, 126, 0x01, 0x2c))
        assertEquals(2 to 70_000L, header(0x82, 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70))
        assertEquals(1 to 3L, header(0x81, 0x83, 9, 9, 9, 9))
        assertNull(header())
    }

    /** The length comes from the server: text and control frames are held in memory, so they are capped far below data frames. */
    @Test fun oversizedFramesAreRefused() {
        assertEquals(2 to (1L shl 25), header(0x82, 127, 0, 0, 0, 0, 2, 0, 0, 0))
        assertEquals(1 to (1L shl 20), header(0x81, 127, 0, 0, 0, 0, 0, 0x10, 0, 0))
        listOf(
            intArrayOf(0x82, 127, 0, 0, 0, 0, 2, 0, 0, 1), // data over 32 MiB
            intArrayOf(0x81, 127, 0, 0, 0, 0, 0, 0x10, 0, 1), // text over 1 MiB
            intArrayOf(0x89, 127, 0, 0, 0, 0, 0, 0x10, 0, 1), // ping over 1 MiB
            intArrayOf(0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0), // a negative 64-bit length
        ).forEach { b -> try { header(*b); fail("accepted ${b.toList()}") } catch (_: IOException) {} }
    }

    private fun sent(op: Int, payload: ByteArray, len: Int = payload.size) = ByteArrayOutputStream().also { Ndt7.frame(it, op, payload, len) }.toByteArray()

    /** Client frames are final and masked, with the length in the shortest form; control frames carry their payload under the mask. */
    @Test fun framesAreMaskedAndSized() {
        val ping = "hello".toByteArray()
        val f = sent(10, ping)
        assertEquals(0x8a, f[0].toInt() and 0xff); assertEquals(0x80 or 5, f[1].toInt() and 0xff)
        val mask = f.copyOfRange(2, 6)
        assertArrayEquals(ping, ByteArray(5) { (f[6 + it].toInt() xor mask[it % 4].toInt()).toByte() })
        assertEquals(6 + 5, f.size)

        val close = sent(8, ByteArray(0), 0)
        assertEquals(listOf(0x88, 0x80), close.take(2).map { it.toInt() and 0xff }); assertEquals(6, close.size)

        val mid = sent(2, ByteArray(300))
        assertEquals(listOf(0x82, 0x80 or 126, 1, 0x2c), mid.take(4).map { it.toInt() and 0xff }); assertEquals(4 + 4 + 300, mid.size)

        val big = sent(2, ByteArray(70_000))
        assertEquals(listOf(0x82, 0x80 or 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70), big.take(10).map { it.toInt() and 0xff }); assertEquals(10 + 4 + 70_000, big.size)
    }

    /** Only the first [len] bytes of a buffer are sent: the upload reuses one buffer for growing messages. */
    @Test fun onlyLenBytesAreSent() = assertEquals(2 + 4 + 16, sent(2, ByteArray(1 shl 20), 16).size)

    /**
     * The upgrade's head is read under the same 15 s the connection itself uses, bounded on the run's own socket, and
     * not under Probe.head's shorter default: a slow server must not lose the upgrade to it.
     */
    @Test fun theUpgradeReadsItsHeadUnderTheConnectionsFifteenSeconds() {
        val src = File("src/main/java/app/unbraid/stats/Ndt7.kt").readText()
        val socket = src.substringAfter("private fun socket(").substringBefore("\n    /**")
        assertEquals(
            listOf("Probe.head(c.input, 15_000, c.socket)"),
            Regex("""Probe\.head\([^)]*\)""").findAll(socket).map { it.value }.toList(),
        )
    }
}
