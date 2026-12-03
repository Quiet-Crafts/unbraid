package app.unbraid

import app.unbraid.vpn.PingOpener
import app.unbraid.vpn.PingReply
import app.unbraid.vpn.Pinger
import app.unbraid.vpn.PingRunner
import app.unbraid.vpn.PingSession
import app.unbraid.vpn.PingWorker
import app.unbraid.vpn.pingLine
import app.unbraid.vpn.pingPath
import app.unbraid.vpn.pingSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The ping attempt: one at a time, five replies or the deadline, how each reply reads, and the sessions behind it. */
class TsPingTest {
    private fun reply(ms: Double? = 23.0, path: String? = null, error: String? = null) = PingReply(ms, path, error)

    /** The ping's thread, held: what the runner queues runs only when the test drains it, in the order it was queued. */
    private class FakeWorker : PingWorker {
        private class Deadline(val after: Long, val work: () -> Unit) {
            var live = true
        }

        private val queue = ArrayDeque<() -> Unit>()
        private val deadlines = mutableListOf<Deadline>()

        override fun execute(f: () -> Unit) { queue.addLast(f) }

        override fun schedule(ms: Long, f: () -> Unit): () -> Unit {
            val d = Deadline(ms, f)
            deadlines += d
            return { d.live = false }
        }

        /** Runs everything queued, and what that queues in turn. */
        fun drain() { while (queue.isNotEmpty()) queue.removeFirst()() }

        /** The deadline waiting, in milliseconds; null once a close called it off. */
        val deadline: Long? get() = deadlines.lastOrNull { it.live }?.after

        /** The deadline coming, as the clock would. */
        fun fire() {
            val d = deadlines.lastOrNull { it.live } ?: error("no deadline waiting")
            d.live = false
            d.work()
        }
    }

    /** The engine's sessions: the order they were opened and closed in, and how each one reaches its attempt. */
    private class FakeOpener(private val refuse: Boolean = false) : PingOpener {
        val events = mutableListOf<String>()
        val ends = mutableMapOf<String, (String) -> Unit>()
        val replies = mutableMapOf<String, (PingReply) -> Unit>()
        var closes = 0

        override fun open(ip: String, onReply: (PingReply) -> Unit, onEnd: (String) -> Unit): PingSession {
            if (refuse) throw IllegalStateException("the engine is not there")
            events += "open $ip"
            ends[ip] = onEnd
            replies[ip] = onReply
            return PingSession { events += "close $ip"; closes++ }
        }
    }

    @Test fun anOldAttemptNeverUpdatesTheNewOne() {
        val pinger = Pinger()
        val a = pinger.start("pc", "100.64.0.2")
        val b = pinger.start("nas", "100.64.0.3")
        assertFalse(pinger.reply(a, reply()))
        val s = pinger.state.value!!
        assertEquals("nas", s.peerId)
        assertEquals("100.64.0.3", s.ip)
        assertTrue(s.replies.isEmpty())
        assertFalse(s.done)
        // The current attempt is the one that counts.
        assertFalse(pinger.reply(b, reply(path = "direct")))
        assertEquals(listOf(reply(path = "direct")), pinger.state.value!!.replies)
    }

    @Test fun fiveRepliesEndIt() {
        val pinger = Pinger()
        val token = pinger.start("pc", "100.64.0.2")
        repeat(4) { assertFalse(pinger.reply(token, reply())) }
        assertFalse(pinger.state.value!!.done)
        assertTrue(pinger.reply(token, reply())) // the fifth: close the session now
        assertTrue(pinger.state.value!!.done)
        assertEquals(5, pinger.state.value!!.replies.size)
        assertFalse(pinger.reply(token, reply())) // a sixth is ignored
        assertEquals(5, pinger.state.value!!.replies.size)
        assertNull(pingSummary(pinger.state.value!!))
    }

    @Test fun noAnswerIsNotOffline() {
        val pinger = Pinger()
        val token = pinger.start("pc", "100.64.0.2")
        assertTrue(pinger.timeout(token))
        val s = pinger.state.value!!
        assertTrue(s.done)
        assertTrue(s.timedOut)
        assertTrue(s.replies.isEmpty())
        val summary = pingSummary(s)!!
        assertTrue(summary, summary.contains("No answer in 10 s"))
        assertFalse(summary, summary.contains("offline", ignoreCase = true))
    }

    @Test fun aTimeoutAfterTheEndChangesNothing() {
        val pinger = Pinger()
        val token = pinger.start("pc", "100.64.0.2")
        repeat(5) { pinger.reply(token, reply()) }
        val ended = pinger.state.value!!
        assertFalse(pinger.timeout(token))
        assertEquals(ended, pinger.state.value)
        // A stopped attempt ends the same way: its replies and its deadline change nothing.
        val next = pinger.start("nas", "100.64.0.3")
        pinger.stop()
        val stopped = pinger.state.value!!
        assertTrue(stopped.done)
        assertFalse(stopped.timedOut)
        assertFalse(pinger.timeout(next))
        assertFalse(pinger.reply(next, reply()))
        assertEquals(stopped, pinger.state.value)
        assertNull(pingSummary(stopped))
    }

    @Test fun pathsReadPlainly() {
        assertEquals("direct", pingPath(isDirect = true, peerRelay = "", derpCode = ""))
        assertEquals("peer relay mac-mini", pingPath(isDirect = false, peerRelay = "mac-mini", derpCode = "ams"))
        assertEquals("relay AMS", pingPath(isDirect = false, peerRelay = " ", derpCode = "ams"))
        assertNull(pingPath(isDirect = false, peerRelay = "", derpCode = ""))
        assertEquals("23 ms · direct", pingLine(reply(23.0, "direct")))
        assertEquals("23 ms · peer relay mac-mini", pingLine(reply(23.4, "peer relay mac-mini")))
        assertEquals("23 ms", pingLine(reply(23.0)))
        assertEquals("No reply: i/o timeout", pingLine(reply(null, null, "i/o timeout")))
    }

    @Test fun aSupersededAttemptNeverOpens() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        runner.ping("nas", "100.64.0.3") // before the worker ran: the first attempt's turn finds it superseded
        worker.drain()
        assertEquals(listOf("open 100.64.0.3"), opener.events)
        assertEquals("nas", pinger.state.value!!.peerId)
        assertFalse(pinger.state.value!!.done)
    }

    @Test fun aClosesBeforeBOpens() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain() // A opens and runs
        assertEquals(listOf("open 100.64.0.2"), opener.events)
        runner.ping("nas", "100.64.0.3")
        worker.drain()
        assertEquals(listOf("open 100.64.0.2", "close 100.64.0.2", "open 100.64.0.3"), opener.events) // A closes first
        assertEquals(1, opener.closes)
        assertEquals(10_000L, worker.deadline) // B has a deadline of its own
        assertEquals("nas", pinger.state.value!!.peerId)
        assertFalse(pinger.state.value!!.done)
    }

    @Test fun anEngineErrorEndsTheAttemptAtOnce() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain()
        opener.ends.getValue("100.64.0.2")("boom") // the engine's receive loop gives up, on its own thread
        val s = pinger.state.value!!
        assertTrue(s.done)
        assertFalse(s.timedOut)
        assertEquals(listOf(PingReply(null, null, "boom")), s.replies)
        assertEquals(listOf("open 100.64.0.2"), opener.events) // nothing closed on that thread
        worker.drain()
        assertEquals(listOf("open 100.64.0.2", "close 100.64.0.2"), opener.events)
        assertNull(worker.deadline) // and no deadline is left running
    }

    @Test fun aFailedOpenIsAnErrorNotATimeout() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val runner = PingRunner(pinger, FakeOpener(refuse = true), worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain()
        val s = pinger.state.value!!
        assertTrue(s.done)
        assertFalse(s.timedOut)
        assertEquals(listOf(PingReply(null, null, "the ping didn't start")), s.replies)
        assertNull(pingSummary(s)) // not "No answer": the engine never started
        assertNull(worker.deadline)
    }

    @Test fun stopDuringOpenClosesTheSession() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        runner.stop() // before the worker opened anything: its turn finds the attempt over
        worker.drain()
        assertEquals(emptyList<String>(), opener.events)
        assertTrue(pinger.state.value!!.done)
        assertNull(worker.deadline)
    }

    @Test fun stoppingAnOpenedSessionClosesItOnce() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain()
        runner.stop()
        worker.drain()
        assertEquals(listOf("open 100.64.0.2", "close 100.64.0.2"), opener.events)
        assertTrue(pinger.state.value!!.done)
        assertNull(worker.deadline)
        runner.stop() // a second stop has nothing to close
        worker.drain()
        assertEquals(1, opener.closes)
    }

    @Test fun aStopAndANewPingLeaveTheNewOneRunning() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain()
        runner.stop() // the sheet closes...
        runner.ping("nas", "100.64.0.3") // ...and the next device is pinged before the worker closed the first
        worker.drain()
        assertEquals(listOf("open 100.64.0.2", "close 100.64.0.2", "open 100.64.0.3"), opener.events)
        assertEquals(1, opener.closes) // the stopped attempt's close leaves the new session alone
        assertEquals("nas", pinger.state.value!!.peerId)
        assertFalse(pinger.state.value!!.done)
        assertEquals(10_000L, worker.deadline) // and the new one is not left running without a deadline
    }

    @Test fun theFifthReplyClosesTheSession() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain()
        val onReply = opener.replies.getValue("100.64.0.2")
        repeat(4) { onReply(reply()) } // from the engine's receive thread
        worker.drain()
        assertFalse(pinger.state.value!!.done)
        assertEquals(listOf("open 100.64.0.2"), opener.events) // four replies: still open
        onReply(reply()) // the fifth
        assertTrue(pinger.state.value!!.done)
        worker.drain()
        assertEquals(listOf("open 100.64.0.2", "close 100.64.0.2"), opener.events)
        assertNull(worker.deadline)
    }

    @Test fun theDeadlineEndsTheSession() {
        val pinger = Pinger()
        val worker = FakeWorker()
        val opener = FakeOpener()
        val runner = PingRunner(pinger, opener, worker)
        runner.ping("pc", "100.64.0.2")
        worker.drain()
        assertEquals(10_000L, worker.deadline)
        worker.fire()
        assertTrue(pinger.state.value!!.done)
        assertTrue(pinger.state.value!!.timedOut)
        worker.drain()
        assertEquals(listOf("open 100.64.0.2", "close 100.64.0.2"), opener.events)
        assertNull(worker.deadline)
    }
}
