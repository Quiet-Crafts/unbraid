package app.unbraid

import app.unbraid.stats.ClientWorker
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StatsClientWorkerTest {
    /** A client retired while its connect still runs is disconnected after that connect returns, never before it. */
    @Test fun aRetiredClientIsDisconnectedAfterItsConnectReturns() {
        val clients = ClientWorker()
        val events = Collections.synchronizedList(mutableListOf<String>())
        val connecting = CountDownLatch(1)
        val release = CountDownLatch(1)
        val done = CountDownLatch(1)
        // Client A's connect blocks until released, as a slow engine dial would.
        clients.submit { events += "connectA:start"; connecting.countDown(); release.await(5, TimeUnit.SECONDS); events += "connectA:end" }
        assertTrue("connectA never started", connecting.await(5, TimeUnit.SECONDS))
        // A is retired mid-connect, then client B connects: both queue behind A's connect on the one thread.
        clients.submit { events += "disconnectA" }
        clients.submit { events += "connectB"; done.countDown() }
        release.countDown()
        assertTrue("the queued work never ran", done.await(5, TimeUnit.SECONDS))
        assertEquals(listOf("connectA:start", "connectA:end", "disconnectA", "connectB"), events)
    }

    /** A disconnect submitted while its connect is still queued runs after it: the client never ends up connected after its disconnect. */
    @Test fun aDisconnectNeverOvertakesItsConnect() {
        val clients = ClientWorker()
        val events = Collections.synchronizedList(mutableListOf<String>())
        val busy = CountDownLatch(1)
        val release = CountDownLatch(1)
        val done = CountDownLatch(1)
        // The one thread is busy elsewhere, so the connect below is still queued when the disconnect is submitted.
        clients.submit { busy.countDown(); release.await(5, TimeUnit.SECONDS) }
        assertTrue("the thread never took the first task", busy.await(5, TimeUnit.SECONDS))
        clients.submit { events += "connectA" }
        clients.submit { events += "disconnectA"; done.countDown() }
        release.countDown()
        assertTrue("the queued work never ran", done.await(5, TimeUnit.SECONDS))
        assertEquals(listOf("connectA", "disconnectA"), events)
    }
}
