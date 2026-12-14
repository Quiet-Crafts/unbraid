package app.unbraid

import app.unbraid.vpn.detach
import io.nekohasekai.libbox.InterfaceUpdateListener
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class NetListenerTest {
    private class Proxy(val monitor: Int) : InterfaceUpdateListener {
        val events = mutableListOf<String>()
        override fun updateDefaultInterface(name: String, index: Int, expensive: Boolean, constrained: Boolean) {
            events += name
        }
        override fun updateNetworkPath(path: String) = Unit
    }

    private fun same(a: InterfaceUpdateListener, b: InterfaceUpdateListener) = (a as Proxy).monitor == (b as Proxy).monitor

    @Test fun lateCloseLeavesTheReplacementListeningUntilItsOwnClose() {
        val old = Proxy(1)
        val next = Proxy(2)
        val slot = AtomicReference<InterfaceUpdateListener?>(old)
        slot.set(next)
        slot.detach(Proxy(1), ::same)
        slot.get()?.updateDefaultInterface("handoff", 1, false, false)
        assertEquals(emptyList<String>(), old.events)
        assertEquals(listOf("handoff"), next.events)
        slot.detach(Proxy(2), ::same)
        slot.detach(Proxy(2), ::same)
        assertNull(slot.get())
    }

    @Test fun attachingDuringTheIdentityCheckKeepsTheNewListener() {
        val slot = AtomicReference<InterfaceUpdateListener?>(Proxy(1))
        val next = Proxy(2)
        slot.detach(Proxy(1)) { a, b ->
            slot.set(next)
            same(a, b)
        }
        assertSame(next, slot.get())
    }
}
