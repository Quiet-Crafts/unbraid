package app.unbraid

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import app.unbraid.vpn.NetMonitor
import app.unbraid.vpn.physicalInterfaces
import io.nekohasekai.libbox.InterfaceUpdateListener
import java.net.NetworkInterface
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class NetMonitorDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val cm = checkNotNull(context.getSystemService(ConnectivityManager::class.java))

    @Test
    fun waitsForCallbackInterfaceAndDeliversItInsteadOfTheGetterValue() {
        val network = checkNotNull(cm.activeNetwork)
        val caps = checkNotNull(cm.getNetworkCapabilities(network))
        val fixture = checkNotNull(NetworkInterface.getByName("lo"))
        assertNotEquals(fixture.name, cm.getLinkProperties(network)?.interfaceName)
        withMonitor { monitor, deliveries ->
            monitor.onAvailable(network)
            monitor.onCapabilitiesChanged(network, caps)
            assertTrue("The engine must wait for the framework's link callback", deliveries.none { it.second >= 0 })
            monitor.onLinkPropertiesChanged(network, LinkProperties().apply { interfaceName = fixture.name })
            assertEquals(listOf(fixture.name to fixture.index), deliveries.filter { it.second >= 0 })
        }
    }

    @Test
    fun includesTheCallbackInterfaceEvenWhenAndroidInventoryReportsAnother() {
        val network = checkNotNull(cm.activeNetwork)
        val loopback = checkNotNull(NetworkInterface.getByName("lo"))
        withMonitor { monitor, _ ->
            report(monitor, network, loopback.name)
            val snapshot = checkNotNull(monitor.defaultInterface)
            val interfaces = physicalInterfaces(cm, snapshot)
            assertEquals(loopback.index, interfaces.first().first.index)
            assertEquals(snapshot.capabilities, interfaces.first().second)
            assertEquals(1, interfaces.count { it.first.index == loopback.index })
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun ignoresStaleCallbacksAndRetriesOnceOnTheSameInterfaceAfterHandoff() {
        val first = checkNotNull(cm.activeNetwork)
        val next = cm.allNetworks.firstOrNull {
            it != first && cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
        }
        assumeTrue("The handoff test needs two underlying Android networks", next != null)
        checkNotNull(next)
        val loopback = checkNotNull(NetworkInterface.getByName("lo"))
        withMonitor { monitor, deliveries ->
            var routeRetries = 0
            var handleChanges = 0
            monitor.onChange = { routeRetries++ }
            monitor.onNetworkMoved = { handleChanges++ }
            report(monitor, first, loopback.name)
            assertEquals(1, routeRetries)

            monitor.onAvailable(next)
            monitor.onLost(first)
            monitor.onLinkPropertiesChanged(first, LinkProperties())
            monitor.onCapabilitiesChanged(first, checkNotNull(cm.getNetworkCapabilities(first)))
            assertEquals(next, monitor.network)
            assertNull(monitor.defaultInterface)
            assertEquals(1, routeRetries)
            assertEquals(listOf(loopback.name to loopback.index), deliveries.filter { it.second >= 0 })

            // A newly attached engine must not inherit the previous handle's interface.
            val replacement = attach(monitor)
            assertEquals(listOf("" to -1, "" to -1), replacement.toList())
            monitor.onLinkPropertiesChanged(next, linkOn(loopback.name))
            assertNull(monitor.defaultInterface)
            monitor.onCapabilitiesChanged(next, checkNotNull(cm.getNetworkCapabilities(next)))
            monitor.onLinkPropertiesChanged(next, linkOn(loopback.name))
            assertEquals(listOf(loopback.name to loopback.index), replacement.filter { it.second >= 0 })
            assertEquals(2, routeRetries)
            assertEquals(2, handleChanges)
        }
    }

    @Test
    fun withdrawsAConfirmedInterfaceWhenItsLinkLosesItsNameAndRecovers() {
        val network = checkNotNull(cm.activeNetwork)
        val loopback = checkNotNull(NetworkInterface.getByName("lo"))
        withMonitor { monitor, deliveries ->
            report(monitor, network, loopback.name)
            val before = deliveries.size
            monitor.onLinkPropertiesChanged(network, LinkProperties())
            monitor.onLinkPropertiesChanged(network, LinkProperties())
            assertEquals(listOf("" to -1), deliveries.drop(before))
            assertNull(monitor.defaultInterface)
            monitor.onLinkPropertiesChanged(network, linkOn(loopback.name))
            assertEquals(loopback.name to loopback.index, deliveries.last())
        }
    }

    @Test
    fun holdsTheInterfaceDuringLossGraceAndPublishesNoInterfaceAfterwards() {
        val network = checkNotNull(cm.activeNetwork)
        val loopback = checkNotNull(NetworkInterface.getByName("lo"))
        withMonitor { monitor, deliveries ->
            report(monitor, network, loopback.name)
            val before = deliveries.size
            monitor.onLost(network)
            monitor.onLinkPropertiesChanged(network, LinkProperties())
            assertEquals(network, monitor.network)
            assertEquals(before, deliveries.size)
            val deadline = SystemClock.elapsedRealtime() + 6_000
            while (deliveries.size == before && SystemClock.elapsedRealtime() < deadline) Thread.sleep(25)
            assertEquals(listOf("" to -1), deliveries.drop(before))
            assertNull(monitor.network)
            assertNull(monitor.defaultInterface)
        }
    }

    private fun linkOn(name: String) = LinkProperties().apply { interfaceName = name }

    private fun report(monitor: NetMonitor, network: Network, name: String) {
        monitor.onAvailable(network)
        monitor.onCapabilitiesChanged(network, checkNotNull(cm.getNetworkCapabilities(network)))
        monitor.onLinkPropertiesChanged(network, linkOn(name))
    }

    private fun withMonitor(run: (NetMonitor, List<Pair<String, Int>>) -> Unit) {
        val monitor = NetMonitor(cm)
        try {
            run(monitor, attach(monitor))
        } finally {
            monitor.quit()
        }
    }

    private fun attach(monitor: NetMonitor): List<Pair<String, Int>> {
        val deliveries = CopyOnWriteArrayList<Pair<String, Int>>()
        val attached = CountDownLatch(2)
        monitor.listen(object : InterfaceUpdateListener {
            override fun updateDefaultInterface(name: String, index: Int, expensive: Boolean, constrained: Boolean) {
                deliveries.add(name to index)
                attached.countDown()
            }

            override fun updateNetworkPath(path: String) = Unit
        })
        assertTrue("Listener attachment must settle", attached.await(5, TimeUnit.SECONDS))
        return deliveries
    }
}
