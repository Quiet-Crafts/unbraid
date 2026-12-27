package app.unbraid

import android.net.NetworkCapabilities
import app.unbraid.data.MOBILE
import app.unbraid.data.WIFI
import app.unbraid.ui.wifiSignInNotice
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.InterfacePush
import app.unbraid.vpn.gainedValidation
import app.unbraid.vpn.netMoved
import app.unbraid.vpn.wifiSignInNetwork
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class NetPushTest {
    /**
     * The engine attaches while the network changes: its own delivery is stopped after it noted network A as sent, the
     * network thread then sends B, and only then does A reach the engine. The repair sent after it must still end on B.
     */
    @Test fun repairAfterAttachEndsOnTheCurrentNetwork() {
        val a = "wlan0" to 30
        val b = "rmnet0" to 12
        val network = java.util.concurrent.atomic.AtomicReference(a)
        val engine = mutableListOf<Pair<String, Int>>()
        val pusher = InterfacePush { network.get() }
        val noted = CountDownLatch(1)
        val goOn = CountDownLatch(1)
        // The engine's thread: listen() pushes A, forced; it stops between noting A and the engine receiving it.
        val attach = Thread {
            pusher.push(force = true) { now -> noted.countDown(); goOn.await(5, TimeUnit.SECONDS); synchronized(engine) { engine += now } }
        }
        attach.start()
        assertEquals(true, noted.await(5, TimeUnit.SECONDS))
        // The net thread: the phone moves to B, which is sent and reaches the engine first.
        network.set(b)
        assertEquals(b, pusher.push(force = false) { now -> synchronized(engine) { engine += now } })
        goOn.countDown()
        attach.join(5_000)
        assertEquals(listOf(b, a), synchronized(engine) { engine.toList() }) // B, then the stale A
        // An unforced repair finds B noted as sent and stays silent: the engine would stay on A.
        assertNull(pusher.push(force = false) { now -> synchronized(engine) { engine += now } })
        // The repair listen() posts is forced: the engine ends on B.
        pusher.push(force = true) { now -> synchronized(engine) { engine += now } }
        assertEquals(b, synchronized(engine) { engine.last() })
    }

    /** Ordinary callbacks send only real changes. */
    @Test fun onlyChangesAreSent() {
        var network = "wlan0" to 30
        val sent = mutableListOf<Pair<String, Int>>()
        val pusher = InterfacePush { network }
        pusher.push(force = false) { sent += it }
        pusher.push(force = false) { sent += it }
        network = "" to -1
        pusher.push(force = false) { sent += it }
        assertEquals(listOf("wlan0" to 30, "" to -1), sent)
    }

    @Test fun signingInOnTheSameNetworkRetriesOnceWithoutResendingTheInterface() {
        val pusher = InterfacePush { "wlan0" to 30 }
        var deliveries = 0
        pusher.push(force = true) { deliveries++ }
        var retries = 0
        var previous = false
        for (validated in listOf(false, true, true, true, false)) {
            val sent = pusher.push(force = false) { deliveries++ }
            if (gainedValidation(101L, 101L, previous, validated) || netMoved(sent, 101L, 101L)) retries++
            previous = validated
        }
        assertEquals(1, retries)
        assertEquals(1, deliveries)
        assertFalse(gainedValidation(null, 101L, null, true))
        assertFalse(gainedValidation(101L, 102L, false, true))
    }

    @Test fun wifiSignInNeedsAPortalAndEndsOnValidationOrWhenThePortalGoesAway() {
        val caps = mutableSetOf(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        fun signIn() = wifiSignInNetwork(101L, { it == NetworkCapabilities.TRANSPORT_WIFI }, caps::contains)
        assertNull(signIn()) // not validated yet
        caps += NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL
        assertEquals(101L, signIn())
        caps += NetworkCapabilities.NET_CAPABILITY_VALIDATED
        assertNull(signIn())
        caps -= NetworkCapabilities.NET_CAPABILITY_VALIDATED
        assertEquals(101L, signIn())
        caps -= NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL
        assertNull(signIn())
    }

    @Test fun aVpnOverWifiAndOtherTransportsNeverAskForAWifiSignIn() {
        val wifi = NetworkCapabilities.TRANSPORT_WIFI
        val cell = NetworkCapabilities.TRANSPORT_CELLULAR
        val caps = mutableSetOf(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        fun signIn(vararg transports: Int) = wifiSignInNetwork(101L, transports::contains, caps::contains)
        assertNull(signIn(wifi))
        caps += NetworkCapabilities.NET_CAPABILITY_NOT_VPN
        assertNull(signIn(wifi, NetworkCapabilities.TRANSPORT_VPN))
        assertNull(signIn(NetworkCapabilities.TRANSPORT_ETHERNET))
        assertNull(signIn(cell))
        assertNull(signIn(cell, wifi))
        assertEquals(101L, signIn(wifi))
    }

    @Test fun aLateSignInFromAnotherWifiDoesNotShowOnTheNewNetwork() {
        val run = AutoSwitch.Run()
        fun notice(signInOn: Long?) = wifiSignInNotice(AutoSwitch.published(run.state)?.id, signInOn)
        val text = "Android reports a Wi-Fi sign-in. Check the system notification."
        run.seen(AutoSwitch.Net(WIFI, 101))
        assertEquals(text, notice(101))
        run.seen(AutoSwitch.Net(WIFI, 102))
        assertNull(notice(101))
        assertEquals(text, notice(102))
        assertNull(notice(null))
        run.seen(AutoSwitch.Net(MOBILE, 103))
        assertNull(notice(102))
    }

    @Test fun losingWifiHidesTheLastSignInReport() {
        val run = AutoSwitch.Run()
        run.seen(AutoSwitch.Net(WIFI, 101))
        run.lost(101)
        val net = AutoSwitch.published(run.state)?.id
        assertNull(wifiSignInNotice(net, 101))
        assertNull(wifiSignInNotice(net, null))
    }

    /**
     * A provider was unreachable, so its retry waits up to five minutes, sooner on a network change. Another Wi-Fi is a
     * new network on the same wlan0 at the same index, which the engine isn't sent again (that would close every
     * connection), and is still a move. A link change on the same network, a loss and the engine's first interface are not.
     */
    @Test fun anotherNetworkOnTheSameInterfaceIsAMove() {
        val wlan = "wlan0" to 30
        var network = wlan
        val sent = mutableListOf<Pair<String, Int>>()
        val pusher = InterfacePush { network }
        pusher.push(force = true) { sent += it } // the engine attaches: forced, never a move
        // Another Wi-Fi: handle 101, then 102, on the same interface.
        val other = pusher.push(force = false) { sent += it }
        assertNull(other)
        assertTrue(netMoved(other, was = 101L, now = 102L))
        assertEquals(listOf(wlan), sent) // the engine keeps its connections
        // A link change on that network, or the same network seen again.
        assertFalse(netMoved(pusher.push(force = false) { sent += it }, was = null, now = null))
        assertFalse(netMoved(null, was = 102L, now = 102L))
        // Mobile data: another interface is a move whatever the handles.
        network = "rmnet0" to 12
        assertTrue(netMoved(pusher.push(force = false) { sent += it }, was = null, now = null))
        // Lost: nothing to try on.
        network = "" to -1
        assertFalse(netMoved(pusher.push(force = false) { sent += it }, was = null, now = null))
        // A network after none: the move is its interface, handed over once it is known.
        assertFalse(netMoved(null, was = null, now = 103L))
        network = wlan
        assertTrue(netMoved(pusher.push(force = false) { sent += it }, was = null, now = 103L))
        val src = java.io.File("src/main/java/app/unbraid/vpn/Net.kt").readText()
        // The same listener gets the new network for DNS and NetBird, even when no route needs a retry.
        assertTrue(src.contains("if (sent == null && netMoved(null, was, now)) runCatching { Libbox.networkChanged(l) }"))
    }
}
