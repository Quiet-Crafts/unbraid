package app.unbraid

import android.net.wifi.WifiInfo
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.WifiTrust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure trust decision for "Pause on trusted Wi-Fi": quoting, permissions, location switch, and network changes. */
class WifiTrustTest {
    private val trusted = listOf("Home Wi-Fi")
    private val marker = Compiler.TRUSTED_WIFI

    private fun seenWifi(network: Long, name: String?, secure: Boolean = true) = WifiTrust.Seen(network, name, secure)

    private fun decide(
        on: Boolean = true,
        runningPause: Boolean = true,
        names: List<String> = trusted,
        fine: Boolean = true,
        background: Boolean = true,
        locationOn: Boolean = true,
        lan: Boolean = true,
        samePeer: Boolean = true,
        observing: Boolean = true,
        seen: WifiTrust.Seen? = seenWifi(100L, "Home Wi-Fi"),
        current: Long? = 100L,
    ) = WifiTrust.decide(on, runningPause, names, fine, background, locationOn, lan, samePeer, observing, seen, current)

    @Test fun quotedNameMatches() {
        assertEquals("Home Wi-Fi", WifiTrust.name("\"Home Wi-Fi\""))
        assertEquals("  Home  ", WifiTrust.name("\"  Home  \""))
        assertEquals("\"Quoted\"", WifiTrust.name("\"\"Quoted\"\""))
        assertEquals(
            Compiler.TRUSTED_WIFI,
            decide(seen = seenWifi(100L, WifiTrust.name("\"Home Wi-Fi\""))),
        )
    }

    @Test fun unquotedNameIsNeverTrusted() {
        assertNull(WifiTrust.name("486f6d65"))
        assertNull(WifiTrust.name("Home Wi-Fi"))
        assertNull(WifiTrust.name("\"Home"))
        assertNull(WifiTrust.name("Home\""))
        assertNull(WifiTrust.name("\""))
        assertNull(decide(names = listOf("486f6d65"), seen = seenWifi(100L, WifiTrust.name("486f6d65"))))
    }

    @Test fun unknownSsidIsNotTrusted() {
        assertNull(WifiTrust.name("<unknown ssid>"))
        assertNull(WifiTrust.name("\"<unknown ssid>\""))
        assertNull(decide(names = listOf("<unknown ssid>"), seen = seenWifi(100L, WifiTrust.name("<unknown ssid>"))))
    }

    @Test fun blankIsNotTrusted() {
        assertNull(WifiTrust.name(null))
        assertNull(WifiTrust.name(""))
        assertNull(WifiTrust.name("\"\""))
        assertNull(WifiTrust.name("\"   \""))
        assertNull(decide(names = listOf("", "   "), seen = seenWifi(100L, "   ")))
    }

    @Test fun caseMatters() {
        assertNull(decide(names = listOf("home wi-fi"), seen = seenWifi(100L, "Home Wi-Fi")))
        assertNull(decide(names = listOf("HOME WI-FI"), seen = seenWifi(100L, "Home Wi-Fi")))
        assertEquals(Compiler.TRUSTED_WIFI, decide(names = listOf("Home Wi-Fi"), seen = seenWifi(100L, "Home Wi-Fi")))
    }

    @Test fun featureOffIsNull() {
        assertNull(decide(on = false))
    }

    @Test fun runningConfigWithoutThePauseNeverTrusts() {
        // The switch was turned on and the reload failed: last-good still runs a config with no trusted-Wi-Fi rule, so
        // its home traffic goes through WireGuard and there is no pause to report, whatever the saved setup says.
        assertNull(decide(on = true, runningPause = false))
        // The saved setting off is no pause either, even where a config carrying the rule is the one running.
        assertNull(decide(on = false, runningPause = true))
        assertEquals(Compiler.TRUSTED_WIFI, decide(on = true, runningPause = true))
    }

    @Test fun noFineOrNoBackgroundIsNull() {
        assertNull(decide(fine = false, background = true))
        assertNull(decide(fine = true, background = false))
        assertNull(decide(fine = false, background = false))
    }

    @Test fun locationOffIsNull() {
        assertNull(decide(locationOn = false))
    }

    @Test fun aNameFromThePreviousNetworkIsNotTrusted() {
        assertNull(decide(seen = seenWifi(100L, "Home Wi-Fi"), current = 200L))
        assertNull(decide(seen = seenWifi(100L, "Home Wi-Fi"), current = null))
    }

    @Test fun lossClearsAtOnce() {
        assertNull(decide(seen = null, current = 100L))
        assertNull(decide(seen = null, current = null))
    }

    @Test fun emptyListIsNull() {
        assertNull(decide(names = emptyList()))
    }

    @Test fun noLocalNetworkGrantIsNull() {
        assertNull(decide(lan = false))
    }

    @Test fun anotherPeerRunningIsNull() {
        assertNull(decide(samePeer = false))
    }

    @Test fun notObservingIsNull() {
        assertNull(decide(observing = false))
    }

    @Test fun locationUnavailableClearsCachedNames() {
        val cached = mapOf(100L to seenWifi(100L, "Home Wi-Fi"))
        assertEquals(cached, WifiTrust.keepSeen(cached, fine = true, background = true, locationOn = true))
        val afterLocationOff = WifiTrust.keepSeen(cached, fine = true, background = true, locationOn = false)
        assertNull(WifiTrust.seenFor(afterLocationOff, 100L))
        assertNull(decide(seen = WifiTrust.seenFor(afterLocationOff, 100L), current = 100L))
        assertNull(WifiTrust.seenFor(WifiTrust.keepSeen(cached, fine = false, background = true, locationOn = true), 100L))
        assertNull(WifiTrust.seenFor(WifiTrust.keepSeen(cached, fine = true, background = false, locationOn = true), 100L))
    }

    @Test fun aNameSeenOnAnotherNetworkThanTheOneInUseIsNotTrusted() {
        val byNetwork = mapOf(100L to seenWifi(100L, "Home Wi-Fi"), 200L to seenWifi(200L, "Guest Wi-Fi"))
        val otherWifi = WifiTrust.currentWifi(app.unbraid.data.WIFI, 200L)
        assertNull(decide(seen = WifiTrust.seenFor(byNetwork, otherWifi), current = otherWifi))
        val mobile = WifiTrust.currentWifi(app.unbraid.data.MOBILE, 100L)
        assertNull(decide(seen = WifiTrust.seenFor(byNetwork, mobile), current = mobile))
        val unseen = WifiTrust.currentWifi(app.unbraid.data.WIFI, 300L)
        assertNull(decide(seen = WifiTrust.seenFor(byNetwork, unseen), current = unseen))
        val homeWifi = WifiTrust.currentWifi(app.unbraid.data.WIFI, 100L)
        assertEquals(Compiler.TRUSTED_WIFI, decide(seen = WifiTrust.seenFor(byNetwork, homeWifi), current = homeWifi))
    }

    @Test fun servedOnTheNetworkItWasDecidedOn() {
        assertEquals(marker, WifiTrust.served(marker, 100L, 100L))
    }

    @Test fun servedIsNullOnAnotherNetwork() {
        // The phone moved on and the reader's refresh has not run yet: the engine reads no stale pause.
        assertNull(WifiTrust.served(marker, 100L, 200L))
        assertEquals(marker, WifiTrust.served(marker, 200L, 200L))
    }

    @Test fun servedIsNullWithoutBothNetworkHandles() {
        assertNull(WifiTrust.served(marker, null, 100L))
        assertNull(WifiTrust.served(marker, 100L, null))
        assertNull(WifiTrust.served(marker, null, null))
    }

    @Test fun nothingTrustedIsNeverServed() {
        assertNull(WifiTrust.served(null, 100L, 100L))
        assertNull(WifiTrust.served(null, null, null))
    }

    @Test fun leavingATrustedWifiResets() {
        assertTrue(WifiTrust.resetDueAfter(marker, 100L, null, 200L, true, false))
        assertTrue(WifiTrust.resetDueAfter(marker, 100L, marker, 300L, true, false))
    }

    @Test fun leavingOntoMobileDataNeedsReset() {
        val mobile = WifiTrust.currentWifi(app.unbraid.data.MOBILE, 200L)
        assertTrue(WifiTrust.resetDueAfter(marker, 100L, null, mobile, true, false))
    }

    @Test fun leavingViaNoNetworkStillOwesExactlyOneReset() {
        val lost = WifiTrust.resetDueAfter(marker, 100L, null, null, true, false)
        assertTrue(lost)
        val arrived = WifiTrust.resetDueAfter(null, null, null, 200L, true, lost)
        assertTrue(WifiTrust.payReset(arrived, markerServed = true, live = true))
        // After successful payment, further untrusted changes owe nothing.
        val paid = WifiTrust.resetDueAfter(null, 200L, null, 300L, false, false)
        assertFalse(paid)
        assertFalse(WifiTrust.payReset(paid, markerServed = true, live = true))
    }

    @Test fun trustingAgainBeforeDeliveryDoesNotCancelTheReset() {
        val due = WifiTrust.resetDueAfter(marker, 100L, null, null, true, false)
        val returned = WifiTrust.resetDueAfter(null, null, marker, 200L, true, due)
        assertTrue(WifiTrust.payReset(returned, markerServed = true, live = true))
    }

    @Test fun arrivingNeedsNoReset() {
        assertFalse(WifiTrust.resetDueAfter(null, null, marker, 100L, true, false))
        assertFalse(WifiTrust.resetDueAfter(null, 200L, marker, 100L, true, false))
    }

    @Test fun anotherTrustedNetworkResets() {
        assertTrue(WifiTrust.resetDueAfter(marker, 100L, marker, 200L, true, false))
        assertFalse(WifiTrust.resetDueAfter(marker, 100L, marker, 100L, true, false))
    }

    @Test fun untrustedToUntrustedNeedsNoReset() {
        assertFalse(WifiTrust.resetDueAfter(null, null, null, null, true, false))
        assertFalse(WifiTrust.resetDueAfter(null, 100L, null, 200L, true, false))
        assertFalse(WifiTrust.resetDueAfter(null, null, null, 100L, true, false))
    }

    @Test fun switchingOffWhileTrustedResets() {
        assertTrue(WifiTrust.resetDueAfter(marker, 100L, null, 100L, true, false))
    }

    @Test fun aFreshEngineThatReadTheMarkerIsReset() {
        assertTrue(WifiTrust.payReset(due = true, markerServed = true, live = true))
    }

    @Test fun anEngineThatNeverReadTheMarkerIsNotReset() {
        // Nothing was opened straight to home, so there is nothing old to drop.
        assertFalse(WifiTrust.resetDueAfter(marker, 100L, null, 200L, false, false))
        assertFalse(WifiTrust.payReset(due = true, markerServed = false, live = true))
    }

    @Test fun aReplacementEngineOwesNoOldReset() {
        assertTrue(WifiTrust.resetDueAfter(marker, 100L, null, null, true, false))
        // Replacement clears both flags, even if the new engine later reads a marker.
        val due = WifiTrust.resetDueAfter(null, null, marker, 200L, false, false)
        assertFalse(WifiTrust.payReset(due, markerServed = true, live = true))
    }

    @Test fun noResetWhileStopping() {
        // A Stop or a revoke on its way takes the engine with it, and a downgraded phase is no engine to reset.
        val due = WifiTrust.resetDueAfter(marker, 100L, null, null, true, false)
        assertFalse(WifiTrust.payReset(due, markerServed = true, live = false))
        assertTrue(WifiTrust.resetDueAfter(null, null, null, null, true, due))
    }

    @Test fun anOpenWifiIsNeverTrusted() {
        assertFalse(WifiTrust.secured(WifiInfo.SECURITY_TYPE_OPEN))
        assertNull(decide(seen = WifiTrust.Seen(100L, "Home Wi-Fi")))
        assertNull(decide(seen = WifiTrust.Seen(100L, "Home Wi-Fi", WifiTrust.secured(WifiInfo.SECURITY_TYPE_OPEN))))
    }

    @Test fun anEnhancedOpenWifiIsNeverTrusted() {
        assertFalse(WifiTrust.secured(WifiInfo.SECURITY_TYPE_OWE))
        assertNull(decide(seen = WifiTrust.Seen(100L, "Home Wi-Fi", WifiTrust.secured(WifiInfo.SECURITY_TYPE_OWE))))
    }

    @Test fun anUnknownSecurityIsNeverTrusted() {
        assertFalse(WifiTrust.secured(WifiInfo.SECURITY_TYPE_UNKNOWN))
        assertFalse(WifiTrust.secured(WifiInfo.SECURITY_TYPE_WEP))
        assertFalse(WifiTrust.secured(WifiInfo.SECURITY_TYPE_OSEN))
        assertFalse(WifiTrust.secured(999))
        assertNull(decide(seen = WifiTrust.Seen(100L, "Home Wi-Fi", WifiTrust.secured(WifiInfo.SECURITY_TYPE_UNKNOWN))))
    }

    @Test fun aPasswordWifiIsTrusted() {
        for (type in listOf(
            WifiInfo.SECURITY_TYPE_PSK,
            WifiInfo.SECURITY_TYPE_SAE,
            WifiInfo.SECURITY_TYPE_EAP,
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT,
            WifiInfo.SECURITY_TYPE_WAPI_PSK,
            WifiInfo.SECURITY_TYPE_WAPI_CERT,
            WifiInfo.SECURITY_TYPE_DPP,
        )) {
            assertTrue(WifiTrust.secured(type))
            assertEquals(Compiler.TRUSTED_WIFI, decide(seen = WifiTrust.Seen(100L, "Home Wi-Fi", WifiTrust.secured(type))))
        }
    }
}
