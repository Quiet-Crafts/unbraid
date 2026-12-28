package app.unbraid

import app.unbraid.data.MOBILE
import app.unbraid.data.WIFI
import app.unbraid.ui.TRUSTED_WIFI_COPIED_NOTE
import app.unbraid.ui.TRUSTED_WIFI_LEAD
import app.unbraid.ui.TRUSTED_WIFI_LOCATION_NOTE
import app.unbraid.ui.TRUSTED_WIFI_REMINDER_NOTE
import app.unbraid.ui.TRUSTED_WIFI_VPN_STAYS
import app.unbraid.ui.Tone
import app.unbraid.ui.TrustedWifiAction
import app.unbraid.ui.TrustedWifiInput
import app.unbraid.ui.TrustedWifiKind
import app.unbraid.ui.addCurrentWifi
import app.unbraid.ui.cleanWifiName
import app.unbraid.ui.resolvePageWifi
import app.unbraid.ui.trustedWifiCard
import app.unbraid.ui.trustedWifiRow
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.WifiStatus
import app.unbraid.vpn.WifiTrust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure state and wording choices for the Trusted Wi-Fi settings page (Option D, frames D1-D13). */
class TrustedWifiTextsTest {
    private val homeList = listOf("Home-5G", "Home-2.4")

    /** The line on the card, and all that its ⓘ says. */
    private fun app.unbraid.ui.TrustedWifiCard.said() = body to info!!.let { (listOf(it.lead) + it.points).joinToString(" ") }

    private fun ready(
        on: Boolean = true,
        trusted: List<String> = homeList,
        fine: Boolean = true,
        background: Boolean = true,
        locationOn: Boolean = true,
        showLocalNetwork: Boolean = false,
        localNetwork: Boolean = true,
        vpnOn: Boolean = true,
        wifiStatus: WifiStatus = WifiStatus(paused = true, wifi = true, name = "Home-5G", secure = true),
        mobile: Boolean = false,
    ) = TrustedWifiInput(on, trusted, fine, background, locationOn, showLocalNetwork, localNetwork, vpnOn, wifiStatus, mobile)

    @Test fun offStateShowsWarningBeforeOptIn() {
        val input = ready(on = false, fine = false, background = false, locationOn = false, vpnOn = false)
        val c = trustedWifiCard(input)
        assertEquals(TrustedWifiKind.Off, c.kind)
        assertEquals("BEFORE YOU TURN IT ON", c.label)
        assertEquals(Tone.Idle, c.tone)
        assertEquals(TRUSTED_WIFI_LEAD, c.headline)
        assertEquals(TRUSTED_WIFI_VPN_STAYS, c.body)
        assertTrue(c.checks.isEmpty())
        assertNull(c.action)
        assertTrue(TRUSTED_WIFI_LOCATION_NOTE.contains("Allow all the time"))
        assertTrue(TRUSTED_WIFI_REMINDER_NOTE.contains("background"))
        assertTrue(TRUSTED_WIFI_COPIED_NOTE.contains("copy a trusted Wi-Fi name"))
        assertEquals("Off" to false, trustedWifiRow(input))
    }

    @Test fun needsPreciseLocation() {
        val c = trustedWifiCard(ready(trusted = emptyList(), fine = false, background = false, locationOn = true, wifiStatus = WifiStatus(wifi = true)))
        assertEquals(TrustedWifiKind.NeedsPrecise, c.kind)
        assertEquals("HOME TUNNEL STAYS ON", c.label)
        assertEquals(Tone.Warn, c.tone)
        assertEquals("Precise location isn't allowed yet", c.headline)
        assertEquals("Never pauses without it" to "unbraid can't read the Wi-Fi name without it, so it never pauses.", c.said())
        assertEquals(3, c.checks.size)
        assertFalse(c.checks[0].done)
        assertFalse(c.checks[1].done)
        assertEquals("Only on Android's own settings page", c.checks[1].sub)
        assertTrue(c.checks[2].done)
        assertEquals(TrustedWifiAction.PreciseLocation, c.action)
        assertEquals("Allow precise location", c.action?.label)
        assertFalse(c.action!!.external)
    }

    @Test fun needsAllowAllTheTimeDuringSetupAndWhenDowngraded() {
        val setup = trustedWifiCard(ready(trusted = emptyList(), fine = true, background = false, locationOn = true, wifiStatus = WifiStatus(wifi = true)))
        assertEquals(TrustedWifiKind.NeedsBackgroundSetup, setup.kind)
        assertEquals("HOME TUNNEL STAYS ON", setup.label)
        assertEquals(Tone.Warn, setup.tone)
        assertEquals("One more step in Android settings", setup.headline)
        assertEquals("Android offers Allow all the time only on its own settings page. Choose it there, then come back.", setup.body)
        assertEquals(TrustedWifiAction.BackgroundLocation, setup.action)
        assertEquals("Allow all the time", setup.action?.label)
        assertTrue(setup.action!!.external)
        assertTrue(setup.checks[0].done)
        assertFalse(setup.checks[1].done)
        assertEquals("Only on Android's own settings page", setup.checks[1].sub)

        val downgraded = trustedWifiCard(ready(trusted = homeList, fine = true, background = false, locationOn = true, wifiStatus = WifiStatus(wifi = true)))
        assertEquals(TrustedWifiKind.NeedsBackgroundDowngraded, downgraded.kind)
        assertEquals("HOME TUNNEL STAYS ON", downgraded.label)
        assertEquals(Tone.Warn, downgraded.tone)
        assertEquals("Location is allowed only while using the app", downgraded.headline)
        assertEquals("Never pauses with this setting" to "unbraid can't read the Wi-Fi name in the background, so it never pauses.", downgraded.said())
        assertEquals(TrustedWifiAction.BackgroundLocation, downgraded.action)
    }

    @Test fun locationSwitchedOff() {
        val c = trustedWifiCard(ready(locationOn = false, wifiStatus = WifiStatus(wifi = true)))
        assertEquals(TrustedWifiKind.LocationOff, c.kind)
        assertEquals("HOME TUNNEL STAYS ON", c.label)
        assertEquals(Tone.Warn, c.tone)
        assertEquals("Location is switched off", c.headline)
        assertEquals("Never pauses while location is off" to "Android hides the Wi-Fi name while location is off, so unbraid never pauses.", c.said())
        assertEquals(3, c.checks.size)
        assertTrue(c.checks[0].done)
        assertTrue(c.checks[1].done)
        assertNull(c.checks[1].sub)
        assertFalse(c.checks[2].done)
        assertEquals(TrustedWifiAction.LocationOn, c.action)
        assertEquals("Turn on location", c.action?.label)
        assertTrue(c.action!!.external)
    }

    @Test fun needsLocalNetworkOnlyOnAndroid17() {
        val c = trustedWifiCard(ready(showLocalNetwork = true, localNetwork = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertEquals(TrustedWifiKind.NeedsLocalNetwork, c.kind)
        assertEquals("HOME TUNNEL STAYS ON", c.label)
        assertEquals(Tone.Warn, c.tone)
        assertEquals("Local network access isn't allowed yet", c.headline)
        assertEquals(4, c.checks.size)
        assertTrue(c.checks[0].done)
        assertTrue(c.checks[1].done)
        assertTrue(c.checks[2].done)
        assertEquals("Local network access", c.checks[3].title)
        assertFalse(c.checks[3].done)
        assertEquals(TrustedWifiAction.LocalNetwork, c.action)
        assertEquals("Allow local network", c.action?.label)
        assertFalse(c.action!!.external)

        // Below Android 17 (showLocalNetwork = false) the local-network check never blocks.
        val older = trustedWifiCard(ready(showLocalNetwork = false, localNetwork = false))
        assertEquals(TrustedWifiKind.Paused, older.kind)
    }

    @Test fun vpnOffShowsD13OnlyAfterPermissionProblemsAreResolved() {
        val c = trustedWifiCard(ready(vpnOn = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Office-Guest", secure = true)))
        assertEquals(TrustedWifiKind.VpnOff, c.kind)
        assertEquals("UNBRAID IS OFF", c.label)
        assertEquals(Tone.Idle, c.tone)
        assertEquals("Nothing is routed right now", c.headline)
        assertEquals("Home tunnel off. List kept." to "The Home tunnel isn't running. Your trusted Wi-Fi list is kept for when you connect.", c.said())
        assertTrue(c.checks.isEmpty())
        assertNull(c.action)

        // A first-time user must be able to complete the permission steps before connecting.
        for ((input, kind, action) in listOf(
            Triple(ready(vpnOn = false, fine = false), TrustedWifiKind.NeedsPrecise, TrustedWifiAction.PreciseLocation),
            Triple(ready(vpnOn = false, trusted = emptyList(), background = false), TrustedWifiKind.NeedsBackgroundSetup, TrustedWifiAction.BackgroundLocation),
            Triple(ready(vpnOn = false, background = false), TrustedWifiKind.NeedsBackgroundDowngraded, TrustedWifiAction.BackgroundLocation),
            Triple(ready(vpnOn = false, locationOn = false), TrustedWifiKind.LocationOff, TrustedWifiAction.LocationOn),
            Triple(ready(vpnOn = false, showLocalNetwork = true, localNetwork = false), TrustedWifiKind.NeedsLocalNetwork, TrustedWifiAction.LocalNetwork),
        )) {
            assertEquals(kind, trustedWifiCard(input).kind)
            assertEquals(action, trustedWifiCard(input).action)
            assertTrue(trustedWifiRow(input).second)
        }
        assertEquals("On · 2 networks" to false, trustedWifiRow(ready(vpnOn = false)))
    }

    @Test fun emptyTrustedListNamesCurrentWifiWhenKnown() {
        val onWifi = trustedWifiCard(ready(trusted = emptyList(), wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertEquals(TrustedWifiKind.EmptyList, onWifi.kind)
        assertEquals("HOME TUNNEL IN USE", onWifi.label)
        assertEquals(Tone.Idle, onWifi.tone)
        assertEquals("No trusted Wi-Fi yet", onWifi.headline)
        assertEquals("You're on Home-5G. Add it below to trust it.", onWifi.body)
        assertNull(onWifi.action)

        val onMobile = trustedWifiCard(ready(trusted = emptyList(), wifiStatus = WifiStatus(paused = false, wifi = false, name = null), mobile = true))
        assertEquals(TrustedWifiKind.EmptyList, onMobile.kind)
        assertEquals("No trusted Wi-Fi yet", onMobile.headline)
        assertFalse(onMobile.body.contains("null"))
    }

    @Test fun pausedOnTrustedWifi() {
        val c = trustedWifiCard(ready(wifiStatus = WifiStatus(paused = true, wifi = true, name = "Home-5G", secure = true)))
        assertEquals(TrustedWifiKind.Paused, c.kind)
        assertEquals("HOME TUNNEL PAUSED", c.label)
        assertEquals(Tone.Good, c.tone)
        assertEquals("On Home-5G", c.headline)
        assertEquals("Home is reached outside the tunnel" to "Home devices are reached directly. This traffic counts as Direct in Stats. The rest of the VPN stays on.", c.said())
        assertTrue(c.checks.isEmpty())
        assertNull(c.action)
    }

    @Test fun openWifiExplainsRefusalWithoutFixButtonAndDisablesAdd() {
        val listedOpen = ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = false))
        val cListed = trustedWifiCard(listedOpen)
        assertEquals(TrustedWifiKind.OpenWifi, cListed.kind)
        assertEquals("HOME TUNNEL STAYS ON", cListed.label)
        assertEquals(Tone.Warn, cListed.tone)
        assertEquals("This Wi-Fi isn't secure enough", cListed.headline)
        assertEquals("No pause on open or WEP Wi-Fi" to "unbraid never pauses on open or WEP Wi-Fi. Another network could copy this one's name.", cListed.said())
        assertTrue(cListed.checks.isEmpty())
        assertNull(cListed.action)
        assertEquals("This Wi-Fi isn't secure enough" to true, trustedWifiRow(listedOpen))
        val addListed = addCurrentWifi(listedOpen)
        assertFalse(addListed.enabled)
        assertEquals("This Wi-Fi isn't secure enough", addListed.reason)

        val currentOpen = ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = "Cafe-Free", secure = false))
        val cCurrent = trustedWifiCard(currentOpen)
        assertEquals(TrustedWifiKind.OpenWifi, cCurrent.kind)
        assertEquals("This Wi-Fi isn't secure enough", cCurrent.headline)
        assertNull(cCurrent.action)
        assertEquals("On · 2 networks" to false, trustedWifiRow(currentOpen))
        val addCurrent = addCurrentWifi(currentOpen)
        assertFalse(addCurrent.enabled)
        assertEquals("This Wi-Fi isn't secure enough", addCurrent.reason)

        val emptyOpen = ready(trusted = emptyList(), wifiStatus = WifiStatus(paused = false, wifi = true, name = "Cafe-Free", secure = false))
        assertEquals(TrustedWifiKind.OpenWifi, trustedWifiCard(emptyOpen).kind)
        assertEquals("On · No trusted Wi-Fi yet" to false, trustedWifiRow(emptyOpen))
        assertEquals("This Wi-Fi isn't secure enough", addCurrentWifi(emptyOpen).reason)

        val offOpen = ready(vpnOn = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Cafe-Free", secure = false))
        assertEquals(TrustedWifiKind.VpnOff, trustedWifiCard(offOpen).kind)
        assertFalse(addCurrentWifi(offOpen).enabled)
        assertEquals("This Wi-Fi isn't secure enough", addCurrentWifi(offOpen).reason)
    }

    @Test fun otherWifiMobileDataAndNoNetwork() {
        val other = trustedWifiCard(ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = "Office-Guest", secure = true)))
        assertEquals(TrustedWifiKind.OtherWifi, other.kind)
        assertEquals("HOME TUNNEL IN USE", other.label)
        assertEquals(Tone.Idle, other.tone)
        assertEquals("Office-Guest isn't on your list", other.headline)
        assertEquals("Home goes through the tunnel, as everywhere else.", other.body)
        assertNull(other.action)

        val mobile = trustedWifiCard(ready(wifiStatus = WifiStatus(paused = false, wifi = false, name = null), mobile = true))
        assertEquals(TrustedWifiKind.MobileData, mobile.kind)
        assertEquals("HOME TUNNEL IN USE", mobile.label)
        assertEquals(Tone.Idle, mobile.tone)
        assertEquals("Mobile data", mobile.headline)
        assertEquals("Home goes through the tunnel.", mobile.body)
        assertNull(mobile.action)

        val offline = trustedWifiCard(ready(wifiStatus = WifiStatus(paused = false, wifi = false, name = null), mobile = false))
        assertEquals(TrustedWifiKind.NoNetwork, offline.kind)
        assertEquals("NO NETWORK", offline.label)
        assertEquals(Tone.Idle, offline.tone)
        assertEquals("No connection right now", offline.headline)
        assertEquals("Home goes through the tunnel once you're back online.", offline.body)
        assertNull(offline.action)
    }

    @Test fun cantVerifyWhenSsidMissingOrSecuredTrustedWifiNotPaused() {
        val unknown = trustedWifiCard(ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = null)))
        assertEquals(TrustedWifiKind.CantVerify, unknown.kind)
        assertEquals("HOME TUNNEL STAYS ON", unknown.label)
        assertEquals(Tone.Warn, unknown.tone)
        assertEquals("Can't verify this Wi-Fi", unknown.headline)
        assertEquals("Not sure, so not paused" to "Android didn't give a Wi-Fi name, or the connection is changing. unbraid pauses only when it is sure.", unknown.said())
        assertEquals(3, unknown.checks.size)
        assertTrue(unknown.checks.all { it.done })
        assertEquals(TrustedWifiAction.CheckAgain, unknown.action)
        assertEquals("Check again", unknown.action?.label)

        // Secured Wi-Fi with a trusted name that isn't paused yet (e.g. changing connection): never claim it isn't listed.
        val settling = trustedWifiCard(ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertEquals(TrustedWifiKind.CantVerify, settling.kind)
        assertEquals("Can't verify this Wi-Fi", settling.headline)
    }

    @Test fun addButtonReasonsCoverEveryState() {
        val canAdd = addCurrentWifi(ready(trusted = emptyList(), wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertTrue(canAdd.enabled)
        assertEquals("Add the Wi-Fi I'm on now · Home-5G", canAdd.label)
        assertEquals("Home-5G", canAdd.addName)
        assertNull(canAdd.reason)

        val spaced = addCurrentWifi(ready(trusted = listOf("Home Garage"), wifiStatus = WifiStatus(paused = false, wifi = true, name = "  Home Garage ", secure = true)))
        assertTrue(spaced.enabled)
        assertEquals("  Home Garage ", spaced.addName)

        val canAddWhileVpnOff = addCurrentWifi(ready(vpnOn = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Office-Guest", secure = true)))
        assertTrue(canAddWhileVpnOff.enabled)
        assertEquals("Add the Wi-Fi I'm on now · Office-Guest", canAddWhileVpnOff.label)
        assertEquals("Office-Guest", canAddWhileVpnOff.addName)
        assertNull(canAddWhileVpnOff.reason)

        val already = addCurrentWifi(ready(wifiStatus = WifiStatus(paused = true, wifi = true, name = "Home-5G", secure = true)))
        assertFalse(already.enabled)
        assertEquals("Add the Wi-Fi I'm on now", already.label)
        assertEquals("Already trusted", already.reason)

        val notWifi = addCurrentWifi(ready(wifiStatus = WifiStatus(paused = false, wifi = false, name = null)))
        assertFalse(notWifi.enabled)
        assertEquals("Not on Wi-Fi", notWifi.reason)

        val unreadable = addCurrentWifi(ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = null)))
        assertFalse(unreadable.enabled)
        assertEquals("Can't read the Wi-Fi name", unreadable.reason)

        val openWifi = addCurrentWifi(ready(trusted = emptyList(), wifiStatus = WifiStatus(paused = false, wifi = true, name = "Cafe-Free", secure = false)))
        assertFalse(openWifi.enabled)
        assertEquals("This Wi-Fi isn't secure enough", openWifi.reason)

        val noFine = addCurrentWifi(ready(fine = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertFalse(noFine.enabled)
        assertEquals("Can't read the Wi-Fi name", noFine.reason)

        val noBg = addCurrentWifi(ready(background = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertFalse(noBg.enabled)
        assertEquals("Can't read the Wi-Fi name", noBg.reason)

        val locOff = addCurrentWifi(ready(locationOn = false, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true)))
        assertFalse(locOff.enabled)
        assertEquals("Can't read the Wi-Fi name", locOff.reason)
    }

    @Test fun pageReaderPicksActiveWifiNotFirstSeen() {
        val seen = mapOf(
            100L to WifiTrust.Seen(100L, "Other-Wifi", secure = true),
            200L to WifiTrust.Seen(200L, "Home-5G", secure = true),
            300L to WifiTrust.Seen(300L, "Cafe-Free", secure = false),
        )

        // When our VPN tracks an underlying network, pick that handle only.
        assertEquals(
            WifiStatus(wifi = true, name = "Home-5G", secure = true),
            resolvePageWifi(AutoSwitch.Net(WIFI, 200L), activeHandle = 100L, activeIsWifi = true, activeUnknown = false, seen = seen),
        )
        val unseenVpnWifi = resolvePageWifi(AutoSwitch.Net(WIFI, 999L), activeHandle = 100L, activeIsWifi = true, activeUnknown = false, seen = seen)
        assertEquals(WifiStatus(wifi = true, name = null, secure = false), unseenVpnWifi)
        assertEquals("Can't read the Wi-Fi name", addCurrentWifi(ready(vpnOn = false, wifiStatus = unseenVpnWifi)).reason)

        assertEquals(
            WifiStatus(wifi = false),
            resolvePageWifi(AutoSwitch.Net(MOBILE, 400L), activeHandle = 100L, activeIsWifi = true, activeUnknown = false, seen = seen),
        )

        // When the VPN is off, use activeNetwork only if it is Wi-Fi; never grab an arbitrary seen network under another VPN.
        assertEquals(
            WifiStatus(wifi = true, name = "Home-5G", secure = true),
            resolvePageWifi(null, activeHandle = 200L, activeIsWifi = true, activeUnknown = false, seen = seen),
        )
        val openActive = resolvePageWifi(null, activeHandle = 300L, activeIsWifi = true, activeUnknown = false, seen = seen)
        assertEquals(WifiStatus(wifi = true, name = "Cafe-Free", secure = false), openActive)
        assertEquals("This Wi-Fi isn't secure enough", addCurrentWifi(ready(vpnOn = false, wifiStatus = openActive)).reason)

        val underOtherVpn = resolvePageWifi(null, activeHandle = 500L, activeIsWifi = false, activeUnknown = true, seen = seen)
        assertEquals(WifiStatus(wifi = true, name = null, secure = false), underOtherVpn)
        assertEquals("Can't read the Wi-Fi name", addCurrentWifi(ready(vpnOn = false, wifiStatus = underOtherVpn)).reason)

        val onMobileOff = resolvePageWifi(null, activeHandle = 500L, activeIsWifi = false, activeUnknown = false, seen = seen)
        assertEquals(WifiStatus(wifi = false), onMobileOff)
        assertEquals("Not on Wi-Fi", addCurrentWifi(ready(vpnOn = false, wifiStatus = onMobileOff)).reason)
    }

    @Test fun settingsRowSummarisesStateAndFlagsProblems() {
        assertEquals("Off" to false, trustedWifiRow(ready(on = false)))
        assertEquals("Precise location isn't allowed" to true, trustedWifiRow(ready(fine = false)))
        assertEquals("Needs Allow all the time" to true, trustedWifiRow(ready(background = false)))
        assertEquals("Location is switched off" to true, trustedWifiRow(ready(locationOn = false)))
        assertEquals("Local network access isn't allowed" to true, trustedWifiRow(ready(showLocalNetwork = true, localNetwork = false)))
        assertEquals("Paused on Home-5G" to false, trustedWifiRow(ready(wifiStatus = WifiStatus(paused = true, wifi = true, name = "Home-5G", secure = true))))
        assertEquals("On · No trusted Wi-Fi yet" to false, trustedWifiRow(ready(trusted = emptyList(), wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = true))))
        assertEquals("This Wi-Fi isn't secure enough" to true, trustedWifiRow(ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = "Home-5G", secure = false))))
        assertEquals("Can't verify this Wi-Fi" to true, trustedWifiRow(ready(wifiStatus = WifiStatus(paused = false, wifi = true, name = null))))
        assertEquals("On · 1 network" to false, trustedWifiRow(ready(trusted = listOf("Home-5G"), wifiStatus = WifiStatus(paused = false, wifi = false), mobile = true)))
        assertEquals("On · 1 network" to false, trustedWifiRow(ready(trusted = listOf("Home-5G"), wifiStatus = WifiStatus(paused = false, wifi = false), mobile = false)))
        assertEquals("On · 2 networks" to false, trustedWifiRow(ready(trusted = homeList, wifiStatus = WifiStatus(paused = false, wifi = true, name = "Office-Guest", secure = true))))
        assertEquals("On · 2 networks" to false, trustedWifiRow(ready(vpnOn = false, wifiStatus = WifiStatus())))
    }

    @Test fun typedNameKeepsExactSpacesAndRejectsBlankUnknownControlsAndDuplicates() {
        assertNull(cleanWifiName("", homeList))
        assertNull(cleanWifiName("   ", homeList))
        assertNull(cleanWifiName("<unknown ssid>", homeList))
        assertNull(cleanWifiName("Home\n5G", homeList))
        assertNull(cleanWifiName("Home-5G", homeList))
        assertEquals("  Home-5G  ", cleanWifiName("  Home-5G  ", homeList))
        assertNull(cleanWifiName("  Home-5G  ", listOf("  Home-5G  ")))
        assertEquals("home-5g", cleanWifiName("home-5g", homeList))
        assertEquals("  Home Garage ", cleanWifiName("  Home Garage ", homeList))
    }
}
