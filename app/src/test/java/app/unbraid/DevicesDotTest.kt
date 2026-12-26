package app.unbraid

import app.unbraid.ui.deviceCanPing
import app.unbraid.ui.deviceDot
import app.unbraid.vpn.TsDevice
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tailscale › Devices: each row's dot follows what Tailscale says; this phone's row is always online. */
class DevicesDotTest {
    private fun device(online: Boolean) = TsDevice("n1", "laptop", null, "100.64.0.9", null, online, exitOption = false, lastSeen = 0, os = "linux")

    @Test fun onlyAnotherDeviceWithAnAddressOffersPing() {
        val d = device(online = true)
        assertFalse(deviceCanPing(d, d.id))
        assertTrue(deviceCanPing(d, "phone"))
        assertFalse(deviceCanPing(d.copy(ipv4 = null), "phone"))
    }

    @Test fun anOnlineDeviceGetsTheOnlineDot() = assertTrue(deviceDot(device(online = true), self = false))

    @Test fun anOfflineDeviceGetsTheOfflineRing() = assertFalse(deviceDot(device(online = false), self = false))

    // Tailscale's own entry for this phone may not carry the online flag; the page only exists while it is connected.
    @Test fun thisPhoneIsAlwaysOnline() = assertTrue(deviceDot(device(online = false), self = true))
}
