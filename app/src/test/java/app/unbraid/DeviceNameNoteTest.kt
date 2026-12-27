package app.unbraid

import app.unbraid.data.Home
import app.unbraid.ui.nbDeviceNote
import app.unbraid.ui.tsDeviceNote
import app.unbraid.vpn.NbStatus
import app.unbraid.vpn.TsDevices
import app.unbraid.vpn.TsPeer
import app.unbraid.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DeviceNameNoteTest {
    private val home = Home(
        tailscale = true, tsControlUrl = "https://hs.example.org",
        netbird = true, nbManagementUrl = "https://nb.example.org", nbPrivateKey = "k",
    )
    private val ts = TsDevices.device(TsPeer("pc", "pc", "PC.Lab.Example.", "linux", listOf("100.64.0.1"), true, false, false, false, 0))
    private val nb = NbStatus("running", fqdn = "phone.Mesh.Example.", peers = listOf(NbStatus.Peer("NAS.Mesh.Example.", "100.101.0.7")))
    private val nas = nb.directory()!!.owners.single().devices.single()
    private val vpn = VpnState(VpnState.Phase.On, tsState = "Running", tsSuffix = "lab.example", tsAnnounced = "lab.example", nb = nb)

    @Test fun eachSheetPointsToItsOwnSwitchUntilApproved() {
        val tail = "Device names under lab.example are off. Review Tailscale → Advanced settings. " +
            "Allowing this lets that server answer every name under lab.example."
        val mesh = "Device names under mesh.example are off. Review NetBird → Advanced settings. " +
            "Allowing this lets that server answer every name under mesh.example."
        assertEquals(tail, tsDeviceNote(ts, home, vpn))
        assertEquals(tail, tsDeviceNote(ts, home, vpn.copy(tsSuffix = "old.example")))
        assertEquals(mesh, nbDeviceNote(nas, home, vpn, nb))
        val allowed = home.copy(tsSuffixAllowed = "lab.example")
        assertNull(tsDeviceNote(ts, allowed, vpn))
        assertEquals(mesh, nbDeviceNote(nas, allowed, vpn, nb))
        assertNull(nbDeviceNote(nas, allowed.copy(nbSuffixAllowed = "mesh.example"), vpn, nb))
        assertEquals(mesh, nbDeviceNote(nas, home.copy(nbSuffixAllowed = "old.example"), vpn.copy(nb = nb.copy(fqdn = null)), nb))
    }

    @Test fun onlyAnAvailableSwitchCanBeSuggested() {
        val official = vpn.copy(tsAnnounced = "tail.ts.net", tsSuffix = "tail.ts.net")
        assertNull(tsDeviceNote(ts.copy(dns = "pc.tail.ts.net"), home.copy(tsControlUrl = null), official))
        assertNull(tsDeviceNote(ts, home.copy(tsControlUrl = null), vpn))
        assertNull(tsDeviceNote(ts, home.copy(tailscale = false), vpn))
        assertNull(tsDeviceNote(ts, home, vpn.copy(tsAnnounced = null)))
        for (domain in listOf("netbird.cloud", "netbird.selfhosted", "lab.example")) {
            val live = vpn.copy(nb = nb.copy(fqdn = "phone.$domain"))
            assertNull(nbDeviceNote(nas.copy(dns = "nas.$domain"), home, live, nb))
        }
        assertNull(nbDeviceNote(nas, home.copy(netbird = false), vpn, nb))
        assertNull(nbDeviceNote(nas, home.copy(nbPrivateKey = null), vpn, nb))
        assertNull(nbDeviceNote(nas, home, vpn.copy(nb = nb.copy(fqdn = "phone.other.example")), nb))
    }

    @Test fun theDisplayedNameMustBelongToThatDomain() {
        assertNull(tsDeviceNote(ts.copy(dns = "pc.other.example", sharedFrom = "Ana"), home, vpn))
        assertNull(tsDeviceNote(ts.copy(dns = null), home, vpn))
        assertNull(nbDeviceNote(nas.copy(dns = "nas.othermesh.example"), home, vpn, nb))
        assertEquals(tsDeviceNote(ts, home, vpn), tsDeviceNote(ts.copy(dns = "PC.LAB.EXAMPLE."), home, vpn))
    }

    @Test fun aTrustedParentOnTheOtherNetworkAlreadyCoversTheName() {
        val nested = vpn.copy(tsAnnounced = "lab.mesh.example")
        assertNull(tsDeviceNote(ts.copy(dns = "pc.lab.mesh.example"), home.copy(nbSuffixAllowed = "mesh.example"), nested))
        val live = vpn.copy(nb = nb.copy(fqdn = "phone.mesh.lab.example"))
        assertNull(nbDeviceNote(nas.copy(dns = "nas.mesh.lab.example"), home.copy(tsSuffixAllowed = "lab.example"), live, nb))
    }
}
