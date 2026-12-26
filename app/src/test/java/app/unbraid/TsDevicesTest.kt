package app.unbraid

import app.unbraid.vpn.TsDevice
import app.unbraid.vpn.TsDeviceSlot
import app.unbraid.vpn.TsDevices
import app.unbraid.vpn.TsDirectory
import app.unbraid.vpn.TsGroup
import app.unbraid.vpn.TsOwner
import app.unbraid.vpn.TsPeer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Devices page's model: what a Tailscale status becomes, and how each device is named, found and dated. */
class TsDevicesTest {
    private fun peer(
        id: String, name: String, ips: List<String> = listOf("100.64.0.1"), online: Boolean = false,
        exit: Boolean = false, option: Boolean = false, sharee: Boolean = false, seen: Long = 0,
    ) = TsPeer(id, name, "$name.example.ts.net.", "android", ips, online, exit, option, sharee, seen)

    private fun device(name: String, ipv4: String?, ipv6: String? = null, dns: String? = null, online: Boolean = false, exit: Boolean = false, seen: Long = 0) =
        TsDevice("id-$name", name, dns, ipv4, ipv6, online, exit, seen, "linux")

    @Test fun onlyARunningTailnetHasADirectory() {
        assertEquals(TsDirectory(null, emptyList(), null), TsDevices.directory("Running", null, emptyList(), null))
        listOf(null, "NeedsLogin", "Starting", "Stopped", "NeedsMachineAuth").forEach { state ->
            assertNull(state, TsDevices.directory(state, peer("self", "phone"), listOf(TsGroup("ana", "", listOf(peer("pc", "pc")))), "tail"))
        }
    }

    @Test fun peersAreGroupedByOwnerAndSharedOutNodesHidden() {
        val self = peer("self", "phone", online = true)
        val groups = listOf(
            TsGroup("ana@example.com", "Ana", listOf(
                self, peer("mac", "mac"), peer("pc", "pc", online = true), peer("lent", "lent", sharee = true),
            )),
            TsGroup("", "", listOf(peer("nas", "nas"))),
        )
        val dir = TsDevices.directory("Running", self, groups, "ana.example.ts.net")!!
        // The bigger owner first, its shared-out peer hidden and this phone never one of the others.
        assertEquals(listOf("ana@example.com", "Other devices"), dir.owners.map { it.label })
        assertEquals(listOf("pc", "mac"), dir.owners[0].devices.map { it.name })
        assertEquals("nas", dir.owners[1].devices.single().name)
        assertEquals("phone", dir.self?.name)
        assertEquals(3, dir.others)
        assertEquals(1, dir.online)
        assertEquals("ana.example.ts.net", dir.tailnet)
        assertNull(TsDevices.directory("Running", self, groups, "  ")?.tailnet)
    }

    @Test fun devicesWithoutAnIdAreLeftOut() {
        // Still settling during a change: two peers with no stable id would share a lazy-list key.
        val groups = listOf(TsGroup("ana", "", listOf(peer("", "ghost"), peer("", "ghost"), peer("pc", "pc"), peer("a", "Alpha", option = true))))
        val dir = TsDevices.directory("Running", null, groups, "ana.example.ts.net")!!
        assertEquals(listOf("Alpha", "pc"), dir.owners.single().devices.map { it.name })
        assertEquals(2, dir.others)
        // The exit lists judge by address, not by id: nothing changes there.
        assertEquals(listOf("Alpha"), TsDevices.exitNodes(groups).map { it.name })
        // A self still settling is no self at all.
        assertNull(TsDevices.directory("Running", peer("", "phone"), groups, null)?.self)
    }

    @Test fun aClearWinsOverAnOlderPublish() {
        val slot = TsDeviceSlot()
        val dir = TsDevices.directory("Running", null, listOf(TsGroup("ana", "", listOf(peer("pc", "pc")))), null)!!
        slot.publish(slot.begin(), dir)
        assertEquals(dir, slot.flow.value)
        val old = slot.begin()
        slot.forget() // the engine this list came from is gone
        assertNull(slot.flow.value)
        slot.publish(old, dir) // a callback still converting that engine's status
        assertNull(slot.flow.value)
        val next = slot.begin() // one that began after the clear publishes normally
        slot.publish(next, dir)
        assertEquals(dir, slot.flow.value)
        slot.publish(next, null) // and a current status with nothing to show clears what it shows
        assertNull(slot.flow.value)
    }

    @Test fun anExpiredExitNeedsToSignInEvenIfLastReportedOnline() {
        val exit = peer("pc", "desk", online = true, exit = true, option = true)
        fun exits(p: TsPeer) = TsDevices.exitNodes(listOf(TsGroup("ana", "", listOf(p))))
        val expired = exit.copy(expired = true)
        assertTrue(exits(expired).isEmpty())
        val device = TsDevices.device(expired)
        assertFalse(device.online)
        assertFalse(device.exitOption)
        assertEquals("Needs to sign in again", device.status)
        assertTrue(exits(exit).single().online)
        assertNull(TsDevices.device(exit).status)
    }

    @Test fun exitListIsUnchanged() {
        val groups = listOf(TsGroup("ana", "", listOf(
            // Two addresses: the first is the one the lists use.
            peer("a", "Alpha", ips = listOf("100.64.0.2", "fd7a::2"), option = true, exit = true),
            // No host name: named by its MagicDNS name's first label.
            TsPeer("b", "", "beta.example.ts.net.", "ios", listOf("100.64.0.3"), true, false, true, false, 0),
            // Offers itself but has no address, or has an address but doesn't offer itself.
            peer("c", "carol", ips = emptyList(), option = true),
            peer("d", "Delta", ips = listOf("100.64.0.4")),
        )))
        val nodes = TsDevices.exitNodes(groups)
        assertEquals(listOf("Alpha", "beta"), nodes.map { it.name })
        assertEquals(listOf("100.64.0.2", "100.64.0.3"), nodes.map { it.ip })
        assertEquals(listOf("a", "b"), nodes.map { it.id })
        assertEquals(listOf(true, false), nodes.map { it.inUse })
        // Case-insensitive by name: "Zulu" sorts after "beta", not before it.
        val sorted = TsDevices.exitNodes(listOf(TsGroup("", "", listOf(peer("z", "Zulu", option = true), peer("a", "alpha", option = true)))))
        assertEquals(listOf("alpha", "Zulu"), sorted.map { it.name })
    }

    @Test fun addressesAndNamesAreCleaned() {
        val both = TsDevices.device(TsPeer("p", "", "phone.example.ts.net.", "android", listOf("100.64.0.5", "fd7a::5"), true, false, false, false, 0))
        assertEquals("phone", both.name) // no host name: the MagicDNS name's first label
        assertEquals("phone.example.ts.net", both.dns) // the trailing dot is Tailscale's, not the name's
        assertEquals("100.64.0.5", both.ipv4)
        assertEquals("fd7a::5", both.ipv6)
        val none = TsDevices.device(TsPeer("q", "quiet", "  ", "android", emptyList(), false, false, false, false, 0))
        assertNull(none.dns)
        assertNull(none.ipv4)
        assertNull(none.ipv6)
        assertEquals("quiet", none.name)
    }

    /** A device renamed in the admin console is listed by that name: MagicDNS's first label, not the host name it reports. */
    @Test fun renamedDevicesShowTheirConsoleName() {
        val office = TsPeer("office", "unbraid", "office-phone.example.ts.net.", "android", listOf("100.64.0.20"), true, false, true, false, 0)
        val one = TsPeer("one", "unbraid", "unbraid-1.example.ts.net.", "android", listOf("100.64.0.21"), true, false, true, false, 0)
        val anon = TsPeer("anon", "anonymous", "  ", "android", listOf("100.64.0.22"), true, false, true, false, 0)
        assertEquals("office-phone", TsDevices.device(office).name)
        assertEquals("unbraid-1", TsDevices.device(one).name)
        assertEquals("anonymous", TsDevices.device(anon).name) // no MagicDNS name: the host name it reports
        // The exit lists and the directory read the same names, exits sorted by the one shown.
        val groups = listOf(TsGroup("ana", "", listOf(office, one, anon)))
        assertEquals(listOf("anonymous", "office-phone", "unbraid-1"), TsDevices.exitNodes(groups).map { it.name })
        assertEquals(listOf("anonymous", "office-phone", "unbraid-1"), TsDevices.directory("Running", null, groups, null)!!.owners.single().devices.map { it.name })
    }

    @Test fun searchMatchesNameDnsAndAddresses() {
        val d = device("Pixel", "100.64.0.7", "fd7a::7", "pixel.tail.ts.net")
        assertTrue(TsDevices.matches(d, ""))
        assertTrue(TsDevices.matches(d, "pix"))
        assertTrue(TsDevices.matches(d, "TAIL.TS"))
        assertTrue(TsDevices.matches(d, "0.7"))
        assertTrue(TsDevices.matches(d, "::7"))
        assertFalse(TsDevices.matches(d, "laptop"))
        assertFalse(TsDevices.matches(device("naked", null), "100.64"))
    }

    @Test fun lastSeenReadsInPlainWords() {
        val now = 1_000_000L
        assertNull(TsDevices.seen(0, now)) // Tailscale didn't say: nothing claimed
        assertEquals("seen just now", TsDevices.seen(now, now))
        assertEquals("seen just now", TsDevices.seen(now - 119, now))
        // A clock that went backwards never dates a device in the future.
        assertEquals("seen just now", TsDevices.seen(now + 60, now))
        assertEquals("seen 2 min ago", TsDevices.seen(now - 120, now))
        assertEquals("seen 59 min ago", TsDevices.seen(now - 3_599, now))
        assertEquals("seen 1 h ago", TsDevices.seen(now - 3_600, now))
        assertEquals("seen 47 h ago", TsDevices.seen(now - 47 * 3_600, now))
        assertEquals("seen 2 days ago", TsDevices.seen(now - 48 * 3_600, now))
    }

    @Test fun checkingOneChunkStopsAtTheTarget() {
        val target = device("desk", "100.64.0.2").copy(canReceiveFiles = true)
        val devices = object : AbstractList<TsDevice>() {
            override val size = 2
            override fun get(index: Int) = if (index == 0) target else error("Read past the target")
        }
        val dir = TsDirectory(null, listOf(TsOwner("ana", devices)), null)
        assertEquals(target, TsDevices.sendTarget(dir, target.id))
    }

    /** Sending follows Tailscale's own verdict (canReceiveFiles); this phone, shared-out and id-less peers are never targets. */
    @Test fun taildropEligibilityFollowsCanReceiveFiles() {
        fun p(id: String, name: String, can: Boolean, sharee: Boolean = false) = TsPeer(id, name, "$name.example.ts.net.", "linux", listOf("100.64.0.9"), true, false, false, sharee, 0, can)
        assertFalse(peer("x", "x").canReceiveFiles) // unknown reads false
        val self = p("self", "phone", true)
        val groups = listOf(
            TsGroup("ana", "", listOf(self, p("own", "own", true), p("off", "off", false), p("lent", "lent", true, sharee = true), p("", "noid", true))),
            TsGroup("bob", "", listOf(p("granted", "granted", true), p("tagged", "tagged", true), p("nogrant", "nogrant", false))),
        )
        val dir = TsDevices.directory("Running", self, groups, null)!!
        assertEquals(setOf("own", "granted", "tagged"), TsDevices.sendTargets(dir).map { it.id }.toSet())
        assertEquals("own", TsDevices.sendTarget(dir, "own")?.id)
        listOf("self", "off", "lent", "", "nogrant", "missing").forEach { assertNull(it, TsDevices.sendTarget(dir, it)) }
        // A stale engine's list: nothing is a target once the directory is forgotten, and a clear wins over an old publish.
        val slot = TsDeviceSlot()
        slot.publish(slot.begin(), dir)
        assertEquals("own", TsDevices.sendTarget(slot.flow.value, "own")?.id)
        val old = slot.begin(); slot.forget(); slot.publish(old, dir)
        assertNull(TsDevices.sendTarget(slot.flow.value, "own"))
        assertTrue(TsDevices.sendTargets(null).isEmpty())
        // Devices and exits keep listing as before.
        assertEquals(5, dir.others)
    }
}
