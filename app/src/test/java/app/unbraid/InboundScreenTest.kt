package app.unbraid

import app.unbraid.ui.BLOCK_NOTE
import app.unbraid.ui.BLOCK_SHEET
import app.unbraid.ui.INBOUND_SEEN
import app.unbraid.ui.TourStop
import app.unbraid.ui.blockNote
import app.unbraid.ui.debuggingOn
import app.unbraid.ui.inboundHow
import app.unbraid.ui.inboundHub
import app.unbraid.ui.inboundNote
import app.unbraid.ui.inboundRow
import app.unbraid.ui.taildropRow
import app.unbraid.ui.tailscaleHubSub
import app.unbraid.ui.tourBody
import app.unbraid.vpn.InboundState
import app.unbraid.vpn.VpnState.Phase
import app.unbraid.vpn.inboundState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the Tailscale page and the Settings page say of incoming connections. */
class InboundScreenTest {
    private fun row(state: InboundState, reach: Boolean = true, exitNode: Boolean = false, signedIn: Boolean = true, refused: Boolean = false) = inboundRow(reach, exitNode, signedIn, state, refused)
    private val open = "100.64.0.12"

    /** Open is said for the engine's own word alone; every other state of a choice that is on says closed, and why. */
    @Test fun onlyTheEngineSaysOpen() {
        for (phase in Phase.entries) for (address in listOf(null, open)) {
            val state = inboundState(choice = true, saveFailed = false, phase, address, noIpv4 = false)
            val r = row(state)!!
            assertTrue(r.checked)
            assertEquals("$phase $address", phase == Phase.On && address != null, r.sub.startsWith("On · open"))
            assertEquals("$phase $address", r.sub.startsWith("On · open"), r.open) // the address and wireless debugging rows
            assertEquals("$phase $address", !r.sub.startsWith("On · open"), r.sub.startsWith("On · closed"))
            assertEquals("$phase $address", if (state == InboundState.Open) "Connected · devices can reach this phone" else "Connected", inboundHub("Connected", state))
        }
        assertEquals("On · closed for now, waiting for the connection", row(InboundState.Waiting)!!.sub)
        assertEquals("On · closed while unbraid is paused", row(InboundState.Paused)!!.sub)
        assertEquals("On · closed while unbraid is off", row(InboundState.UnbraidOff)!!.sub)
    }

    /** A choice that is off reads off whatever the engine still reports, on both pages. */
    @Test fun offStaysOffOnTheScreen() {
        for (phase in Phase.entries) for (failed in listOf(false, true)) {
            val state = inboundState(choice = false, saveFailed = failed, phase, open, noIpv4 = false)
            val r = row(state)!!
            assertTrue(r.enabled); assertFalse(r.checked); assertFalse(r.open)
            assertEquals(if (failed) "Couldn't save this choice, so it is off for now. If it was on before, it may be on again after a restart." else "Off · devices in your tailnet can't connect to apps here", r.sub)
            assertEquals("Starting", inboundHub("Starting", state))
        }
    }

    /** A phone without an IPv4 address is told so, not to wait: only while connected with the choice on, and never as open. */
    @Test fun aPhoneWithoutIpv4IsToldWhy() {
        val r = row(inboundState(choice = true, saveFailed = false, Phase.On, null, noIpv4 = true))!!
        assertTrue(r.enabled); assertTrue(r.checked); assertFalse(r.open)
        assertEquals("On · closed, this phone has no IPv4 address in your tailnet", r.sub)
        assertEquals("Connected", inboundHub("Connected", InboundState.NoIpv4))
        for (phase in Phase.entries) for (choice in listOf(true, false)) if (phase != Phase.On || !choice)
            assertFalse("$phase $choice", "IPv4" in row(inboundState(choice, saveFailed = false, phase, null, noIpv4 = true))!!.sub)
    }

    /** Settings the engine didn't take keep it closed: the row says that, not to wait, and no other state reads differently for it. */
    @Test fun aChangeThatCouldntBeAppliedIsNotCalledWaiting() {
        val r = row(InboundState.Waiting, refused = true)!!
        assertTrue(r.enabled); assertTrue(r.checked); assertFalse(r.open)
        assertEquals("On · closed, the last change couldn't be applied. See Routes.", r.sub)
        for (state in InboundState.entries - InboundState.Waiting) assertEquals("$state", row(state)!!.sub, row(state, refused = true)!!.sub)
    }

    /** An address that couldn't be saved leaves the choice on: the row never says off beside a switch that is on. */
    @Test fun aFailedSaveOfTheAddressIsWaiting() {
        val r = row(inboundState(choice = true, saveFailed = true, Phase.On, null, noIpv4 = false))!!
        assertTrue(r.checked); assertEquals("On · closed for now, waiting for the connection", r.sub)
    }

    /** Without Reach your tailnet the switch is greyed and says what to do; signed out there is no row, in every state. */
    @Test fun needsReachAndASignIn() {
        for (state in InboundState.entries) {
            val off = row(state, reach = false)!!
            assertFalse(off.enabled); assertFalse(off.checked); assertFalse(off.open)
            assertEquals("Turn on Reach your tailnet first.", off.sub)
            assertEquals("Turn on Reach your tailnet first. An exit node alone isn't enough.", row(state, reach = false, exitNode = true)!!.sub)
            assertNull(row(state, signedIn = false)); assertNull(row(state, reach = false, signedIn = false))
        }
    }

    /** Only a clear on counts: off, missing, other text or a refused read shows no row. */
    @Test fun wirelessDebuggingIsShownOnlyWhenKnown() {
        assertTrue(debuggingOn { "1" })
        for (v in listOf("0", null, "", "true", "2")) assertFalse(debuggingOn { v })
        assertFalse(debuggingOn { throw SecurityException() })
    }

    @Test fun theExampleUsesThePhonesOwnAddress() =
        assertEquals("On the other device, enter this address and the port the app shows, for example 100.64.0.12:8080.", inboundHow(open))

    /** Which of its two addresses takes connections is said all the time the switch is on, the example only while open, nothing while it is off. */
    @Test fun theNoteNamesTheAddressThatTakesConnections() {
        val ipv4 = "In this version, devices connect to this phone's IPv4 address, not its IPv6 address."
        assertEquals("${inboundHow(open)} $ipv4", inboundNote(true, open))
        assertEquals(ipv4, inboundNote(true, null))
        for (address in listOf(null, open)) assertNull(inboundNote(false, address))
    }

    /** The help says both: who sees the phone's tailnet address, whatever its route, and that the address lasts. */
    @Test fun theHelpSaysWhoSeesTheAddress() = assertEquals(
        "While the switch is on, every app on this phone can see the phone's tailnet address, even apps set to Block or Direct. It stays the same on every network and over time, so an app could recognise the phone by it.", INBOUND_SEEN)

    /** The neighbours: files keep their own row, and the Tailscale line of the Settings page keeps its other words. */
    @Test fun theOtherTailscaleLinesAreUnchanged() {
        assertEquals("On · files other devices send arrive in Downloads", taildropRow(true, false, true, true, false)!!.sub)
        assertEquals("Exit node only · Connected", tailscaleHubSub(false, true, "Connected"))
        assertEquals("Off", tailscaleHubSub(false, false, inboundHub("Connected", InboundState.Off)))
    }

    private val blockTexts = mapOf(
        BLOCK_NOTE to "Block: this app can't connect to anything while unbraid is connected. Paused or off, unbraid blocks nothing.",
        BLOCK_SHEET to "Apps here can't connect to anything while unbraid is connected: no connection, no lookup, on no route. Websites here can't be looked up or reached by name in apps that pass through unbraid. Paused or off, unbraid blocks nothing. Assign them in Apps.",
    )

    /** Word for word as in 3.7.4. */
    @Test fun blockReadsAsBeforeWhileTheSwitchIsOff() = blockTexts.forEach { (text, before) -> assertEquals(before, blockNote(text, inbound = false)) }

    @Test fun blockNamesItsExceptionWhileTheSwitchIsOn() = blockTexts.forEach { (text, before) ->
        assertEquals("$before Block has one exception while Let devices reach this phone is on: see its help in Settings, Tailscale.", blockNote(text, inbound = true))
    }

    /** The tour's two sentences about Block: word for word as in 3.7.4, and not absolute while the switch is on. Its other stops never change. */
    @Test fun theTourSaysAtAllOnlyWhileTheSwitchIsOff() {
        val pick = "Tap any app to pick its route. Direct skips the VPN, Block gives it no connection"
        for ((shown, before, after) in listOf(Triple(true, "", " Apps you move show on Routes."), Triple(false, "Show my apps lists them here. ", ""))) {
            assertEquals("$before$pick at all.$after", tourBody(TourStop.AppsList, shown, inbound = false))
            assertEquals("$before$pick.$after", tourBody(TourStop.AppsList, shown, inbound = true))
        }
        for (stop in TourStop.entries - TourStop.AppsList) for (shown in listOf(true, false)) for (on in listOf(true, false)) assertEquals(stop.body, tourBody(stop, shown, on))
    }
}
