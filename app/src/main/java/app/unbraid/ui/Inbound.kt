package app.unbraid.ui

import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import app.unbraid.APP
import app.unbraid.vpn.InboundState
import kotlinx.coroutines.delay

internal const val INBOUND = "Incoming connections"
internal const val INBOUND_SWITCH = "Let devices reach this phone"
internal const val INBOUND_HELP = "Who can connect, and to what"
private const val ADB_WIFI = "adb_wifi_enabled"

/** The switch for incoming connections on the Tailscale page: [enabled] only with Reach your tailnet on, as [TaildropRow]. [open]: the address and wireless debugging are shown too. */
internal class InboundRow(val enabled: Boolean, val checked: Boolean, val sub: String, val open: Boolean = false)

/**
 * [state] is about the saved choice and the engine; the switch shows the choice, and only [InboundState.Open] says open.
 * [refused]: the engine didn't take the settings as they are saved now, so it stays closed until they change.
 */
internal fun inboundRow(reach: Boolean, exitNode: Boolean, signedIn: Boolean, state: InboundState, refused: Boolean): InboundRow? = when {
    !signedIn -> null
    !reach -> InboundRow(false, false, "Turn on Reach your tailnet first." + if (exitNode) " An exit node alone isn't enough." else "")
    else -> when (state) {
        InboundState.Off -> InboundRow(true, false, "Off · devices in your tailnet can't connect to apps here")
        InboundState.SaveFailed -> InboundRow(true, false, "Couldn't save this choice, so it is off for now. If it was on before, it may be on again after a restart.")
        InboundState.Open -> InboundRow(true, true, "On · open to the devices your tailnet allows", open = true)
        InboundState.Waiting -> InboundRow(true, true, if (refused) "On · closed, the last change couldn't be applied. See Routes." else "On · closed for now, waiting for the connection")
        InboundState.NoIpv4 -> InboundRow(true, true, "On · closed, this phone has no IPv4 address in your tailnet")
        InboundState.Paused -> InboundRow(true, true, "On · closed while $APP is paused")
        InboundState.UnbraidOff -> InboundRow(true, true, "On · closed while $APP is off")
    }
}

/** Tailscale's line on the Settings page, [status] unless devices can really connect now. */
internal fun inboundHub(status: String, state: InboundState) = if (state == InboundState.Open) "Connected · devices can reach this phone" else status

internal fun inboundHow(address: String) = "On the other device, enter this address and the port the app shows, for example $address:8080."
private const val INBOUND_IPV4 = "In this version, devices connect to this phone's IPv4 address, not its IPv6 address."
internal const val INBOUND_SEEN = "While the switch is on, every app on this phone can see the phone's tailnet address, even apps set to Block or Direct. It stays the same on every network and over time, so an app could recognise the phone by it."

/** Under the group while the switch is on; [address] only while open. */
internal fun inboundNote(on: Boolean, address: String?) = if (on) listOfNotNull(address?.let(::inboundHow), INBOUND_IPV4).joinToString(" ") else null

/** Android's own switch, as far as an app may read it: anything but a clear on is not shown. */
internal fun debuggingOn(read: () -> String?) = runCatching(read).getOrNull() == "1"

/** Wireless debugging as Android has it now, also when it changes from the quick settings while the page is open. */
@Composable
internal fun wirelessDebugging(): Boolean {
    val resolver = LocalContext.current.contentResolver
    val on by produceState(false, resolver) {
        val read = { value = debuggingOn { Settings.Global.getString(resolver, ADB_WIFI) } }
        val watch = object : ContentObserver(Handler(Looper.getMainLooper())) { override fun onChange(self: Boolean) = read() }
        runCatching { resolver.registerContentObserver(Settings.Global.getUriFor(ADB_WIFI), false, watch) }
        read()
        awaitDispose { resolver.unregisterContentObserver(watch) }
    }
    return on
}

/** Asked every time the switch is turned on; it stays off until [turnOn]. */
@Composable
internal fun InboundSheet(turnOn: () -> Unit, dismiss: () -> Unit) {
    var ready by remember { mutableStateOf(false) } // a quick second tap on the switch lands on this sheet: it must not agree to it
    LaunchedEffect(Unit) { delay(600); ready = true }
    InfoSheet(Icons.input, INBOUND, "$INBOUND_SWITCH?", "Turn on", { if (ready) turnOn() }, dismiss) {
        SheetLine(Icons.apps, "Almost every app on this phone that accepts connections can be reached. You can't pick single apps.")
        SheetLine(Icons.bug, "Wireless debugging too, whenever it is on in Android.", Ink.accent)
        SheetLine(Icons.rule, "Your tailnet's access rules decide which devices can connect. If nobody has changed them, that is usually all of them.")
        SheetLine(Icons.power, "Turning it off closes every incoming connection at once.")
    }
}

@Composable
internal fun InboundHelp(close: () -> Unit) = InfoSheet(Icons.help, INBOUND, INBOUND_HELP, "Close", close, close, later = null) {
    SheetLine(Icons.group, "Devices in your tailnet that run Tailscale themselves, if its access rules allow them. People outside your tailnet stay out, even if you shared this phone with them.")
    SheetLine(Icons.apps, "Apps that accept connections, and wireless debugging while it is on in Android. Apps that only follow a Direct default route can be reached too.")
    SheetLine(Icons.block, "Not reachable: apps on Block, apps you set to Direct, apps kept offline because their route can't be used, your SOCKS5 proxy app, and $APP itself. One exception: if one of these apps uses the same port as an app that can be reached, or has just taken over its port, devices your tailnet allows may reach it on that port too.")
    SheetLine(Icons.eye, INBOUND_SEEN)
    SheetLine(Icons.routes, "Any change to your setup ends the connections that are open, even a small one such as adding a favourite. A speed test can too.")
    SheetLine(Icons.phone, "This choice is saved only on this phone. Signing out of Tailscale or turning off Reach your tailnet turns it off. Send and receive files has its own switch.")
}
