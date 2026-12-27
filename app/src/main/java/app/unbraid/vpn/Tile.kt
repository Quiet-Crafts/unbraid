package app.unbraid.vpn

import android.content.Intent
import android.provider.Settings
import android.service.quicksettings.Tile as QsTile
import app.unbraid.MainActivity
import app.unbraid.Unbraid
import app.unbraid.ui.ConnectActivity
import app.unbraid.ui.needsLocalNetwork
import app.unbraid.ui.vpnBlocked
import app.unbraid.vpn.VpnState.Phase
import kotlinx.coroutines.flow.combine

class Tile : LiveTile<VpnState>({ combine(UnbraidVpn.state, UnbraidVpn.asked) { s, _ -> s } }) {
    override fun render(value: VpnState) = updateTile {
        state = if (running(value.phase)) QsTile.STATE_ACTIVE else QsTile.STATE_INACTIVE
        subtitle = tileSubtitle(value.phase, UnbraidVpn.asked.value)
        // Android already announces On and Off for a toggle.
        stateDescription = subtitle.takeUnless { it == "On" || it == "Off" }
    }

    override fun onClick() = unlockAndRun(::toggle)

    private fun toggle() {
        val active = running()
        val nearby = !active && needsLocalNetwork(Unbraid.store.setup.value, UnbraidVpn.state.value.lockdown)
        when (tileTap(active, UnbraidVpn.alwaysOnNow(), nearby) { vpnReady(blocked = { vpnBlocked() }) }) {
            TileTap.Stop -> UnbraidVpn.stop(this)
            TileTap.Start -> UnbraidVpn.start(this)
            TileTap.AskNearby -> openApp(Intent(this, ConnectActivity::class.java))
            TileTap.OpenApp -> openApp(Intent(this, MainActivity::class.java).setAction(app.unbraid.WIDGET_ROUTES))
            TileTap.VpnSettings -> runCatching { openApp(Intent(Settings.ACTION_VPN_SETTINGS)) }
        }
    }
}

internal enum class TileTap { Stop, Start, AskNearby, OpenApp, VpnSettings }

/** What a tap on the tile does; [prepared] (Android already lets the app be the VPN) is only asked for a start. */
internal fun tileTap(running: Boolean, alwaysOn: Boolean, needsLocal: Boolean, prepared: () -> Boolean) = when {
    running -> if (alwaysOn) TileTap.VpnSettings else TileTap.Stop
    needsLocal -> TileTap.AskNearby
    prepared() -> TileTap.Start
    else -> TileTap.OpenApp
}

/** With Always-on, disconnecting is left to Android's settings, as the Routes page does: that is where Always-on itself is turned off. */
internal fun offersDisconnect(alwaysOn: Boolean) = !alwaysOn

/** Only a stop required for an identity change can override Always-on. */
internal fun acceptsStop(required: Boolean, alwaysOn: () -> Boolean) = required || offersDisconnect(alwaysOn())

/**
 * "On", "Connecting", "Off", "Paused", agreeing with the tile's on or off look ([vpnOn]): a start not yet under way
 * already reads as connecting, a stop or pause not yet done as disconnecting.
 */
fun tileSubtitle(phase: Phase, ask: Ask?): String = when {
    stopping(phase, ask) -> "Disconnecting"
    vpnOn(phase, ask) && phase != Phase.On -> Phase.Connecting.name
    else -> phase.name
}
