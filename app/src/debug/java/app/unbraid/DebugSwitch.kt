package app.unbraid

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import app.unbraid.data.DIRECT
import app.unbraid.data.SavedSites
import app.unbraid.vpn.InboundState
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.inboundState
import kotlin.concurrent.thread

/**
 * Incoming connections from adb, through the same code as the screen's switch; the answer is the broadcast's result:
 * adb shell am broadcast -n app.unbraid/.DebugSwitch -a app.unbraid.DEBUG --es do <on|off|state|close|reload|refuse-reload|refuse-restart>
 */
class DebugSwitch : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        val word = i.getStringExtra("do")
        // Here, on the main thread, as an edit in the app does it; it opens again by itself.
        val closed = if (word == "close") ms { UnbraidVpn.closeInbound() } else 0.0
        val r = goAsync()
        thread {
            r.resultData = runCatching {
                when (word) {
                    "on" -> if (Unbraid.store.setInbound(true)) "on ok" else "on failed"
                    "off" -> { val took = ms { Unbraid.store.setInbound(false) }; Log.i("UnbraidDebug", "off done"); "off done ms=${took.toInt()}" }
                    "state" -> state()
                    "close" -> "close done ms=$closed"
                    "reload" -> { reload(); "reload started" }
                    // The next change of the config is refused, once: with the old engine still running, or after it is gone.
                    "refuse-reload" -> { UnbraidVpn.refuseNext = "check"; "refuse-reload armed" }
                    "refuse-restart" -> { UnbraidVpn.refuseNext = "start"; "refuse-restart armed" }
                    else -> "unknown word"
                }
            }.getOrElse { "error ${it.javaClass.simpleName}" }
            r.finish()
        }
    }

    private inline fun ms(f: () -> Unit): Double { val t = System.nanoTime(); f(); return (System.nanoTime() - t) / 1e6 }

    private fun state(): String {
        val store = Unbraid.store; val vpn = UnbraidVpn.state.value; val wanted = store.inboundChoice.value.choice
        val state = inboundState(wanted, store.inboundSaveFailed.value, vpn.phase, UnbraidVpn.inboundOpen.value, UnbraidVpn.inboundNoIpv4.value)
        val reason = when (state) {
            InboundState.Open -> "ok"; InboundState.Off, InboundState.SaveFailed -> "off"; InboundState.Waiting -> "waiting-tailscale"
            InboundState.Paused -> "paused"; InboundState.UnbraidOff -> "unbraid-off"; InboundState.NoIpv4 -> "no-ipv4"
        }
        return "state open=${state == InboundState.Open} wanted=$wanted reason=$reason instance=${vpn.engine}"
    }

    /** A rule for a website nobody visits, put there or taken away: a change of the config that moves nothing else. */
    @OptIn(SavedSites::class)
    private fun reload() { val site = "reload.example.com"; Unbraid.store.update { it.copy(sites = if (site in it.sites) it.sites - site else it.sites + (site to DIRECT)) } }
}
