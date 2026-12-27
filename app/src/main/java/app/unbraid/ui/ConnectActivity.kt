package app.unbraid.ui

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import app.unbraid.MainActivity
import app.unbraid.Unbraid
import app.unbraid.vpn.AfterUpdate
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState.Phase
import app.unbraid.vpn.vpnReady

internal const val NO_VPN_SCREEN = "Android's VPN permission screen is unavailable."

internal fun Context.vpnBlocked() {
    Onboarding.consentFailed = true
    Toast.makeText(this, "VPN permission wasn't granted. Another VPN may be set to Always-on.", Toast.LENGTH_LONG).show()
}

internal enum class WidgetStart { OpenApp, ConnectInApp, Here }

/** A pause or unreadable settings can still need the VPN even with no visible setup. */
internal fun widgetStart(phase: Phase, hasSetup: Boolean, unreadable: Boolean, terms: Boolean, disclosed: Boolean, needsLocal: Boolean) = when {
    !terms || (phase == Phase.Off && !hasSetup && !unreadable) -> WidgetStart.OpenApp
    !disclosed || needsLocal -> if (unreadable) WidgetStart.OpenApp else WidgetStart.ConnectInApp
    else -> WidgetStart.Here
}

/** Only a tap on a widget's Connect or Resume prepares the VPN. Android may need to ask first. */
class ConnectActivity : ComponentActivity() {
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) UnbraidVpn.start(this)
        else vpnBlocked()
        finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setHideOverlayWindows(true)
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) return
        Onboarding.init(this)
        val store = Unbraid.store
        val vpn = UnbraidVpn.state.value
        val unreadable = store.unreadable.value
        val needsLocal = !unreadable && needsLocalNetwork(store.setup.value, vpn.lockdown)
        when (widgetStart(vpn.phase, store.hasSetup, unreadable, Onboarding.termsOk, Onboarding.vpnOk, needsLocal)) {
            WidgetStart.OpenApp -> { startActivity(Intent(this, MainActivity::class.java)); finish() }
            WidgetStart.ConnectInApp -> { startActivity(AfterUpdate.widgetConnect(this)); finish() }
            WidgetStart.Here -> connect()
        }
    }

    private fun connect() {
        val ready = vpnReady({ vpnBlocked(); finish() }) { intent ->
            if (!openSystemScreen(NO_VPN_SCREEN) { consent.launch(intent) }) finish()
        }
        if (ready) { UnbraidVpn.start(this); finish() }
    }
}
