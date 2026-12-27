package app.unbraid.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.Text
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.Widgets
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * The widgets' Pause asks here first, in a small window over the home screen: a pause drops every open connection, and
 * a thumb brushing a widget is enough for one tap. It closes by itself when it is left or the VPN is no longer on.
 */
class PauseActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.setHideOverlayWindows(true) // nothing drawn over the question or its buttons
        super.onCreate(savedInstanceState)
        // A widget drawn before the VPN stopped: redrawn, nothing to ask.
        if (!on(UnbraidVpn.state.value)) { Widgets.update(this); return finish() }
        lifecycleScope.launch { repeatOnLifecycle(Lifecycle.State.STARTED) { UnbraidVpn.state.first { !on(it) }; finish() } }
        setContent {
            UnbraidTheme {
                Prompt("Pause for ${Widgets.PAUSE} minutes?", "Pause", onConfirm = {
                    if (on(UnbraidVpn.state.value)) UnbraidVpn.pause(this, Widgets.PAUSE)
                    finish()
                }, onDismiss = ::finish) {
                    val vpn = UnbraidVpn.state.collectAsStateWithLifecycle().value
                    Text(pauseNote(vpn.lockdown), style = Type.sub)
                    Text("Open connections drop now, and again when the VPN resumes.", style = Type.sub)
                }
            }
        }
    }

    private fun on(vpn: VpnState) = vpn.phase == VpnState.Phase.On

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) finish()
    }
}
