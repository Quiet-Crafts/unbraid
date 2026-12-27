package app.unbraid.ui

import android.content.Intent
import android.os.Bundle
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.unbraid.MainActivity
import app.unbraid.Unbraid
import app.unbraid.vpn.PickerRow
import app.unbraid.vpn.SendProgress
import app.unbraid.vpn.SendState
import app.unbraid.vpn.ShareGate
import app.unbraid.vpn.TaildropIntake
import app.unbraid.vpn.UnbraidVpn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Where the share screen's send stands. Names live here and on screen only. */
internal sealed interface SendUi {
    data object Idle : SendUi
    data object Starting : SendUi
    class Running(val progress: SendProgress) : SendUi
    class Refused(val text: String) : SendUi
}

/**
 * The share screen's memory across a rotation: what was shared, and the send it started. It lives exactly as long as the
 * screen does, so clearing it is the final close, and a send still running then is cancelled (its file grants end with the screen).
 */
internal class ShareModel : ViewModel() {
    var items by mutableStateOf<List<ShareItem>?>(null); private set
    var problem by mutableStateOf<ShareProblem?>(null); private set
    var send by mutableStateOf<SendUi>(SendUi.Idle); private set
    var userCancelled = false; private set
    private var seen = 0L
    private var started = false
    private val late = app.unbraid.vpn.LateCancel(TaildropShare::cancel) // a Cancel or the final close: a job admitted after it ends at once

    /** Reads the intent once, and only once the gate is Ready. Nothing of the files is touched before that, and none on the main thread. */
    fun load(ctx: android.content.Context, intent: Intent) {
        if (started) return
        started = true
        viewModelScope.launch(Dispatchers.IO) {
            seen = Unbraid.store.taildropSnapshot().generation
            if (TaildropShare.gateNow(ctx) != ShareGate.Ready) { started = false; return@launch } // it changed since the screen asked: asks again
            val taken = TaildropShare.take(ctx, intent)
            when {
                taken.tooMany -> problem = ShareProblem.TooMany
                taken.uris.isEmpty() && taken.rejected == 0 -> problem = ShareProblem.NothingToSend
                !taken.clean -> problem = ShareProblem.CannotRead
                else -> {
                    val read = TaildropShare.load(ctx, taken)
                    if (read != null) items = read
                    else if (TaildropShare.gateNow(ctx) != ShareGate.Ready) started = false // Tailscale reloaded between two files: asks again
                    else problem = ShareProblem.CannotRead
                }
            }
        }
    }

    fun start(ctx: android.content.Context, peer: String) {
        val list = items ?: return
        if (send != SendUi.Idle) return
        send = SendUi.Starting
        viewModelScope.launch(Dispatchers.IO) {
            when (val b = TaildropShare.begin(ctx, peer, list, seen) { late.publish(it) }) {
                is TaildropShare.Begin.Refused -> send = SendUi.Refused(b.text)
                is TaildropShare.Begin.Started -> {
                    // A Cancel tapped, or a close, while the job was being admitted: it ends here, by its own token.
                    if (!isActive) { TaildropShare.cancel(b.token); return@launch }
                    var seenLast: SendProgress? = null
                    val last = b.client.progress.onEach { p -> if (p?.token == b.token) { seenLast = p; send = SendUi.Running(p) } }
                        .first { it?.token != b.token || it.state.over }
                    // A newer send took the place of this one's last state before it was read: it was over; say only what is true.
                    send = SendUi.Running(last?.takeIf { it.token == b.token } ?: (seenLast ?: SendProgress(b.token, SendState.MayHaveArrived, "", "the device", list.size, peer)).let { SendProgress(it.token, if (it.state.over) it.state else SendState.MayHaveArrived, it.fileLabel, it.deviceLabel, it.files, it.peer) })
                }
            }
        }
    }

    fun cancel() { userCancelled = true; late.stop() }

    // A close during admission still ends the job: see [app.unbraid.vpn.LateCancel] (the cancel waits for the admission lock).
    override fun onCleared() = late.stop()
}

/**
 * The system's "share" target for sending files to another device on the tailnet. It is switched on only while sending
 * is allowed ([TaildropShare.setEnabled]); it reads nothing of a share until every condition holds ([ShareGate.Ready]),
 * trusts no extra but the files, and starts nothing by itself (not even the VPN).
 */
class TaildropShareActivity : ComponentActivity() {
    private val model: ShareModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setHideOverlayWindows(true) // nothing drawn over the device list or its tap
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        Onboarding.init(this)
        // A tap with anything drawn over part of this screen does nothing: what it covers could be the file or the device.
        window.decorView.filterTouchesWhenObscured = true
        setContent { UnbraidTheme { Box(Modifier.background(Ink.ground).imePadding()) { ShareScreen(model, intent, ::openApp) { finish() } } } }
    }

    // A tap while another window covers any part of this one is ignored (hiding overlay windows is not the only defence).
    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean =
        if (ev.flags and (android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED or android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0) true
        else super.dispatchTouchEvent(ev)

    private fun openApp() {
        startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }
}

@Composable
private fun ShareScreen(model: ShareModel, intent: Intent, openApp: () -> Unit, close: () -> Unit) {
    val ctx = LocalContext.current
    val store = Unbraid.store
    val choice by store.taildropChoice.collectAsStateWithLifecycle()
    val setup by store.setup.collectAsStateWithLifecycle()
    val unreadable by store.unreadable.collectAsStateWithLifecycle()
    val vpn by UnbraidVpn.state.collectAsStateWithLifecycle()
    val dir by UnbraidVpn.tsDevices.flow.collectAsStateWithLifecycle()
    val stored by produceState(false, vpn.phase, vpn.tsState) { value = withContext(Dispatchers.IO) { store.tsStored } }
    val gate = TaildropIntake.gate(Onboarding.termsOk, unreadable, choice.choice, setup.home.tailscale, vpn.phase, stored, vpn.tsState)
    // Asked again until the files are read: a gate that flickered between the screen's view and the load's own check is retried.
    LaunchedEffect(gate) {
        while (gate.readsFiles && model.items == null && model.problem == null) { model.load(ctx, intent); kotlinx.coroutines.delay(300) }
    }
    val running = model.send !is SendUi.Idle
    when {
        running -> Sending(model, close)
        gate != ShareGate.Ready -> Gated(gate, openApp, close)
        model.problem != null -> model.problem!!.let { TaildropShare.problemText(it).let { (t, s) -> Notice(t, s, "Close", close) } }
        dir?.self == null -> Gated(ShareGate.Starting, openApp, close)
        model.items == null -> Notice("Reading the files", "One moment.", null, close)
        else -> Picker(model, model.items!!, dir, close)
    }
}

/** A title, a sentence and at most one button: the gated and refused states all look like this. */
@Composable
private fun Notice(title: String, sub: String, button: String?, onButton: () -> Unit, close: (() -> Unit)? = null) =
    Screen(overline = "SEND FILE", title = title, sub = sub, navigation = close?.let { { IconTap(Icons.close, "Close", it) } }) {
        item { Column(Modifier.padding(horizontal = Gutter, vertical = 16.dp)) { button?.let { Primary(it, onButton) } } }
    }

@Composable
private fun Gated(gate: ShareGate, openApp: () -> Unit, close: () -> Unit) {
    val (title, sub) = when (gate) {
        ShareGate.Unreadable -> "Settings unavailable" to "unbraid can't open its saved settings. Open unbraid to try again."
        ShareGate.Terms -> "Finish setting up unbraid" to "Open unbraid and accept the terms before sharing files."
        ShareGate.FileSharingOff -> "File sharing is off" to "Turn it on in unbraid, under Settings and Tailscale, then share again."
        ShareGate.ReachOff -> "Reach your tailnet is off" to "Sending files needs it. Turn it on in unbraid, then share again."
        ShareGate.NotSignedIn -> "Not signed in to Tailscale" to "Sign in to Tailscale in unbraid, then share again."
        ShareGate.VpnOff -> "unbraid is off" to "Turn unbraid on, then share again."
        ShareGate.VpnPaused -> "unbraid is paused" to "Resume unbraid, then share again."
        ShareGate.Starting -> "Waiting for Tailscale…" to "This usually takes a few seconds."
        ShareGate.Ready -> "" to ""
    }
    val wait = gate == ShareGate.Starting
    Notice(title, sub, if (wait) null else "Open unbraid", openApp, close)
}

@Composable
private fun Picker(model: ShareModel, items: List<ShareItem>, dir: app.unbraid.vpn.TsDirectory?, close: () -> Unit) {
    val ctx = LocalContext.current
    var query by remember { mutableStateOf("") }
    val now = System.currentTimeMillis() / 1000
    val m = TaildropIntake.picker(dir, query, now)
    val sub = TaildropIntake.sub(items.map { it.name }, items.map { it.size }) { Formatter.formatShortFileSize(ctx, it) }
    Screen(
        overline = TaildropIntake.overline(items.size), title = "Choose a device", sub = sub,
        navigation = { IconTap(Icons.close, "Close", close) },
        search = if (m.searchable) { { PillField(query, { query = it }, "Search devices", Modifier.padding(horizontal = Gutter, vertical = 8.dp), placeholder = "Search name", form = false) } } else null,
        scrollHeader = shortScreen(),
    ) {
        if (m.ready.isEmpty()) item { Text("No devices ready to receive right now.", style = Type.body, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp)) }
        else {
            item { SectionLabel("Ready to receive") }
            itemsIndexed(m.ready, key = { _, r -> "r" + r.id }) { i, r -> Choice(r, i, m.ready.size) { model.start(ctx, r.id) } }
        }
        if (m.unavailable.isNotEmpty()) {
            item { SectionLabel("Unavailable") }
            itemsIndexed(m.unavailable, key = { _, r -> "u" + r.id }) { i, r -> Choice(r, i, m.unavailable.size, null) }
        }
        item { Caption("Keep this screen open while it sends. You can cancel here or from the notification.", Modifier.padding(horizontal = 24.dp, vertical = 16.dp)) }
    }
}

@Composable
private fun Choice(r: PickerRow, i: Int, n: Int, onClick: (() -> Unit)?) =
    GroupRow(i, n, r.name, listOfNotNull(r.reason ?: r.sub, r.also).joinToString("\n"), onClick = onClick, titleColor = if (onClick == null) Ink.dim else Ink.text)

/** The send in progress, then how it ended. */
@Composable
private fun Sending(model: ShareModel, close: () -> Unit) {
    val s = model.send
    val p = (s as? SendUi.Running)?.progress
    val state = p?.state
    val (title, sub) = when {
        s is SendUi.Refused -> "Couldn't start" to s.text
        p == null -> "Sending" to "Starting…"
        else -> TaildropIntake.outcome(p, model.userCancelled)
    }
    val live = s is SendUi.Starting || state is SendState.Sending
    Screen(overline = "SEND FILE", title = title, sub = sub, navigation = { IconTap(Icons.close, "Close", close) }) {
        item {
            Column(Modifier.fillMaxWidth().padding(horizontal = Gutter, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (live) Secondary("Cancel", { model.cancel() }) else Primary("Done", close)
            }
        }
    }
}
