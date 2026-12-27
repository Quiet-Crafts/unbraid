package app.unbraid.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.RetainedEffect
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import app.unbraid.Unbraid
import app.unbraid.data.Http
import app.unbraid.data.ProtonAuth
import app.unbraid.data.ProtonDirectory
import app.unbraid.data.ProtonVpn
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun ProtonDirectDialog(provider: ProtonVpn, account: String, connected: () -> Unit = {}, dismiss: () -> Unit) {
    ProtonLoginDialog(dismiss) { session, takeSession ->
        val caller = coroutineContext
        withContext(Dispatchers.IO) {
            ProtonDirectory.connect(Unbraid.store, provider, account, session) { caller.isActive }
            takeSession()
        }
        connected()
    }
}

@Composable
internal fun ProtonLoginDialog(dismiss: () -> Unit, authorized: suspend (ProtonAuth.Session, () -> Unit) -> Unit) {
    val scope = rememberCoroutineScope()
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // Keep the challenge across a rotation, in memory only. Leave what was typed behind.
    var pending by retain { mutableStateOf<ProtonAuth.Session?>(null) }
    RetainedEffect(Unit) {
        onRetire { pending?.let(ProtonDirectory::closeLater) }
    }
    val ready = if (pending == null) username.isNotBlank() && password.isNotEmpty() else code.length == 6 && code.all { it in '0'..'9' }
    fun submit() {
        if (busy || !ready) return
        val signed = pending
        val name = username.trim()
        val secret = password.encodeToByteArray()
        val otp = code
        password = ""
        code = ""
        busy = true
        error = null
        scope.launch {
            val received = AtomicReference<ProtonAuth.Session>()
            try {
                val step = withContext(Dispatchers.IO) {
                    if (signed == null) ProtonDirectory.auth.signIn(name, secret).also {
                        received.set(when (it) {
                            is ProtonAuth.Step.NeedCode -> it.session
                            is ProtonAuth.Step.Authorized -> it.session
                        })
                    } else ProtonAuth.Step.Authorized(ProtonDirectory.auth.verifyCode(signed, otp)).also { received.set(it.session) }
                }
                when (step) {
                    is ProtonAuth.Step.NeedCode -> {
                        pending = step.session
                        received.set(null)
                        username = ""
                    }
                    is ProtonAuth.Step.Authorized -> {
                        pending = null
                        authorized(step.session) { received.set(null) }
                        dismiss()
                    }
                }
            } catch (e: CancellationException) {
                // The code was accepted but the screen went away: that session is closed below, so start over.
                if (signed != null && received.get() != null) pending = null
                throw e
            } catch (e: Exception) {
                error = Http.explain(e, "Proton")
            } finally {
                secret.fill(0)
                received.get()?.let(ProtonDirectory::closeLater)
                busy = false
            }
        }.invokeOnCompletion { secret.fill(0) }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) dismiss() },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        containerColor = Ink.surface,
        textContentColor = Ink.dim,
        text = {
            AboveKeyboard()
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(if (pending == null) "Sign in to Proton" else "Two-factor authentication", style = Type.title, color = Ink.text)
                if (pending == null) {
                    Text("Get the server list directly from Proton. Your password is never saved.")
                    PillField(username, { username = it }, "Proton username or email")
                    PillField(password, { password = it }, "Proton password", secret = true, onDone = { submit() })
                } else {
                    Text("Enter the six-digit code from your authenticator app.")
                    PillField(code, { code = it.filter { ch -> ch in '0'..'9' }.take(6) }, "One-time code", secret = true, onDone = { submit() })
                }
                error?.let { Text(it, color = Ink.bad) }
            }
        },
        confirmButton = { Primary(if (pending == null) "Sign in" else "Verify", { submit() }, Modifier.widthIn(min = 150.dp).width(IntrinsicSize.Max), enabled = ready, busy = busy) },
        dismissButton = { Secondary("Cancel", { if (!busy) dismiss() }) },
    )
}
