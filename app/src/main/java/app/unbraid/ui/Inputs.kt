package app.unbraid.ui

import androidx.core.net.toUri
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BasicAlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import app.unbraid.APP
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import app.unbraid.vpn.TsLogin
import app.unbraid.vpn.UnbraidVpn
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.unit.sp
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Manual
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Compiler

/** Android 17 blocks unbraid's own LAN sockets without it, including app traffic sent straight onto the network. */
const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

private const val LAN_SERVER_REASON = "Needed to reach your own server on this network."

fun Context.needsLocalNetwork(setup: Setup, lockdown: Boolean = false, settings: Boolean = false) =
    android.os.Build.VERSION.SDK_INT >= 37 && checkSelfPermission(LOCAL_NETWORK) != android.content.pm.PackageManager.PERMISSION_GRANTED &&
        localNetworkReason(setup, lockdown, settings) != null

/** Why [LOCAL_NETWORK] is needed, for the setting that offers it and the question asked after a connect. */
fun nearbyReason(setup: Setup, lockdown: Boolean, settings: Boolean = false) =
    localNetworkReason(setup, lockdown, settings) ?: LAN_SERVER_REASON

internal fun localNetworkReason(setup: Setup, lockdown: Boolean = false, settings: Boolean = false): String? =
    liveLocalNetworkReason(setup, lockdown) ?: if (settings) {
        // Even with LAN bypass, a name resolved inside the tunnel can send traffic to a local address.
        LAN_SERVER_REASON.takeIf { setup.routes.any { setup.localServer(it) } } ?: "Can help apps reach devices on this network by name.".takeIf { setup.prefs.lan }
    } else {
        AutoSwitch.rules(setup).values.firstNotNullOfOrNull { name ->
            val next = setup.use(name, PREVIOUS)
            if (next.profile == name) liveLocalNetworkReason(next, lockdown) else null
        }
    }

private fun Setup.localServer(r: app.unbraid.data.Route) = r.onLan() ||
    !r.keyless && r.checksInternet && r.spares.any { spareRoute(r, it)?.onLan() == true }

/** Plain Direct apps stay outside the tunnel, except under lockdown or when they pass through for the filter or a proxy. */
private fun liveLocalNetworkReason(setup: Setup, lockdown: Boolean): String? = when {
    // Casting and printers stop altogether while Block connections without VPN is on; a relay is milder, so this wins.
    lockdown && setup.prefs.lan -> "Printers, casting and network drives need it while Block connections without VPN is on."
    setup.tailscale && setup.netbird -> "Lets Tailscale and NetBird reach devices on this network directly, not through a slower relay."
    setup.tailscale -> "Lets Tailscale reach devices on this network directly, not through a slower relay."
    setup.netbird -> "Lets NetBird reach its server and devices on this network directly, not through a slower relay."
    setup.home.wg != null -> "Needed to reach a home tunnel on this network."
    // Not a server only another profile lists.
    setup.routes.any { setup.localServer(it) && (it in setup.activeRoutes || it.id !in setup.hiddenRoutes(null)) } -> LAN_SERVER_REASON
    // As with lockdown above, Compiler keeps LAN traffic in the tunnel when it has to block it for an app.
    setup.defaultRoute == DIRECT || (setup.prefs.lan && setup.prefs.blockLan && BLOCK in setup.apps.values) ||
        setup.apps.any { (pkg, id) -> id == DIRECT && (lockdown || !setup.outside(pkg)) } ||
        Sites.applied(setup).containsValue(DIRECT) || setup.rules.any { it.on && it.to == DIRECT } ||
        setup.activeRoutes.any { it.socks5 != null && Compiler.socksRouteProblem(setup, it) == null } ->
        "Lets apps reach printers, network drives and other devices on this network through unbraid."
    else -> null
}

/** How far [LOCAL_NETWORK] has been asked for from the app: Block connections without VPN can raise the question again. */
fun nearbyLevel(lockdown: Boolean) = if (lockdown) 2 else 1

/**
 * For a [waiting] case, a connect started in the app or a level not asked yet ([nearbyLevel]), that couldn't ask for
 * [LOCAL_NETWORK] before: Block connections without VPN is only known once the VPN runs ([on]). True asks now (still
 * [needs] it, and nothing else is shown: [free]), false stops waiting, null waits.
 */
fun nearbyAfterConnect(waiting: Boolean, on: Boolean, needs: Boolean, free: Boolean): Boolean? = when {
    !waiting -> false
    !on -> null
    !needs -> false
    free -> true
    else -> null
}

private val LAN_IP = Regex("""^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:)""", RegexOption.IGNORE_CASE)

/** An own server on the local network (a router or NAS): Unbraid's sockets to it need the local-network permission too. */
internal fun app.unbraid.data.Route.onLan() = (listOfNotNull(wg?.endpoint?.substringBeforeLast(':'), ss?.server, relay?.server) +
    ovpn?.let(Manual::ovpnHosts).orEmpty()).any {
    val host = it.removeSurrounding("[", "]").trimEnd('.').lowercase()
    LAN_IP.containsMatchIn(host) || Compiler.LOCAL_NAMES.any { name -> Sites.under(host, name) }
}

/** Android's strict Private DNS host, if set: Android then does its own DNS and skips Unbraid's per-app resolvers. */
fun Context.privateDnsHost(): String? = getSystemService(android.net.ConnectivityManager::class.java).run { getLinkProperties(activeNetwork)?.privateDnsServerName }

internal const val NO_FILE_PICKER = "No file picker. Enable Files in Android settings."

/** A missing system screen never sends a result. Leave the current form open. */
internal fun Context.openSystemScreen(missing: String, launch: () -> Unit): Boolean = try {
    launch()
    true
} catch (_: ActivityNotFoundException) {
    Toast.makeText(this, missing, Toast.LENGTH_LONG).show()
    false
}

fun Context.openUrl(url: String, app: String? = null) { runCatching { startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).setPackage(app)) } }

/**
 * The default browser, when it goes through an exit node that carries nothing before the sign-in, Tailscale's or [netbird]'s;
 * null when it doesn't or is let out already, when none is the default (Android asks which one), or when another app has its
 * Android user id and would be let out with it.
 */
private fun Context.cutOffBrowser(netbird: Boolean): String? {
    val vpn = UnbraidVpn.state.value
    if (vpn.phase != app.unbraid.vpn.VpnState.Phase.On ||
        if (netbird) vpn.nb?.running == true else vpn.tsRouting?.exit == null || vpn.tsState == "Running") return null
    // No host: an app that only opens its own sites' links isn't a browser. Android's own chooser isn't in the list.
    val any = Intent(Intent.ACTION_VIEW, Uri.fromParts("https", "", null)).addCategory(Intent.CATEGORY_BROWSABLE)
    val browser = packageManager.resolveActivity(any, android.content.pm.PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo
        ?.takeIf { b -> packageManager.queryIntentActivities(any, android.content.pm.PackageManager.MATCH_ALL).any { it.activityInfo.packageName == b.packageName } }
        ?.takeIf { packageManager.getPackagesForUid(it.applicationInfo.uid)?.size == 1 }?.packageName
    val setup = app.unbraid.Unbraid.store.setup.value
    return browser?.takeIf {
        val r = setup.route(setup.routeOf(it))
        if (netbird) r?.nbExit != null else it != UnbraidVpn.tsLoginApp.value && r?.tsExit != null
    }
}

/**
 * Opens a Tailscale sign-in link from the control server ([TsLogin]): its own host opens straight away, another web
 * address only after the user has seen it, and anything that isn't a web address never. [netbird]: the same for NetBird's.
 */
@Composable
fun rememberTsLogin(controlUrl: String?, netbird: Boolean = false): (String) -> Unit {
    val context = LocalContext.current
    var pending by remember { mutableStateOf<TsLogin.Result?>(null) }
    var refused by remember { mutableStateOf(false) }
    var cutOff by remember { mutableStateOf<Pair<TsLogin.Result, String>?>(null) } // the link and its browser
    var failed by remember { mutableStateOf(false) }
    var waiting by remember { mutableStateOf(false) } // for the link of the engine that lets the browser out: the one before is no use
    val scope = rememberCoroutineScope()
    // NetBird's own way: its page keeps its link, so the engine lets the browser out first and the same link opens then.
    val goNetbird = { url: String, browser: String? ->
        app.unbraid.vpn.NbSignIn.opening(url, browser)
        if (browser == null) context.openUrl(url) else scope.launch {
            // Once the engine lets it out: before that its first page would be refused.
            val now = app.unbraid.Unbraid.store.setup.value.hashCode()
            withTimeoutOrNull(10_000) { UnbraidVpn.state.first { it.applied == now || it.refused == now } }
            // Not for a sign-in cancelled meanwhile.
            if (app.unbraid.Unbraid.store.setup.value.home.nbSignInApp == browser) context.openUrl(url, browser)
        }
    }
    val open = { r: TsLogin.Result -> if (!waiting) context.cutOffBrowser(netbird)?.let { cutOff = r to it }
        ?: r.url?.let { if (netbird) goNetbird(it, null) else context.openUrl(it, UnbraidVpn.tsLoginApp.value) } }
    cutOff?.let { (seen, browser) ->
        Prompt("Let your browser connect directly?", "Continue", {
            cutOff = null
            if (netbird) seen.url?.let { goNetbird(it, browser) } else { waiting = true; scope.launch {
                // The engine starts again with it, and Tailscale then gives a new link: to the place just seen, or asked about.
                val r = try { UnbraidVpn.letOut(browser)?.let { TsLogin.check(it, controlUrl) } } finally { waiting = false }
                when {
                    r == null -> failed = true
                    r.verdict == TsLogin.Verdict.REFUSE -> refused = true
                    r.verdict == TsLogin.Verdict.OPEN || r.destination == seen.destination -> r.url?.let { context.openUrl(it, browser) }
                    else -> pending = r
                }
            } }
        }, { cutOff = null; if (netbird) app.unbraid.vpn.NbSignIn.cancel() }) {
            if (netbird) Text("Until sign-in, for up to 10 minutes, this browser uses your own IP. Website and local name rules still apply. In every app, the sign-in host and NetBird server bypass this exit, even with a website rule. Block still applies.")
            else Text("It goes through your Tailscale exit node, which doesn't work until you sign in. Until then, for ten minutes at most, this browser uses your normal connection and your own IP address, except for websites and local names with a rule of their own. In every app, tailscale.com and tailscale.io, or your Headscale server, bypass this exit, even with a website rule. Block still applies.")
        }
    }
    if (failed) Prompt("Sign-in page not opened", "OK", { failed = false }, { failed = false }) {
        Text("Tailscale gave no sign-in link. Your browser stays on its route. Check your connection and try again.")
    }
    pending?.let { r ->
        Prompt("Open this sign-in link?", "Open", { pending = null; open(r) }, { pending = null; if (netbird) app.unbraid.vpn.NbSignIn.cancel() }) {
            Text("Your ${if (netbird) "NetBird" else "control"} server sent a sign-in link to ${r.destination}. Open it only if you trust that address.")
        }
    }
    if (refused) Prompt("Sign-in link not opened", "OK", { refused = false }, { refused = false }) {
        Text("Your ${if (netbird) "NetBird" else "control"} server sent a sign-in link that isn't a secure web address, so $APP won't open it.")
    }
    return { url ->
        val r = if (netbird) TsLogin.check(url, controlUrl, TsLogin::netbirdHost) else TsLogin.check(url, controlUrl)
        when (r.verdict) {
            TsLogin.Verdict.OPEN -> open(r)
            TsLogin.Verdict.ASK -> pending = r
            TsLogin.Verdict.REFUSE -> { refused = true; if (netbird) app.unbraid.vpn.NbSignIn.cancel() }
        }
    }
}

@Composable
fun Chevron(value: String? = null) = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
    value?.let { Text(it, style = Type.small, color = Ink.dim) }
    Icon(Icons.chevron, null, Modifier.size(16.dp), tint = Ink.faint)
}

/** A widget must leave local edits (e.g. a server rename) in place. Never retain the field contents. */
@Composable
private fun keepFormOpen() {
    val activity = LocalActivity.current as? app.unbraid.MainActivity ?: return
    DisposableEffect(activity) {
        activity.formFields++
        onDispose { activity.formFields-- }
    }
}

/** Pill text field. Secret fields are monospace with a show/hide eye. */
@Composable
fun PillField(
    value: String, onChange: (String) -> Unit, label: String, modifier: Modifier = Modifier, placeholder: String = label, secret: Boolean = false,
    imeAction: ImeAction = ImeAction.Done, onDone: () -> Unit = {}, numeric: Boolean = false, form: Boolean = true,
) {
    if (form && value.isNotEmpty()) keepFormOpen()
    var focused by remember { mutableStateOf(false) }
    var visible by remember { mutableStateOf(false) }
    val pill = RoundedCornerShape(28.dp)
    val style = if (secret) Type.body.copy(fontFamily = Mono, fontWeight = FontWeight.Normal, fontSize = 13.sp) else Type.body
    Row(
        modifier.fillMaxWidth().height(56.dp).clip(pill).background(Ink.surfaceHigh)
            .border(2.dp, if (focused) Ink.accent else Color.Transparent, pill).padding(start = 20.dp, end = if (secret) 4.dp else 20.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.weight(1f)) {
            if (value.isEmpty()) Text(placeholder, style = style, color = Ink.dim, maxLines = 1)
            BasicTextField(
                value, onChange, singleLine = true, textStyle = style.copy(color = Ink.text), cursorBrush = SolidColor(Ink.accent),
                visualTransformation = if (secret && !visible) PasswordVisualTransformation() else VisualTransformation.None,
                keyboardOptions = KeyboardOptions(keyboardType = if (secret) KeyboardType.Password else if (numeric) KeyboardType.Number else KeyboardType.Text, autoCorrectEnabled = false, imeAction = imeAction),
                keyboardActions = KeyboardActions(onDone = { onDone() }),
                modifier = Modifier.fillMaxWidth().onFocusChanged { focused = it.isFocused }.semantics { contentDescription = label },
            )
        }
        if (secret) IconTap(if (visible) Icons.eyeOff else Icons.eye, if (visible) "Hide $label" else "Show $label", { visible = !visible }, tint = Ink.dim)
    }
}

// All outlined editors share this call, including those in dialogs and sheets outside the import flow.
@Composable
fun inkFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = Ink.text, unfocusedTextColor = Ink.text, errorTextColor = Ink.text, cursorColor = Ink.accent, errorCursorColor = Ink.bad,
    focusedBorderColor = Ink.accent, unfocusedBorderColor = Ink.faint, errorBorderColor = Ink.bad,
    focusedLabelColor = Ink.accent, unfocusedLabelColor = Ink.dim, errorLabelColor = Ink.bad,
    focusedPlaceholderColor = Ink.faint, unfocusedPlaceholderColor = Ink.faint,
    focusedSupportingTextColor = Ink.dim, unfocusedSupportingTextColor = Ink.dim, errorSupportingTextColor = Ink.bad,
).also { keepFormOpen() }

/** Dialog text field. Secret fields are masked, with a show/hide eye. */
@Composable
fun DialogField(value: String, onChange: (String) -> Unit, label: String, placeholder: String = "", secret: Boolean = false, singleLine: Boolean = true, uri: Boolean = false) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value, onChange, Modifier.fillMaxWidth(), singleLine = singleLine, label = { Text(label, style = Type.caption) },
        textStyle = Type.body.copy(fontFamily = Mono, fontWeight = FontWeight.Normal, fontSize = 13.sp),
        placeholder = { Text(placeholder, style = Type.body.copy(fontFamily = Mono, fontWeight = FontWeight.Normal, fontSize = 13.sp)) },
        visualTransformation = if (secret && !visible) PasswordVisualTransformation() else VisualTransformation.None,
        trailingIcon = if (secret) {
            { IconTap(if (visible) Icons.eyeOff else Icons.eye, if (visible) "Hide $label" else "Show $label", { visible = !visible }, size = 48.dp, tint = Ink.dim) }
        } else null,
        keyboardOptions = KeyboardOptions(keyboardType = if (secret) KeyboardType.Password else if (uri) KeyboardType.Uri else KeyboardType.Text, autoCorrectEnabled = false),
        colors = inkFieldColors(),
    )
}

private var secureCount = 0

/** Keeps the window out of screenshots and the recents thumbnail while it is composed. Nested uses count. */
@Composable
fun SecureWindow() {
    val window = LocalActivity.current?.window ?: return
    DisposableEffect(window) {
        secureCount++
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { if (--secureCount == 0) window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
}

/** Placed in a dialog with a text field: the dialog shrinks to the room above the keyboard, which in landscape covered its buttons. */
@Composable
internal fun AboveKeyboard() {
    val window = (LocalView.current.parent as? DialogWindowProvider)?.window
    @Suppress("DEPRECATION")
    SideEffect { window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE) }
}

/**
 * A confirm dialog, its title, texts and fields scrolling when there is little room. With [secure] its own window is also kept
 * out of screenshots (a dialog is a window of its own).
 */
@Composable
fun Prompt(
    title: String, confirm: String, onConfirm: () -> Unit, onDismiss: () -> Unit,
    enabled: Boolean = true, danger: Boolean = false, secure: Boolean = false, content: @Composable ColumnScope.() -> Unit,
) = FormDialog(
    onDismiss, { Secondary(confirm, onConfirm, color = if (!enabled) Ink.faint else if (danger) Ink.bad else Ink.accent, enabled = enabled) },
    { Secondary("Cancel", onDismiss, color = Ink.dim) }, secure,
) {
    Text(title, style = Type.title, color = Ink.text)
    content()
}

/**
 * The dialog under every question and form. In a low, wide window (a phone on its side) the buttons go beside the content: under
 * it, with the keyboard open, they and the dialog's own margins left no room for the field. Decided by the window alone,
 * since a layout that changed when the keyboard opens would drop the focus and close it again.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun FormDialog(onDismiss: () -> Unit, confirm: @Composable () -> Unit, dismiss: @Composable () -> Unit, secure: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    val low = LocalConfiguration.current.run { screenHeightDp < 480 && screenWidthDp >= 600 }
    val properties = DialogProperties(securePolicy = if (secure) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit, usePlatformDefaultWidth = !low)
    val body = @Composable { modifier: Modifier ->
        AboveKeyboard()
        Column(modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
    if (low) BasicAlertDialog(onDismiss, Modifier.padding(horizontal = 24.dp).widthIn(max = 640.dp), properties) {
        Surface(shape = RoundedCornerShape(28.dp), color = Ink.surface, contentColor = Ink.dim) {
            Row(Modifier.padding(start = 24.dp, end = 12.dp, top = 12.dp, bottom = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                ProvideTextStyle(Type.sub) { body(Modifier.weight(1f)) }
                dismiss()
                confirm()
            }
        }
    } else AlertDialog(onDismiss, confirm, dismissButton = dismiss, text = { body(Modifier) }, containerColor = Ink.surface, textContentColor = Ink.dim, properties = properties)
}

@Composable
fun Caption(text: String, modifier: Modifier = Modifier, color: Color = Ink.dim) =
    Text(text, style = Type.caption, color = color, modifier = modifier.padding(start = 24.dp, end = Gutter, top = 8.dp))
