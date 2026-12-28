package app.unbraid.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.data.DIRECT
import androidx.compose.runtime.State
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.unbraid.data.OwnServer
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal val PORT_INFO = Info("Proxy server", "What is checked", "This only checks if the port answers. Your login is used when you connect.")
/** In the Add connection sheet, and in a few words on a screen. */
internal const val PROXY_ABOUT = "SOCKS5 on this phone. Incompatible with Android’s ‘Block connections without VPN’."
internal const val PROXY_LIMIT = "SOCKS5 · not with Android's blocking"

/** Adds, edits or confirms a proxy server as a provider is signed in to: choose its app, then its details. */
@Composable
fun ProxyScreen(ui: Ui) {
    val draft = ui.importDraft
    val disclosed by ui.disclosed.collectAsStateWithLifecycle()
    val close = { draft.clear() }
    var choosing by rememberSaveable { mutableStateOf(false) }
    // Leaving the details drops a check still running: nothing is saved behind the list.
    val choose = { draft.resetProxyCheck(); choosing = true }
    when {
        !disclosed -> {
            Box(Modifier.fillMaxSize().background(Ink.ground))
            AppsDisclosure({ ui.acceptDisclosure() }, close)
        }
        draft.proxyApp == null || choosing -> {
            // Editing, the list came from the details and goes back there; adding, it is the first page and leaves.
            val editing = choosing && draft.refill != null && draft.proxyApp != null
            BackHandler(editing) { choosing = false }
            ChooseApp(ui, if (editing) ({ choosing = false }) else close) { draft.proxyChoice(it); choosing = false }
        }
        else -> {
            // Back to the list when adding; editing starts here, so Back leaves.
            BackHandler(draft.refill == null, choose)
            Details(ui, draft, if (draft.refill == null) choose else close, choose)
        }
    }
}

@Composable
private fun ChooseApp(ui: Ui, close: () -> Unit, pick: (AppInfo) -> Unit) {
    val apps by ui.apps.collectAsStateWithLifecycle()
    val pm = LocalContext.current.packageManager
    // Apps that can run a VPN: proxy apps nearly always can. Read app by app, as a search skips services that
    // aren't exported; the list waits for it, or the likely ones would appear above what is in view.
    val vpns by produceState<Set<String>?>(null, apps) {
        if (apps.isNotEmpty()) value = withContext(Dispatchers.IO) { apps.filter { a -> !a.system && runCatching {
            pm.getPackageInfo(a.pkg, PackageManager.GET_SERVICES).services?.any { it.permission == Manifest.permission.BIND_VPN_SERVICE }
        }.getOrNull() == true }.map { it.pkg }.toSet() }
    }
    var q by rememberSaveable { mutableStateOf("") }
    val (likely, others) = remember(apps, vpns, q.trim()) { vpns?.let { proxyApps(apps, it, q.trim()) } ?: (emptyList<AppInfo>() to emptyList()) }
    Screen(
        overline = "Providers & servers", title = "Add proxy server", sub = "Choose the app that runs it",
        navigation = { IconTap(Icons.close, "Close", close) }, search = { SearchField(q, { q = it }, "Find an installed app") }, scrollHeader = shortScreen(),
    ) {
        fun LazyListScope.list(title: String, list: List<AppInfo>, sub: String?) {
            if (list.isEmpty()) return
            item(key = title) { SectionLabel(title) }
            itemsIndexed(list, key = { _, a -> a.pkg }) { i, a ->
                GroupRow(i, list.size, apps.proxyLabel(a.pkg), sub, onClick = { pick(a) }, leading = { AppIcon(ui, a.pkg, a.label) }, trailing = { Chevron() })
            }
        }
        list("Likely", likely, "VPN or proxy app")
        list("Other apps", others, null)
        if (vpns != null && likely.isEmpty() && others.isEmpty()) item { Caption("No matching apps. Install the app that runs your proxy, then try again.") }
    }
}

/** The proxy servers whose port nothing accepts a connection on, tried every few seconds while the screen is in front. */
@Composable
internal fun rememberSilentProxies(ui: Ui, servers: List<OwnServer>): State<Set<String>> {
    val ports = servers.mapNotNull { s -> s.socks5?.takeIf { !s.keyless && !it.needsConfirmation }?.let { s.id to it.port } }
    val life = LocalLifecycleOwner.current
    return produceState(emptySet<String>(), ports) {
        if (ports.isEmpty()) { value = emptySet(); return@produceState }
        life.repeatOnLifecycle(Lifecycle.State.RESUMED) { while (true) {
            val dead = ports.map { it.second }.distinct().filterTo(HashSet()) { port -> withContext(Dispatchers.IO) { !ui.accepts(port) } }
            value = ports.filter { it.second in dead }.map { it.first }.toSet()
            delay(4_000)
        } }
    }
}

/** The apps to choose from, those that can run a VPN first; system apps only when searched for. */
internal fun proxyApps(apps: List<AppInfo>, vpns: Set<String>, query: String): Pair<List<AppInfo>, List<AppInfo>> = apps
    .filter { it.identity != null && (if (query.isEmpty()) !it.system else it.label.contains(query, true) || it.pkg.contains(query, true)) }
    .partition { it.pkg in vpns }

/** Use the full list so a search and the Direct prompt name the same app. */
internal fun List<AppInfo>.proxyLabel(pkg: String): String {
    val label = firstOrNull { it.pkg == pkg }?.label ?: return pkg
    return if (any { it.pkg != pkg && it.label == label }) "$label ($pkg)" else label
}

@Composable
private fun Details(ui: Ui, draft: ImportDraft, back: () -> Unit, chooseApp: () -> Unit) {
    SecureWindow()
    val app = draft.proxyApp ?: return
    val helper = ui.apps.collectAsStateWithLifecycle().value.proxyLabel(app.pkg)
    val setup by ui.setup.collectAsStateWithLifecycle()
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val signedIn by ui.signedIn.collectAsStateWithLifecycle()
    val lockdown = ui.vpn.collectAsStateWithLifecycle().value.lockdown
    val context = LocalContext.current
    val focus = LocalFocusManager.current
    val direct = remember(setup, app) { ui.proxyDirect(app) }
    val first = draft.firstProxy(setup, signedIn, accounts.isNotEmpty())
    val disclosure = when {
        !first -> directText(setup.viewAs(draft.proxyProfile), app.pkg, helper, direct)
        !lockdown && direct is ProxyDirect.Grant -> "$helper will connect directly without the DNS filter. Other apps will use its proxy."
        else -> null
    }
    val ready = draft.port.isNotEmpty() && !draft.proxyChecking && (!first || disclosure != null)
    fun actionLabel(action: String) = if (disclosure == null) Modifier else Modifier.semantics { contentDescription = "$action. $disclosure" }
    var losing by remember { mutableStateOf<(() -> Unit)?>(null) }
    var agreed by retain { mutableStateOf<String?>(null) } // a retry doesn't ask the same again, also after turning the phone
    val loss = setup.spareLoss(draft.proxyTarget, draft.proxyProfile, helper)
    fun submit(check: Boolean = true) {
        val save = { ui.submitProxy(direct, asDefault = first, check = check) }
        if (loss == null || loss == agreed) save() else losing = save
    }
    losing?.let { save -> loss?.let { SpareLossPrompt(it, { losing = null; agreed = it; save() }) { losing = null } } }
    val feedback = Modifier.padding(horizontal = 8.dp).semantics { liveRegion = LiveRegionMode.Polite }
    Screen(
        overline = if (draft.refill == null) "Add proxy server" else "Proxy server", title = app.label, sub = "Enter its details",
        navigation = { IconTap(Icons.back, "Back", back) }, scrollHeader = shortScreen(),
        // Laid out under the form, as on the sign-in page: over it, the button hid the field being typed in.
        bottom = {
            Column(
                Modifier.fillMaxWidth().background(Ink.ground).imePadding().navigationBarsPadding()
                    .padding(start = Gutter, end = Gutter, top = 8.dp, bottom = 16.dp),
            ) {
                val action = when {
                    first && draft.proxySilent -> "Retry and use as default"
                    first -> "Use as default"
                    draft.proxySilent -> "Try again"
                    else -> "Continue"
                }
                Primary(action, { submit() }, actionLabel(action), enabled = ready, busy = draft.proxyChecking)
            }
        },
    ) {
        item {
            Column(Modifier.padding(start = Gutter, end = Gutter, top = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (draft.refill != null) GroupRow(0, 1, helper, "The app that runs it", onClick = chooseApp, leading = { AppIcon(ui, app.pkg, app.label) }, trailing = { Chevron() })
                @Composable
                fun field(label: String, value: String, hint: String, secret: Boolean = false, numeric: Boolean = false, last: Boolean = false, set: (String) -> Unit) {
                    Text(label, style = Type.sub.copy(fontWeight = FontWeight.Medium), color = Ink.text, modifier = Modifier.padding(horizontal = 8.dp))
                    PillField(value, { set(it); draft.proxyEdited() }, label, placeholder = hint, secret = secret, numeric = numeric,
                        imeAction = if (last) ImeAction.Done else ImeAction.Next,
                        onDone = { if (first) focus.clearFocus() else if (ready) submit() })
                }
                disclosure?.let { full ->
                    val line = directLine(helper, direct)
                    if (line == null) Text(full, style = Type.sub, color = Ink.text, modifier = Modifier.padding(horizontal = 8.dp))
                    else InfoNote(line, Info("Proxy server", "Why it goes Direct", full), Modifier.padding(start = 8.dp))
                }
                if (first && direct is ProxyDirect.Refuse)
                    Text("⚠ $helper can't be the default because ${direct.reason}.", style = Type.sub, color = Ink.bad, modifier = feedback)
                Text("Start SOCKS5. Leave ${app.label}’s VPN off.", style = Type.sub, color = Ink.text, modifier = Modifier.padding(horizontal = 8.dp))
                if (lockdown) Text("⚠ Android blocks this proxy. Choose a Shadowsocks link or a VPN file to keep blocking on.", style = Type.caption, color = Ink.bad, modifier = feedback)
                Secondary("Paste SOCKS5 link", { ui.pasteProxy() })
                draft.proxyFeedback?.let { Text(it, style = Type.caption, color = Ink.text, modifier = feedback) }
                field("SOCKS5 port", draft.port, "From ${app.label}'s settings", numeric = true) { draft.port = it.filter(Char::isDigit).take(5) }
                field("Username", draft.user, "Only if ${app.label} asks for one") { draft.user = it }
                // A password just pasted starts hidden even if the previous one was showing.
                key(draft.proxyPastes) { field("Password", draft.pass, "Only if ${app.label} asks for one", secret = true, last = true) { draft.pass = it } }
                draft.error?.let { Text("⚠ $it", style = Type.caption, color = Ink.bad, modifier = feedback) }
                if (draft.proxySilent) {
                    Text("⚠ Nothing answers on port ${draft.port}. Start the proxy in ${app.label}, or check the port.", style = Type.caption, color = Ink.bad, modifier = feedback)
                    context.packageManager.getLaunchIntentForPackage(app.pkg)?.let { open -> Secondary("Open ${app.label}", { runCatching { context.startActivity(open) } }) }
                    if (ready && !first) {
                        val action = "Save without checking"
                        Secondary(action, { submit(check = false) }, actionLabel(action), color = Ink.dim)
                    }
                }
                InfoNote("Checks the port only", PORT_INFO, Modifier.padding(start = 8.dp))
                if (first && disclosure != null) {
                    InfoNote("No UDP: some calls may fail", Info("Proxy server", "What this proxy can't do",
                        "UDP is off. Some calls and video may fail. You can't use this proxy for website routes or with Android's Block connections without VPN."), Modifier.padding(start = 8.dp))
                } else if (!first && setup.untouched && accounts.isEmpty()) {
                    Text("On a new setup, also choose a default in Routes for your other apps.",
                        style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 8.dp))
                }
            }
        }
    }
}

/** [directText] in a few words; null when the app doesn't go Direct, which is said in full. */
internal fun directLine(label: String, direct: ProxyDirect) = when (direct) {
    is ProxyDirect.Refuse -> null
    else -> "$label goes Direct, without VPN" + if ((direct as? ProxyDirect.Grant)?.filterChanges == true) " or DNS filter" else ""
}

/** What becomes of the proxy app's own traffic, in words: [direct] is what saving does. */
internal fun directText(s: app.unbraid.data.Setup, pkg: String, label: String, direct: ProxyDirect): String = when (direct) {
    ProxyDirect.Already -> "$label goes Direct, so its traffic never loops."
    is ProxyDirect.Refuse -> "$label needs Direct to work, and isn't changed here because ${direct.reason}. Set it in Apps."
    is ProxyDirect.Grant -> {
        val via = s.route(direct.from)?.name
        val filter = if (direct.filterChanges) " or the DNS filter" else ""
        when {
            pkg !in s.apps && direct.from == DIRECT -> "$label goes Direct like your other apps and will stay on Direct if the default changes${if (direct.filterChanges) ", without the DNS filter" else ""}. Its traffic never loops."
            s.apps[pkg] == DIRECT -> "$label will go Direct without the DNS filter, so its traffic never loops."
            else -> (if (via == null) "" else if (pkg in s.apps) "$label now uses $via. " else "$label now follows the default, $via. ") + "${if (via == null) label else "It"} will go Direct, without a VPN$filter, so its traffic never loops."
        }
    }
}
