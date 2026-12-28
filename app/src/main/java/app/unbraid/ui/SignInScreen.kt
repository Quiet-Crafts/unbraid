package app.unbraid.ui

import app.unbraid.BuildConfig
import app.unbraid.WORDMARK
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.foundation.layout.Row
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.retain
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.foundation.layout.height
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.data.Field
import app.unbraid.data.ProtonVpn
import app.unbraid.data.Provider
import app.unbraid.data.Providers
import kotlinx.coroutines.launch

/**
 * First run, or "Add provider" when [onClose] is set. Step 1 picks a provider or an import; step 2 is that provider's
 * form. A file imported here is used by [importFor] ("" a new route, "app:<pkg>" or a route id), then [onImported] runs
 * (by default [onClose]). Never in screenshots.
 */
@Composable
fun SignInScreen(ui: Ui, importFor: String = "", onImported: (() -> Unit)? = null, proxy: (() -> Unit)? = null, onClose: (() -> Unit)? = null) {
    var step by rememberSaveable { mutableStateOf<String?>(null) }
    val provider = Providers.get(step.orEmpty())
    SecureWindow()
    BackHandler(provider != null) { provider?.let { ui.discardForm(it.id) }; step = null }
    val back = { provider?.let { ui.discardForm(it.id) }; step = null }
    when (provider) {
        null -> Choose(ui, importFor, proxy, onImported ?: onClose, onClose) { step = it.id }
        is ProtonVpn -> ProtonSetup(ui, provider, onClose, back)
        else -> Form(ui, provider, onClose, back = back)
    }
}

/**
 * Where a file imported from Add provider goes when it was opened from the picker for [picker]: that app ("app:<pkg>")
 * or that route; otherwise ("" new route, "default", no picker) a new route, as from Settings.
 */
internal fun importTarget(picker: String?, s: app.unbraid.data.Setup) = picker?.takeIf { it.startsWith("app:") || s.route(it) != null } ?: ""

internal val EARLIER_INFO = Info("Sign in", "Your earlier routes", "They stay. While unbraid is connected, apps on them are offline until you sign in again or choose other routes for them.")

private class Other(val title: String, val sub: String, val go: () -> Unit)

/** Only the first sign-in has a shortcut. Its row comes before the providers, after any notice and scrolling title. */
internal fun connectionOptionsIndex(adding: Boolean, setup: app.unbraid.data.Setup, providers: Int, notice: String?, scrollHeader: Boolean): Int? =
    if (adding || !setup.untouched) null else providers + 1 + (if (notice != null) 1 else 0) + (if (scrollHeader) 1 else 0)

@Composable
private fun Choose(ui: Ui, importFor: String, proxy: (() -> Unit)?, onImported: (() -> Unit)?, onClose: (() -> Unit)?, pick: (Provider) -> Unit) {
    val importer = rememberImporter(ui, importFor) { onImported?.invoke() }
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val notice by ui.notice.collectAsStateWithLifecycle()
    val setup by ui.setup.collectAsStateWithLifecycle()
    val providers = Providers.all.filter { p ->
        val saved = accounts[p.id]
        saved == null || p is ProtonVpn && runCatching { p.account(saved).protonDirect == null }.getOrDefault(false)
    }
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val scrollHeader = shortScreen()
    val options = connectionOptionsIndex(onClose != null, setup, providers.size, notice, scrollHeader)
    Screen(
        // First run greets with the logo; adding one later is an ordinary page with Close top-leading.
        overline = if (onClose == null) "Sign in" else "Providers & servers", title = if (onClose == null) WORDMARK else "Add provider", sub = "Choose your VPN",
        navigation = onClose?.let { { IconTap(Icons.close, "Close", it) } },
        state = list, scrollHeader = scrollHeader,
    ) {
        // A sign-out that couldn't finish (e.g. a device slot left registered) lands here after the last provider goes.
        notice?.let { n -> item { Caption(n, Modifier.tap({ ui.dismissNotice() }), color = Ink.bad) } }
        item {
            if (options == null) Gap(8.dp) else {
                val shape = RoundedCornerShape(20.dp)
                Box(
                    Modifier.padding(start = Gutter, end = Gutter, bottom = 4.dp).fillMaxWidth().heightIn(min = 48.dp)
                        .clip(shape).border(1.dp, Ink.faint, shape)
                        .tap({ scope.launch { list.scrollToItem(options) } }, "Jump to connection options", Role.Button)
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text("Files, links, private networks & backup\u00a0↓", style = Type.caption.copy(fontWeight = FontWeight.Medium), color = Ink.text, textAlign = TextAlign.Center)
                }
            }
        }
        itemsIndexed(providers) { i, p ->
            val details = if (p is ProtonVpn) "Proton sign-in or WireGuard config" else p.fields.joinToString(" · ") { it.label }
            GroupRow(i, providers.size, p.name, details, onClick = { pick(p) }, trailing = { Chevron() })
        }
        item {
            if (options == null) SectionLabel("Other")
            else Box(Modifier.semantics(mergeDescendants = true) { heading(); liveRegion = LiveRegionMode.Polite }) {
                SectionLabel("Your connections & backup")
            }
        }
        val other = listOfNotNull(
            Other("Import a config file", CONFIG_FORMATS) { importer.file() },
            Other("Shadowsocks link", "Paste an ss:// access key") { importer.shadowsocks() },
            Other(SERVER_INPUT, SERVER_FORMATS) { importer.serverLink() }.takeIf { onClose == null },
            Other("Proxy server", PROXY_LIMIT) { proxy?.invoke() }.takeIf { proxy != null && setup.allowsLocalProxy(importFor) },
            Other("Tailscale only", "No VPN provider, just your tailnet") { ui.useTailscaleOnly() }.takeIf { onClose == null },
            Other("NetBird only", "No VPN provider, just your NetBird network") { ui.useNetbirdOnly() }.takeIf { onClose == null },
            Other("Restore a backup", "A file saved with Back up settings") { ui.backup.startRestore() }.takeIf { onClose == null },
        )
        itemsIndexed(other) { i, o -> GroupRow(i, other.size, o.title, o.sub, onClick = o.go, trailing = { Chevron() }) }
        // Signed out of every provider: routes set up before stay (their apps wait offline), nothing moves them by itself.
        if (onClose == null && !setup.untouched && setup.routes.any { !it.imported }) item {
            InfoNote("Your earlier routes need a sign-in", EARLIER_INFO, Modifier.padding(start = 24.dp, end = Gutter), warn = true)
        }
        importer.error?.let { e -> item { Caption(e, color = Ink.bad) } }
        // For people without an account: the website lists providers (its links are marked when they may earn a commission).
        if (BuildConfig.SUPPORT_ASKS) {
            item {
                val context = androidx.compose.ui.platform.LocalContext.current
                Row(
                    Modifier.padding(start = Gutter, end = Gutter, top = 24.dp).fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(28.dp)).background(Ink.accentContainer)
                        .clickable(role = Role.Button) { context.openUrl(PROVIDERS_URL) }.padding(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally), verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.search, null, Modifier.size(22.dp), tint = Ink.accent)
                    Text("Need a VPN account?", style = Type.body, color = Ink.text, modifier = Modifier.weight(1f, fill = false))
                    Icon(Icons.external, null, Modifier.size(18.dp), tint = Ink.dim)
                }
            }
            item { Caption("Opens unbraid.app. Links marked Affiliate link may earn us a commission if you subscribe.") }
        }
    }
    importer.Dialogs()
}

@Composable
internal fun ProtonCatalogueWarning(enable: () -> Unit, dismiss: () -> Unit) {
    Prompt("Use Gluetun’s server list?", "Use server list", enable, dismiss) {
        Text("unbraid will trust Gluetun for Proton server addresses and public keys. A wrong entry could send your traffic through a VPN server that Proton doesn’t operate.", style = Type.sub)
    }
}

@Composable
private fun ProtonSetup(ui: Ui, provider: ProtonVpn, onClose: (() -> Unit)?, back: () -> Unit) {
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val signing by ui.signing.collectAsStateWithLifecycle()
    val saved = accounts[provider.id]
    val busy = provider.id in signing
    val startedWithoutConfig = rememberSaveable(provider.id) { saved == null }
    var manual by rememberSaveable(provider.id) { mutableStateOf(false) }
    var login by retain(provider.id) { mutableStateOf(false) }
    val pendingConfig = ui.needsProtonConfig(provider.id)
    val added = startedWithoutConfig && !busy && saved?.let { provider.account(it).protonDirect != null } == true
    LaunchedEffect(added) { if (added && !manual) onClose?.invoke() }
    val leaveStep = {
        if (!busy) {
            manual = false
            ui.discardForm(provider.id)
        }
    }
    BackHandler(manual || pendingConfig, onBack = leaveStep)

    when {
        manual -> Form(ui, provider, onClose, back = leaveStep)
        pendingConfig -> Form(ui, provider, onClose, back = leaveStep, direct = { ui.addDirectProton(provider, it) })
        else -> Screen(
            overline = "Add provider", title = provider.name, sub = "",
            navigation = { IconTap(Icons.back, "Back", back) },
        ) {
            item {
                Column(Modifier.fillMaxWidth().padding(horizontal = Gutter, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Primary("Sign in to Proton", { ui.formError.remove(provider.id); login = true })
                    if (saved == null) Secondary("Import WireGuard config", { ui.formError.remove(provider.id); manual = true })
                    ui.formError[provider.id]?.let { Text(it, style = Type.caption, color = Ink.bad) }
                }
            }
        }
    }
    if (login) {
        if (saved != null) ProtonDirectDialog(provider, saved, connected = { onClose?.invoke() }) { login = false }
        else ProtonLoginDialog(dismiss = { login = false }) { session, takeSession ->
            ui.beginProtonSetup(provider.id, session)
            takeSession()
        }
    }
}

@Composable
private fun Form(ui: Ui, provider: Provider, onClose: (() -> Unit)?, back: () -> Unit, direct: ((String) -> Unit)? = null) {
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val signing by ui.signing.collectAsStateWithLifecycle()
    val busy = provider.id in signing
    val proton = provider is app.unbraid.data.ProtonVpn
    var useCatalogue by rememberSaveable(provider.id) { mutableStateOf(false) }
    var confirmCatalogue by remember(provider.id) { mutableStateOf(false) }
    val acceptsKey = proton && (direct != null || useCatalogue)
    val error = ui.formError[provider.id]
    val link = ui.formLink[provider.id]
    // A question the provider asked (a two-factor code, a captcha) is one more field, answered and sent with the rest.
    val asked = ui.challenge[provider.id]
    // Every device slot is taken and the provider can free one by signing out the others: offered, and asked again before it happens.
    val full = ui.slotsFull[provider.id]
    // Tied to this offer: a new attempt never opens with the confirm already up.
    var confirmFull by remember(full) { mutableStateOf(false) }
    val fields = provider.fields + listOfNotNull(asked?.field)
    fun key(f: Field) = "${provider.id}:${f.key}"
    val context = androidx.compose.ui.platform.LocalContext.current
    var scanFor by rememberSaveable(provider.id) { mutableStateOf<String?>(null) }
    var scanning by rememberSaveable(provider.id) { mutableStateOf(false) }
    val scan = rememberQrScan { uri, photo ->
        val field = provider.fields.firstOrNull { it.key == scanFor }
        if (field == null) photo?.close() else ui.readQr(uri, key(field), provider.id, photo)
    }
    // The field's key, saved: the picker may outlive this activity (rotation), and its file must still land.
    var fileFor by rememberSaveable(provider.id) { mutableStateOf<String?>(null) }
    // Config files keep their line breaks only when loaded from a file; a pasted .conf in one line can't be parsed.
    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val f = provider.fields.firstOrNull { it.key == fileFor } ?: return@rememberLauncherForActivityResult
        fileFor = null
        if (uri == null) return@rememberLauncherForActivityResult
        // In the view model, off the main thread: a slow document provider neither freezes the app nor loses the file on rotation.
        ui.loadFormFile(uri, key(f), provider.id)
    }
    val ready = fields.all { ui.form[key(it)].orEmpty().isNotBlank() }
    // The sign-in runs in the view model; when it lands, this form is done.
    val done = direct == null && provider.id in accounts
    LaunchedEffect(done) { if (done) onClose?.invoke() }

    fun submit() {
        if (busy || !ready) return
        if (direct != null) {
            direct(ui.form["${provider.id}:key"].orEmpty())
            return
        }
        val extra = if (proton && useCatalogue) mapOf(app.unbraid.data.PROTON_CATALOGUE to "true") else emptyMap()
        ui.signIn(provider, fields.associate { it.key to ui.form[key(it)].orEmpty() }, extra)
    }

    Screen(
        overline = if (direct == null) "Sign in" else provider.name,
        title = if (direct == null) provider.name else "Add your WireGuard key",
        sub = if (direct == null) "Enter your details" else "Use an existing key from your Proton account.",
        navigation = { IconTap(Icons.back, "Back", back) },
        scrollHeader = shortScreen(),
        // The Continue bar is laid out under the form, in the screen's own bottom slot: the room it takes — its height
        // at the text size in use, the keyboard and navigation bar under it — is kept clear of the form's last field.
        bottom = {
            Column(
                Modifier.fillMaxWidth().background(Ink.ground).imePadding().navigationBarsPadding()
                    .padding(start = Gutter, end = Gutter, top = 8.dp, bottom = 16.dp),
            ) { Primary("Continue", ::submit, enabled = ready, busy = busy) }
        },
    ) {
        item {
            Column(Modifier.padding(start = Gutter, end = Gutter, top = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                fields.forEachIndexed { i, f ->
                    if (f == asked?.field) asked.image?.let { png ->
                        remember(png) { android.graphics.BitmapFactory.decodeByteArray(png, 0, png.size)?.asImageBitmap() }?.let {
                            androidx.compose.foundation.Image(it, "Captcha", Modifier.padding(horizontal = 8.dp).fillMaxWidth().height(96.dp).background(androidx.compose.ui.graphics.Color.White))
                        }
                    }
                    val label = if (acceptsKey) "WireGuard config or private key" else f.label
                    Text(label, style = Type.sub.copy(fontWeight = FontWeight.Medium), color = Ink.text, modifier = Modifier.padding(horizontal = 8.dp))
                    PillField(
                        ui.form[key(f)].orEmpty(), { ui.form[key(f)] = it; if (f != asked?.field) { ui.formError.remove(provider.id); ui.formLink.remove(provider.id); ui.challenge.remove(provider.id); ui.slotsFull.remove(provider.id) } },
                        label, placeholder = if (acceptsKey) "Paste the .conf or its PrivateKey" else f.hint.ifBlank { label }, secret = f.secret,
                        imeAction = if (i == fields.lastIndex) ImeAction.Done else ImeAction.Next, onDone = ::submit,
                    )
                    if (f.qr) Row(Modifier.padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Or scan its QR code: take a photo, or pick a screenshot", style = Type.caption, color = Ink.dim, modifier = Modifier.weight(1f))
                        Secondary("Scan QR code", { scanFor = f.key; scanning = true })
                    }
                    if (f.file) Row(Modifier.padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        val v = ui.form[key(f)].orEmpty()
                        Text(if ('\n' in v || '\r' in v) "Config file loaded" else "Or load the downloaded file", style = Type.caption, color = Ink.dim, modifier = Modifier.weight(1f))
                        Secondary("Choose file", { fileFor = f.key; context.openSystemScreen(NO_FILE_PICKER) { pickFile.launch(arrayOf("*/*")) } })
                    }
                }
                // A question isn't a failure: it reads as an instruction, not in red.
                error?.let { Text(it, style = Type.caption, color = if (asked != null) Ink.text else Ink.bad, modifier = Modifier.padding(horizontal = 8.dp)) }
                link?.let { u -> Secondary("Open the ${provider.name} client area", { context.openUrl(u) }) }
                if (full != null && !busy) {
                    Row(
                        Modifier.padding(top = 8.dp).heightIn(min = 48.dp).clip(RoundedCornerShape(24.dp)).background(Ink.accentContainer)
                            .clickable(role = Role.Button) { confirmFull = true }.padding(horizontal = 20.dp, vertical = 12.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.logout, null, Modifier.size(20.dp), tint = Ink.accent)
                        Text("Sign out your other devices", style = Type.body, color = Ink.text)
                    }
                    Text(
                        "${provider.name} signs out every other device on this account, then this phone signs in. You are asked first.",
                        style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 8.dp),
                    )
                }
                if (proton && direct == null) GroupRow(0, 1, "Use third-party server list", "Pick Proton servers with one WireGuard key",
                    onClick = { if (!busy) { if (useCatalogue) useCatalogue = false else confirmCatalogue = true } },
                    checked = useCatalogue, trailing = { Toggle(useCatalogue, enabled = !busy) })
                val help = when {
                    direct != null -> "A whole .conf file keeps its settings; a key alone uses the defaults."
                    proton && useCatalogue -> "Proton config or its WireGuard private key."
                    else -> provider.help
                }
                Text(
                    "$help Stored encrypted on this phone.",
                    style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 8.dp),
                )
            }
        }
    }
    if (confirmCatalogue) ProtonCatalogueWarning({ confirmCatalogue = false; useCatalogue = true }, { confirmCatalogue = false })
    if (confirmFull && full != null) Prompt("Sign out your other ${provider.name} devices?", "Sign out the others", {
        confirmFull = false
        ui.signIn(provider, fields.associate { it.key to ui.form[key(it)].orEmpty() }, full.retry)
    }, { confirmFull = false }, danger = true) {
        Text(full.confirm, style = Type.sub)
    }
    if (scanning) Prompt("Scan QR code", "Take a photo", { scanning = false; scan.photo() }, { scanning = false }) {
        Text("Photograph the QR code with your camera app, or pick a screenshot of it.", style = Type.sub)
        Secondary("Choose a picture", { scanning = false; scan.picture() })
    }
}
