package app.unbraid.ui

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.unbraid.data.Backup
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.data.RelayProfile
import app.unbraid.data.Setup
import app.unbraid.data.Subscription
import app.unbraid.data.Subscriptions
import app.unbraid.data.SsProfile
import app.unbraid.data.WgPeer
import app.unbraid.data.newServerId
import app.unbraid.vpn.Compiler
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.URI

private const val CAP = 64 * 1024
private const val ONE_SERVER = "Use one link or config to restore this server."
internal const val CONFIG_FORMATS = "WireGuard or AmneziaWG (.conf) · Amnezia key (.vpn) · OpenVPN (.ovpn)"
internal const val SERVER_INPUT = "Server link or QR code"
internal const val SERVER_FORMATS = "VLESS, Trojan, VMess, Shadowsocks (including ShadowTLS v3), Hysteria2, TUIC v5 or AnyTLS links · HTTPS subscription · sing-box, Xray, Clash, Mihomo or SIP008 config · WireGuard or AmneziaWG config · Amnezia key"

private val RelayProfile.address get() = if (ports == null) "$server · port $port" else "$server · ports $ports"

/** The text behind [uri], or null when it can't be read or is over [cap] bytes; never reads more than the cap plus one byte. */
internal fun readCapped(cr: ContentResolver, uri: Uri, cap: Int = CAP): String? =
    runCatching { cr.openInputStream(uri)?.use { it.readNBytes(cap + 1) } }.getOrNull()?.takeIf { it.size <= cap }?.toString(Charsets.UTF_8)

/** Import prompts waiting for input. Held by [Ui] so rotation keeps them; in memory only, since they hold passwords and keys. */
@Stable
class ImportDraft {
    /** OpenVPN config text and name awaiting a login; null = no prompt. */
    var ovpn by mutableStateOf<Pair<String, String>?>(null)
    var user by mutableStateOf("")
    var pass by mutableStateOf("")
    /** A website list can fill Android's saved state on its own. Keep it here while its sheet is open: opening a profile clears the server forms only. */
    internal var siteList by mutableStateOf<String?>(null)
    /** The Shadowsocks link being typed; null = no prompt. */
    var link by mutableStateOf<String?>(null)
    /** A parsed Shadowsocks config awaiting the same confirmation as a link. */
    internal var ssConfig by mutableStateOf<SsProfile?>(null)
    /** A server link awaiting preview or confirmation. */
    var serverLink by mutableStateOf<String?>(null)
    var preview by mutableStateOf<RelayProfile?>(null)
    internal var subscription by mutableStateOf<URI?>(null)
        private set
    internal var offer by mutableStateOf<Subscription?>(null)
        private set
    internal var keep by mutableStateOf(true)
    internal var links by mutableStateOf(emptyList<Manual.ServerLine>())
        private set
    internal var unticked by mutableStateOf(emptySet<Int>())
    internal fun ticked(line: Manual.ServerLine) = line.problem == null && line.number !in unticked
    internal val selectedLinks get() = links.filter(::ticked).mapNotNull { it.server }
    /** The proxy server page ([ProxyScreen]) is open. */
    var socksOpen by mutableStateOf(false)
    internal var proxyApp by mutableStateOf<AppInfo?>(null)
    var port by mutableStateOf("")
    /** Each paste hides the password again. Editing the fields never makes a pasted draft manual. */
    internal var proxyPastes by mutableIntStateOf(0)
        private set
    internal val manualProxyPassword get() = pass.takeIf { proxyPastes == 0 && it.isNotEmpty() }
    /** Kept only until the fields change, to clear this exact clip after a successful save. */
    internal var proxyClip: String? = null
        private set
    internal var proxyFeedback by mutableStateOf<String?>(null)
        private set
    internal var proxyRefill: OwnServer? = null
    /** Where the proxy server is used once saved (null: from Settings, nowhere yet) and the profile shown when it was opened. */
    internal var proxyTarget: String? = null
    internal var proxyProfile: String? = null
    /** The profile in use when it was opened. */
    internal var proxyLive: String? = null
    /** The port is being tried; [proxySilent]: nothing accepted a connection on it. */
    var proxyChecking by mutableStateOf(false)
    var proxySilent by mutableStateOf(false)
    /** A valid WireGuard config waiting for its name; null = no prompt. */
    var wg by mutableStateOf<WgPeer?>(null)
    /** What the open prompt was read from, when its field shows something else: cleared from the clipboard once saved. */
    internal var clip: String? = null
    /** What the user calls this server, prefilled from the file name or host. */
    var name by mutableStateOf("")
    /** Why the open prompt's last import failed. */
    var error by mutableStateOf<String?>(null)
    /** Tapping Import again with the same warning imports anyway. */
    var warning by mutableStateOf<String?>(null)
    /** What the file picker was opened for, so a result that arrives after rotation is read the same way. */
    var kind = "any"
    var prefix: String? = null
    /** The own server, restored without keys, that this import gives its config back to; null = a new server. */
    var refill: String? = null
    /** Counts [clear]s: a parse started before the prompt was closed or replaced finds it changed and is dropped. */
    var generation = 0
        private set

    internal fun previewWg(peer: WgPeer, text: String) {
        wg = peer
        clip = text
        serverLink = null
        if (name.isEmpty()) name = Manual.cleanName(peer.endpoint.substringBeforeLast(':'), 40)
    }

    /** True when the input was an address. Only the button in its preview asks for the list. */
    internal fun previewSubscription(text: String): Boolean {
        error = try {
            val address = Manual.subscription(text) ?: return false
            require(refill == null) { ONE_SERVER }
            subscription = address
            null
        } catch (e: IllegalArgumentException) { problem(e) }
        return true
    }

    /** The list being fetched. In the screen model's [scope], so turning the phone doesn't stop it; [clear] does. */
    internal var fetching by mutableStateOf<Job?>(null)
        private set

    internal fun getList(scope: CoroutineScope, fetch: suspend () -> List<Manual.ServerLine>) {
        if (fetching != null) return
        error = null
        fetching = scope.launch(start = CoroutineStart.LAZY) {
            val job = coroutineContext[Job]
            try {
                unlessReplaced({ withContext(Dispatchers.Default) { fetch() } }) { r ->
                    error = try { previewLinks(r.getOrThrow()); null } catch (e: Exception) { problem(e) }
                }
            } finally { if (fetching === job) fetching = null }
        }.also { it.start() }
    }

    /** Only a refill checks a single server against the chosen target instead of the saved list. */
    internal fun previewServers(lines: List<Manual.ServerLine>): OwnServer? {
        val line = lines.singleOrNull()
        val server = line?.server
        if (line != null && server != null && (refill != null || server.ss == null && line.problem == null)) return server
        previewLinks(lines)
        return null
    }

    internal fun previewLinks(lines: List<Manual.ServerLine>) {
        require(refill == null) { ONE_SERVER }
        offer = subscription?.let { uri ->
            val panel = lines as? Subscriptions.ListRead
            Subscription("sub" + java.util.UUID.randomUUID(), panel?.title ?: uri.host, uri.toString(),
                refreshed = panel?.time ?: System.currentTimeMillis(), usage = panel?.usage)
        }
        keep = true
        subscription = null
        links = lines
        unticked = emptySet()
    }

    /** Snapshot the prompt here. Build the members and hash their links on the parse worker. */
    internal fun prepareSelection(saved: Setup): () -> Pair<List<OwnServer>, Subscription?> {
        val sub = offer?.takeIf { keep }
        val selected = links.filter(::ticked)
        val ignored = links.filter { it.number in unticked || it.problem == "Already saved" }.mapNotNull { it.server }
        return {
            val servers = if (sub == null) selected.mapNotNull { it.server } else selected.map { Subscriptions.member(it, sub.id) }
            saved.serversToImport(servers) to sub?.copy(ignored = ignored.mapTo(mutableSetOf(), Subscriptions::digest))
        }
    }

    /** Compare only the server details a backup keeps. The name is editable and starts out as the old one. */
    internal fun accepts(saved: OwnServer?, next: OwnServer, loss: String? = null): Boolean {
        require(saved?.ss?.shadowTls != true || next.ss?.shadow != null) { "Use this server's Shadowsocks link with ShadowTLS v3" }
        val change = when {
            saved?.wg != null && next.wg != null -> {
                val old = saved.wg
                val new = next.wg
                val key = old.publicKey != new.publicKey
                val name = Backup.label(saved.name, "this server")
                val protocol = if (old.protocol == new.protocol) null else "This config changes “$name” from ${old.protocol} to ${new.protocol}."
                if (!key && old.endpoint == new.endpoint) protocol else {
                    val what = if (!key) "address" else if (old.endpoint == new.endpoint) "public key" else "address and public key"
                    (protocol ?: "The ${old.protocol} $what changed for “$name”.") +
                        "\nSaved: ${Backup.label(old.endpoint, "unknown", 300)}\nNew: ${new.endpoint}" +
                        if (key) "\nSaved public key: ${Backup.label(old.publicKey, "unknown", 64)}\nNew public key: ${new.publicKey}" else ""
                }
            }
            saved?.ss != null && next.ss != null && saved.ss.address != next.ss.address ->
                "The Shadowsocks address changed for “${Backup.label(saved.name, "this server")}”.\n" +
                    "Saved: ${Backup.safe(saved.ss.address, 261)}\nNew: ${next.ss.address}"
            saved?.ovpn != null && next.ovpn != null -> {
                val hosts = Manual.ovpnHosts(next.ovpn).distinct().joinToString { Backup.label(it, "unknown", 253) }
                "The backup kept only the OpenVPN name “${Backup.label(saved.name, "this server")}”. Check the address before importing.\nNew: $hosts"
            }
            else -> null
        }
        val weak = next.ovpn?.let(Manual::weakness) ?: next.ss?.let(Manual::weakness)
        val notice = listOfNotNull(loss, change, weak?.let { "Weak security: $it" }).joinToString("\n\n")
        if (notice.isEmpty() || notice == warning) return true
        warning = notice
        return false
    }

    /** A proxy field changed: what was being checked for the old one no longer counts. */
    internal fun resetProxyCheck() { generation++; proxyChecking = false; proxySilent = false; error = null; proxyFeedback = null }

    internal fun proxyEdited() { resetProxyCheck(); proxyClip = null }

    internal fun pasteProxy(text: String?): Boolean {
        val app = proxyApp ?: return false
        val fields = try { Manual.parseLocalSocks(text) } catch (e: IllegalArgumentException) {
            proxyFeedback = "⚠ ${e.message}"
            return false
        }
        proxyEdited()
        port = fields.port.toString(); user = fields.username; pass = fields.password
        proxyClip = text
        proxyPastes++
        proxyFeedback = "✓ Details filled for ${app.label}. " + if (user.isEmpty()) "No login in this link." else "Check the port and login."
        return true
    }

    internal fun proxyChoice(item: AppInfo) {
        // The login stays with the app it was saved or typed for.
        val (pkg, pin) = proxyApp?.let { it.pkg to it.identity?.current } ?: proxyRefill?.socks5.let { it?.packageName to it?.identity }
        if (pkg != item.pkg || item.identity?.accepts(pin) != true) { user = ""; pass = ""; proxyClip = null }
        proxyApp = item
        resetProxyCheck()
    }

    fun clear() { fetching?.cancel(); fetching = null; ovpn = null; user = ""; pass = ""; link = null; ssConfig = null; serverLink = null; preview = null; subscription = null; offer = null; keep = true; links = emptyList(); unticked = emptySet(); socksOpen = false; proxyApp = null; proxyRefill = null; proxyTarget = null; proxyProfile = null; proxyEdited(); proxyPastes = 0; port = ""; wg = null; clip = null; name = ""; warning = null }
}

/**
 * Runs [work] (a parse, off the main thread), then [apply] with its outcome, unless the prompt was closed or replaced
 * while it ran: then nothing is saved and nothing is shown. Returns whether [apply] ran.
 */
internal suspend fun <T> ImportDraft.unlessReplaced(work: suspend () -> T, apply: (Result<T>) -> Unit): Boolean {
    val started = generation
    val r = try { Result.success(work()) } catch (e: CancellationException) { throw e } catch (e: Exception) { Result.failure(e) }
    if (generation != started) return false
    apply(r)
    return true
}

/** What to show for a config that failed to parse: our own reason, cleaned of anything that looks like a secret. */
internal fun problem(e: Throwable): String = app.unbraid.vpn.Redact.message(e, "Couldn't read that config")

internal fun saveServers(n: Int) = if (n == 0) "Save servers" else if (n == 1) "Save 1 server" else "Save $n servers"

/** Give each new server its own id and check the links against what's saved at import time. */
internal fun Setup.serversToImport(incoming: List<OwnServer>): List<OwnServer> {
    val taken = servers.toMutableList()
    val keys by lazy { Manual.relayKeys(servers) }
    return incoming.map { server ->
        if (incoming.size > 1 || server.relay != null) Manual.linkKey(server)?.let { require(keys.add(it)) { "That server link is already saved" } }
        importedServer(newServerId(taken), server).also { taken += it }
    }
}

/** Imports configs and links as saved servers, also used by route [target] unless null (see [Ui.importServers]). */
@Stable
class Importer(
    private val ui: Ui, private val target: String?, private val context: Context, private val scope: CoroutineScope, private val done: () -> Unit,
) {
    private val draft = ui.importDraft
    var error by mutableStateOf<String?>(null)
    internal var launcher: () -> Unit = {}
    private var busy by mutableStateOf(false)
    private var pending: Job? = null

    /** WireGuard refills can also use a QR code. For the file picker, [kind] is "wg", "ovpn" or "any"; [prefix] names the route "<prefix> · <file>". */
    fun file(kind: String = "any", prefix: String? = null, refill: String? = null) {
        if (kind == "wg" && refill != null) return serverLink(refill)
        error = null; draft.kind = kind; draft.prefix = prefix; draft.refill = refill
        launcher()
    }

    private fun fresh(refill: String?) {
        error = null; draft.clear(); draft.refill = refill
        draft.name = refill?.let { id -> ui.setup.value.servers.firstOrNull { it.id == id }?.name }.orEmpty()
    }

    fun shadowsocks(refill: String? = null) { fresh(refill); draft.link = "" }

    fun serverLink(refill: String? = null) { fresh(refill); draft.serverLink = "" }

    /** Saves [server]: as the config of the server being given its keys back ([ImportDraft.refill]), else as a new one. */
    private fun save(server: OwnServer): Boolean? {
        val id = draft.refill
        val saved = id?.let { ui.setup.value.servers.firstOrNull { it.id == id } }
        if (id == null) return add(ui.setup.value.serversToImport(listOf(server)))
        return if (draft.accepts(saved, server)) ui.refillServer(id, server) else null
    }

    /** Saves new servers. Where the first becomes a route's main server, losing that route's spare is asked like a weak cipher. */
    private fun add(servers: List<OwnServer>, sub: Subscription? = null): Boolean? {
        if (!draft.accepts(null, servers.first(), ui.importLoss(target, servers.first()))) return null
        return ui.importServers(target, servers, sub)
    }

    /** The name typed in the open prompt, or [fallback] when it was left empty. */
    private fun named(fallback: String) = Manual.cleanName(draft.name, 40).ifEmpty { fallback }

    internal fun picked(uri: Uri?) {
        if (uri == null) return
        val kind = draft.kind; val prefix = draft.prefix; val refill = draft.refill // as the picker was opened, whatever is opened meanwhile
        val opened = draft.generation
        scope.launch {
            // A backup picked here is restored, not imported.
            if (withContext(Dispatchers.IO) { runCatching { context.contentResolver.openInputStream(uri)?.use { app.unbraid.data.Backup.looksLike(it.readNBytes(32)) } }.getOrNull() } == true) {
                ui.backup.restoreFrom(uri); return@launch
            }
            val (text, file) = withContext(Dispatchers.IO) { read(uri) }
            if (draft.generation != opened) return@launch // a prompt closed or opened during a slow read wins
            if (text == null) { error = "Couldn't read that file. Config files can be up to 64 KiB."; return@launch }
            // Giving a restored server its config back keeps the name it has.
            val name = refill?.let { id -> ui.setup.value.servers.firstOrNull { it.id == id }?.name } ?: prefix?.let { "$it · $file" } ?: file
            draft.clear(); draft.name = name; draft.refill = refill
            // A broken config fails here, before the user is asked to name it. Parsing runs off the main thread; a later
            // pick or prompt opened meanwhile wins.
            if (kind == "wg" || (kind == "any" && Manual.isWgConfig(text))) {
                draft.unlessReplaced({ withContext(Dispatchers.Default) { Manual.parseWg(text, name) } }) { r ->
                    error = r.exceptionOrNull()?.let(::problem)
                    r.getOrNull()?.let { draft.previewWg(it, text) }
                }
            } else {
                // Placeholder login: everything but the login is checked before the prompt asks for a name and login.
                draft.unlessReplaced({ withContext(Dispatchers.Default) { Manual.parseOvpn(text, name, "check", "check") } }) { r ->
                    error = r.exceptionOrNull()?.let(::problem)
                    if (error == null) draft.ovpn = text to name
                }
            }
        }
    }

    private fun read(uri: Uri): Pair<String?, String> {
        val cr = context.contentResolver
        val file = runCatching { cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null } }.getOrNull()
        return readCapped(cr, uri) to (file?.substringBeforeLast('.')?.let { Manual.cleanName(it, 40) }?.ifBlank { null } ?: "Imported")
    }

    /**
     * Parses off the main thread with [parse], then runs [save] (true = saved, null = stay open for a warning); on success closes
     * any prompt and the screen, else shows the reason. [secrets] leave the clipboard only once saved: if the write failed, the
     * clipboard may be the user's only copy. A tap while an import is running is ignored.
     */
    private fun <T> attempt(secrets: List<String>, parse: suspend () -> T, save: (T) -> Boolean?) {
        if (busy) return
        busy = true
        pending = scope.launch {
            try {
                // Closing or replacing the prompt meanwhile drops the result: nothing is saved, no route changes.
                draft.unlessReplaced({ withContext(Dispatchers.Default) { parse() } }) { r ->
                    draft.error = try {
                        val saved = save(r.getOrThrow())
                        if (saved != null) { if (saved) secrets.forEach(ui::clearClipboardIf); draft.clear(); done() }
                        null
                    } catch (e: Exception) { problem(e) }
                }
            } finally { busy = false }
        }
    }

    /** Closes the open prompt and drops an import still being parsed for it. */
    private fun dismiss() { pending?.cancel(); pending = null; draft.clear() }

    // The prompt's fields are read here, on the main thread, before the parse runs elsewhere.
    private fun wg(peer: WgPeer) {
        val server = OwnServer("", wg = peer.copy(name = named(peer.protocol)))
        attempt(listOfNotNull(draft.clip), { server }) { save(it) }
    }

    private fun importOvpn(text: String, name: String) {
        val n = named(name); val user = draft.user.trim(); val pass = draft.pass
        attempt(listOf(text, pass), { Manual.parseOvpn(text, n, user, pass) }) { p ->
            save(OwnServer("", ovpn = p))
        }
    }

    private fun importSs(link: String?, config: SsProfile?) {
        val typed = Manual.cleanName(draft.name, 40)
        attempt(listOfNotNull(link, draft.clip), {
            val p = config ?: Manual.parseSs(requireNotNull(link).trim())
            p.copy(name = typed.ifEmpty { p.name.ifBlank { p.server } })
        }) { p ->
            save(OwnServer("", ss = p))
        }
    }

    private fun unnamed(p: RelayProfile) = p.unnamed(ui.setup.value.servers.map { it.name })

    private fun preview(link: String) {
        if (draft.previewSubscription(link)) return
        val old = ui.setup.value.servers.firstOrNull { it.id == draft.refill }
        val wrong = "Use " + (if (old?.wg != null) "a WireGuard or AmneziaWG config" else "the ${old?.kind} link") + " for this server"
        // Alone in a Base64 list too: that prompt shows the warning a weak cipher needs.
        val text = Manual.listText(link)
        if (Manual.isSsLink(text)) {
            if (old != null && old.ss == null) draft.error = wrong
            else { shadowsocks(draft.refill); draft.link = text.trim(); draft.clip = link }
            return
        }
        attempt(emptyList(), { Manual.parseServers(link, ui.setup.value.servers) }) { lines ->
            if (draft.serverLink == link) {
                val server = draft.previewServers(lines) ?: return@attempt null
                if (old != null) require(when {
                    old.ss != null -> server.ss != null
                    old.wg != null -> server.wg != null
                    else -> old.relay != null && old.relay.protocol == server.relay?.protocol
                }) { wrong }
                server.ss?.let { draft.ssConfig = it; draft.clip = link; draft.serverLink = null }
                server.wg?.let { draft.previewWg(it, link) }
                server.relay?.let { p ->
                    if (draft.refill == null) draft.name = if (p.name == p.kind) unnamed(p) else p.name
                    draft.preview = p
                }
            }
            null
        }
    }

    private fun readLink(uri: Uri?, qr: Boolean, photo: java.io.InputStream? = null) {
        if (uri == null) return
        scope.launch {
            draft.unlessReplaced({ withContext(Dispatchers.IO) {
                if (!qr) readCapped(context.contentResolver, uri, Manual.MAX_LIST)
                else qrReadLock.withLock { if (photo != null) decodeQr(context, photo) else decodeQr(context, uri) }
            } }) { result ->
                val link = result.getOrNull()
                if (link.isNullOrBlank()) draft.error = if (qr) "Couldn't read that QR code" else "Couldn't read that file"
                else { draft.serverLink = link; preview(link) }
            }
        }.invokeOnCompletion { photo?.close() }
    }

    @Composable
    private fun ServerLink(link: String, scan: QrScan) {
        SecureWindow()
        val p = draft.preview
        val address = draft.subscription
        if (draft.links.isNotEmpty()) {
            val selected = draft.selectedLinks
            val good = draft.links.count { it.problem == null }
            Prompt("Choose servers", saveServers(selected.size), {
                val saved = ui.setup.value
                val prepare = draft.prepareSelection(saved)
                attempt(listOf(link), { prepare() }) { (servers, sub) ->
                    require(ui.setup.value.servers == saved.servers) { "The saved servers changed. Preview the list again." }
                    add(servers, sub)
                }
            }, { dismiss() }, enabled = selected.isNotEmpty(), secure = true) {
                Problems()
                Text(if (target == "") "This adds a route through the first ticked server. On first setup it becomes your default."
                    else "Pick them on your routes later.", style = Type.caption)
                draft.offer?.let { sub ->
                    Text(listOfNotNull(sub.name, sub.usage?.text()).joinToString(" · "), style = Type.sub)
                    GroupRow(0, 1, "Keep and refresh this subscription", "Keep its address on this phone. Refresh in Settings.",
                        onClick = { draft.keep = !draft.keep }, checked = draft.keep, trailing = { Toggle(draft.keep) })
                }
                Text(if (good == 0) "Nothing can be saved" else "$good of ${draft.links.size} can be saved", style = Type.sub, color = Ink.text)
                for (line in draft.links) {
                    val checked = draft.ticked(line)
                    val enabled = line.problem == null
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(checked, enabled = enabled, role = Role.Checkbox) {
                            draft.unticked = if (it) draft.unticked - line.number else draft.unticked + line.number
                        },
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f)) {
                            val server = line.server
                            Text("${line.number}" + if (server == null) "" else " · ${server.name}", style = Type.body, color = Ink.text)
                            if (server != null) Text("${server.kind} · ${server.relay?.address ?: server.ss?.address ?: server.wg?.endpoint}", style = Type.caption)
                            line.problem?.let { Text(it, style = Type.sub) }
                        }
                        Checkbox(checked, null, enabled = enabled, colors = CheckboxDefaults.colors(
                            checkedColor = Ink.text, checkmarkColor = Ink.ground, uncheckedColor = Ink.dim))
                    }
                }
            }
        } else if (address != null) {
            val getting = draft.fetching != null
            val failed = draft.error
            Prompt(if (failed == null) "Get the server list?" else "Couldn't get the list", if (failed == null) "Get list" else "Try again",
                { ui.getServerList(address) }, { dismiss() }, enabled = !getting, secure = true) {
                Text("This asks ${address.host} for the list over your phone's connection. It sees your phone's IP address.", style = Type.sub)
                Row(Modifier.semantics { liveRegion = LiveRegionMode.Polite }, Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
                    if (getting) CircularProgressIndicator(Modifier.size(16.dp), color = Ink.accent, strokeWidth = 2.dp)
                    val status = if (getting) "Getting list from ${address.host}…" else failed
                    if (status != null) Text(status, style = Type.caption, color = if (getting) Ink.dim else Ink.bad)
                }
            }
        } else if (p == null) {
            val file = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { readLink(it, false) }
            Prompt(SERVER_INPUT, "Preview", { preview(link) }, { dismiss() }, enabled = link.isNotBlank(), secure = true) {
                val privacy = if (link.contains("https://", true)) Modifier.clearAndSetSemantics { contentDescription = "Subscription address entered" } else Modifier
                Box(privacy.heightIn(max = 160.dp)) {
                    val hint = if (draft.refill == null) "Links, vpn://, .conf or another app's config" else "Paste a link, vpn:// key or .conf"
                    DialogField(link, { draft.serverLink = it; draft.error = null }, "Link, key or config", hint, secret = true, singleLine = false)
                }
                if (draft.refill == null) Text("Subscription: one HTTPS address", style = Type.caption)
                Secondary("Open a text file", { context.openSystemScreen(NO_FILE_PICKER) { file.launch(arrayOf("*/*")) } })
                Secondary("Take a QR photo", scan.photo)
                Secondary("Choose a QR picture", scan.picture)
                Problems()
            }
        } else {
            Prompt("Save this server?", "Save", {
                val server = OwnServer("", relay = p.copy(name = named(unnamed(p))))
                attempt(listOf(link), { server }) { save(it) }
            }, { dismiss() }, secure = true) {
                Text(p.address, style = Type.sub)
                Text("${p.kind} · ${p.transport} · ${p.security}", style = Type.sub)
                if (!p.quic) Text("Fingerprint · ${linkOption(p.fingerprint)}", style = Type.caption)
                DialogField(draft.name, { draft.name = it }, "Name (optional)", p.kind)
                Text(when {
                    draft.refill != null -> "The backup kept only the name and type. Check the address before saving this server's config."
                    target == "" -> "This adds a route. On first setup it becomes your default."
                    else -> "Choose it on a route when you're ready."
                }, style = Type.caption)
                Problems()
            }
        }
    }

    private fun importLabel() = if (draft.warning != null) "Import anyway" else "Import"

    @Composable
    private fun Problems() {
        draft.warning?.let { Text(it, style = Type.caption, color = Ink.bad) }
        draft.error?.let { Text(it, style = Type.caption, color = Ink.bad) }
    }

    /** Both prompts stay open on a bad input and show why, keeping what was typed. */
    @Composable
    fun Dialogs() {
        draft.wg?.let { peer ->
            Prompt("Name this server", importLabel(), { wg(peer) }, { dismiss() }, danger = draft.warning != null, secure = true) {
                Text("${peer.protocol} · ${peer.endpoint}", style = Type.sub)
                Problems()
                if (draft.warning == null) Text("Shown on your routes and in Rules. You can rename it later.", style = Type.sub)
                DialogField(draft.name, { draft.name = it; draft.error = null }, "Name", "e.g. Home VPS")
            }
        }
        draft.ovpn?.let { (text, name) ->
            SecureWindow()
            Prompt("OpenVPN server", importLabel(), { importOvpn(text, name) }, { dismiss() }, danger = draft.warning != null, secure = true) {
                Problems()
                DialogField(draft.name, { draft.name = it; draft.error = null }, "Name", "e.g. Office")
                Text("Leave the login empty if the config has its own.", style = Type.sub)
                DialogField(draft.user, { draft.user = it; draft.error = null }, "Username")
                DialogField(draft.pass, { draft.pass = it; draft.error = null }, "Password", secret = true)
            }
        }
        // The camera result can outlive the process and its unsaved draft.
        val scan = rememberQrScan { uri, photo ->
            if (draft.serverLink == null) photo?.close() else readLink(uri, true, photo)
        }
        draft.serverLink?.let { ServerLink(it, scan) }
        val link = draft.link
        val config = draft.ssConfig
        if (link != null || config != null) {
            SecureWindow()
            Prompt(if (config == null) "Shadowsocks link" else "Shadowsocks server", importLabel(), { importSs(link, config) }, { dismiss() },
                enabled = config != null || !link.isNullOrBlank(), danger = draft.warning != null, secure = true) {
                Problems()
                if (config?.shadowTls == true || link?.contains("shadow-tls=", true) == true) Text("ShadowTLS v3 carries TCP only. Calls and other UDP traffic are blocked.", style = Type.caption)
                if (link != null) DialogField(link, { draft.link = it; draft.clip = null; draft.error = null; draft.warning = null }, "Link", "ss://…", secret = true)
                else if (config != null) Text(config.address, style = Type.sub)
                DialogField(draft.name, { draft.name = it; draft.error = null }, "Name (optional)", "e.g. Outline")
            }
        }
    }
}

@Composable
fun rememberImporter(ui: Ui, target: String?, done: () -> Unit): Importer {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val latest by rememberUpdatedState(done)
    val importer = remember(target) { Importer(ui, target, context, scope) { latest() } }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument(), importer::picked)
    importer.launcher = { context.openSystemScreen(NO_FILE_PICKER) { picker.launch(arrayOf("*/*")) } }
    return importer
}
