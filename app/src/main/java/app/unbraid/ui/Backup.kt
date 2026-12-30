@file:OptIn(app.unbraid.data.SavedSites::class)
package app.unbraid.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.unbraid.BuildConfig
import app.unbraid.Unbraid
import app.unbraid.data.DnsRules
import app.unbraid.data.AppIdentity
import app.unbraid.data.InstallState
import app.unbraid.data.resolveWaiting
import app.unbraid.data.deadline
import app.unbraid.data.Backup
import app.unbraid.data.BEFORE_RESTORE
import app.unbraid.data.DIRECT
import app.unbraid.data.ListFiles
import app.unbraid.data.Lists
import app.unbraid.data.checkedApps
import app.unbraid.data.Providers
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.OwnServer
import app.unbraid.data.Setup
import app.unbraid.data.restoredWithInstalls
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.Profiles
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val KEYS_OFF = "Off: no server keys, passwords, home WireGuard, subscription addresses or list addresses that may hold a key. After restoring, add your WireGuard and AmneziaWG configs and server links again, even on this phone. Other servers need their config on a new phone. Until then, traffic on those routes is blocked."
private const val KEYS_ON = "The file can hold keys, passwords and private download addresses, so it needs a strong passphrase."
private const val KEYS_NONE = "You have no own servers, home WireGuard, subscription addresses or private list addresses to include."
private const val KEEP_TOO_MUCH = "Your current setup can't be kept beside this backup: together they hold more profiles, routes, lists or own servers than unbraid keeps, or more than one backup file can hold."
private const val KEEP_NO_ROOM = "$KEEP_TOO_MUCH Turn off keeping your current setup, or cancel."

/** What a backup file holds, for the captions. */
const val BACKUP_HOLDS = "Your routes, app and website choices, lists and their rules, favourites, profiles, own servers and settings. Server keys and passwords, home WireGuard, subscription addresses and private list addresses only if you choose."
const val BACKUP_LEAVES = "Provider sign-ins are never saved in a backup, nor are Tailscale and NetBird sign-ins. On a new phone, sign in again and download lists saved by address. Statistics stay on this phone."

/**
 * Why passphrase [pass] (typed again as [again]) can't save yet: null when it can, "" while there is nothing to say.
 * Every passphrase needs [Backup.MIN_PASS] characters; one guarding server [keys] must be rated hard.
 */
fun passProblem(pass: String, again: String, keys: Boolean): String? = when {
    keys && pass.isNotEmpty() && Backup.strength(pass).first < 2 -> "With keys and passwords included, choose a passphrase that is harder to guess."
    pass.isEmpty() -> ""
    app.unbraid.data.graphemes(pass) < Backup.MIN_PASS -> "A passphrase needs at least ${Backup.MIN_PASS} characters."
    again.isNotEmpty() && again != pass -> "The two passphrases are different."
    again.isEmpty() -> ""
    else -> null
}

/**
 * [plain] sealed with [pass], then read back as a restore would read it: a setup too large for one file says so, with
 * what to remove ([app.unbraid.data.Backup.Reason.TooBig]), never the restore error a file too large to read gives
 * ([app.unbraid.data.Backup.Reason.Unrestorable]). Throws [app.unbraid.data.Backup.Failed].
 */
internal fun sealChecked(plain: ByteArray, pass: String): ByteArray {
    val sealed = Backup.seal(plain, pass)
    Backup.readBack(plain)
    return sealed
}

/** Said when the save picker gave a file that already holds something ([saveInto]). */
private const val SAVE_TAKEN = "unbraid saves a backup only to a new file, so that one was left as it is. Save again and choose a new name."

/**
 * Writes [sealed] through [open] to the document the save picker gave, only if it is [empty] before, as a new one the
 * picker made is. One that holds something (a file the user chose to replace) or can't be read is never opened, as
 * opening it for writing empties it: null. False when the write failed. Nothing is ever deleted: whether the picker
 * made the document or the user chose an empty one can't be told.
 */
fun saveInto(sealed: ByteArray, empty: () -> Boolean, open: () -> java.io.OutputStream): Boolean? {
    if (!runCatching { empty() }.getOrDefault(false)) return null
    return runCatching { open().use { it.write(sealed) } }.isSuccess
}

/** The keys switch for a setup: whether it can be turned on (only with something to include), and its caption. */
fun keysSwitch(secrets: Boolean, on: Boolean): Pair<Boolean, String> = secrets to when { !secrets -> KEYS_NONE; on -> KEYS_ON; else -> KEYS_OFF }

/**
 * When Restore may be tapped, apart from Android so it can be tested: a check counts only for the very backup it was
 * made for, the setup here and the keep choice; weak servers are accepted for one backup only. A newer check, another
 * backup or another choice drops what came before.
 */
class RestoreGate {
    /** What the confirm sheet says of a backup: its sentences, its weak servers, whether the setup here can be kept, and own servers left without config. */
    /** [keptAs]: the name the setup here would be kept under, when it can be kept. */
    class Result internal constructor(val said: List<RestoreTraffic.Note>, val weak: List<String>, val keepable: Boolean, val missing: String?, val keptAs: String?,
                                      private val observed: Map<String, InstallState>, private val peers: Map<String, Set<String>>, private val checkedAt: Long, private val nextDeadline: Long?) {
        val notes get() = said.map { it.text }
        internal fun timeValid(now: Long) = now >= checkedAt && (nextDeadline == null || now < nextDeadline)

        internal fun stillApplies(now: Long, fresh: Map<String, InstallState>, kin: (String) -> Set<String> = { emptySet() }): Boolean {
            if (!timeValid(now)) return false
            if (peers.any { (pkg, old) -> kin(pkg) != old }) return false
            return observed.all { (pkg, old) ->
                val current = fresh[pkg]
                if (old is InstallState.Present && current is InstallState.Present)
                    old.firstInstallTime == current.firstInstallTime && old.identity == current.identity
                else old == current
            }
        }
    }
    /** One check asked: of [backup] over [here], keeping the setup here as a profile or not. */
    class Ask(val here: Setup, val backup: Backup.Contents, val keep: Boolean)

    private var backup: Backup.Contents? = null
    private var asked: Ask? = null
    var result: Result? = null
        private set

    /** Backup [c] opened (or none): nothing checked or accepted for another one carries over. */
    fun open(c: Backup.Contents?) { backup = c; asked = null; result = null; acceptWeak = false }

    /** The check to start for [here] and [keep]; null when one for them is under way or in. */
    fun ask(here: Setup, keep: Boolean): Ask? {
        val c = backup ?: return null
        if (asked?.let { it.here == here && it.backup === c && it.keep == keep } == true) return null
        return Ask(here, c, keep).also { asked = it; result = null }
    }

    /** [r] for check [a]; dropped unless [a] is still the one asked. */
    fun answer(a: Ask, r: Result) { if (asked === a) result = r }

    /** Weak servers accepted, for the backup open now only: [open] clears it. */
    var acceptWeak = false

    fun ready(here: Setup, keep: Boolean): Boolean {
        val r = result ?: return false
        return asked?.let { it.here == here && it.backup === backup && it.keep == keep } == true && (r.weak.isEmpty() || acceptWeak)
    }

    companion object {
        /** Only package names the reviewed setups use. Both the review and the final restore take a fresh observation. */
        internal fun inventory(here: Setup, backup: Setup, read: (String) -> InstallState): Map<String, InstallState> {
            val names = (here.profiles + here.live + backup.profiles + backup.live).flatMapTo(HashSet()) { it.apps.keys }
            return names.associateWith(read)
        }

        /** Works [a] out: slow for a large setup, never on the main thread. [kin]: the apps sharing a user id with an app; [tick] may throw to stop it. */
        internal fun check(a: Ask, kin: (String) -> Set<String> = { emptySet() }, tick: () -> Unit = {},
                           installedAt: (String) -> Long? = { null }, identity: ((String) -> AppIdentity?)? = null,
                           installed: ((String) -> InstallState)? = null, now: Long = System.currentTimeMillis()): Result {
            val c = a.backup
            // As of now, as Restore works it out: a wait over by then only keeps less, so what can be kept here still can be.
            val observations = mutableMapOf<String, InstallState>()
            fun seen(pkg: String) = observations.getOrPut(pkg) {
                tick()
                installed?.invoke(pkg) ?: run {
                    val signer = identity?.invoke(pkg)
                    val time = installedAt(pkg)
                    if (signer == null && time == null) InstallState.Unknown else InstallState.Present(time, signer)
                }
            }
            val plain = a.here.restoredWithInstalls(c.setup, null, now, c.keys, ::seen)!!
            val kept = if (a.here.nothingToReplace) null else a.here.restoredWithInstalls(c.setup, BEFORE_RESTORE, now, c.keys, ::seen)
            val next = if (a.keep && kept != null) kept else plain
            // Compare both setups and all profiles with one installation and signer observation per package.
            fun signer(pkg: String) = (seen(pkg) as? InstallState.Present)?.identity
            fun checked(s: Setup): Setup {
                val eligible = s.resolveWaiting(now, ::seen, effective = true)
                return eligible.checkedApps(::signer).copy(profiles = eligible.profiles.map { it.checkedApps(::signer) })
            }
            val peers = mutableMapOf<String, Set<String>>()
            val said = RestoreTraffic.check(checked(a.here), checked(next), { pkg -> peers.getOrPut(pkg) { kin(pkg) } }, RestoreTraffic.Budget(tick = tick),
                a.here.home.nbAccount?.let { app.unbraid.vpn.NbStatus.parse(Unbraid.store.nbMap(it)).networks } ?: app.unbraid.vpn.Compiler.NbNets(),
                tsExits = UnbraidVpn.state.value.tsExitNodes)
            val pending = next.resolveWaiting(now, ::seen)
            val unresolved = (pending.profiles + pending.live).flatMap { profile ->
                profile.appSigners.filter { (pkg, pin) ->
                    val current = signer(pkg)
                    current == null || pending.deadline(profile, pkg) != null && current.accepts(pin)
                }.keys.mapNotNull(profile.apps::get)
            }
            val limit = when {
                DIRECT in unresolved -> "An app's signing identity or installation date could not be verified. If the matching app was installed before its restore deadline, its Direct assignment can use the phone's own connection."
                unresolved.isNotEmpty() -> "An app's signing identity or installation date could not be verified. The matching app can use its restored route if it was installed before its restore deadline."
                else -> null
            }
            val nextDeadline = (a.here.profiles + a.here.live).minOfOrNull { profile ->
                profile.apps.keys.mapNotNull { a.here.deadline(profile, it) }.filter { it > now }.minOrNull() ?: Long.MAX_VALUE
            }?.takeUnless { it == Long.MAX_VALUE }
            return Result(said + listOfNotNull(limit?.let { RestoreTraffic.Note(it) }), Backup.weak(plain, a.here), kept != null, missingConfigNote(c.keys, next),
                kept?.profiles?.lastOrNull()?.name, observations, peers, now, nextDeadline)
        }
    }
}

/**
 * Back up and restore, held by [Ui] so a rotation keeps every step. In memory only: the passphrase, the file and what
 * it opens to never reach the disk, the clipboard or the log.
 */
@Stable
class BackupFlow(private val ui: Ui) {
    /** Null = closed; "save" = asking a passphrase to save; "open" = asking the file's passphrase; "confirm"; "done". */
    var step by mutableStateOf<String?>(null)
        private set
    var pass by mutableStateOf("")
    var pass2 by mutableStateOf("")
    var keep by mutableStateOf(true)
    /** Save own servers' keys and passwords too; off unless the user turns it on. */
    var keys by mutableStateOf(false)
    var busy by mutableStateOf(false)
        private set
    /** Why the last try failed (the sheet stays open), or what happened ([step] "done"). */
    var message by mutableStateOf<String?>(null)
        private set
    var ok by mutableStateOf(false)
        private set
    private var file: ByteArray? = null
    /** The backup sealed for the save picker, made before a file is chosen; [sealedLeft]: without own servers' keys and passwords. */
    private var sealed by mutableStateOf<ByteArray?>(null)
    private var sealedLeft = false
    /** A backup is being made or waits for its file: the passphrases and the keys switch it was made with can't change. */
    val sealing get() = busy || sealed != null
    var opened by mutableStateOf<Backup.Contents?>(null)
        private set
    private var judging: Job? = null
    private val gate = RestoreGate()
    private var judgedApps: List<AppInfo>? = null
    private var judgedDisclosure = false
    /** Bumped on every change of [gate], so the sheet follows it. */
    private var seen by mutableIntStateOf(0)
    /** What restoring [opened] makes weaker ([RestoreTraffic.notes]); null while it is worked out. */
    val notes: List<RestoreTraffic.Note>? get() = seen.let { gate.result?.said }
    /** Servers in [opened] an import would warn about, not already on this phone ([Backup.weak]); worked out with [notes]. */
    val weak: List<String> get() = seen.let { gate.result?.weak.orEmpty() }
    /** Whether the setup here can be kept as a profile beside [opened]'s; null while it is worked out. */
    val keepable: Boolean? get() = seen.let { gate.result?.keepable }
    val keptAs: String? get() = seen.let { gate.result?.keptAs }
    /** Own servers [opened] leaves without their config here: the ones this phone doesn't already have. */
    val missing: String? get() = seen.let { gate.result?.missing }
    /** The user accepts the weak security of servers in [opened] ([Backup.weak]): Restore waits for it. */
    var acceptWeak: Boolean
        get() = seen.let { gate.acceptWeak }
        set(v) { gate.acceptWeak = v; seen++ }
    /** Set by [BackupHost]: the document pickers. */
    internal var pickSave: (String) -> Unit = {}
    internal var pickOpen: () -> Unit = {}
    private val app get() = ui.getApplication<android.app.Application>()

    fun close() { if (!busy) { step = null; pass = ""; pass2 = ""; file = null; sealed = null; opened(null); message = null; keep = true; keys = false } }

    /** A new backup shown (or none): nothing worked out or accepted for another one carries over. */
    private fun opened(c: Backup.Contents?) { opened = c; judging?.cancel(); judging = null; gate.open(c); seen++ }

    /**
     * Works out, away from the main thread, what restoring [opened] over [here] with the keep choice makes weaker, and
     * what the confirm sheet says of it; a result for a setup, backup or choice that changed meanwhile is dropped. Apps
     * that share their user id with another are told to the walk, as Android and the engine decide by user id.
     */
    fun judge(here: Setup) {
        val disclosed = ui.disclosed.value
        val apps = ui.apps.value
        if (apps !== judgedApps || disclosed != judgedDisclosure) {
            gate.open(opened)
            judgedApps = apps
            judgedDisclosure = disclosed
        }
        val ask = gate.ask(here, keep) ?: return
        seen++
        judging?.cancel()
        judging = ui.viewModelScope.launch {
            val r = withContext(Dispatchers.IO) {
                val inventory = restoreInventory(here, ask.backup.setup, disclosed)
                RestoreGate.check(ask, inventory::peers, { ensureActive() }, installed = inventory.observed::getValue, now = inventory.at)
            }
            gate.answer(ask, r); seen++
        }
    }

    private class Inventory(val at: Long, val observed: Map<String, InstallState>, val packages: Map<String, Set<String>>) {
        fun peers(pkg: String) = packages[pkg].orEmpty()
    }

    /** Ask for the apps in both setups by name: Android's list of installed apps can be incomplete. */
    private suspend fun restoreInventory(here: Setup, backup: Setup, disclosed: Boolean): Inventory {
        val scope = kotlinx.coroutines.currentCoroutineContext()
        val at = System.currentTimeMillis()
        val pm = app.packageManager
        val packages = mutableMapOf<String, Set<String>>()
        val read = ui.installation()
        val observed = RestoreGate.inventory(here, backup) { pkg ->
            scope.ensureActive()
            val state = if (disclosed) read(pkg) else InstallState.Unknown
            if (state is InstallState.Present) runCatching { pm.getPackagesForUid(pm.getPackageUid(pkg, 0))?.toSet() }.getOrNull()?.let { packages[pkg] = it }
            state
        }
        return Inventory(at, observed, packages)
    }

    /** Restore may go: the check is in for this backup, this setup and this keep choice, and weak servers are accepted. */
    fun ready(here: Setup) = seen.let { judgedApps === ui.apps.value && judgedDisclosure == ui.disclosed.value && gate.ready(here, keep) }

    fun startSave() { close(); step = "save" }

    /** The passphrases match: the backup is made and sealed first, then the file it goes to is chosen. */
    fun chooseFile() {
        message = null
        val p = pass
        val setup = Unbraid.store.setup.value
        val withKeys = keys
        val installed = ui.installation()
        busy = true
        ui.viewModelScope.launch {
            val r = withContext(Dispatchers.Default) {
                runCatching {
                    val now = System.currentTimeMillis()
                    val plain = Backup.export(setup.resolveWaiting(now, installed), BuildConfig.VERSION_NAME, now, withKeys)
                    // Read back too: a backup that couldn't be restored is said now, while the setup can still be mended.
                    try { sealChecked(plain, p) } finally { plain.fill(0) }
                }
            }
            busy = false
            r.onSuccess { sealed = it; sealedLeft = !withKeys && Backup.hasSecrets(setup); pickSave("unbraid-backup-${java.time.LocalDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmm"))}.unbraid") }
                .onFailure { e -> finish(false, (e as? Backup.Failed)?.message ?: "Couldn't make the backup. Try again.") }
        }
    }

    /** The picker's answer for saving (null: none chosen, the form can change again): the backup sealed before is written there, or the file is left as it was ([saveInto]). */
    fun saveTo(uri: Uri?) {
        val b = sealed.takeIf { step == "save" }
        val left = sealedLeft
        sealed = null
        if (uri == null) return
        // The app was closed while the picker was open: the backup was in memory only. A new file the picker made stays,
        // empty, as it can't be told from an empty one the user chose.
        if (b == null) return finish(false, "The backup wasn't saved because unbraid was closed meanwhile. A new file made for it is left empty: save over it or delete it.")
        busy = true
        val cr = app.contentResolver
        ui.viewModelScope.launch {
            val wrote = withContext(Dispatchers.IO) { saveInto(b, { cr.openInputStream(uri)!!.use { it.read() == -1 } }, { cr.openOutputStream(uri, "wt")!! }) }
            busy = false
            when (wrote) {
                true -> finish(true, "Backup saved${if (left) " without server keys, passwords or private download addresses" else ""}. Keep the file and your passphrase: without the passphrase nobody can open it, not even you.")
                // The form stays, passphrases and all, for another try.
                null -> message = SAVE_TAKEN
                false -> finish(false, "Couldn't save the backup there. The file may be left empty or cut: delete it, and try another place.")
            }
        }
    }

    fun startRestore() { close(); pickOpen() }

    /** A file picked to restore (from here, or the import picker): what can be said without the passphrase is said now. */
    fun restoreFrom(uri: Uri?) {
        if (uri == null) return
        close()
        busy = true
        ui.viewModelScope.launch {
            val b = withContext(Dispatchers.IO) { runCatching { app.contentResolver.openInputStream(uri)?.use { it.readNBytes(Backup.MAX + 1) } }.getOrNull() }
            busy = false
            val why = if (b == null) "Couldn't read that file." else Backup.precheck(b)?.text
            if (why != null) finish(false, why) else { file = b; step = "open" }
        }
    }

    /** Opens the file with [pass] and checks all of it; nothing changes yet. */
    fun open() {
        val b = file ?: return
        val p = pass
        busy = true; message = null
        ui.viewModelScope.launch {
            val r = withContext(Dispatchers.Default) { runCatching { Backup.open(b, p).let { plain -> try { Backup.read(plain) } finally { plain.fill(0) } } } }
            busy = false
            r.onSuccess { opened(it); pass = ""; step = "confirm"; keep = true }
                .onFailure { e -> message = (e as? Backup.Failed)?.message ?: Backup.Reason.Damaged.text; if ((e as? Backup.Failed)?.reason != Backup.Reason.Passphrase) { step = "done"; ok = false } }
        }
    }

    /** Replaces the setup with [opened]'s, all at once; the VPN, if on, reconnects with it. */
    fun apply() {
        val c = opened ?: return
        val here = Unbraid.store.setup.value
        // Only over the setup and keep choice the sheet's check was made for, and with weak servers accepted.
        if (busy || !ready(here)) return
        val reviewed = gate.result ?: return
        val keepChoice = keep
        val keepAs = BEFORE_RESTORE.takeIf { keep && reviewed.keepable }
        val disclosed = judgedDisclosure
        busy = true
        ui.viewModelScope.launch {
            try {
                val (matches, target) = withContext(Dispatchers.IO) {
                    val inventory = restoreInventory(here, c.setup, disclosed)
                    val matches = reviewed.stillApplies(System.currentTimeMillis(), inventory.observed, inventory::peers)
                    matches to if (matches) here.restoredWithInstalls(c.setup, keepAs, inventory.at, c.keys, inventory.observed::getValue) else null
                }
                if (opened !== c || gate.result !== reviewed || keep != keepChoice || !ready(here) || Unbraid.store.setup.value !== here) return@launch
                if (!matches || !reviewed.timeValid(System.currentTimeMillis())) {
                    gate.open(c)
                    judge(here)
                } else if (target == null) finish(false, KEEP_NO_ROOM)
                else commit(here, target, c)
            } finally { busy = false }
        }
    }

    private suspend fun commit(here: Setup, t: Setup, c: Backup.Contents) = withContext(NonCancellable) {
        // A restore that took effect still needs its UI and VPN follow-up if the screen has gone away.
        var taken = false
        val saved = withContext(Dispatchers.IO) { Unbraid.store.restore(here, t) { taken = it } }
        if (!taken) {
            finish(false, "Couldn't restore: your settings are busy. Try again.")
            return@withContext
        }
        ui.restored(here)
        // The switch by network decided and picked for the setup that is gone: the restored rules apply afresh.
        AutoSwitch.replaced()
        Profiles.refresh(app)
        val kept = t.profiles.size > c.setup.profiles.size
        finish(true, listOfNotNull(
            if (saved) "Settings restored." else "Settings restored, but they couldn't be saved yet. Keep unbraid open and try again from the notice.",
            if (kept) "Your current setup is kept as the profile ${t.profiles.last().name}." else null,
            t.missingServers().takeIf { it.isNotEmpty() }?.let { "Add the config again for ${it.joinToString { s -> Backup.label(s.name, "an own server") }} in Settings, Providers & servers.${t.missingUses(it)}" },
            "Confirm the proxy app in Settings, Providers & servers before using its proxy server.".takeIf { t.servers.any { it.socks5?.needsConfirmation == true } },
            signIns(t)?.let { "Sign in to $it: what goes through there is blocked until then." },
            "unbraid is reconnecting with them.".takeIf { UnbraidVpn.state.value.phase == VpnState.Phase.On },
        ).joinToString(" "))
    }

    /** What [s]'s routes and name rules use that this phone isn't signed in to, by name; null when none. */
    fun signIns(s: Setup) = s.routes.filter { !it.imported }.map { it.loc.provider }.distinct().filter { it !in Unbraid.store.accounts.value }
        .map { Providers.get(it)?.name ?: it }
        .plus(listOfNotNull("Tailscale".takeIf { backupNeedsTailscale(s) && tsShownSignIn(Unbraid.store.tsStored, Unbraid.store.tsSignIn, UnbraidVpn.state.value.let { it.phase == VpnState.Phase.On && it.tsState == "NeedsLogin" }) == null }))
        .plus(listOfNotNull("NetBird".takeIf { (s.routes.any { it.nbExit != null } || s.prefs.dnsRules.any { it.via == DnsRules.VIA_NB }) && Unbraid.store.setup.value.home.let { !it.netbirdReady || it.nbRefused } }))
        .takeIf { it.isNotEmpty() }?.joinToString(", ")

    private fun finish(success: Boolean, text: String) { pass = ""; pass2 = ""; file = null; sealed = null; opened(null); ok = success; message = text; step = "done" }
}

/** A name rule through Tailscale needs a sign-in as much as an exit route. */
internal fun backupNeedsTailscale(s: Setup) = s.routes.any { it.tsExit != null } || s.prefs.dnsRules.any { it.via == "ts" }

/** The pickers and the sheet, wherever the app is: a backup can also be picked from the import of a config file. */
@Composable
fun BackupHost(ui: Ui) {
    val flow = ui.backup
    val context = androidx.compose.ui.platform.LocalContext.current
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { flow.saveTo(it) }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { flow.restoreFrom(it) }
    flow.pickSave = { name ->
        if (!runCatching { context.openSystemScreen(NO_FILE_PICKER) { save.launch(name) } }.getOrDefault(false)) flow.saveTo(null)
    }
    flow.pickOpen = { runCatching { context.openSystemScreen(NO_FILE_PICKER) { open.launch(arrayOf("*/*")) } } }
    if (flow.step != null) BackupSheet(ui, flow)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BackupSheet(ui: Ui, flow: BackupFlow) {
    val step = flow.step ?: return
    ModalBottomSheet(
        { flow.close() }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text,
        // A passphrase and an opened setup stay out of screenshots and the recents preview.
        properties = ModalBottomSheetProperties(securePolicy = SecureFlagPolicy.SecureOn),
    ) {
        SecureWindow()
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(start = 24.dp, end = 24.dp, bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            when (step) {
                "save" -> {
                    Text("Back up settings", style = Type.title)
                    Text(BACKUP_HOLDS, style = Type.sub)
                    val here by ui.setup.collectAsStateWithLifecycle()
                    backupWifiNote(here)?.let { Text(it, style = Type.caption, color = Ink.dim) }
                    val secrets = Backup.hasSecrets(here)
                    val (canInclude, keysText) = keysSwitch(secrets, flow.keys)
                    Switch("Include keys, passwords and private links", keysText, flow.keys && canInclude, canInclude && !flow.sealing) { flow.keys = it }
                    val keys = flow.keys
                    val listNote by produceState<String?>(null, here.lists, keys) {
                        value = withContext(Dispatchers.IO) { backupListNote(here, keys, Unbraid.store.lists) }
                    }
                    listNote?.let { Text(it, style = Type.caption, color = Ink.text) }
                    Text(BACKUP_LEAVES, style = Type.caption, color = Ink.dim)
                    // Locked while the backup made with them waits for its file.
                    DialogField(flow.pass, { if (!flow.sealing) flow.pass = it }, "Passphrase", secret = true)
                    DialogField(flow.pass2, { if (!flow.sealing) flow.pass2 = it }, "Passphrase again", secret = true)
                    val problem = passProblem(flow.pass, flow.pass2, flow.keys && secrets)
                    if (flow.pass.isNotEmpty()) Backup.strength(flow.pass).let { (n, text) -> Text(text, style = Type.caption, color = if (n == 0) Ink.bad else Ink.dim) }
                    problem?.takeIf { it.isNotEmpty() }?.let { Text(it, style = Type.caption, color = Ink.bad) }
                    Text("You need this passphrase to restore. unbraid can't recover it.", style = Type.caption, color = Ink.dim)
                    if (flow.busy) Text("Saving the backup. This takes a few seconds.", style = Type.caption, color = Ink.dim)
                    flow.message?.let { Text(it, style = Type.caption, color = Ink.bad) }
                    Buttons(flow, "Save backup", enabled = problem == null) { flow.chooseFile() }
                }
                "open" -> {
                    Text("Restore settings", style = Type.title)
                    Text("Type the passphrase this backup was saved with. Nothing changes until you confirm.", style = Type.sub)
                    DialogField(flow.pass, { flow.pass = it }, "Passphrase", secret = true)
                    if (flow.busy) Text("Opening the backup. This takes a few seconds.", style = Type.caption, color = Ink.dim)
                    flow.message?.let { Text(it, style = Type.caption, color = Ink.bad) }
                    Buttons(flow, "Open", enabled = flow.pass.isNotEmpty()) { flow.open() }
                }
                "confirm" -> Confirm(ui, flow)
                else -> {
                    Text(if (flow.ok) "Done" else "Not done", style = Type.title)
                    Text(flow.message.orEmpty(), style = Type.sub, color = if (flow.ok) Ink.text else Ink.bad)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) { Primary("Close", { flow.close() }) }
                }
            }
        }
    }
}

@Composable
private fun Confirm(ui: Ui, flow: BackupFlow) {
    val c = flow.opened ?: return
    val here by ui.setup.collectAsStateWithLifecycle()
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val apps by ui.apps.collectAsStateWithLifecycle()
    val disclosed by ui.disclosed.collectAsStateWithLifecycle()
    val b = c.setup
    val date = java.time.Instant.ofEpochMilli(c.created).atZone(java.time.ZoneId.systemDefault()).toLocalDate()
        .format(java.time.format.DateTimeFormatter.ofPattern("d MMMM yyyy", java.util.Locale.UK))
    val canKeep = flow.keepable == true
    Text("Restore this backup?", style = Type.title)
    Text("Saved on $date${c.app.takeIf { it.isNotEmpty() }?.let { " by unbraid $it" }.orEmpty()}: ${count(b.routes.size, "route")}, " +
        "${count(appChoices(b), "app choice")}, ${websitesAndLists(b)}${count(b.profiles.size, "profile")}, ${count(b.servers.size, "own server")}.", style = Type.sub)
    // With the setup in use kept, its routes and own servers stay: what goes is the rest.
    if (!here.nothingToReplace) Text(if (canKeep && flow.keep) "It replaces your profiles, favourites and settings on this phone." else "It replaces what is on this phone now: ${count(here.routes.size, "route")}, " +
        "${count(appChoices(here), "app choice")}, ${websitesAndLists(here)}${count(here.profiles.size, "profile")}, ${count(here.servers.size, "own server")}, your favourites and settings.", style = Type.sub)
    Text("Your sign-ins to providers, Tailscale and NetBird stay as they are." + (flow.signIns(b)?.let { " What goes through $it stays blocked until you sign in." } ?: ""), style = Type.caption, color = Ink.dim)
    flow.missing?.let { Text(it, style = Type.caption, color = Ink.bad) }
    val homePeer = here.home.wg
    if (homePeer != null && !(c.keys && b.home.wg == homePeer)) Text(homeNote(c.keys, b.home.wg != null, homePeer.protocol), style = Type.caption, color = if (c.keys && b.home.wg == null) Ink.bad else Ink.dim)
    // What gets less protected, worked out for this backup, this setup and the keep choice; Restore waits for it.
    LaunchedEffect(c, here, flow.keep, apps, disclosed) { flow.judge(here) }
    val notes = flow.notes
    if (notes == null) Text("Checking what the restore changes…", style = Type.caption, color = Ink.dim)
    else {
        for (group in RestoreTraffic.Group.entries) notes.filter { it.group == group }.ifEmpty { null }?.let { said ->
            Row(Modifier.semantics(mergeDescendants = true) { heading() }, Arrangement.spacedBy(8.dp), Alignment.CenterVertically) {
                Icon(when (group) { RestoreTraffic.Group.Server -> Icons.dns; RestoreTraffic.Group.Spare -> Icons.swap; else -> Icons.sliders }, null, Modifier.size(20.dp), tint = Ink.bad)
                Text(group.title, style = Type.sub, color = Ink.text)
            }
            Text(said.joinToString("\n") { it.text }, Modifier.padding(start = 28.dp), style = Type.caption, color = Ink.bad)
        }
        notes.filter { it.group == null }.ifEmpty { null }?.let { rest -> Text(rest.joinToString("\n") { it.text }, style = Type.caption, color = Ink.bad) }
    }
    if (notes != null && flow.weak.isNotEmpty()) Switch(WEAK_TITLE, weakCaption(flow.weak), flow.acceptWeak, enabled = !flow.busy) { flow.acceptWeak = it }
    if (vpn.phase == VpnState.Phase.On) Text("unbraid is connected. It reconnects with the restored setup, and apps may be offline for a few seconds.", style = Type.caption, color = Ink.dim)
    if (canKeep) Switch("Keep my current setup", "Saved as the profile ${flow.keptAs ?: BEFORE_RESTORE}, to switch back later. Your other profiles here are replaced.", flow.keep, enabled = !flow.busy) { flow.keep = it }
    else if (flow.keepable == false && !here.nothingToReplace) Text(KEEP_TOO_MUCH, style = Type.caption, color = Ink.dim)
    Buttons(flow, "Restore", enabled = flow.ready(here)) { flow.apply() }
}

/** A switch row with what it means underneath, as on the confirm sheet. */
@Composable
private fun Switch(title: String, sub: String, on: Boolean, enabled: Boolean = true, set: (Boolean) -> Unit) = Row(
    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Ink.surfaceHigh).toggleable(on, enabled = enabled, role = Role.Switch, onValueChange = set).padding(16.dp),
    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
) {
    Column(Modifier.weight(1f)) {
        Text(title, style = Type.body, color = if (enabled) Ink.text else Ink.dim)
        Text(sub, style = Type.caption, color = Ink.dim)
    }
    Toggle(on, enabled)
}

/** The switch Restore waits for when the backup holds a server an import would warn about. */
const val WEAK_TITLE = "Accept weak security to restore"

fun weakCaption(weak: List<String>) = (weak + "Someone between you and ${if (weak.size == 1) "this server" else "these servers"} may be able to read or change the traffic. Restore waits until you accept it.").joinToString("\n")

/**
 * What a backup holds of the profiles by Wi-Fi name ([Setup.onWifi], saved even while the switch is off), counted and
 * never named: null when the setup has no Wi-Fi rule.
 */
internal fun backupWifiNote(setup: Setup): String? =
    setup.onWifi.size.takeIf { it > 0 }?.let { "Includes the profiles of ${count(it, "Wi-Fi network")}, by name." }

/** A backup saved with keys can still have servers waiting for their config from an earlier restore. */
private fun Setup.missingServers() = servers.filter { it.keyless && it.socks5 == null }

internal fun Setup.missingUses(missing: List<OwnServer>) = buildString {
    val ids = missing.map { it.id }
    if (routes.any { it.own in ids }) append(" Routes without a main server config stay blocked. Website, list, home and local rules still apply.")
    if (routes.any { r -> r.spares.any { it in ids } }) append(" Spares without a config are unavailable.")
}

internal fun missingConfigNote(keys: Boolean, setup: Setup): String? {
    val missing = setup.missingServers()
    if (missing.isEmpty()) return null
    val saved = if (keys) "Keys and passwords included where available." else "No server keys or passwords."
    return "$saved Add ${count(missing.size, "server config")}.${setup.missingUses(missing)}"
}

/** What happens to this phone's home WireGuard, when it has one: a backup with keys brings its own, or none. */
fun homeNote(keys: Boolean, backupHas: Boolean, protocol: String) = when {
    !keys -> "Your home $protocol stays as it is on this phone."
    backupHas -> "Your home $protocol is replaced by the one in this backup."
    else -> "Your home $protocol on this phone is removed: this backup has none."
}

/** One choice per app and profile. A setup in use outside the saved profiles counts once too. */
internal fun appChoices(s: Setup) = s.saved.sumOf { it.apps.size } + if (s.loose) s.apps.size else 0

/** Only lists left without a download address share [Lists.BACKUP]. Count their bytes without loading their contents. */
internal fun backupListNote(s: Setup, keys: Boolean, files: ListFiles): String? {
    val bytes = s.lists.filter { (it.url == null || !keys && it.secret) && files.has(it) }.sumOf {
        File(files.path, ListFiles.names(it.digest)).length() + File(files.path, ListFiles.ips(it.digest)).length()
    }
    return "This backup can hold ${Lists.BACKUP shr 20} MiB of list contents. Some won't fit. Keep a separate copy.".takeIf { bytes > Lists.BACKUP }
}

/** Websites across all profiles and the lists they share, including those with no rule. */
internal fun websitesAndLists(s: Setup) = buildString {
    val sites = (s.sites.keys + s.profiles.flatMap { it.sites.keys }).size
    if (sites > 0) append("${count(sites, "website")}, ")
    if (s.lists.isNotEmpty()) append("${count(s.lists.size, "list")}, ")
}

private fun count(n: Int, what: String) = "$n ${if (n == 1) what else what + "s"}"

@Composable
private fun Buttons(flow: BackupFlow, label: String, enabled: Boolean = true, go: () -> Unit) =
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalAlignment = Alignment.CenterVertically) {
        Secondary("Cancel", { flow.close() }, color = Ink.dim, enabled = !flow.busy)
        Primary(label, go, Modifier.widthIn(min = 120.dp), enabled = enabled && !flow.busy, busy = flow.busy)
    }
