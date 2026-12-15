package app.unbraid.data

import app.unbraid.support.NudgeState
import app.unbraid.vpn.TsAccountStatus
import app.unbraid.vpn.reserveIn
import android.content.Context
import android.util.Log
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A cached link's owner tag ([Store]'s [OWNER]): SHA-256 over the provider and the account blob that selected the
 * link, so a record proves which account it came from without a second copy of that account. Domain-separated by
 * provider, so two providers' blobs can't produce one tag.
 */
private fun fingerprint(provider: String, blob: String): String = java.security.MessageDigest.getInstance("SHA-256")
    .digest("unbraid.link-cache.1\n$provider\n${withoutIntent(provider, blob)}".toByteArray()).toHexString()

/**
 * [blob] as the account it stands for, for [fingerprint]: the same blob for every provider but the two that save a
 * change before making it. IVPN keeps the key its rotate() is about to register ([Ivpn.Account.pending]) and AirVPN the
 * time it asked for a new one and whether it saw a replacement. The link selected before that intent still belongs
 * to the account, so clear only the intent. Keep the credentials, address, device, ownership and key creation times.
 * A blob that won't parse is only its own, never another's.
 */
private fun withoutIntent(provider: String, blob: String): String = runCatching {
    when (provider) {
        Ivpn.id -> NordApi.json.encodeToString(Ivpn.Account.serializer(), Ivpn.account(blob).copy(pending = null))
        AirVpn.id -> NordApi.json.encodeToString(KeyProvider.Account.serializer(), AirVpn.account(blob).copy(renewing = 0, renewalKeySeen = false))
        else -> blob
    }
}.getOrDefault(blob)

/** Android verifies the rotation lineage for a single signer. Multiple signers identify the app as one exact set. */
internal data class AppIdentity(val current: String, val ancestors: Set<String>) {
    fun accepts(pin: String?) = !pin.isNullOrEmpty() &&
        (pin == current || ',' !in current && ',' !in pin && pin in ancestors)

    companion object {
        fun read(pm: android.content.pm.PackageManager, pkg: String): AppIdentity? = runCatching {
            from(pm.getPackageInfo(pkg, android.content.pm.PackageManager.PackageInfoFlags.of(
                android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES.toLong())))
        }.getOrNull()

        fun from(info: android.content.pm.PackageInfo): AppIdentity? {
            val signing = info.signingInfo ?: return null
            fun digest(cert: android.content.pm.Signature) = java.security.MessageDigest.getInstance("SHA-256")
                .digest(cert.toByteArray()).toHexString()
            val current = signing.apkContentsSigners.orEmpty().map(::digest).distinct().sorted()
            if (current.isEmpty()) return null
            val history = if (current.size == 1 && !signing.hasMultipleSigners())
                signing.signingCertificateHistory.orEmpty().mapTo(HashSet(), ::digest) else emptySet()
            return AppIdentity(current.joinToString(","), history)
        }
    }
}

/** Evidence for a restored app. Missing, unreadable, and an installed app of unknown age are different. */
internal sealed interface InstallState {
    data class Present(val firstInstallTime: Long?, val identity: AppIdentity? = null, val observedAt: Long? = null) : InstallState
    data object Absent : InstallState
    data object Unknown : InstallState

    companion object {
        fun read(pm: android.content.pm.PackageManager, pkg: String, includeArchived: Boolean = false): InstallState {
            val flags = android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES.toLong() or
                if (includeArchived && android.os.Build.VERSION.SDK_INT >= 35) android.content.pm.PackageManager.MATCH_ARCHIVED_PACKAGES else 0L
            return try {
                val info = pm.getPackageInfo(pkg, android.content.pm.PackageManager.PackageInfoFlags.of(flags))
                val app = info.applicationInfo ?: return Unknown
                val archived = android.os.Build.VERSION.SDK_INT >= 35 && app.isArchived
                if (archived && !includeArchived || !archived && app.flags and android.content.pm.ApplicationInfo.FLAG_INSTALLED == 0) Absent
                else Present(info.firstInstallTime.takeIf { it > 0 }, runCatching { AppIdentity.from(info) }.getOrNull(), System.currentTimeMillis())
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) { Absent }
            catch (_: RuntimeException) { Unknown }
        }
    }
}

/** Only app rules in the current profile run. Retain the user's original choice separately for reauthorization. */
internal fun Setup.checkedApps(identity: (String) -> AppIdentity?): Setup {
    val checked = live.checkedApps(identity)
    return copy(apps = checked.apps, appSigners = checked.appSigners)
}

internal fun Profile.checkedApps(identity: (String) -> AppIdentity?): Profile {
    val pins = appSigners.toMutableMap()
    val checked = apps.mapValues { (pkg, route) ->
        val verified = if (route == BLOCK) null else appSigners[pkg]?.let { pin -> identity(pkg)?.takeIf { it.accepts(pin) } }
        if (verified == null) BLOCK else { pins[pkg] = verified.current; route }
    }
    return copy(apps = checked, appSigners = pins)
}

internal fun Setup.permitsApp(pkg: String, identity: (String) -> AppIdentity?): Boolean =
    appSigners[pkg]?.let { identity(pkg)?.accepts(it) } == true

/** Advance a verified signing lineage so reinstalling its previous key cannot recover a grant. Never adopt an unsigned choice. */
internal fun Setup.advancedAppSigners(identity: (String) -> AppIdentity?): Setup {
    val seen = HashMap<String, AppIdentity?>()
    fun advance(pins: Map<String, String>) = pins.mapValues { (pkg, pin) ->
        if (pkg !in seen) seen[pkg] = identity(pkg)
        seen[pkg]?.takeIf { it.accepts(pin) }?.current ?: pin
    }
    return copy(appSigners = advance(appSigners), profiles = profiles.map { it.copy(appSigners = advance(it.appSigners)) })
}

/** The private setup as written by an older installation, before app choices could carry signer pins. */
private class LocalAppChoices(val setup: Setup, val savedAt: Long) {
    var started = false
    var identities: Map<String, AppIdentity>? = null // what the one look at the apps found, for a write to try again
    private val routeIds = setup.routes.mapTo(HashSet()) { it.id }
    private fun eligible(p: Profile, pkg: String, route: String) =
        pkg !in p.appSigners && setup.deadline(p, pkg) == null && (route == DIRECT || route in routeIds)

    val packages = (setup.profiles + setup.live).flatMapTo(mutableSetOf()) { p ->
        p.apps.filter { (pkg, route) -> eligible(p, pkg, route) }.keys
    }

    fun bind(current: Setup, identities: Map<String, AppIdentity>): Setup {
        val saved = setup.profiles.associateBy { it.name }
        val currentRoutes = current.routes.mapTo(HashSet()) { it.id }
        // A pin already known in another profile, including a previously edited one, is also evidence of identity.
        val incompatible = (setup.profiles + setup.live + current.profiles + current.live).flatMapTo(mutableSetOf()) { p ->
            p.appSigners.filter { (pkg, pin) -> identities[pkg]?.accepts(pin) == false }.keys
        }
        fun bind(p: Profile, original: Profile?): Profile {
            if (original == null) return p
            val pins = p.apps.mapNotNull { (pkg, route) ->
                val identity = identities[pkg] ?: return@mapNotNull null
                if (pkg in incompatible || pkg in p.appSigners || current.deadline(p, pkg) != null ||
                    original.apps[pkg] != route || !eligible(original, pkg, route) ||
                    route != DIRECT && route !in currentRoutes) null else pkg to identity.current
            }
            return if (pins.isEmpty()) p else p.copy(appSigners = p.appSigners + pins)
        }
        val live = bind(current.live, if (current.profile == setup.profile) setup.live else saved[current.profile])
        return current.copy(appSigners = live.appSigners, profiles = current.profiles.map { bind(it, saved[it.name]) })
    }
}

/**
 * A provider account signed out of whose device slot isn't released yet ([Store.signOut]). [blob] holds its keys: sealed.
 * [since] is when it was signed out (0: not known, counted from the first failed try), [tries] the failed tries so far,
 * [next] the earliest time for another. [done]: released, kept only until the account's removal is on disk.
 */
@kotlinx.serialization.Serializable
data class PendingRelease(val provider: String, val blob: String, val since: Long = 0, val tries: Int = 0, val next: Long = 0, val done: Boolean = false) {
    override fun toString() = "PendingRelease($provider)" // never the account itself
    /** The same sign-out, whatever its tries. */
    fun same(o: PendingRelease) = provider == o.provider && blob == o.blob

    /**
     * After a failed try at [now]: each next one waits longer ([RELEASE_WAITS]). Null = give up, the account is erased:
     * [RELEASE_TRIES] tries failed, or the first failed [RELEASE_FOR] ago.
     */
    fun failedAt(now: Long): PendingRelease? {
        val from = since.takeIf { it > 0 } ?: now
        val n = tries + 1
        return if (n >= RELEASE_TRIES || now - from >= RELEASE_FOR) null else copy(since = from, tries = n, next = now + RELEASE_WAITS[n - 1])
    }
}

/** Waits after each failed release (5 minutes up to 3 days), at most this many tries, over at most two weeks. */
val RELEASE_WAITS = listOf(5L, 60, 360, 1_440, 4_320).map { it * 60_000 }
const val RELEASE_TRIES = 6
const val RELEASE_FOR = 14 * 86_400_000L

/** A sign-out ([Store.signOut]): the account to release, and whether its release is kept for retries ([kept]); if not, release it now. */
class SignedOut(val blob: String, val kept: Boolean) {
    override fun toString() = "SignedOut($kept)"
}

internal const val TS_DELETE_FAILED = "Couldn't remove the old Tailscale sign-in from this phone. Try again."
internal const val TS_CLEANUP_PENDING = "Sign out of Tailscale in Settings to remove the old sign-in."
internal enum class TsChange(val error: String?) {
    Done(null), Changed(null), DeleteFailed(TS_DELETE_FAILED), SaveFailed("Couldn't save the settings on this phone. Try again."),
    ExitDefault("Choose another default route for this account's exit routes, then try Forget again."),
    MoveFailed("Couldn't open the remaining account. Try Forget again.")
}
internal class SignOutResult(val cleanup: TsChange, val now: List<Pair<String, String>>)

/**
 * Everything Unbraid persists. Plain JSON files in private storage; secrets AES-GCM sealed by the Keystore. [dir] and
 * [keyOf] can be swapped for tests.
 */
// [keyOf] stays last, so `Store(dir) { key }` keeps naming the key.
class Store(private val dir: File, private val dropKey: () -> Unit = ::dropKeystoreKey, private val keyOf: (create: Boolean) -> SecretKey = ::keystoreKey) {
    constructor(ctx: Context) : this(ctx.filesDir)
    private val json = NordApi.json
    /**
     * For what the user chose (settings, update and support-card state): every value is written, defaults and nulls too,
     * so a default changed in a later version never changes a saved choice. Reads the same as [json].
     */
    private val explicit = kotlinx.serialization.json.Json { ignoreUnknownKeys = true; encodeDefaults = true }

    // Declared before anything that loads sealed files at construction. A new key only while no sealed file exists: a
    // key missing beside them throws, and a failed lookup runs again on the next use, so those files are never orphaned.
    // Cached once found; [startFresh] drops it.
    private val keyLock = Any()
    @Volatile private var cachedKey: SecretKey? = null
    private val key: SecretKey
        get() = cachedKey ?: synchronized(keyLock) {
            cachedKey ?: keyOf(canCreateKey()).also { cachedKey = it }
        }

    private fun canCreateKey(): Boolean {
        // A reset by an older build can leave extra account folders behind. Only registered nodes
        // can still use their state. The saved setup itself also protects every account it names.
        return listOf(SETUP, ACCOUNTS, RELEASES, RELEASES_BAD).all { Files.notExists(File(dir, it).toPath()) } &&
            tsAccounts.values.all { Files.notExists(File(dir, it.state).toPath()) }
    }

    /**
     * True while the saved settings or sign-ins exist but won't open. Nothing changes them then, in memory or on disk,
     * until [reopen] reads them or the user chooses [startFresh]: running on defaults would be another routing policy.
     */
    private val _unreadable = MutableStateFlow(false)
    val unreadable: StateFlow<Boolean> = _unreadable.asStateFlow()
    private val bad = mutableSetOf<String>()
    // Key lookup can run outside the store lock.
    private val tsAccounts = java.util.concurrent.ConcurrentHashMap(mapOf(HOME_TS to TsAccount("tailscale")))
    internal val homeAttempt = tsAccounts.getValue(HOME_TS).attempt
    // The engine counter lasts for this process, even when a removed tag is registered again.
    private val retiredTs = mutableMapOf<String, Long>()
    private val deletingTs = java.util.concurrent.ConcurrentHashMap.newKeySet<String>().apply {
        addAll(dir.list { _, name -> name.startsWith("tailscale") && name.endsWith(".deleting") }.orEmpty())
    }
    private var droppedWrites = 0L
    /** A list of pending releases kept aside was tried this start ([journal]). Declared before the reads at construction. */
    @Volatile private var asideTried = false

    /** Set when a change applied but couldn't be written: it would be gone after a restart, so the UI says so. */
    val unsaved = MutableStateFlow(false)
    private var setupFailed = false
    private var accountsFailed = false
    private var tsFailed = false
    private fun failed(setup: Boolean = setupFailed, accounts: Boolean = accountsFailed, ts: Boolean = tsFailed) {
        setupFailed = setup; accountsFailed = accounts; tsFailed = ts; unsaved.value = setup || accounts || ts
    }

    /**
     * The saved settings, profiles included, are in a format newer than this build reads ([VERSION]): they count as
     * [unreadable], so nothing rewrites them in a form the newer version would read differently.
     */
    @Volatile var newer = false
        private set

    // Sealed: it can hold imported WireGuard private keys and a Tailscale auth key.
    @Volatile private var localChoices: LocalAppChoices? = null
    @Volatile internal var tailnetReadProblem = false
        private set
    private val _setup = MutableStateFlow(readSetup() ?: newSetup())
    val setup: StateFlow<Setup> = _setup.asStateFlow()
    private fun readSetup(): Setup? {
        newer = false
        tailnetReadProblem = false
        val local = marked(SETUP) { text ->
            explicit.readLocalSetup(text) {
                tailnetReadProblem = true
                Log.w("Unbraid", "store: invalid Tailscale account or address reserved")
            }.also { s ->
                newer = s.version > VERSION
                check(!newer)
            }
        }
        val setup = local?.migrated()
        val claimed = File(dir, LOCAL_APP_UPGRADE)
        if (local != null && local.version in 0..4 && setup != null && !claimed.exists()) {
            val choices = LocalAppChoices(setup, File(dir, SETUP).lastModified())
            if (choices.packages.isNotEmpty()) localChoices = choices
        }
        return setup
    }

    /**
     * The old installation recorded package names only. Bind the signer observed now, provided Android's
     * installation date is no later than either the original file's save or the APK update. Run off the main thread.
     * The apps are looked at once. That date is on disk first, so a start after an interruption can't use a later one.
     * False while the dates or the disk have to be tried again: the old file is still as it was.
     */
    internal fun bindLocalAppChoices(updatedAt: () -> Long?, installed: (String) -> InstallState): Boolean {
        val local = synchronized(changing) {
            if (_unreadable.value) return false
            (localChoices ?: return true).takeUnless { it.started }?.also { it.started = true }
        } ?: return false
        var done = false
        try {
            val identities = local.identities ?: run {
                val updated = updatedAt() ?: return false
                val now = System.currentTimeMillis()
                if (updated !in 1..now || local.savedAt !in 1..now) return false
                val begun = File(dir, LOCAL_APP_BEGUN)
                val first = if (begun.exists()) runCatching { begun.readText().toLong() }.getOrDefault(0) else Long.MAX_VALUE
                val cutoff = minOf(first, local.savedAt, updated)
                if (cutoff != first && !safely { durable(LOCAL_APP_BEGUN, "$cutoff".toByteArray()) }) return false
                val last = maxOf(local.savedAt, updated)
                local.packages.mapNotNull { pkg ->
                    if (localChoices !== local) return true
                    var app = installed(pkg)
                    repeat(2) { if (app == InstallState.Unknown) { Thread.sleep(250); app = installed(pkg) } }
                    (app as? InstallState.Present)
                        ?.takeIf { it.firstInstallTime in 1L..cutoff && last <= (it.observedAt ?: System.currentTimeMillis()) }
                        ?.identity?.let { pkg to it }
                }.toMap().also { local.identities = it }
            }
            done = saveLocalAppBindings(local, identities)
        } finally {
            val settled = synchronized(changing) {
                local.started = false
                (done && localChoices === local).also { if (it) localChoices = null }
            }
            if (settled) settleLocalAppChoices()
        }
        return done
    }

    /** No later start migrates the old choices again. */
    private fun settleLocalAppChoices() = safely {
        val done = File(dir, LOCAL_APP_UPGRADE)
        File(dir, LOCAL_APP_BEGUN).renameTo(done) || durable(LOCAL_APP_UPGRADE, byteArrayOf(1))
    }

    /** Prepare on the worker. Only the rename and publication hold the edit lock; an edit during preparation wins. False when not written. */
    private fun saveLocalAppBindings(local: LocalAppChoices, identities: Map<String, AppIdentity>): Boolean {
        while (localChoices === local && !unreadable.value) {
            val before = setup.value
            val next = local.bind(before, identities)
            if (next == before) return true
            var changed = false
            val saved = safely {
                val bytes = encrypted(encodedSetup(next))
                val tmp = File.createTempFile("setup-upgrade-", ".tmp", dir)
                try {
                    FileOutputStream(tmp).use { it.write(bytes); it.fd.sync() }
                    synchronized(this) { synchronized(changing) {
                        changed = _setup.value !== before
                        if (changed || _unreadable.value || localChoices !== local || !tmp.renameTo(File(dir, SETUP))) false
                        else { _setup.value = next; true }
                    } }
                } finally { tmp.delete() }
            }
            if (!changed) return saved
        }
        return false
    }

    /** Settle proven restored choices across all profiles. Re-evaluate if another edit won the race. */
    internal fun refreshWaiting(now: Long, installed: (String) -> InstallState) {
        while (!unreadable.value) {
            val before = setup.value
            if (before.waiting.isEmpty()) return
            val after = before.resolveWaiting(now, installed)
            if (before == after) return
            // A package query can block. Never do it under the store lock; only apply the snapshot it observed.
            var unchanged = false
            update { current ->
                unchanged = current === before
                if (unchanged) after else current
            }
            if (unchanged) return
        }
    }

    /** Called off the main thread on start, package events and app-list refresh. Persist only a proven rotation. */
    internal fun refreshAppSigners(identity: (String) -> AppIdentity?) {
        val before = setup.value
        val after = before.advancedAppSigners(identity)
        if (before != after) update { current ->
            if (current === before) after else current.advancedAppSigners(identity)
        } else synchronized(this) {
            if (setupFailed && !unreadable.value) saveSetup()
        }
    }

    /** Applies [f]; false when it couldn't be written (see [unsaved]), so callers keep a pasted secret on the clipboard. */
    @Synchronized
    fun update(f: (Setup) -> Setup): Boolean = change(f) && saveSetup()

    private val publishingRestore = Any()
    private val _restores = MutableStateFlow(0L)
    internal val restores = _restores.asStateFlow()
    internal val restoreGeneration get() = restores.value

    /** A service start uses the setup and the restore generation published together. */
    internal fun policySnapshot(): Pair<Setup, Long> = synchronized(publishingRestore) { _setup.value to restoreGeneration }

    /** Replace exactly the reviewed setup. Report acceptance separately from writing it to disk. */
    @Synchronized
    internal fun restore(expected: Setup, target: Setup, taken: (Boolean) -> Unit): Boolean {
        var migrating = false
        val accepted = synchronized(changing) {
            if (_unreadable.value || _setup.value !== expected || expected.missingTailnet(target)) return@synchronized false
            val next = acceptedSetup(expected, target) ?: return@synchronized false
            if (next != expected) synchronized(publishingRestore) {
                _restores.value++
                _setup.value = next
            }
            migrating = localChoices != null
            localChoices = null // an accepted backup supplies its own authority, even if its contents are identical
            true
        }
        if (migrating) settleLocalAppChoices() // also if the save below fails
        taken(accepted)
        return accepted && saveSetup()
    }

    /**
     * Applies [f] at once and writes it on [writer], so a tap never waits for the Keystore and the disk. Each write
     * takes the newest setup, so the last one on disk is always the latest; a failed one shows [unsaved], as [update].
     */
    fun edit(f: (Setup) -> Setup) {
        if (!change(f)) return
        if (queued.compareAndSet(false, true)) writer.execute { queued.set(false); synchronized(this) { saveSetup() } }
    }

    /** Waits for the writes [edit] queued so far. */
    fun flush() = writer.submit {}.get()

    // Its own lock, not the one saves hold: a tap's edit never waits for a write under way. Changes still apply one at a time.
    private val changing = Any()
    private val queued = java.util.concurrent.atomic.AtomicBoolean()
    private val writer = java.util.concurrent.Executors.newSingleThreadExecutor { Thread(it, "store").apply { isDaemon = true } }

    // Wherever a route is removed, what used it is mended here: only the routes this change removed, so a setup read with a
    // missing route keeps naming it (the screens say so; the engine refuses or blocks it).
    // False while [unreadable]: nothing changes then. A change that makes a [reserve]d route a default is dropped.
    private fun change(f: (Setup) -> Setup) = synchronized(changing) {
        if (_unreadable.value) false else {
            val old = _setup.value
            val new = f(old)
            // Keep the existing no-op for a reserved default, but report a rejected account edit.
            val next = acceptedSetup(old, new) ?: return@synchronized new.validTailnets()
            _setup.value = next
            true
        }
    }

    /** Apply the same route cleanup, signer cleanup and reservations to an edit or restore. Caller holds [changing]. */
    private fun acceptedSetup(old: Setup, new: Setup): Setup? =
        new.copy(home = new.home.trustFollowing(old.home)).tidy(old.routes.map { it.id }.toSet() - new.routes.map { it.id }.toSet())
            .after(old).tidyAppSigners()
            .takeIf { next -> next.validTailnets() && next.supportsSocks5Assignments() && reserved.none { g -> next.refusesRemoving(g(next), "") != null } }

    /** Routes about to be removed, each set as [reserve] named it: no change makes one of them a default meanwhile. */
    private val reserved = java.util.concurrent.CopyOnWriteArrayList<(Setup) -> Set<String>>()

    /**
     * Holds the routes [gone] picks (named [name]) for a removal with steps that can't be undone (a log-out): refused, and
     * nothing held, while one is a default ([Setup.refusesRemoving]); else no change can make one a default until [unreserve].
     */
    fun reserve(gone: (Setup) -> Set<String>, name: String): CarriesDefault? = synchronized(changing) {
        _setup.value.let { it.refusesRemoving(gone(it), name) } ?: run { reserved += gone; null }
    }

    fun unreserve(gone: (Setup) -> Set<String>) { synchronized(changing) { reserved -= gone } }

    private fun encodedSetup(s: Setup): String {
        require(s.validTailnets())
        return explicit.encodeToString(Setup.serializer(), s.stamped)
    }

    // A Keystore hiccup must not crash a tap: the change stays in memory, the banner says so, and a retry writes it.
    private fun saveSetup() = safely { seal("setup.bin", encodedSetup(_setup.value)) }
        .also { if (!it) Log.e("Unbraid", "store: setup not saved"); failed(setup = !it) }
    private fun saveAccounts(accounts: Map<String, String> = _accounts.value) = safely { seal("accounts.bin", json.encodeToString(accountsSer, accounts)) }
        .also { if (!it) Log.e("Unbraid", "store: accounts not saved"); failed(accounts = !it); if (it) settled() }
    private inline fun safely(f: () -> Boolean) = runCatching(f).getOrDefault(false)

    /** Writes what is in memory again, after a failed save (the user's retry). True if all of it is on disk now. */
    @Synchronized
    fun saveAgain(): Boolean {
        if (tsFailed) runCatching { tsState } // reading it seals the old Tailscale state again
        return saveSetup() and saveAccounts() and !tsFailed
    }

    /** Cached server catalog per provider. */
    fun countries(provider: String): List<Country> =
        read("countries-$provider.json")?.let { runCatching { json.decodeFromString(countriesSer, it) }.getOrNull() }.orEmpty()

    /** True when [provider]'s cached catalog is under a day old. One written while the clock was ahead (a time to come) is not. */
    fun countriesFresh(provider: String, now: Long = System.currentTimeMillis()) =
        File(dir, "countries-$provider.json").let { it.exists() && now - it.lastModified() in 0 until 86_400_000 }

    @Synchronized
    fun countries(provider: String, v: List<Country>) = write("countries-$provider.json", json.encodeToString(countriesSer, v))

    /** When each gluetun catalogue last read was published (epoch seconds, [Catalog.published]); kept across restarts. */
    val catalogDates = MutableStateFlow(runCatching { read("catalog-dates.json")?.let { json.decodeFromString(datesSer, it) } }.getOrNull().orEmpty())

    @Synchronized
    fun catalogDate(name: String, epochSeconds: Long) {
        val d = catalogDates.value
        if (d[name] != epochSeconds) (d + (name to epochSeconds)).let { if (write("catalog-dates.json", json.encodeToString(datesSer, it))) catalogDates.value = it }
    }

    /**
     * Last tunnel that worked per "provider|location", used when a provider's API is unreachable. Holds keys, so sealed.
     * Read against the account signed in now: a caller that picked with another snapshot asks for [lastLinks] itself.
     */
    val lastLinks: Map<String, Link>
        get() = lastLinks(_accounts.value)

    /**
     * The cache's records for [accounts], the sign-in snapshot a pick is made with. A record tagged with the account
     * that selected it ([OWNER]) is read only while that is still the account signed in; one without a tag only while
     * its own fields prove which account it came from ([owns]). Never throws, and each record is judged on its own, so
     * one that is malformed or another account's leaves the rest readable. No lock: it reads one sealed file, published
     * by a rename, against the caller's own immutable snapshot of the accounts.
     */
    internal fun lastLinks(accounts: Map<String, String>): Map<String, Link> =
        records(accounts).mapNotNull { (key, record) ->
            runCatching { json.decodeFromJsonElement(Link.serializer(), record) }.getOrNull()?.let { key to it }
        }.toMap()

    /**
     * Merges [add] into the cache, each record tagged with the account that selected it: [selecting] is the sign-in
     * snapshot the pick was made with, and a record is kept only while that provider still has that same account, so a
     * pick that arrives after a new sign-in is never saved as the new account's. Records another account selected, or
     * of providers signed out since, are pruned; [add] left empty only prunes ([account], [signOut]). Only a cache:
     * never throws, and a write that fails leaves the previous file as it was.
     */
    @Synchronized
    fun rememberLinks(add: Map<String, Link>, selecting: Map<String, String> = emptyMap()) {
        val live = _accounts.value
        val next = LinkedHashMap<String, JsonElement>(records(live))
        for ((key, link) in add) {
            val provider = key.substringBefore('|')
            val blob = selecting[provider]?.takeIf { it == live[provider] } ?: continue
            val record = runCatching { json.encodeToJsonElement(Link.serializer(), link).jsonObject }.getOrNull() ?: continue
            next[key] = JsonObject(record + (OWNER to JsonPrimitive(fingerprint(provider, blob))))
        }
        if (!safely { seal("links.bin", JsonObject(next).toString()) }) Log.w("Unbraid", "store: last servers not saved")
    }

    /** The records [lastLinks] reads, as written, so one an older version left untagged is kept as it was. */
    private fun records(accounts: Map<String, String>): Map<String, JsonObject> {
        val all = runCatching { open("links.bin")?.let { json.parseToJsonElement(it).jsonObject } }.getOrNull() ?: return emptyMap()
        val out = LinkedHashMap<String, JsonObject>()
        for ((key, element) in all) {
            val record = element as? JsonObject ?: continue
            val provider = key.substringBefore('|')
            val blob = accounts[provider] ?: continue
            val tag = record[OWNER]
            val proven = when {
                tag == null -> owns(provider, blob, record)
                // A tag that isn't a fingerprint is no account's: failing closed, never as a record an older version wrote.
                tag !is JsonPrimitive || !tag.isString || !tag.content.matches(OWNER_TAG) -> false
                else -> tag.content == fingerprint(provider, blob)
            }
            if (proven) out[key] = record
        }
        return out
    }

    /**
     * Whether a record with no [OWNER] tag proves it was selected by [blob]: only where this account's own local
     * credentials are inside the link, as that provider's [Provider.connect] writes them. Each provider is read from its
     * own account blob, so a link nothing ties to an account — a Shadowsocks or Tailscale one, an AirVPN OpenVPN profile
     * whose login is empty, a provider that isn't signed in — is no account's until a successful pick tags it. Every
     * read fails closed: an account or a record that won't parse proves nothing.
     */
    private fun owns(provider: String, blob: String, record: JsonObject): Boolean = runCatching {
        val link = json.decodeFromJsonElement(Link.serializer(), record)
        when (val p = Providers.get(provider)) {
            // NordVPN: NordLynx carries the account's own WireGuard key; OpenVPN, the manual service login when the
            // account kept one (one signed in by token alone has none: its profile's login came from the API).
            Nord -> when (link) {
                is WgLink -> Nord.account(blob).key.let { it.isNotBlank() && it == link.peer.privateKey }
                is OvpnLink -> Nord.account(blob).let { a ->
                    a.user.isNotBlank() && a.pass.isNotBlank() && link.profile.username == a.user && link.profile.password == a.pass
                }
                else -> false
            }
            // ExpressVPN: the manual-configuration username and password, which its profile carries as the login.
            ExpressVpn -> link is OvpnLink && ExpressVpn.account(blob).let { a ->
                a.username.isNotBlank() && a.password.isNotBlank() &&
                    link.profile.username == a.username && link.profile.password == a.password
            }
            // PIA and Mullvad: each device is issued its own key, and the account blob holds exactly that one.
            Pia -> link is WgLink && Pia.account(blob).privateKey.let { it.isNotBlank() && it == link.peer.privateKey }
            Mullvad -> link is WgLink && Mullvad.account(blob).privateKey.let { it.isNotBlank() && it == link.peer.privateKey }
            // Windscribe: one config's key, preshared key and address serve every server, so all three are the account's.
            Windscribe -> link is WgLink && Windscribe.account(blob).let { a ->
                a.privateKey.isNotBlank() && a.presharedKey.isNotBlank() && link.peer.privateKey == a.privateKey &&
                    link.peer.presharedKey == a.presharedKey && link.peer.address == a.address
            }
            // IVPN and the key providers (Proton's own verified-link check included) tie the link's key to the account.
            // For anything but WireGuard their trusts() says true, which proves nothing here.
            Ivpn -> link is WgLink && Ivpn.trusts(link, blob)
            // Surfshark: one registered key and its preshared key serve every server, and those are the account's here.
            // Which servers its list still vouches for is [Provider.trusts]' question where a record is used
            // (LinkPicker), not one to ask of a saved list while reading: a list that lacks the record's server key,
            // or that can't be read, says nothing about whose key is in it.
            Surfshark -> link is WgLink && Surfshark.account(blob).let { a ->
                a.privateKey.isNotBlank() && link.peer.privateKey == a.privateKey && link.peer.presharedKey == a.presharedKey
            }
            is KeyProvider -> link is WgLink && p.trusts(link, blob) &&
                p.account(blob).let { a -> a.privateKey.isNotBlank() && link.peer.presharedKey == a.presharedKey }
            else -> false
        }
    }.getOrDefault(false)

    /** Signed-in providers: provider id → the sealed account blob its [Provider.signIn] returned. */
    private val _accounts = MutableStateFlow(readAccounts() ?: if (ACCOUNTS in bad) emptyMap() else migrateNord())
    val accounts: StateFlow<Map<String, String>> = _accounts.asStateFlow()
    private fun readAccounts() = marked(ACCOUNTS) { json.decodeFromString(accountsSer, it) }
    init {
        _unreadable.value = bad.isNotEmpty()
        finishSignOuts()
        checkInterruptedRemoval()
    }

    /**
     * Sign-outs whose device slot the provider hasn't released yet ([signOut]): kept sealed, retried until [released] or
     * given up ([failedRelease]). Empty when there are none or they won't open ([releasesUnreadable]).
     */
    val pendingReleases: List<PendingRelease>
        @Synchronized get() = journal().orEmpty().filter { !it.done }

    /** The list of pending releases, or one kept aside, won't open: the user is told to check their accounts' devices. */
    val releasesUnreadable: Boolean
        @Synchronized get() = journal() == null || File(dir, RELEASES_BAD).exists()

    private fun signIns() = runCatching { read(SIGN_INS)?.let { json.decodeFromString(datesSer, it) } }.getOrNull().orEmpty()

    private fun decodeJournal(name: String) = runCatching { load(name) { explicit.decodeFromString(releasesSer, it) }.orEmpty() }.getOrNull()

    /**
     * Every pending release, done ones too; null when the list won't open and can't be kept aside. One that won't open is
     * moved to [RELEASES_BAD] (never written over) and a new list starts; once that one opens again, it joins the list.
     */
    private fun journal(): List<PendingRelease>? {
        val bad = File(dir, RELEASES_BAD)
        val now = decodeJournal(RELEASES) ?: run {
            if (bad.exists() || !File(dir, RELEASES).renameTo(bad)) return null
            Log.e("Unbraid", "store: $RELEASES won't open, kept aside")
            emptyList()
        }
        if (!bad.exists() || asideTried) return now
        asideTried = true // once per start: it waits on every try
        val back = decodeJournal(RELEASES_BAD) ?: return now
        // Not one its provider was signed in to again since: its release could remove the device that sign-in uses.
        val signIns = signIns()
        val all = now + back.filter { b ->
            now.none { it.same(b) } && (signIns[b.provider]?.let { b.since >= it } ?: true) && _accounts.value[b.provider].let { it == null || it == b.blob }
        }
        return if (pending(all)) all.also { bad.delete() } else now
    }

    private fun pending(list: List<PendingRelease>) = safely { seal(RELEASES, list.takeIf { it.isNotEmpty() }?.let { explicit.encodeToString(releasesSer, it) }) }

    /** [f] on the list of pending releases, written back; false when it won't open or wasn't written. */
    private fun journal(f: (List<PendingRelease>) -> List<PendingRelease>) = journal()?.let { old -> f(old).let { it == old || pending(it) } } ?: false

    /**
     * Signs out of [provider]. Its account is first kept as a pending release (on disk), then forgotten: a sign-out cut
     * short still releases the slot later, and never leaves the account signed in. When the release can't be kept, the
     * account goes all the same and [SignedOut.kept] is false: release it at once. Null when not signed in (or the settings
     * won't open).
     */
    @Synchronized
    fun signOut(provider: String, now: Long = System.currentTimeMillis()): SignedOut? {
        if (_unreadable.value) return null
        val blob = _accounts.value[provider] ?: return null
        val kept = journal { it + PendingRelease(provider, blob, since = now) }
        if (!kept) Log.w("Unbraid", "store: pending release not saved")
        account(provider, null)
        return SignedOut(blob, kept)
    }

    /**
     * [r] is still waiting and due at [now]: not released, given up or dropped meanwhile (by another screen, or a sign-in).
     * Never while its provider is signed in again: that sign-in may use the very device [r] would remove, and a sign-in
     * whose dropping of [r] couldn't be written leaves it listed.
     */
    @Synchronized
    fun due(r: PendingRelease, now: Long = System.currentTimeMillis()) = r.provider !in _accounts.value && pendingReleases.any { it.same(r) && it.next <= now }

    /**
     * The provider let go of [r]'s slot, or the user was told to remove it by hand: no longer retried. While the account's
     * removal isn't on disk yet, a record stays (done) so a restart still finishes that sign-out.
     */
    @Synchronized
    fun released(r: PendingRelease) {
        journal { l -> if (accountsFailed) l.map { if (it.same(r)) it.copy(done = true) else it } else l.filterNot { it.same(r) } }
    }

    /** [r]'s release failed at [now]: tried later ([PendingRelease.failedAt]). True when given up: its account is erased. */
    @Synchronized
    fun failedRelease(r: PendingRelease, now: Long = System.currentTimeMillis()): Boolean {
        var gaveUp = false
        // Given up: erased, or kept as done (no more tries) while the account's removal isn't on disk yet.
        journal { l -> l.mapNotNull { if (!it.same(r) || it.done) it else it.failedAt(now) ?: it.copy(done = true).takeIf { accountsFailed }.also { gaveUp = true } } }
        return gaveUp
    }

    /** The user was told about a list of releases that won't open: it is deleted, its accounts with it. */
    @Synchronized
    fun forgetUnreadableReleases() {
        if (journal() == null) File(dir, RELEASES).delete()
        File(dir, RELEASES_BAD).delete()
    }

    /** Releases done whose sign-out is on disk now need no record. */
    private fun settled() { journal()?.takeIf { l -> l.any { it.done } }?.let { l -> pending(l.filter { !it.done }) } }

    /** A sign-out cut short between keeping its release and forgetting the account: the user asked, so it is finished now. */
    private fun finishSignOuts() {
        if (!_unreadable.value) journal().orEmpty().filter { _accounts.value[it.provider] == it.blob }.forEach { account(it.provider, null) }
    }

    /** Reads the files that wouldn't open again; what opens goes into memory before the mark clears. True when all did. */
    @Synchronized
    fun reopen(): Boolean = synchronized(changing) {
        if (SETUP in bad) _setup.value = readSetup() ?: _setup.value
        if (ACCOUNTS in bad) _accounts.value = readAccounts() ?: _accounts.value
        _unreadable.value = bad.isNotEmpty()
        finishSignOuts()
        !_unreadable.value
    }

    /**
     * The reset the user confirmed over files that won't open: routes, sign-ins and settings on this phone go, old
     * versions' copies too. Statistics and the onboarding choices stay. True when every file is gone and saving works again.
     */
    @Synchronized
    fun startFresh(): Boolean = synchronized(changing) {
        if (!_unreadable.value) return true // they opened meanwhile (a VPN start reopens them): nothing to reset
        // The old Tailscale sign-in first: if it stays, nothing else goes and the mark stays.
        if (!deleteAllTs()) return false
        if (!protonSessionFiles().all(File::delete)) return false
        listOf(SETUP, ACCOUNTS, RELEASES, "links.bin", "token.bin", "nlk.bin", "servers.json", "tssuffix", "expiry",
            "setup.bin.bad", "accounts.bin.bad", "links.bin.bad", RELEASES_BAD, SIGN_INS).forEach { File(dir, it).delete() }
        // The domain table only when no engine has it open (one keeping apps offline meanwhile): that engine deletes it
        // once it has stopped, so a new table never starts in the same block.
        app.unbraid.vpn.LookupTable.forget(dir)
        // The key too, with nothing sealed left that it would orphan: a broken one (seen on some phones after a system
        // update) would keep every save failing after a reset that said it worked. The new one must seal and open once.
        runCatching(dropKey).onFailure { Log.w("Unbraid", "store: old key not deleted") }
        synchronized(keyLock) { cachedKey = null }
        // Memory as a new install whatever comes next, so nothing read before the reset comes back with a later reopen.
        localChoices = null
        tailnetReadProblem = false
        _setup.value = newSetup(); _accounts.value = emptyMap(); failed(false, false, false); asideTried = false; newer = false
        // No key that works: the screen stays, and the next try asks the Keystore again.
        if (!sealWorks()) { synchronized(keyLock) { cachedKey = null }; return false }
        bad.removeAll { !File(dir, it).exists() }
        _unreadable.value = bad.isNotEmpty()
        !_unreadable.value
    }

    /**
     * False when the change couldn't be written. It applies in memory anyway: a new sign-in holds a device slot the
     * provider just gave, which only this copy knows; [unsaved] tells the user, and [saveAgain] retries.
     */
    @Synchronized
    fun account(provider: String, blob: String?): Boolean {
        if (_unreadable.value) return false
        val proton = Providers.get(provider) as? ProtonVpn
        val previousDirect = proton?.let { p -> _accounts.value[provider]?.let { directId(p, it) } }
        if (proton != null && previousDirect != null && previousDirect != blob?.let { directId(proton, it) }) {
            val session = runCatching { loadProtonSession(proton, previousDirect) }.getOrNull()
            forgetProtonSession(previousDirect)
            session?.let(ProtonDirectory::closeLater)
        }
        // Signed in again: an earlier sign-out's release could remove the device this one uses (one adopted by name, say),
        // and the provider can't tell them apart, so it is no longer tried.
        // The time is noted for a list kept aside ([journal]), which can't be changed now: its releases from before stay out.
        if (blob != null) {
            journal { l -> l.filterNot { it.provider == provider } }
            if (!safely { write(SIGN_INS, json.encodeToString(datesSer, signIns() + (provider to System.currentTimeMillis()))) }) Log.w("Unbraid", "store: sign-in time not saved")
        }
        _accounts.update { if (blob == null) it - provider else it + (provider to blob) }
        val ok = saveAccounts()
        if (blob == null) rememberLinks(emptyMap())
        return ok
    }

    /**
     * Replaces [provider]'s account with [blob] only while it is still [expect], so a sign-out or new sign-in meanwhile
     * wins. False, with nothing changed, when it wasn't or the change couldn't be written.
     */
    @Synchronized
    fun replaceAccount(provider: String, expect: String?, blob: String): Boolean {
        val current = _accounts.value
        if (_unreadable.value || current[provider] != expect) return false
        val next = current + (provider to blob)
        if (!saveAccounts(next)) return false
        _accounts.value = next
        return true
    }

    @Serializable
    private class SavedProtonSession(val id: String, val provider: String, val uid: String, val token: String,
        val refresh: String, val scope: String)

    /** A local session is a separate sealed file. The portable WireGuard account has only its opaque directory ID. */
    @Synchronized
    internal fun saveProtonSession(provider: ProtonVpn, id: String, session: ProtonAuth.Session): Boolean {
        val name = protonSessionName(id) ?: return false
        val token = session.token?.takeIf { it.isNotBlank() } ?: return false
        if (session.pending || session.uid.isBlank() || "vpn" !in session.scope.split(' ')) return false
        return !_unreadable.value && safely {
            seal(name, json.encodeToString(SavedProtonSession.serializer(),
                SavedProtonSession(id, provider.id, session.uid, token, session.refresh, session.scope)))
        }
    }

    @Synchronized
    internal fun loadProtonSession(provider: ProtonVpn, id: String): ProtonAuth.Session? {
        val name = protonSessionName(id) ?: return null
        return load(name) { text ->
            val saved = json.decodeFromString(SavedProtonSession.serializer(), text)
            saved.takeIf { it.id == id && it.provider == provider.id && it.uid.isNotBlank() &&
                it.token.isNotBlank() && "vpn" in it.scope.split(' ') }?.let {
                ProtonAuth.Session(it.uid, it.token, it.refresh, it.scope)
            }
        }
    }

    @Synchronized
    internal fun forgetProtonSession(id: String): Boolean =
        protonSessionName(id)?.let { safely { val file = File(dir, it); !file.exists() || file.delete() } } ?: true

    @Synchronized
    internal fun pruneProtonSessions(used: Set<String>) {
        if (!_unreadable.value) protonSessionFiles().forEach { file ->
            val id = file.name.removePrefix(PROTON_SESSION_PREFIX).removeSuffix(".tmp").removeSuffix(".bin")
            if (file.name.endsWith(".tmp") || id !in used) file.delete()
        }
    }

    private fun protonSessionFiles() = dir.listFiles { _, name -> name.startsWith(PROTON_SESSION_PREFIX) }.orEmpty()
    private fun protonSessionName(id: String) = runCatching { java.util.UUID.fromString(id).toString() }
        .getOrNull()?.takeIf { it == id }?.let { "$PROTON_SESSION_PREFIX$it.bin" }
    private fun directId(provider: ProtonVpn, blob: String) = runCatching { provider.account(blob).protonDirect }.getOrNull()

    /** Preview builds kept the Nord token and key in their own files. Only while there is no accounts file at all. */
    private fun migrateNord(): Map<String, String> {
        val t = runCatching { open("token.bin") }.getOrNull() ?: return emptyMap()
        val k = runCatching { open("nlk.bin") }.getOrNull() ?: return emptyMap()
        val m = mapOf("nord" to json.encodeToString(Nord.Account.serializer(), Nord.Account(t, k)))
        if (safely { seal("accounts.bin", json.encodeToString(accountsSer, m)) }) listOf("token.bin", "nlk.bin", "servers.json").forEach { File(dir, it).delete() }
        return m
    }


    var updates: UpdateState
        // On by default for a file that is missing or read; one that can't be read is off, as before, never turned on.
        get() = synchronized(this) { if (!File(dir, "updates.json").exists()) Updates.onByDefault(UpdateState()) else
            runCatching { Updates.onByDefault(explicit.decodeFromString(UpdateState.serializer(), read("updates.json")!!)) }.getOrDefault(UpdateState(asked = true, turnedOn = true)) }
        set(v) { synchronized(this) { safely { write("updates.json", explicit.encodeToString(UpdateState.serializer(), v)) } } }

    var nudges: NudgeState
        get() = runCatching { read("nudges.json")?.let { explicit.decodeFromString(NudgeState.serializer(), it) } }.getOrNull() ?: NudgeState()
        set(v) { safely { write("nudges.json", explicit.encodeToString(NudgeState.serializer(), v)) } }

    /** The tailnet's MagicDNS domain, learned once Tailscale is signed in. */
    var tsSuffix: String?
        get() = read("tssuffix")
        set(v) { if (v == null) File(dir, "tssuffix").delete() else write("tssuffix", v) }

    private class TsAccount(val path: String) {
        val attempt = MutableStateFlow<String?>(null)
        val state = "$path/state.bin"
        val method = "$path/signin"
        var bad = false
        var writer = 0L
    }

    /** Also checked under the same lock as the write, including an interrupted exit test. */
    @Synchronized internal fun addTailnetProblem(): TailnetProblem? =
        _setup.value.addTailnetProblem() ?: TailnetProblem.SpeedTest.takeIf { tsTestNote() != TsTestNote.Missing }

    // Adding is distinct from reopening a saved account. Never adopt a folder left by an older build.
    @Synchronized internal fun addTailnet(label: String, controlUrl: String? = null,
        uuid: java.util.UUID = java.util.UUID.randomUUID(), browserSignIn: Boolean = false,
        first: TsAccountStatus? = null): TailnetAccount? = synchronized(changing) {
        val id = uuid.toString().replace("-", "")
        val old = _setup.value
        val tag = "ts-$id"
        if (_unreadable.value || old.home.tailnets.isNotEmpty() || addTailnetProblem() != null ||
            old.routes.any { it.tsTailnet == id } ||
            label.isBlank() || tsAccounts.containsKey(tag) || deleting(TS_MORE) || !removeTree("$TS_MORE/$id")) return null
        // Include known refusals in the first dual config. Relearning them after
        // the browser opens would swap the tunnel and retire the login's node.
        val added = TailnetAccount(id, label, controlUrl, browserSignIn = browserSignIn,
            firstDomains = listOfNotNull(tsSuffix?.let(app.unbraid.vpn.TsDns::reservation)))
        val dual = old.copy(home = old.home.copy(tailnets = listOf(added)))
        val seeded = first?.takeIf { it.binding.tag == HOME_TS && it.binding.writer == tsWriter(HOME_TS) }
            ?.reserveIn(dual) ?: dual
        if (saveTsSetup { seeded } != TsChange.Done) return null
        registerTs(tag)
        seeded.home.tailnets.single()
    }

    @Synchronized internal fun canCancelTailnetSetup(id: String) =
        !unreadable.value && setup.value.home.canCancelTailnetSetup(id)

    /** Only an abandoned first attempt, never a previously used account. Called with the engine stopped. */
    @Synchronized internal fun cancelTailnetSetup(id: String): TsChange = synchronized(changing) {
        if (!canCancelTailnetSetup(id)) return TsChange.Changed
        val home = setup.value.home
        val tag = "ts-$id"
        registerTs(tag)
        if (!deleteTs(tag)) return TsChange.DeleteFailed
        saveTsSetup { it.copy(home = home.copy(tailnets = emptyList())) }
    }

    // Only the account list may register a tag. Neither engine callbacks nor orphan folders grant access.
    @Synchronized internal fun registerTs(tag: String) {
        require(tag.startsWith("ts-") && tailnetId.matches(tag.substring(3)))
        tsAccounts.getOrPut(tag) { TsAccount("$TS_MORE/${tag.substring(3)}").apply { writer = retiredTs[tag] ?: 0L } }
    }

    private fun account(tag: String) = requireNotNull(tsAccounts[tag]) { "Unknown Tailscale account" }
    @Synchronized internal fun tsAttempt(tag: String) = account(tag).attempt
    @Synchronized internal fun tsWriter(tag: String) = account(tag).writer
    @Synchronized internal fun tsStateSaved(tag: String, generation: Long): Boolean {
        val node = tsAccounts[tag] ?: return false
        return generation > 0 && node.writer == generation && !node.bad && !pending(node) && File(dir, node.state).isFile
    }
    @Synchronized internal fun tsMethod(tag: String) = account(tag).takeUnless { pending(it) }?.let { read(it.method) }
    @Synchronized internal fun setTsMethod(tag: String, value: String?) {
        val node = account(tag)
        check(!pending(node)) { TS_DELETE_FAILED }
        val path = node.method
        if (value == null) File(dir, path).delete() else if (File(dir, path).parentFile?.isDirectory == true) check(write(path, value))
    }

    @Synchronized internal fun openTs(tag: String, generation: Long): String {
        val node = account(tag)
        check(generation > kotlin.math.abs(node.writer))
        node.writer = -generation // retire the previous writer even if the new read fails
        return readTs(node).also { node.writer = generation }
    }

    @Synchronized internal fun writeTs(tag: String, generation: Long, state: String) {
        val node = account(tag)
        if (generation <= 0 || node.writer != generation) {
            Log.w("Unbraid", "store: dropped Tailscale writes=${++droppedWrites}")
            error("Retired Tailscale writer")
        }
        saveTs(node, state)
    }

    private fun readTs(node: TsAccount): String {
        check(!pending(node)) { TS_CLEANUP_PENDING }
        val v = runCatching { load(node.state) { it } }.getOrElse { node.bad = true; error(TS_UNREADABLE) }
        node.bad = false
        if (node.state != TS_STATE) return v.orEmpty()
        return v?.also { dropPlainTs() } ?: migrateTs()
    }

    private fun saveTs(node: TsAccount, value: String) {
        check(!pending(node)) { TS_CLEANUP_PENDING }
        check(!node.bad || !File(dir, node.state).exists()) { TS_UNREADABLE }
        val parent = File(dir, node.path)
        check(parent.isDirectory || parent.mkdirs()) { "Tailscale directory unavailable" }
        check(seal(node.state, value)) { "Tailscale state not saved" }
        if (node.state == TS_STATE) File(dir, TS_PLAIN).delete()
    }

    // Keep markers at the app root: even the parent of an extra account may be read-only.
    private fun markerName(path: String) = path.replace('/', '-') + ".deleting"
    private fun deleting(path: String) = markerName(path).let { it in deletingTs || !Files.notExists(File(dir, it).toPath()) }
    private fun pending(node: TsAccount) = deleting(node.path) || (node.state != TS_STATE && deleting(TS_MORE))
    val tsCleanupPending get() = deletingTs.isNotEmpty()
    internal val homeCleanupPending get() = markerName("tailscale") in deletingTs
    internal fun extraCleanupPending(id: String) = markerName("$TS_MORE/$id") in deletingTs

    // A restart or a concurrent edit can interrupt removal between the durable block and
    // deletion. Offer the same retry as a failed delete. Never retire a promoted survivor.
    private fun checkInterruptedRemoval() {
        val home = setup.value.home
        val extra = home.tailnets.singleOrNull() ?: return
        if (extra.promoting) return
        if (extra.firstSignedOut && !home.tailscale && tsStored) deletingTs += markerName("tailscale")
        val path = "$TS_MORE/${extra.id}"
        if (extra.state == TailnetState.SignedOutBlocked && File(dir, path).exists()) deletingTs += markerName(path)
    }

    private fun clearMarker(name: String): Boolean {
        val marker = File(dir, name)
        if (!Files.notExists(marker.toPath()) && !marker.delete()) return false
        deletingTs -= name
        return true
    }

    // Only a complete retry may lift the block.
    private fun removeTree(path: String, forgetName: Boolean = false): Boolean = safely {
        val tree = File(dir, path)
        val name = markerName(path)
        deletingTs += name
        val suffix = File(dir, "tssuffix")
        val hasFiles = !Files.notExists(tree.toPath()) || (path == "tailscale" && suffix.exists()) || (forgetName && File(dir, TS_NAME).exists())
        if (hasFiles && !File(dir, name).exists() && !write(name, "")) return@safely false
        if (forgetName && !forgetTsName()) return@safely false
        if (path == "tailscale" && suffix.exists() && !suffix.delete()) return@safely false
        if (hasFiles && (!tree.deleteRecursively() || !Files.notExists(tree.toPath()))) return@safely false
        clearMarker(name)
    }

    @Synchronized internal fun deleteTs(tag: String, expected: Long = tsWriter(tag), forgetName: Boolean = false): Boolean {
        val node = account(tag)
        if (node.writer != expected) return false
        node.writer = -kotlin.math.abs(node.writer)
        if (!removeTree(node.path, tag == HOME_TS && forgetName)) return false
        node.attempt.value = null
        if (tag != HOME_TS) {
            retiredTs[tag] = node.writer
            tsAccounts.remove(tag)
        }
        return true
    }

    private fun deleteAllTs(): Boolean {
        val homeGone = deleteTs(HOME_TS, forgetName = true)
        val extras = tsAccounts.keys.filter { it != HOME_TS }
        var gone = true
        for (tag in extras) if (!deleteTs(tag)) gone = false
        // Also remove orphan folders and markers for accounts no longer registered.
        if (!gone || !removeTree(TS_MORE)) return false
        return deletingTs.filter { it.startsWith("$TS_MORE-") }.all(::clearMarker) && homeGone
    }

    // Unlike ordinary edits, a failed server save must not publish the new settings or queue them for a later retry.
    private fun saveTsSetup(edit: (Setup) -> Setup): TsChange = synchronized(changing) {
        val old = _setup.value
        val next = acceptedSetup(old, edit(old)) ?: return TsChange.Changed
        val saved = safely {
            val text = encodedSetup(next)
            seal(SETUP, text) && (old.home.tailnets.isEmpty() && next.home.tailnets.isEmpty() || open(SETUP) == text)
        }
        if (!saved) return TsChange.SaveFailed
        _setup.value = next
        failed(setup = false)
        TsChange.Done
    }

    /** Publish the two grants together, only after the sealed setup has been read back. */
    @Synchronized internal fun confirmTailnets(expected: Home, reviewed: Home): TsChange {
        if (unreadable.value || setup.value.home != expected) return TsChange.Changed
        val account = reviewed.tailnets.singleOrNull() ?: return TsChange.Changed
        val first = account.homeIdentity ?: return TsChange.Changed
        if (account.identity == null || first.sameNetwork(account.identity)) return TsChange.Changed
        if (expected.tailnets.singleOrNull()?.state == TailnetState.Pending && account.method != null) {
            val tag = "ts-${account.id}"
            registerTs(tag)
            if (!safely {
                setTsMethod(tag, account.method)
                true
            }) return TsChange.SaveFailed
        }
        return saveTsSetup { it.copy(home = reviewed) }
    }

    /** Called after checking the live first node and stopping the engine. */
    @Synchronized internal fun confirmSoleAccount(expected: Setup): TsChange = synchronized(changing) {
        if (unreadable.value || setup.value != expected || expected.home.verifiedSoleOwner() == null ||
            homeCleanupPending) return TsChange.Changed
        saveTsSetup { it.copy(home = it.home.copy(tailnets = emptyList(), tsDualList = emptyList())) }
    }

    /** A key entered for the first account must still belong to the same setup after stopping. */
    @Synchronized internal fun signInFirst(expected: Setup, key: String): TsChange = synchronized(changing) {
        val extra = expected.home.tailnets.singleOrNull() ?: return TsChange.Changed
        if (_setup.value != expected || !expected.home.tailscale || extra.promoting || extra.soleBlocked ||
            homeCleanupPending) return TsChange.Changed
        switchTs(true, app.unbraid.vpn.TsLogin.KEY) {
            it.copy(home = it.home.copy(tsAuthKey = key, tsSuffixAllowed = null, tsDns = null))
        }
    }

    @Synchronized internal fun switchTs(active: Boolean, attempt: String?, edit: (Setup) -> Setup): TsChange {
        if (unreadable.value || active != setup.value.tailscale) return TsChange.Changed
        // A crash after credential deletion must not let a new login inherit confirmed addresses.
        if (active && setup.value.home.tailnets.singleOrNull()?.homeIdentity != null) {
            val reserved = saveTsSetup { it.copy(home = it.home.reserveFirst()) }
            if (reserved != TsChange.Done) return reserved
        }
        if (active && !deleteTs(HOME_TS)) return TsChange.DeleteFailed
        val saved = saveTsSetup { edit(it).let { next -> next.copy(home = next.home.reserveFirst()) } }
        if (saved != TsChange.Done) return saved
        if (!active && !deleteTs(HOME_TS)) return TsChange.DeleteFailed
        homeAttempt.value = attempt
        return TsChange.Done
    }

    private fun blockTailnets(id: String? = null) = saveTsSetup { s ->
        val accounts = s.home.tailnets.map {
            if (id == null || it.id == id) it.copy(state = TailnetState.SignedOutBlocked) else it
        }
        val home = s.home.copy(tailnets = accounts)
        s.copy(home = if (id == null) home.signedOutFirst().copy(tsAuthKey = null, tsDns = null) else home)
    }

    @Synchronized internal fun canReopenTailnet(expected: TailnetAccount): Boolean {
        val home = setup.value.home
        return !unreadable.value && home.tailscale && home.tailnets.singleOrNull() == expected &&
            !expected.promoting && !expected.soleBlocked && !expected.soleReview &&
            expected.state != TailnetState.Confirmed && expected.identity?.complete() == true
    }

    /** While stopped, retire the previous writer before letting the same account try again. */
    @Synchronized internal fun reopenTailnet(expected: TailnetAccount, browser: Boolean): TsChange = synchronized(changing) {
        if (!canReopenTailnet(expected)) return TsChange.Changed
        val home = setup.value.home
        val blocked = signOutTailnet(expected.id)
        if (blocked != TsChange.Done) return blocked
        val pending = expected.copy(state = TailnetState.Pending, previouslyConfirmed = true, browserSignIn = browser)
        saveTsSetup { it.copy(home = home.copy(tailnets = listOf(pending))) }
    }

    @Synchronized internal fun signOutTailnet(id: String): TsChange = synchronized(changing) {
        if (_unreadable.value || _setup.value.home.tailnets.none { it.id == id }) return TsChange.Changed
        val saved = blockTailnets(id)
        if (saved != TsChange.Done) return saved
        val tag = "ts-$id"
        registerTs(tag)
        if (deleteTs(tag)) TsChange.Done else TsChange.DeleteFailed
    }

    /** Save and read back the block before asking the still-running node to log out. */
    @Synchronized internal fun prepareRemoval(request: TailnetRemoval): TsChange = synchronized(changing) {
        val old = _setup.value
        val extra = old.home.tailnets.singleOrNull() ?: return TsChange.Changed
        if (unreadable.value || old != request.expected ||
            extra.promoting && !(request.first && request.forget) ||
            extra.soleBlocked && (request.first || !request.forget) ||
            !request.first && (extra.soleReview || !request.forget && extra.identity == null)) return TsChange.Changed
        val promote = request.promote
        if (request.forget && old.refusesRemoving(request.exits, "Tailscale") != null) return TsChange.ExitDefault
        // A pending login must never acquire the original account's unrestricted access.
        if (promote && extra.state != TailnetState.Confirmed) return TsChange.Changed
        if (request.forget && (if (request.first) extraCleanupPending(extra.id) else homeCleanupPending))
            return TsChange.DeleteFailed
        if (extra.promoting) return TsChange.Done
        if (promote && !safely { !open("$TS_MORE/${extra.id}/state.bin").isNullOrEmpty() })
            return TsChange.MoveFailed
        saveTsSetup { request.blocked }
    }

    /** The engine has stopped. Recheck the snapshot after the network round trip. */
    @Synchronized internal fun finishRemoval(request: TailnetRemoval): TsChange = synchronized(changing) {
        if (unreadable.value || _setup.value != request.blocked) {
            checkInterruptedRemoval()
            return TsChange.Changed
        }
        val extra = _setup.value.home.tailnets.single()
        val promote = request.promote
        if (!extra.promoting) {
            val tag = if (request.first) HOME_TS else "ts-${extra.id}".also(::registerTs)
            if (!deleteTs(tag, forgetName = request.first)) return TsChange.DeleteFailed
            if (!request.forget) return TsChange.Done
            if (promote) {
                // Journal the handoff before the atomic rename. After a crash a retry must
                // never delete the survivor as if it were the old first account.
                val saved = saveTsSetup { s -> s.copy(home = s.home.copy(
                    tailnets = listOf(s.home.tailnets.single().copy(promoting = true)))) }
                if (saved != TsChange.Done) return saved
            }
        }
        if (promote && !promoteTailnet(extra.id)) return TsChange.MoveFailed
        saveTsSetup { s ->
            val gone = request.exits
            s.copy(home = s.home.forgetting(request.first), routes = s.routes.filterNot { it.id in gone })
        }
    }

    private fun promoteTailnet(id: String): Boolean = safely {
        val tag = "ts-$id"
        registerTs(tag)
        val node = account(tag)
        if (pending(node) || homeCleanupPending) return@safely false
        node.writer = -kotlin.math.abs(node.writer)
        val source = File(dir, node.path)
        val target = File(dir, "tailscale")
        if (source.exists() && (target.exists() || !source.renameTo(target))) return@safely false
        if (open(TS_STATE).isNullOrEmpty()) return@safely false
        // This is also run on a retry after the directory has already moved.
        setup.value.home.tailnets.single().method?.let { tsSignIn = it }
        retiredTs[tag] = node.writer
        tsAccounts.remove(tag)
        true
    }

    // Older lists without a confirmed identity are already reservations only.
    private fun Home.signedOutFirst() = if (tailnets.singleOrNull()?.homeIdentity == null) this else reserveFirst()

    @Synchronized internal fun signOutTs(edit: (Setup) -> Setup): TsChange {
        val saved = saveTsSetup { edit(it).let { next -> next.copy(home = next.home.signedOutFirst()) } }
        if (saved != TsChange.Done) return saved
        return if (deleteTs(HOME_TS, forgetName = true)) TsChange.Done else TsChange.DeleteFailed
    }

    var tsState: String
        @Synchronized get() = readTs(account(HOME_TS))
        @Synchronized set(v) = saveTs(account(HOME_TS), v)

    var tsSignIn: String?
        get() = tsMethod(HOME_TS)
        set(v) = setTsMethod(HOME_TS, v)

    /**
     * The name this phone gives its Tailscale node ([app.unbraid.vpn.Compiler.Input.tsName]); null = "unbraid". This
     * phone's own and never in a backup: kept for a first sign-in, which deletes the node's directory, and across a
     * server change made before signing in. Cleared only by a Tailscale sign-out ([forgetTsName]), signing out of
     * everything ([signOutAll]) and starting fresh ([startFresh]).
     */
    val tsName: String?
        @Synchronized get() = runCatching { read(TS_NAME) }.getOrNull()

    /** Counts the identities this phone had: a name saved for one that went meanwhile ([forgetTsName]) never lands on the next. */
    @Volatile var tsNameGen = 0
        private set

    /** Forgets the name with the identity it named: a sign-out or a reset. Any name save that began before it loses. */
    @Synchronized
    fun forgetTsName(): Boolean {
        tsNameGen++
        val f = File(dir, TS_NAME)
        return !f.exists() || f.delete()
    }

    /** Saves [name] for the identity generation [gen]; false, nothing written, when the identity it was chosen for went. */
    @Synchronized
    fun saveTsName(name: String?, gen: Int): Boolean {
        if (gen != tsNameGen) return false
        if (name == null) File(dir, TS_NAME).delete() else write(TS_NAME, name)
        return tsName == name
    }

    /** A Tailscale node is kept on this phone (sealed or from an older version), signed in or not. No decryption. */
    val tsStored get() = deleting("tailscale") || File(dir, TS_STATE).exists() || File(dir, TS_PLAIN).exists()

    /** Older versions left the state, and a cache of the tailnet map, in plaintext: sealed, and deleted only once sealed. */
    private fun migrateTs(): String {
        val plain = File(dir, TS_PLAIN).takeIf { it.exists() }?.readText() ?: return ""
        if (safely { seal(TS_STATE, plain) }) dropPlainTs() else { Log.w("Unbraid", "store: Tailscale state not sealed yet"); failed(ts = true) }
        return plain
    }

    /** The banner stays until the plaintext is gone too; every sealed read tries again. */
    private fun dropPlainTs() {
        File(dir, "tailscale/profile-data").deleteRecursively()
        failed(ts = File(dir, TS_PLAIN).let { it.exists() && !it.delete() })
    }

    /** Which block of the fake-IP pool the engine's last domain table used ([app.unbraid.vpn.Compiler.FAKE_RANGES]). */
    var fakeBlock: Int
        get() = read("fakeblock")?.toIntOrNull() ?: app.unbraid.vpn.Compiler.blockAfterHalf(read("fakehalf")?.toIntOrNull())
        set(v) = check(write("fakeblock", "$v"))

    /** The user agreed to M-Lab's terms for speed tests (results, with the exit's IP address, are published). */
    var mlabConsent: Boolean
        get() = File(dir, "mlab").exists()
        set(v) { if (v) write("mlab", "1") else File(dir, "mlab").delete() }

    /** Speed tests run today, for M-Lab's limit of 40 a day per user: "epochDay count". */
    var testsToday: Int
        get() = read("mlabday")?.split(' ')?.takeIf { it.getOrNull(0) == "${java.time.LocalDate.now().toEpochDay()}" }?.getOrNull(1)?.toIntOrNull() ?: 0
        set(v) { write("mlabday", "${java.time.LocalDate.now().toEpochDay()} $v") }

    /** The recovery note is phone-local. An unreadable note is still pending. */
    internal sealed interface TsTestNote {
        data object Missing : TsTestNote
        data object Unreadable : TsTestNote
        data class Recorded(val text: String) : TsTestNote {
            val hint get() = text.takeIf {
                it.substringBefore('\n').isNotEmpty() &&
                    it.substringAfter('\n', "").let { id -> id.isNotEmpty() && '\n' !in id }
            }.orEmpty()
        }
    }

    private val tsTestPath get() = File(dir, "tstest").toPath()
    private val _tsTestPending = MutableStateFlow(tsTestNote() != TsTestNote.Missing)
    internal val tsTestPending = _tsTestPending.asStateFlow()

    internal fun tsTestNote(): TsTestNote = try {
        TsTestNote.Recorded(java.nio.file.Files.newBufferedReader(tsTestPath).use { it.readText() })
    } catch (_: java.nio.file.NoSuchFileException) {
        TsTestNote.Missing
    } catch (_: java.io.IOException) {
        TsTestNote.Unreadable
    } catch (_: SecurityException) {
        TsTestNote.Unreadable
    }

    /** Null when nothing is pending, empty when the saved node is unknown. The former "1" means pending too. */
    val tsTestFrom: String?
        get() = when (val note = tsTestNote()) {
            TsTestNote.Missing -> null
            TsTestNote.Unreadable -> ""
            is TsTestNote.Recorded -> note.hint
        }

    /** Serialize with Add. A temporary exit keeps its reservation until the switch back is verified. */
    @Synchronized internal fun saveTsTestFrom(note: TsTestNote.Recorded): Boolean = try {
        _setup.value.home.tailnets.isEmpty() && tsTestNote() == TsTestNote.Missing &&
            write("tstest", note.text) && tsTestNote() == note
    } catch (_: java.io.IOException) {
        false
    } catch (_: SecurityException) {
        false
    } finally {
        _tsTestPending.value = tsTestNote() != TsTestNote.Missing
    }

    @Synchronized internal fun clearTsTestFrom(note: TsTestNote): Boolean = try {
        val current = tsTestNote()
        current == TsTestNote.Missing || current == note &&
            java.nio.file.Files.isRegularFile(tsTestPath, java.nio.file.LinkOption.NOFOLLOW_LINKS) &&
            (java.nio.file.Files.deleteIfExists(tsTestPath) || tsTestNote() == TsTestNote.Missing)
    } catch (_: java.io.IOException) {
        false
    } catch (_: SecurityException) {
        false
    } finally {
        _tsTestPending.value = tsTestNote() != TsTestNote.Missing
    }

    /**
     * Signs out of every account under one lock: each is kept as a pending release before it goes, as [signOut] does, so
     * a sign-in that races this can never be dropped without a slot to release. Returns the releases that couldn't be
     * kept ([SignedOut.kept] false), which the caller must try now.
     */
    @Synchronized
    internal fun signOutAll(): SignOutResult {
        if (_unreadable.value) return SignOutResult(TsChange.Changed, emptyList())
        if (_setup.value.home.tailnets.isEmpty()) return finishSignOutAll(false)
        return synchronized(changing) {
            if (blockTailnets() != TsChange.Done) return SignOutResult(TsChange.SaveFailed, emptyList())
            finishSignOutAll(true)
        }
    }

    private fun finishSignOutAll(setupSaved: Boolean): SignOutResult {
        val now = _accounts.value.keys.toList().mapNotNull { p -> signOut(p)?.takeIf { !it.kept }?.let { p to it.blob } }
        // Written once more: a removal above whose save failed must not bring that account back after a restart.
        _accounts.value = emptyMap()
        saveAccounts()
        if (!setupSaved) update { it.copy(home = it.home.copy(tsAuthKey = null, tsDns = null)) }
        File(dir, "expiry").delete() // left by older versions
        // Copies older versions kept of files that failed to open hold accounts and keys too.
        listOf("links.bin", "cache.db", "setup.bin.bad", "accounts.bin.bad", "links.bin.bad").forEach { File(dir, it).delete() }
        val cleanup = if (deleteAllTs()) TsChange.Done else TsChange.DeleteFailed
        return SignOutResult(cleanup, now)
    }

    private fun read(name: String) = File(dir, name).takeIf { it.exists() }?.readText()

    private fun write(name: String, text: String) = durable(name, text.toByteArray())

    /**
     * Replaces [name] with [bytes] in one rename, the data synced to disk first so a crash can't leave it half written.
     * The staging file has one name per destination, so writes to it are serialized by [staging]: stores sharing a
     * directory, or threads sharing a store, never stage, sync or rename over each other. Only this file's own temp,
     * sync and rename run under it.
     */
    private fun durable(name: String, bytes: ByteArray): Boolean = synchronized(staging) {
        val tmp = File(dir, "$name.tmp")
        try {
            FileOutputStream(tmp).use { it.write(bytes); it.fd.sync() }
            tmp.renameTo(File(dir, name))
        } finally { tmp.delete() }
    }

    /**
     * Reads a sealed file: null when there is none. One that exists but won't open (a Keystore hiccup, corruption) is
     * tried once more after a short pause, then throws; the file stays as it is.
     */
    private fun <T> load(name: String, decode: (String) -> T): T? {
        var last: Throwable? = null
        repeat(2) { n ->
            if (n > 0) Thread.sleep(200)
            runCatching { return open(name)?.let(decode) }.onFailure { last = it }
        }
        throw IllegalStateException("$name won't open", last)
    }

    /** [load] for the files [unreadable] guards: one that won't open is noted in [bad], and null is returned. */
    private fun <T> marked(name: String, decode: (String) -> T): T? =
        runCatching { load(name, decode) }.onSuccess { bad -= name }.getOrElse { Log.e("Unbraid", "store: $name won't open"); bad += name; null }

    private fun seal(name: String, value: String?): Boolean {
        if (_unreadable.value && (name == SETUP || name == ACCOUNTS)) return false
        if (value == null) return File(dir, name).delete()
        return durable(name, encrypted(value))
    }

    private fun encrypted(value: String): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        return c.iv + c.doFinal(value.toByteArray())
    }

    /** True when the key seals a value and opens it again. */
    private fun sealWorks() = runCatching {
        val probe = "unbraid".toByteArray()
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val sealed = c.doFinal(probe)
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, c.iv)) }.doFinal(sealed).contentEquals(probe)
    }.getOrDefault(false)

    /** Null when [name] doesn't exist; throws when it won't read or open. */
    private fun open(name: String): String? {
        val b = File(dir, name).takeIf { it.exists() }?.readBytes() ?: return null
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, b, 0, 12)) }
        return String(c.doFinal(b, 12, b.size - 12))
    }

    private companion object {
        /** Held by [durable] for its temp, sync and rename: the one staging path of a destination is shared by every store. */
        val staging = Any()
        const val ALIAS = "unbraid"
        const val SETUP = "setup.bin"
        const val LOCAL_APP_UPGRADE = "local-app-upgrade.done"
        const val LOCAL_APP_BEGUN = "local-app-upgrade.begun"
        const val ACCOUNTS = "accounts.bin"
        const val PROTON_SESSION_PREFIX = "proton-session-"
        const val RELEASES = "releases.bin"
        const val RELEASES_BAD = "releases.bin.bad"
        /** When each provider was last signed in to (epoch ms): no provider data, only for [journal]. */
        const val SIGN_INS = "signins.json"
        const val TS_UNREADABLE = "Couldn't open the saved Tailscale sign-in. Try again. If it keeps failing, sign out of Tailscale in Settings and sign in again."
        const val TS_STATE = "tailscale/state.bin"
        const val TS_PLAIN = "tailscale/tailscaled.state"
        const val HOME_TS = app.unbraid.vpn.Compiler.TS_TAG
        const val TS_MORE = "tailscale-more"
        const val TS_NAME = "tsname"
        val countriesSer = ListSerializer(Country.serializer())
        /** Inside a cached link's own JSON object: the [fingerprint] of the account that selected it. Older readers ignore it. */
        const val OWNER = "cacheOwner"
        val OWNER_TAG = Regex("[0-9a-f]{64}")
        val accountsSer = MapSerializer(String.serializer(), String.serializer())
        val releasesSer = ListSerializer(PendingRelease.serializer())
        val datesSer = MapSerializer(String.serializer(), Long.serializer())

        /** Deletes the app's key, for [startFresh]: the next use makes a new one. */
        fun dropKeystoreKey() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS)

        /** The app's key; a new one only when [create] (no sealed file it would orphan), else a missing one throws. */
        fun keystoreKey(create: Boolean): SecretKey {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
            check(create) { "Keystore key missing" }
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build(),
                )
            }.generateKey()
        }
    }
}
