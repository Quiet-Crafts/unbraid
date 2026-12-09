package app.unbraid.data

import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Verified server lists live in memory. An authorized session can rebuild its list after a restart. */
internal object ProtonDirectory {
    val auth = ProtonAuth()
    private val lock = Any()
    private val active = mutableMapOf<String, Directory>()
    private val refreshing = mutableSetOf<String>()
    private val pendingSave = mutableMapOf<String, ProtonAuth.Session>()
    private val cleanup = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _revocations = MutableStateFlow(0L)
    val revocations = _revocations.asStateFlow()
    private val maxAge = TimeUnit.HOURS.toNanos(2)
    const val REFRESH_MS = 30 * 60 * 1000L

    private class Directory(
        val session: ProtonAuth.Session,
        val rows: List<Catalog.Entry>,
        val fetched: Long = System.nanoTime(),
        val published: Boolean = true,
    )

    fun entries(id: String?): List<Catalog.Entry>? = synchronized(lock) {
        active[id]?.takeIf { System.nanoTime() - it.fetched < maxAge }?.rows
    }

    /** Called after sign-in, on the I/O dispatcher. The account can't change while the result is being published. */
    fun connect(store: Store, provider: ProtonVpn, expected: String?, session: ProtonAuth.Session,
        config: String? = null, stillOpen: () -> Boolean): Location {
        val account = expected ?: provider.directCredential(requireNotNull(config), session)
        val rows = try {
            auth.catalogue(session, provider === ProtonFree).takeIf { it.isNotEmpty() }
                ?: throw app.unbraid.vpn.Fail("Proton returned no WireGuard servers for this plan.")
        } catch (e: Exception) {
            // First-time setup can retry a list failure with the same verified login and config.
            if (config == null || e is AuthException) close(session)
            throw e
        }
        val saved = synchronized(lock) {
            if (store.accounts.value[provider.id] != expected || !stillOpen()) null
            else {
                val old = provider.account(account).protonDirect
                val previous = old?.let { pendingSave[it] ?: active[it]?.session ?: runCatching { store.loadProtonSession(provider, it) }.getOrNull() }
                if (!publish(store, provider, account, Directory(session, rows), expected)) null
                else {
                    if (old != null) {
                        active.remove(old)
                        pendingSave.remove(old)
                        store.forgetProtonSession(old)
                    }
                    listOfNotNull(previous)
                }
            }
        }
        if (saved == null) {
            close(session)
            throw AuthException("Couldn't save the Proton session. Open Proton settings and try again.")
        }
        saved.forEach(::close)
        return Location(provider.id, group = PROTON_DIRECT)
    }

    /** Local revocation comes before the network call. The imported WireGuard account is kept. */
    fun disconnect(store: Store, provider: ProtonVpn, expected: String): Boolean {
        val session = synchronized(lock) {
            val id = provider.account(expected).protonDirect ?: return true
            val current = currentAccount(store, provider, id) ?: return false
            val saved = pendingSave[id] ?: active[id]?.session ?: runCatching { store.loadProtonSession(provider, id) }.getOrNull()
            val cleared = store.forgetProtonSession(id)
            val detached = store.replaceAccount(provider.id, current, provider.withDirect(current, null))
            if (!cleared && !detached) return false
            active.remove(id)
            pendingSave.remove(id)
            _revocations.update { it + 1 }
            saved
        }
        session?.let(::close)
        return true
    }

    fun close(session: ProtonAuth.Session) {
        runCatching { auth.revoke(session) }
    }

    fun closeLater(session: ProtonAuth.Session) {
        cleanup.launch { close(session) }
    }

    private fun accounts(store: Store): List<Pair<ProtonVpn, String>> {
        val saved = store.accounts.value
        return listOf(Proton, ProtonFree).mapNotNull { provider ->
            val blob = saved[provider.id] ?: return@mapNotNull null
            val id = runCatching { provider.account(blob).protonDirect }.getOrNull() ?: return@mapNotNull null
            provider to id
        }
    }

    fun prune(store: Store) {
        val orphaned = synchronized(lock) {
            if (store.unreadable.value) return
            val used = accounts(store).mapTo(HashSet()) { it.second }
            store.pruneProtonSessions(used)
            (active.keys + pendingSave.keys).filter { it !in used }.mapNotNull {
                val live = active.remove(it)?.session
                pendingSave.remove(it) ?: live
            }
        }
        orphaned.forEach(::close)
    }

    fun hasSavedSession(store: Store) = accounts(store).isNotEmpty()

    /** Returns false for work that needs a retry. The boot job and a foreground start may overlap. */
    fun refresh(store: Store): Boolean {
        if (store.unreadable.value && !store.reopen()) return false
        var complete = true
        for ((provider, id) in accounts(store)) {
            if (!refresh(store, provider, id)) complete = false
        }
        return complete
    }

    fun refresh(store: Store, provider: ProtonVpn, id: String): Boolean {
        val before = synchronized(lock) {
            val live = active[id]
            // A simultaneous boot/periodic wakeup need not fetch the same list twice.
            if (id !in pendingSave && live?.published == true && System.nanoTime() - live.fetched < TimeUnit.MINUTES.toNanos(1)) return true
            if (!refreshing.add(id)) return false
            live
        }
        try {
            return fetch(store, provider, id, before)
        } finally {
            synchronized(lock) { refreshing.remove(id) }
        }
    }

    private fun fetch(store: Store, provider: ProtonVpn, id: String, before: Directory?): Boolean {
        val pending = synchronized(lock) { pendingSave[id] }
        var session = pending ?: before?.session ?: try {
            synchronized(lock) {
                val current = currentAccount(store, provider, id) ?: return true
                store.loadProtonSession(provider, id) ?: run {
                    store.replaceAccount(provider.id, current, provider.withDirect(current, null))
                    return true
                }
            }
        } catch (_: Exception) {
            return false
        }
        if (pending != null) {
            when (keepRotation(store, provider, id, pending)) {
                null -> { close(pending); return true }
                false -> return false
                true -> Unit
            }
        }
        try {
            val first = session
            val rows = try {
                auth.catalogue(first, provider === ProtonFree)
            } catch (_: AuthException) {
                val renewed = auth.renew(first)
                session = renewed
                // Proton may retire the old refresh token immediately. Save the new one before even asking for the list.
                when (keepRotation(store, provider, id, renewed)) {
                    null -> { close(renewed); return true }
                    false -> return false
                    true -> Unit
                }
                auth.catalogue(renewed, provider === ProtonFree)
            }
            val next = Directory(session, rows)
            val retained = synchronized(lock) {
                val current = currentAccount(store, provider, id) ?: return@synchronized false
                when {
                    active[id] !== before -> false
                    before?.published == true && samePeers(rows, before.rows) -> {
                        active[id] = next
                        // A competing refresh can restore the same peers after their old snapshot expired.
                        if (next.fetched - before.fetched >= maxAge) _revocations.update { it + 1 }
                        true
                    }
                    publish(store, provider, current, next) -> {
                        active.remove(id)
                        store.forgetProtonSession(id)
                        true
                    }
                    else -> {
                        // Keep the new trusted list even if saving its marker fails. Retry publication on the next job.
                        active[id] = Directory(session, rows, published = false)
                        _revocations.update { it + 1 }
                        true
                    }
                }
            }
            if (!retained) close(session)
            return !retained || synchronized(lock) { active[id]?.published != false }
        } catch (e: Exception) {
            val rejected = e is AuthException
            val retained = synchronized(lock) {
                if (active[id] !== before || currentAccount(store, provider, id) == null) false
                else if (rejected) {
                    store.forgetProtonSession(id)
                    active.remove(id)
                    _revocations.update { it + 1 }
                    currentAccount(store, provider, id)?.let { current ->
                        runCatching { store.replaceAccount(provider.id, current, provider.withDirect(current, null)) }
                    }
                    false
                } else {
                    if (before != null && System.nanoTime() - before.fetched < maxAge) {
                        active[id] = Directory(session, before.rows, before.fetched, before.published)
                    } else if (active.remove(id) != null) {
                        _revocations.update { it + 1 }
                    }
                    true
                }
            }
            if (!retained) close(session)
            return !retained
        }
    }

    /** Null when the account went away. Retry a failed local write without reusing the spent refresh token. */
    private fun keepRotation(store: Store, provider: ProtonVpn, id: String, session: ProtonAuth.Session): Boolean? =
        synchronized(lock) {
            synchronized(store) {
                if (currentAccount(store, provider, id) == null) null
                else store.saveProtonSession(provider, id, session).also { saved ->
                    if (saved) pendingSave.remove(id) else pendingSave[id] = session
                }
            }
        }

    private fun currentAccount(store: Store, provider: ProtonVpn, id: String) =
        store.accounts.value[provider.id]?.takeIf { runCatching { provider.account(it).protonDirect == id }.getOrDefault(false) }

    internal fun samePeers(left: List<Catalog.Entry>, right: List<Catalog.Entry>) =
        left.map { it.copy(load = -1) }.toSet() == right.map { it.copy(load = -1) }.toSet()

    /** A different list changes the account marker, so the existing VPN account watcher rechecks the routes. */
    private fun publish(store: Store, provider: ProtonVpn, account: String, directory: Directory, expected: String? = account): Boolean {
        val id = UUID.randomUUID().toString()
        if (!store.saveProtonSession(provider, id, directory.session)) return false
        active[id] = directory
        val saved = runCatching {
            store.replaceAccount(provider.id, expected, provider.withDirect(account, id))
        }.getOrDefault(false)
        if (!saved) {
            active.remove(id)
            store.forgetProtonSession(id)
        }
        return saved
    }
}
