package app.unbraid.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.HttpURLConnection
import java.net.URL as NetURL

@Serializable
data class Release(val versionCode: Int, val versionName: String)

@Serializable
data class UpdateState(
    val enabled: Boolean = false, val lastAttemptMs: Long = 0, val dismissedCode: Int = 0, val latest: Release? = null,
    /** Whether the user has been asked to turn checks on, at welcome or later. */
    val asked: Boolean = false,
    /** Whether the last attempt got no valid answer: an attempt is saved as one until its answer is written ([Updates.due]). */
    val failed: Boolean = false,
    /**
     * Whether checks were turned on by default for this install (from 3.2.2): once,
     * for new and older installs alike, an earlier "Don't check" too; the release notes say so. Turning them off later stays off.
     */
    val turnedOn: Boolean = false,
    /** The newest release a phone notification was shown for: each release is announced once. */
    val notifiedCode: Int = 0,
)

object Updates {
    const val URL = "https://unbraid.app/version/android.json"
    const val DOWNLOAD = "https://github.com/quiet-crafts/unbraid/releases/latest"
    /** The newest known release if it is newer than [installed], else null. */
    fun newer(s: UpdateState, installed: Int): Release? = s.latest?.takeIf { it.versionCode > installed }
    /** Whether the Routes card shows: a newer release that wasn't dismissed. */
    fun showCard(s: UpdateState, installed: Int): Boolean = newer(s, installed)?.let { it.versionCode > s.dismissedCode } ?: false
    private const val FAILURE_INTERVAL_MS = 3_600_000L
    private const val SUCCESS_INTERVAL_MS = 86_400_000L
    private val mutex = Mutex()
    fun parse(text: String): Release? = runCatching {
        val obj = Json.parseToJsonElement(text) as? JsonObject ?: return null
        val code = obj["versionCode"] as? JsonPrimitive ?: return null
        val name = obj["versionName"] as? JsonPrimitive ?: return null
        if (code.isString || !name.isString) return null
        val n = code.intOrNull ?: return null
        val v = name.content
        if (n <= 0 || !v.matches(Regex("""\d{1,3}(\.\d{1,3}){1,3}"""))) null else Release(n, v)
    }.getOrNull()

    fun due(s: UpdateState, now: Long) = s.enabled && (now < s.lastAttemptMs || now - s.lastAttemptMs >= if (s.failed) FAILURE_INTERVAL_MS else SUCCESS_INTERVAL_MS)

    /**
     * Sent instead of the system's own agent, which names the phone model and Android version: only the app and its
     * version, so the site can tell how many installs run each version.
     */
    const val AGENT = "unbraid/${app.unbraid.BuildConfig.VERSION_NAME}"

    internal suspend fun fetchLatest(): String? = withContext(Dispatchers.IO) {
        runCatching {
            val c = Http.open(NetURL(URL)) as HttpURLConnection
            try {
                c.instanceFollowRedirects = false
                c.setRequestProperty("User-Agent", AGENT)
                c.connectTimeout = 5_000; c.readTimeout = 5_000
                c.useCaches = false
                if (c.responseCode != 200) return@runCatching null
                val bytes = c.inputStream.use { it.readNBytes(4097) }
                if (bytes.size > 4096) null else bytes.toString(Charsets.UTF_8)
            } finally { c.disconnect() }
        }.getOrNull()
    }

    /**
     * The release [s] knows of that is newer than [installed], not dismissed and has had no notification yet; the caller shows one and
     * saves [notified]. Null when there is none, or checks are off.
     */
    /** [s] with checks on by default, once per install ([UpdateState.turnedOn]). */
    fun onByDefault(s: UpdateState) = if (s.turnedOn) s else s.copy(enabled = true, asked = true, turnedOn = true)

    fun toAnnounce(s: UpdateState, installed: Int): Release? = if (!s.enabled) null else newer(s, installed)?.takeIf { it.versionCode > maxOf(s.notifiedCode, s.dismissedCode) }
    fun notified(s: UpdateState, r: Release) = s.copy(notifiedCode = maxOf(s.notifiedCode, r.versionCode))

    suspend fun check(store: Store, installed: Int, now: Long = System.currentTimeMillis(), force: Boolean = false, fetch: suspend () -> String? = { fetchLatest() }): UpdateState = mutex.withLock {
        withContext(Dispatchers.IO) {
            // The attempt is saved as one that got no answer until its answer is written: a check that stops here (the
            // app killed, the fetch cancelled) is then due again on the short interval, not after a day ([due]).
            val (before, attempt) = synchronized(store) {
                val initial = store.updates
                initial to (if (initial.enabled && (force || due(initial, now))) initial.copy(lastAttemptMs = now, failed = true).also { store.updates = it } else null)
            }
            if (attempt == null) return@withContext store.updates
            val release = try { fetch()?.takeIf { it.toByteArray(Charsets.UTF_8).size <= 4096 }?.let(::parse) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }
            synchronized(store) {
                val current = store.updates
                // Checks turned off meanwhile: the answer goes with the attempt's mark, which goes back to what it was.
                (if (!current.enabled) current.copy(failed = before.failed)
                else current.copy(latest = release ?: current.latest, failed = release == null)).also { store.updates = it }
            }
        }
    }
}
