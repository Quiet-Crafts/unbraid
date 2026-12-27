package app.unbraid.vpn

import android.os.SystemClock
import app.unbraid.Unbraid
import app.unbraid.data.Home
import app.unbraid.data.WgKeys
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.NetbirdSignIn
import io.nekohasekai.libbox.NetbirdSignInHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

/**
 * Signing in to NetBird in the browser. The app's own rather than a screen's: Android may close the screen while the
 * user is in the browser, and the server registers this phone the moment they confirm there. Needs no VPN.
 */
object NbSignIn {
    /** NetBird's own management server, used while the user set none. */
    const val CLOUD = "https://api.netbird.io"

    /** One sign-in: [page] once the server gave it, [code] what to enter or check there ("" = none), [opened] once shown, [error] why it ended. */
    data class State(val page: String? = null, val code: String = "", val opened: Boolean = false, val error: String? = null) {
        val waiting get() = error == null
    }

    /** [url] as a NetBird server's address, or null: a client reaches it by host and port only, so one with a path isn't its address. */
    internal fun server(url: String) = TsLogin.control(url)?.url?.takeIf { java.net.URI(it).rawPath.orEmpty().trim('/').isEmpty() }

    /** Why no sign-in goes to [url], or null: a restored backup may bring a server never checked here, and over plain HTTP anyone on the way could take the sign-in. */
    internal fun refused(url: String) = if (TsLogin.control(url) == null) "This server's address doesn't start with https://. Change it first." else null

    val state = MutableStateFlow<State?>(null)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var running: NetbirdSignIn? = null
    /** The home settings [running] began with. */
    private var began: Home? = null
    /** Ends the way out of the page open now. */
    private var letOut: Job? = null

    /** Asks the chosen server for its sign-in page and waits for the user there; signs in again with the same key when there is one. */
    @Synchronized
    fun start() {
        if (state.value?.waiting == true) return
        val home = Unbraid.store.setup.value.home
        val url = home.nbManagementUrl ?: CLOUD
        refused(url)?.let { state.value = State(error = it); return }
        val run = Libbox.newNetbirdSignIn()
        running = run
        began = home
        state.value = State()
        scope.launch {
            val key = home.nbPrivateKey ?: WgKeys.generate().private
            val result = runCatching {
                run.run(url, key, home.nbHost ?: "unbraid", NetbirdSignInHandler { page, code ->
                    set(run, State(page, code.orEmpty()))
                })
            }
            val error = result.exceptionOrNull()
            if (error != null) { set(run, State(error = said(error.message))); return@launch }
            var kept = false
            synchronized(this@NbSignIn) {
                // Cancelled, or signed out, while the server was registering this phone: it stays signed out.
                if (running === run) Unbraid.store.update { s ->
                    kept = same(home, s.home)
                    s.copy(home = signedIn(home, s.home, key, System.currentTimeMillis() / 1000))
                }
                if (running === run) finish(null)
            }
            if (!kept && home.nbPrivateKey == null) runCatching { Libbox.netbirdSignOut(url, key) }
        }
    }

    /** Whether [now] still has the server and key a sign-in [began] with: a backup restored meanwhile brings its own. */
    private fun same(began: Home, now: Home) = (now.nbManagementUrl ?: CLOUD) == (began.nbManagementUrl ?: CLOUD) && now.nbPrivateKey == began.nbPrivateKey

    /** [now] once the server took [key]: signed in only if it is still what the sign-in [began] with, and no browser let out either way. */
    internal fun signedIn(began: Home, now: Home, key: String, at: Long): Home = wayOut(began, now, null, null).let { h ->
        if (!same(began, now)) h else h.copy(netbird = h.netbird || !h.netbirdReady, nbManagementUrl = began.nbManagementUrl ?: CLOUD, nbPrivateKey = key,
            nbSetupKey = null, nbNew = false, nbRefused = false, nbBrowserSignIn = at)
    }

    /** [now] with the page's [host] and browser [app] let out: nothing is once its server or key isn't the one the sign-in [began] with. */
    internal fun wayOut(began: Home?, now: Home, host: String?, app: String?): Home =
        if (began != null && same(began, now)) now.copy(nbSignInHost = host, nbSignInApp = app) else now.copy(nbSignInHost = null, nbSignInApp = null)

    /** The page was opened: it isn't opened by itself again. */
    fun opened() { synchronized(this) { state.value = state.value?.copy(opened = true) } }

    /**
     * The user opens page [url]: until this sign-in ends, ten minutes at most, a browser on a NetBird exit that is gone reaches it outside that exit,
     * and everything else too when the user agreed to that for browser [app]: the page may send it on to Google or a company's own sign-in.
     */
    @Synchronized
    fun opening(url: String, app: String?) {
        val run = running ?: return
        if (began?.let { same(it, Unbraid.store.setup.value.home) } != true) return cancel()
        page(TsLogin.control(url.substringBefore('?').substringBefore('#'))?.host, app)
        val until = SystemClock.elapsedRealtime() + UnbraidVpn.LET_OUT_MS
        letOut?.cancel()
        letOut = scope.launch {
            // In steps, as one long wait stands still while the phone sleeps.
            while (SystemClock.elapsedRealtime() < until) delay(1_000)
            synchronized(this@NbSignIn) { if (running === run) page(null) }
        }
    }

    private fun page(host: String?, app: String? = null) {
        if (Unbraid.store.setup.value.home.nbSignIn != host to app) Unbraid.store.update { it.copy(home = wayOut(began, it.home, host, app)) }
    }

    @Synchronized
    fun cancel() { running?.cancel(); finish(null); page(null) }

    @Synchronized
    private fun set(run: NetbirdSignIn, next: State) {
        if (running !== run) return // cancelled, or another began
        if (next.waiting) state.value = next else { finish(next); page(null) }
    }

    private fun finish(next: State?) {
        letOut?.cancel()
        letOut = null
        running = null
        state.value = next
    }

    /** The engine's error without its technical head: what the server or the network said is at the end. */
    internal fun said(error: String?) = when {
        error.isNullOrBlank() -> "Couldn't sign in"
        "doesn't offer browser sign-in" in error -> "This server doesn't offer browser sign-in. Use a setup key."
        "already registered by a different" in error -> "This phone belongs to another NetBird user. Sign out of NetBird first."
        "page expired" in error || "expired_token" in error -> "The sign-in page expired. Start again."
        "needs HTTPS" in error -> "This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on."
        "certificate not trusted" in error -> "This server's certificate isn't trusted. unbraid needs one from a public certificate authority."
        "reach the management server" in error || "ask the management server" in error -> "Couldn't reach the server. Check its address and your connection."
        else -> listOf("Couldn't sign in", reason(error)).filter { it.isNotEmpty() }.joinToString(": ")
    }

    /** What the server or the network said, at the end of the engine's [error]. */
    internal fun reason(error: String) = Redact.clean(error.substringAfterLast("desc = ").removePrefix("sign in: ").trim().trimEnd(':'))
        .let { if (Regex("setup key (is|was|has) ").containsMatchIn(it)) "the server refused this setup key" else it }
}
