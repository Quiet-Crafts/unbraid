package app.unbraid.vpn

import android.os.SystemClock
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TailnetState
import app.unbraid.data.TailnetIdentity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Add allocates a fresh account id, including on retry. Never save a link or put it in debug state. */
internal class BrowserLogin(private val clock: () -> Long = { SystemClock.elapsedRealtime() }) {
    enum class Phase { Waiting, Browser, Approval, Running, TimedOut, Failed }

    class Attempt(val id: String, val server: String?, val phase: Phase, val owner: TailnetIdentity? = null) {
        fun matches(account: TailnetAccount?) = account != null && id == account.id && server == account.controlUrl &&
            account.state == TailnetState.Pending && account.identity == owner &&
            (if (owner == null) !account.reviewed else account.reviewed && account.browserSignIn == true)

        fun accepts(status: TsAccountStatus) = status.binding.tag == "ts-$id" && status.binding.controlUrl == server &&
            status.binding.identity == owner
        val finished get() = phase == Phase.Running || phase == Phase.Failed

        /** The pending registration lives in this engine until the server answers. */
        fun holdsEndpoint(account: TailnetAccount?, vpn: VpnState): Boolean {
            if (finished || phase == Phase.TimedOut || !matches(account)) return false
            val installed = vpn.tsAccounts["ts-$id"] ?: return false
            return installed.binding.engine == vpn.engine && accepts(installed) && !installed.running
        }
    }

    private val active = MutableStateFlow<Attempt?>(null)
    val state = active.asStateFlow()
    private var deadline: Long? = null

    @Synchronized fun begin(account: TailnetAccount) {
        if (active.value?.id == account.id) return
        deadline = null
        active.value = Attempt(account.id, account.controlUrl, Phase.Waiting, account.identity)
    }

    @Synchronized fun cancel(id: String) {
        if (active.value?.id == id) active.value = null
    }

    private fun change(a: Attempt, phase: Phase) {
        if (phase != a.phase) active.value = Attempt(a.id, a.server, phase, a.owner)
    }

    @Synchronized fun current(): Attempt? {
        val a = active.value ?: return null
        if (!a.finished && deadline?.let { clock() >= it } == true) change(a, Phase.TimedOut)
        return active.value
    }

    // Permission prompts and engine startup don't use up the link's lifetime. Replacements
    // share the first deadline. An old timer can only check the current attempt's own clock.
    private fun linkReceived() {
        if (deadline != null) return
        deadline = clock() + TIMEOUT
        if (this === shared) CoroutineScope(Dispatchers.Default).launch {
            delay(TIMEOUT)
            current()
        }
    }

    /** Called only for accepted reports, even while the browser covers the app. */
    @Synchronized fun observe(account: TailnetAccount?, status: TsAccountStatus) {
        val a = current() ?: return
        if (a.finished || !a.matches(account) || !a.accepts(status)) return
        when {
            status.running -> change(a, Phase.Running)
            a.phase == Phase.TimedOut -> return
            status.backendState == "NeedsMachineAuth" -> change(a, Phase.Approval)
            status.backendState == "NeedsLogin" && !status.loginUrl.isNullOrBlank() -> {
                linkReceived()
                if (a.phase == Phase.Approval) change(a, Phase.Browser)
            }
        }
    }

    class Offer(val binding: TsBinding, val link: TsLogin.Result, val reopen: Boolean)

    @Synchronized fun offer(a: Attempt, account: TailnetAccount?, vpn: VpnState, reopen: Boolean = false): Offer? {
        val required = if (reopen) Phase.Browser else Phase.Waiting
        if (current() !== a || a.phase != required || !a.matches(account) || vpn.phase != VpnState.Phase.On) return null
        val status = vpn.tsAccounts["ts-${a.id}"] ?: return null
        if (!status.loginStateSaved || status.binding.engine != vpn.engine || !a.accepts(status) || status.backendState != "NeedsLogin") return null
        val url = status.loginUrl?.takeIf { it.isNotBlank() } ?: return null
        linkReceived()
        return Offer(status.binding, TsLogin.check(url, a.server), reopen)
    }

    fun open(a: Attempt, account: TailnetAccount?, vpn: VpnState, shown: Offer, confirmed: Boolean, launch: (String) -> Unit) {
        val url = take(a, account, vpn, shown, confirmed) ?: return
        try {
            launch(url)
        } catch (_: Exception) {
            // Android may include the full intent in the exception.
            synchronized(this) {
                val live = current() ?: return
                if (live.id == a.id && live.phase == Phase.Browser)
                    change(live, Phase.Failed)
            }
        }
    }

    /** Recheck after the destination prompt. A restart can replace a binding even for the same account. */
    @Synchronized fun take(a: Attempt, account: TailnetAccount?, vpn: VpnState, shown: Offer, confirmed: Boolean): String? {
        val live = offer(a, account, vpn, shown.reopen) ?: return null
        if (shown.binding !== live.binding || shown.link.url != live.link.url) return null
        when (live.link.verdict) {
            TsLogin.Verdict.ASK -> if (!confirmed) return null
            TsLogin.Verdict.REFUSE -> {
                change(a, Phase.Failed)
                return null
            }
            TsLogin.Verdict.OPEN -> Unit
        }
        // Consume even a manual reopen. A second tap on the same offer must be stale.
        active.value = Attempt(a.id, a.server, Phase.Browser, a.owner)
        return live.link.url
    }

    companion object {
        private const val TIMEOUT = 300_000L
        val shared = BrowserLogin()
    }
}
