package app.unbraid.ui.tailnets

import app.unbraid.data.TailnetIdentity
import app.unbraid.vpn.TsLogin

internal fun reviewProgress(off: Boolean, backend: String?) = when {
    off -> "Connect to check both accounts. If sign-in failed, enter the key again."
    backend == "Starting" || backend == null -> "Tailscale is starting. The review will open when both accounts are ready."
    backend == "NeedsLogin" -> "Sign-in didn't finish. Check the server and enter the key again."
    else -> "Waiting for both accounts to report their devices."
}

internal data class AddText(
    val controlUrl: String?, val error: String?, val enabled: Boolean,
    val title: String = "Add account", val label: String = "Name on this phone", val hint: String = "Only you see this name.",
    val server: String = "Server", val defaultServer: String = "Tailscale", val key: String = "Auth key",
    val keyHint: String = "Make it in the other account: admin console › Settings › Keys. unbraid erases it after sign-in.",
    val submit: String = "Sign in",
    val browser: AccountRow = AccountRow("Sign in with your browser", "Not in this test build yet · use an auth key"),
    val caption: String = "Using Headscale? Change the server first. After you sign in, unbraid shows which account " +
        "the server reports and asks before using it.",
)

internal fun AccountsUi.addText(label: String, server: String, hasKey: Boolean, busy: Boolean): AddText {
    val url = server.takeIf { it.isNotBlank() }?.let { TsLogin.control(it)?.url }
    val error = when {
        second != null -> "Two accounts at most."
        exits.isNotEmpty() -> "Move ${count(exits.size, "route")} first"
        addBlock != null -> addBlock
        server.isNotBlank() && url == null -> "Use a full https:// address"
        else -> null
    }
    return AddText(url, error, !busy && label.isNotBlank() && hasKey && error == null)
}

internal enum class IdentityAction { Use, AnotherKey, Check, TryAnother, Cancel, Remove }
internal data class IdentityText(
    val title: String, val rows: List<AccountRow>, val message: String,
    val confirm: String, val primary: IdentityAction, val dismiss: String, val secondary: IdentityAction,
    val intro: String? = "The server reports this sign-in:",
)

private fun String.known() = trim().lowercase() !in setOf("", "-", "unknown", "null", "<nil>", "undefined")

private val userId = Regex("userid:[0-9]+", RegexOption.IGNORE_CASE)
internal val TailnetIdentity.loginText get() = listOfNotNull(login, user).map { it.trim() }
    .firstOrNull { it.known() && !userId.matches(it) } ?: "this account"

internal val TailnetIdentity.networkText get() = TsLogin.control(server)?.takeUnless { TsLogin.tailscaleHost(it.host) }
    ?.let { "${it.host}:${it.port}" } ?: network

internal fun TailnetIdentity?.complete() = this != null && server.known() && network.known() && user.known()

/** For a return sign-in, supply the saved identity separately from the fresh self report. */
internal fun identityText(other: AccountUi, candidate: AccountUi, expected: TailnetIdentity? = null,
                          reviewStatus: String? = null): IdentityText {
    val label = candidate.label
    val existing = other.label
    val id = candidate.identity
    val peer = other.identity
    if (candidate.state == AccountState.Approval) {
        return IdentityText("Waiting for approval", emptyList(), candidate.state.text,
            "Check again", IdentityAction.Check, "Cancel", IdentityAction.Cancel, intro = null)
    }
    if (id == null || !id.complete() || peer == null || !peer.complete()) {
        if (expected != null || id.complete()) {
            val missing = if (!id.complete()) label else existing
            return IdentityText(AccountState.Pending.text, emptyList(),
                "unbraid cannot verify the network and user for $missing yet. Nothing is sent to $label.",
                "Check again", IdentityAction.Check, "Cancel", IdentityAction.Cancel, intro = null)
        }
        val pending = candidate.copy(state = AccountState.Pending).notice(existing, reviewStatus)!!
        return IdentityText(AccountState.Pending.text, emptyList(), pending.text, pending.button, IdentityAction.Check,
            pending.remove!!, IdentityAction.Remove, intro = null)
    }
    val details = listOf(AccountRow("Server", id.server), AccountRow("Network", id.networkText), AccountRow("Signed in as", id.loginText))
    if (expected != null && id != expected) {
        return IdentityText("This is a different account", details,
            "Sign in again as ${expected.loginText} on ${expected.networkText}. $label's addresses stay blocked.",
            "Use another key", IdentityAction.AnotherKey, "Cancel", IdentityAction.Cancel)
    }
    if (id.sameNetwork(peer)) {
        return IdentityText("Already here as $existing", details + AccountRow("Same as", existing),
            "This key belongs to the same network. " +
                "Make a key in the other account and try again.",
            "Use another key", IdentityAction.AnotherKey, "Cancel", IdentityAction.Cancel)
    }
    return IdentityText("Is this the right account?", listOf(AccountRow("Your name", label)) + details,
        reviewStatus ?: if (expected != null) "Devices are paused until you confirm the saved list for $label."
        else "Nothing reaches $label until you confirm. Next you choose which of its devices apps may reach.",
        "Use this account", IdentityAction.Use, "Try another account", IdentityAction.TryAnother)
}
