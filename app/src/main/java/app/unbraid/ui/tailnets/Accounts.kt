package app.unbraid.ui.tailnets

import app.unbraid.data.TailnetClaims
import app.unbraid.data.TailnetIdentity
import app.unbraid.vpn.TsLogin

internal enum class AccountState(val text: String) {
    Connected("Connected"), SignedIn("Signed in"), Ready("Ready"),
    Reconnecting("Reconnecting…"),
    Pending("Setup not finished"), Review("Choose addresses"),
    Approval("Waiting for your administrator to approve this phone"),
    Expired("Sign-in expired"), Unreachable("Server not reachable"), SignedOut("Signed out"),
}

internal enum class Claim { New, Skipped, Added, Disputed, Reserved }

/** One row per raw address, including secondary addresses and saved claims absent from the latest report. */
internal data class DeviceUi(
    val address: String, val name: String, val online: Boolean, val claim: Claim,
    val seenSecondsAgo: Long? = null, val reason: TailnetClaims.Reason? = null,
    val thisPhone: Boolean = false,
)

/** Identity comes from the server's self record. Use the saved identity while signed out. */
internal data class AccountUi(
    val label: String, val state: AccountState, val server: String, val identity: TailnetIdentity?,
    val devices: List<DeviceUi> = emptyList(), val lastConnectedSecondsAgo: Long? = null,
    val phoneName: String? = null, val method: String? = null,
    val canCancel: Boolean = false, val missingOwner: Boolean = false, val fixedLabel: Boolean = false,
) {
    val browser get() = method == TsLogin.BROWSER
    val active get() = state == AccountState.Connected || state == AccountState.Ready || state == AccountState.SignedIn
    val age get() = lastConnectedSecondsAgo?.let(::ageText)
}

internal data class ExitRoute(val route: String, val exit: String, val multipleApps: Boolean = false)

internal data class AccountsUi(
    val first: AccountUi, val second: AccountUi? = null,
    val reach: Boolean = true, val exits: List<ExitRoute> = emptyList(),
    val ownNames: Int = 0, val learnedNames: Int = 0, val homeSubnets: List<String> = emptyList(),
    val addBlock: String? = null, val ready: Boolean = true,
    val firstLoginProblem: String? = null,
    val reviewFirst: Boolean = false, val previouslyReviewed: Boolean = false,
    val reviewStatus: String? = null,
) {
    val reviewing get() = first.state == AccountState.Review || second?.state == AccountState.Review
    val unfinished get() = reviewFirst || second?.state == AccountState.Pending || reviewing ||
        second?.state == AccountState.Approval
    val reviewCaption get() = reviewStatus ?: "Tailnet devices are paused until you confirm both accounts."
    val accounts get() = listOfNotNull(first, second)
    val reconnecting get() = accounts.any { it.state == AccountState.Reconnecting }
    val canAdd get() = second == null && exits.isEmpty() && addBlock == null
}

internal fun count(n: Int, noun: String) = "$n $noun" + if (n == 1) "" else "s"

private fun ageText(seconds: Long): String = when {
    seconds < 60 -> "just now"
    seconds < 3600 -> count((seconds / 60).toInt(), "minute") + " ago"
    seconds < 86400 -> count((seconds / 3600).toInt(), "hour") + " ago"
    else -> count((seconds / 86400).toInt(), "day") + " ago"
}

internal fun DeviceUi.presence() = when {
    online -> "Online"
    seenSecondsAgo != null -> "Offline · seen ${ageText(seenSecondsAgo)}"
    else -> "Offline"
}

internal enum class AccountAction {
    Open, AddAccount, ShowExits, Addresses, Names, Subnets, Devices, Rename, PhoneName,
    SignIn, Retry, Check, Remove, SignOut, Forget,
}

internal data class AccountRow(val title: String, val sub: String?, val action: AccountAction? = null)
internal data class Notice(val text: String, val button: String, val action: AccountAction, val remove: String? = null)
internal data class Confirmation(val title: String, val paragraphs: List<String>, val confirm: String)

internal fun AccountUi.notice(other: String, reviewStatus: String? = null): Notice? {
    if (missingOwner) return Notice(
        "This phone can't verify who signed in. Choose Forget $label, then add the account again.",
        "Open $label", AccountAction.Open)
    return stateNotice(other, reviewStatus)
}

private fun AccountUi.stateNotice(other: String, reviewStatus: String?): Notice? = when (state) {
    AccountState.Pending -> Notice(
        "Setup for $label is not finished. Check which network and user $server reports. " +
            (reviewStatus ?: "Devices in both accounts stay paused."),
        "Check again", AccountAction.Check, "Remove $label".takeIf { canCancel })
    AccountState.Review -> Notice(reviewStatus ?: "Tailnet devices are paused until you confirm both accounts.",
        "Choose addresses", AccountAction.Addresses)
    AccountState.Expired -> Notice(
        "$label's sign-in has expired. $label's addresses are blocked until you sign in again. " +
            "Nothing meant for $label goes to $other or to the internet instead.", "Sign in to $label", AccountAction.SignIn)
    AccountState.Unreachable -> Notice(
        "unbraid cannot reach $label's server. You are still signed in. $label's addresses are blocked until it answers. " +
            "Nothing goes to $other or to the internet instead." + (age?.let { " Last reached $it." } ?: ""),
        "Retry", AccountAction.Retry)
    AccountState.SignedOut -> Notice(
        "$label is signed out. Its addresses stay blocked. " +
            (identity?.let { "Sign in again as ${it.loginText} on ${it.networkText}. " } ?: "Sign in to the same account again. ") +
            "A different account is refused here. Add it as a new account instead.", "Sign in to $label", AccountAction.SignIn)
    else -> null
}

internal const val EXITS_OFF = "Exit nodes are off while two accounts are on. Forget one account to use them again."

internal data class AccountsText(
    val rows: List<AccountRow>, val add: AccountRow? = null, val blocked: Confirmation? = null,
    val reach: AccountRow? = null, val notices: List<Notice?> = emptyList(),
    val addresses: AccountRow? = null, val names: AccountRow? = null, val caption: String? = null,
    val heading: String = "Accounts", val capacity: String = "${rows.size} of 2",
)

/** On the original Tailscale page the only additional row is Add. */
internal val AccountsText.visibleRows get() = if (add == null) rows else listOf(add)

internal fun AccountsUi.accountsText(): AccountsText {
    val rows = accounts.map { account ->
        val user = account.identity?.loginText ?: account.server
        val last = account.age?.takeIf { !account.active }?.let { " · last connected $it" }.orEmpty()
        val kept = if (account.state == AccountState.SignedOut) " · addresses kept" else ""
        AccountRow(account.label, "$user · ${account.state.text}$kept$last", AccountAction.Open)
    }
    if (second == null) {
        val blocked = if (exits.isEmpty()) null else Confirmation("Move ${count(exits.size, "route")} first",
            listOf("While two accounts are on, no route can use a Tailscale exit node. This test build cannot do that yet.") +
                exits.map { "${it.route} ${if (it.multipleApps) "go" else "goes"} out through ${it.exit}." } +
                "Pick another exit for ${if (exits.size == 1) "that route" else "those routes"} in Routes, then add the account. Nothing has changed.",
            "Open Routes")
        return AccountsText(rows, AccountRow("Add a second account", blocked?.title ?: addBlock ?:
            "Both accounts pause until you confirm their devices. Exit nodes are off while two are on.",
            when { canAdd -> AccountAction.AddAccount; blocked != null -> AccountAction.ShowExits; else -> null }), blocked)
    }
    val book = addressBook()
    val waiting = unfinished && reviewStatus == null
    val switch = when {
        !reach -> "Off"
        reconnecting -> AccountState.Reconnecting.text
        waiting -> "On · Devices paused"
        accounts.none { it.active } -> "On · Both accounts blocked"
        !first.active -> "On · ${first.label} blocked"
        !second.active -> "On · ${second.label} blocked"
        else -> "On · ${first.label} and ${second.label}"
    }
    val totals = accounts.mapIndexed { i, a ->
        when {
            !a.active -> "${a.label} ${book.added(i)} blocked"
            else -> "${a.label} ${book.added(i)}"
        }
    }
    val summary = if (reconnecting) AccountState.Reconnecting.text
    else if (waiting) "Devices paused · Tap to review" else (totals + listOfNotNull(book.sharedText, book.newCount.takeIf { it > 0 && !unfinished }?.let {
        "$it new, tap to add"
    })).joinToString(" · ")
    return AccountsText(rows, reach = AccountRow("Reach your tailnet", switch),
        notices = listOf(firstLoginProblem?.let { Notice(it, "Open First account", AccountAction.Open) }
            ?: first.notice(second.label, reviewStatus), second.notice(first.label, reviewStatus)),
        addresses = AccountRow("Addresses", summary, AccountAction.Addresses),
        names = AccountRow("Local names", if (reconnecting) AccountState.Reconnecting.text else if (!reach || !first.active || waiting || reviewFirst)
            "Tailnet names blocked · $ownNames of yours" else "${first.label}'s names only · $ownNames of yours", AccountAction.Names),
        caption = if (unfinished) reviewCaption
            else "Apps routed through unbraid reach the devices listed under Addresses, in either account. " +
                "Every other tailnet address is blocked. Two accounts at most.")
}
