package app.unbraid.ui.tailnets

import app.unbraid.data.TailnetClaims
import app.unbraid.data.TailnetIdentity

internal enum class AccountState(val text: String) {
    Connected("Connected"), SignedIn("Signed in"), Ready("Ready"),
    Pending("Setup not finished"), Review("Choose addresses"),
    Approval("Waiting for your administrator to approve this phone"),
    Expired("Sign-in expired"), Unreachable("Server not reachable"), SignedOut("Signed out"),
}

internal enum class Claim { New, Added, Disputed, Reserved }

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
    val phoneName: String? = null, val browser: Boolean = false,
) {
    val active get() = state == AccountState.Connected || state == AccountState.Ready || state == AccountState.SignedIn
    val age get() = lastConnectedSecondsAgo?.let(::ageText)
}

internal data class ExitRoute(val route: String, val exit: String, val multipleApps: Boolean = false)

internal data class AccountsUi(
    val first: AccountUi, val second: AccountUi? = null,
    val reach: Boolean = true, val exits: List<ExitRoute> = emptyList(),
    val ownNames: Int = 0, val learnedNames: Int = 0, val homeSubnets: List<String> = emptyList(),
) {
    val accounts get() = listOfNotNull(first, second)
    val canAdd get() = second == null && exits.isEmpty()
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

internal fun AccountUi.notice(other: String): Notice? = when (state) {
    AccountState.Pending -> Notice(
        "$label is signed in but not in use. $server did not say which network or user this is, so unbraid " +
            "cannot be sure it is not $other again. Nothing is sent to $label until that is clear.",
        "Check again", AccountAction.Check, "Remove $label")
    AccountState.Review -> Notice("Choose which devices apps may reach before using $label.",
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
            (identity?.let { "Only ${it.user} on ${it.network} brings $label back. " } ?: "Sign in to the same account again. ") +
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

internal fun AccountsUi.accountsText(): AccountsText {
    val rows = accounts.map { account ->
        val user = account.identity?.user?.takeIf { it.isNotBlank() } ?: account.server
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
        return AccountsText(rows, AccountRow("Add a second account", blocked?.title ?:
            "Reach a second Tailscale account at the same time. This one stays as it is. Exit nodes are off while two are on.",
            if (canAdd) AccountAction.AddAccount else AccountAction.ShowExits), blocked)
    }
    val book = addressBook()
    val waiting = second.state == AccountState.Pending || second.state == AccountState.Review
    val switch = when {
        !reach -> "Off"
        accounts.none { it.active } -> "On · Both accounts blocked"
        waiting -> "On · ${first.label} only"
        !first.active -> "On · ${first.label} blocked"
        !second.active -> "On · ${second.label} blocked"
        else -> "On · ${first.label} and ${second.label}"
    }
    val totals = accounts.mapIndexed { i, a ->
        when {
            i == 1 && waiting -> "${a.label} not in use"
            !a.active -> "${a.label} ${book.added(i)} blocked"
            i == 0 && waiting -> "${a.label} ${book.entries.count { it.key.account == 0 && it.blocked == null }}"
            else -> "${a.label} ${book.added(i)}"
        }
    }
    val summary = (totals + listOfNotNull(book.sharedText, book.newCount.takeIf { it > 0 && !waiting }?.let {
        "$it new, tap to add"
    })).joinToString(" · ")
    return AccountsText(rows, reach = AccountRow("Reach your tailnet", switch),
        notices = listOf(first.notice(second.label), second.notice(first.label)),
        addresses = AccountRow("Addresses", summary, AccountAction.Addresses),
        names = AccountRow("Local names", "${first.label}'s names only · $ownNames of yours", AccountAction.Names),
        caption = if (waiting) "${first.label} keeps its usual access except for addresses reported by ${second.label}."
            else "Apps routed through unbraid reach the devices listed under Addresses, in either account. " +
                "Every other tailnet address is blocked. Two accounts at most.")
}
