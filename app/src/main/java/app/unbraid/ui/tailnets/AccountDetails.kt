package app.unbraid.ui.tailnets

internal data class AccountText(
    val title: String, val notice: Notice?, val identity: List<AccountRow>, val settings: List<AccountRow>,
    val kept: String?, val exits: String?, val limits: List<String>, val actions: List<AccountRow>,
    val limitsTitle: String = "Not in this test build yet",
)

internal fun AccountsUi.accountText(index: Int): AccountText {
    val account = accounts[index]
    val other = accounts[1 - index]
    val label = account.label
    val signedOut = account.state == AccountState.SignedOut
    val book = addressBook()
    val identity = buildList {
        add(AccountRow("Name on this phone", label, AccountAction.Rename))
        account.identity?.let {
            val source = if (signedOut) "Signed out" else "as ${account.server} reports it"
            add(AccountRow(it.user, "${it.network} · $source"))
        }
        if (!signedOut) add(AccountRow(if (account.browser) "Signed in with your browser" else "Signed in with an auth key",
            "${account.server} · ${account.state.text}"))
    }
    val peers = book.entries.filter { it.key.account == index && !it.device.thisPhone }.map { it.device }
    val settings = buildList {
        if (!signedOut) {
            val others = count(peers.size, "other")
            val devices = if (!account.active) account.age?.let { "As seen $it · $others" } ?: account.state.text
                else "This phone and $others · ${peers.count { it.online }} online"
            add(AccountRow("Devices", devices, AccountAction.Devices))
        }
        val suffix = when {
            signedOut -> "blocked"
            !account.active -> "blocked for now"
            else -> book.sharedText
        }
        val added = book.added(index)
        val new = book.entries.count { it.key.account == index && it.device.claim == Claim.New && it.blocked == null }
        val note = if (new > 0 && book.canChoose && second?.state != AccountState.Review) "$new new, tap to add" else null
        add(AccountRow("Addresses", listOfNotNull("$added of $label's devices", suffix, note).joinToString(" · "),
            AccountAction.Addresses))
        if (account.active && index == 0) {
            add(AccountRow("Local names", "$ownNames of yours · $learnedNames from $label", AccountAction.Names))
            val ranges = homeSubnets.joinToString().ifEmpty { "None" }
            add(AccountRow("Home subnets through Tailscale", "$ranges · as before, set under Local & home access",
                AccountAction.Subnets))
        } else if (account.active) {
            add(AccountRow("This phone's name", account.phoneName?.let { "$it · the name it asks this account for" },
                AccountAction.PhoneName))
        }
    }
    val limits = if (index == 1 && !signedOut) {
        val example = peers.firstOrNull { it.claim == Claim.Added }?.address?.let { ", like $it" }.orEmpty()
        listOf("Subnets. Only $label's own devices are reached, not the networks behind them.",
            "Device names. Reach $label's devices by their address$example.",
            "Exit nodes. No route can use a Tailscale exit node while two accounts are on.",
            "Ping. You cannot ping devices in this account.",
            "OpenVPN. With two accounts, routes cannot use DNS settings sent by an OpenVPN server.",
            "Split DNS. With two accounts, tailnet devices cannot answer DNS queries for specific domains.")
    } else emptyList()
    val actions = buildList {
        if (!signedOut) add(AccountRow("Sign out of $label",
            "$label's addresses stay blocked until you sign in to it again.", AccountAction.SignOut))
        add(AccountRow("Forget $label", "Removes the account and its addresses. Shows what is affected first.", AccountAction.Forget))
    }
    return AccountText(label, account.notice(other.label), identity, settings,
        if (signedOut) "Kept for when you are back" else null, EXITS_OFF.takeIf { account.active }, limits, actions)
}

/** The caller supplies all affected entries, including drafts and Wi-Fi profiles, before Forget is offered. */
internal data class ForgetImpact(val routes: List<String>, val profiles: List<String>)

private fun List<String>.names() = when (size) {
    0 -> ""
    1 -> single()
    else -> dropLast(1).joinToString() + " and " + last()
}

internal fun signOutText(label: String) = Confirmation("Sign out of $label?", listOf(
    "This removes $label's sign-in from this phone.",
    "$label's addresses stay blocked until you sign in to the same account again, also after a restart.",
    "Its list of addresses is kept.",
    "To stop using $label for good, use Forget instead.",
), "Sign out")

internal fun ForgetImpact.forgetText(label: String, remaining: String?): Confirmation {
    val affectedRoutes = when (routes.size) {
        0 -> "No routes reach $label's devices now."
        1 -> "1 route reaches $label's devices now: ${routes.single()}."
        else -> "${routes.size} routes reach $label's devices now: ${routes.names()}."
    }
    val affectedProfiles = when (profiles.size) {
        0 -> "No profiles include $label."
        1 -> "1 profile includes $label: ${profiles.single()}. Loaded later, its $label part stays blocked."
        else -> "${profiles.size} profiles include $label: ${profiles.names()}. Loaded later, their $label part stays blocked."
    }
    return Confirmation("Forget $label?", listOfNotNull(
        "This removes $label from this phone, with its sign-in and its list of addresses.",
        affectedRoutes, affectedProfiles,
        "$label's addresses are no longer kept for $label. Apps may still reach them another way, for example over Wi-Fi.",
        remaining?.let { "$it goes back to working as it does today, exit nodes included." },
    ), "Forget $label")
}
