package app.unbraid.ui.tailnets

import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.TsChange
import app.unbraid.vpn.ExtraLogin
import app.unbraid.data.TailnetClaims
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TailnetIdentity
import app.unbraid.data.TailnetProblem
import app.unbraid.data.TailnetRemoval
import app.unbraid.data.TailnetState
import app.unbraid.data.addTailnetProblem
import app.unbraid.data.canCancelTailnetSetup
import app.unbraid.ui.tsServerName
import app.unbraid.vpn.BrowserLogin
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TailnetChoice
import app.unbraid.vpn.TailnetReview
import app.unbraid.vpn.TsAccountStatus
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.confirmedExtra
import app.unbraid.vpn.phoneAddresses
import app.unbraid.vpn.reportedIdentity
import app.unbraid.vpn.reviewStatus
import app.unbraid.vpn.reviewedPair
import app.unbraid.vpn.tailnetReview
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull

/** Invalidate pending links before waiting for the server or stopping the engine. */
internal suspend fun cancelSetup(
    store: Store, id: String, connected: Boolean, logout: suspend (String) -> Boolean,
    remove: suspend () -> TsChange?,
): TsChange? {
    if (!store.canCancelTailnetSetup(id)) return TsChange.Changed
    ExtraLogin.cancel(id)
    if (connected) logoutAttempt(id, logout = logout)
    return remove()
}

/** A return sign-in reopens the saved slot. Cancel must close it again without forgetting its choices. */
internal fun Setup.cancelBrowserReturn(attempt: BrowserLogin.Attempt?): TailnetRemoval? {
    val account = home.tailnets.singleOrNull() ?: return null
    if (attempt?.owner == null || !attempt.matches(account) || attempt.phase == BrowserLogin.Phase.Running) return null
    return TailnetRemoval(this, first = false, forget = false)
}

/** Never let a failed or slow control server prevent local cleanup. */
internal suspend fun logoutAttempt(id: String, timeout: Long = 1_500, logout: suspend (String) -> Boolean) {
    withTimeoutOrNull(timeout) {
        try {
            logout("ts-$id")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // The new node may not have registered yet.
        }
    }
}

internal fun TailnetProblem.message() = when (this) {
    TailnetProblem.SpeedTest -> "Finish the speed test and restore the usual exit first."
    TailnetProblem.WireGuard -> "The home tunnel uses Tailscale addresses. Change its address range first."
    TailnetProblem.TooManyDevices -> "There are too many addresses for two accounts."
    else -> "Move the Tailscale exit routes first."
}

/** The original Devices screen remains the destination inside the first account. */
internal fun accountDestination(index: Int, action: AccountAction): String? = when (action) {
    AccountAction.Open -> if (index == 0) "tsfirst" else "tssecond"
    AccountAction.SignIn -> if (index == 0) "tsfirst" else "tssignin"
    AccountAction.AddAccount -> "tsadd"
    AccountAction.Addresses, AccountAction.Check -> "tsaddresses"
    AccountAction.Devices -> if (index == 0) "tsdevices" else "tsotherdevices"
    AccountAction.Names -> "localnames"
    else -> null
}

internal fun tailscalePath(devices: Boolean, pair: Boolean) = when {
    !devices -> listOf("tailscale")
    pair -> listOf("tailscale", "tsaddresses")
    else -> listOf("tailscale", "tsdevices")
}

internal data class CheckedAccounts(val id: String, val first: TailnetIdentity, val second: TailnetIdentity)
internal val TailnetReview.accounts get() = CheckedAccounts(id, first, second)

/** Navigation stores the original page name. Resolve it again if the saved account has gone away. */
internal fun accountPage(page: String?, pair: Boolean): String? = when (page) {
    "tailscale" -> if (pair) "tshub" else page
    "tsfirst", "tsaddresses", "tssecond", "tsotherdevices", "tssignin" -> if (pair) page else "tailscale"
    else -> page
}

internal fun accountPage(page: String?, extra: TailnetAccount?): String? {
    val requested = accountPage(page, extra != null)
    return when {
        extra?.soleReview == true && requested in listOf("tshub", "tsaddresses", "tssecond", "tsotherdevices", "tssignin") -> "tsfirst"
        requested == "tssignin" && extra?.identity == null -> "tssecond"
        else -> requested
    }
}

internal fun canFinishAdd(page: String?, active: Boolean) = active && page == "tsadd"

/** Retry starts a fresh registration. Only these two non-secret fields follow it. */
internal data class AccountDraft(val label: String, val server: String)
internal fun TailnetAccount.retryDraft() = AccountDraft(label, controlUrl.orEmpty())

internal data class ReviewSelection(val checked: CheckedAccounts, val keys: Set<AddressKey>)

internal data class AccountFlow(val input: AccountsUi, val review: TailnetReview?, val unfinished: Boolean,
                               val expected: TailnetIdentity? = null) {
    /** Capture once, at identity confirmation. Even an empty set is an explicit choice. */
    fun select(previous: ReviewSelection?): ReviewSelection? {
        val checked = check() ?: return null
        return previous?.takeIf { it.checked == checked } ?: ReviewSelection(checked, input.addressText().selected.toSet())
    }

    fun card(browser: Boolean = false): IdentityText {
        val second = requireNotNull(input.second)
        val card = if (input.reviewFirst) identityText(second, input.first, expected, input.reviewStatus)
            else identityText(input.first, second, expected, input.reviewStatus)
        if (browser && card.primary == IdentityAction.AnotherKey && expected != null)
            return card.copy(confirm = "Sign in again")
        if (browser && card.primary == IdentityAction.AnotherKey && expected == null)
            return card.copy(message = "You signed in to the same network. Choose a different account in your browser.",
                confirm = "Try another account")
        // The two reports can arrive in separate updates during a start.
        return if (review == null && card.primary == IdentityAction.Use)
            card.copy(message = reviewProgress(false, "Starting"), confirm = "Check again", primary = IdentityAction.Check)
        else card
    }

    fun check() = review?.accounts?.takeIf { card().primary == IdentityAction.Use }

    fun use(checked: CheckedAccounts?, first: List<String>, second: List<String>): TailnetReview? {
        if (!unfinished || checked == null || checked != check() || !input.addressBook().canChoose ||
            first.isEmpty() && second.isEmpty()) return null
        return review?.copy(choice = TailnetChoice(first, second))
    }

    fun add(key: AddressKey): TailnetReview? {
        if (unfinished || input.addressText().groups.none { group ->
            group.rows.any { it.key == key && it.action == AddressAction.Add }
        }) return null
        return review?.copy(choice = TailnetChoice(listOfNotNull(key.cidr.takeIf { key.account == 0 }),
            listOfNotNull(key.cidr.takeIf { key.account == 1 }), add = true))
    }
}

/** Build both pages from one report. Never infer identity from the owner of a group of peers. */
internal fun Setup.accountFlow(vpn: VpnState, method: String?, phone: String?, problem: TailnetProblem?,
                               now: Long = System.currentTimeMillis() / 1000): AccountFlow {
    val extra = home.tailnets.singleOrNull()
    val on = vpn.phase == VpnState.Phase.On
    val live = vpn.tsAccounts.takeIf { on }.orEmpty()
    val a = live[Compiler.TS_TAG]
    val b = extra?.let { live["ts-${it.id}"] }
    val review = if (on) vpn.tailnetReview(home)?.review else null
    val signedOut = extra?.firstSignedOut == true && (!home.tailscale || a?.backendState == "NeedsLogin" ||
        method == null && a?.running != true && a?.backendState != "NeedsMachineAuth")
    val unfinished = extra != null && !signedOut && extra.state != TailnetState.SignedOutBlocked && !home.reviewedPair()
    val reviewFirst = unfinished && extra.confirmedExtra()
    val reviewStatus = if (unfinished) home.reviewStatus() else null
    // Show a mismatched login on the identity card without mixing its peers into Addresses.
    val secondDevices = b.takeUnless { extra?.state == TailnetState.Pending && review == null }
    // The other registration can also appear in the first account's peer list.
    val self = a?.phoneAddresses().orEmpty() + b?.phoneAddresses().orEmpty()
    val disputed = extra?.disputed.orEmpty().toSet()
    val reserved = extra?.reserved.orEmpty().toSet()

    fun devices(status: TsAccountStatus?, saved: List<String>, skipped: List<String>, other: List<String>): List<DeviceUi> {
        if (extra == null) return emptyList()
        val known = saved.toSet()
        val claimed = other.toSet()
        val declined = skipped.toSet()
        val rows = linkedMapOf<String, DeviceUi>()
        for (group in status?.groups.orEmpty()) for (peer in group.peers) for (raw in peer.ips) {
            val ip = raw.removeSuffix("/32")
            if (ip in self || ':' in ip) continue
            val cidr = "$ip/32"
            val claim = when (cidr) {
                in disputed -> Claim.Disputed
                in reserved, in claimed -> Claim.Reserved
                in known -> Claim.Added
                in declined -> Claim.Skipped
                else -> Claim.New
            }
            val name = peer.hostName.ifBlank { peer.dnsName.trimEnd('.').ifBlank { ip } }
            rows[ip] = DeviceUi(ip, name, peer.online, claim, peer.lastSeen.takeIf { it > 0 }?.let { now - it },
                TailnetClaims.reason(ip, self, home.wg))
        }
        // Only live devices can be submitted for review. Keep missing grants visible outside review.
        if (!unfinished) for (cidr in saved) {
            val ip = cidr.removeSuffix("/32")
            if (ip !in self && ip !in rows) rows[ip] = DeviceUi(ip, ip, false, Claim.Added)
        }
        return rows.values.toList()
    }

    val reconnecting = on && vpn.tailnetReconnect != null && home.reviewedPair() &&
        listOf(a, b).all { it?.backendState in listOf(null, "NoState", "Starting", "Running") }
    fun TsAccountStatus?.state() = when {
        !on -> AccountState.SignedIn
        reconnecting && (this?.running != true || !dnsReady) -> AccountState.Reconnecting
        this?.running == true -> AccountState.Connected
        this?.backendState == "NeedsMachineAuth" -> AccountState.Approval
        this?.backendState == "NeedsLogin" -> AccountState.Expired
        else -> AccountState.Unreachable
    }
    fun TsAccountStatus?.reported() = this?.takeIf { it.running && it.dnsReady }?.reportedIdentity()
    val firstLoginProblem = if (extra != null && (extra.firstSignedOut || extra.firstReviewPending) &&
        home.tailscale && extra.homeIdentity != null &&
        a.reported()?.let { it.complete() && it != extra.homeIdentity } == true)
        "This login doesn't match First account. Choose Sign out, then sign in with the original account. " +
            "To use a different account, choose Forget first." else null
    val firstState = when {
        signedOut -> AccountState.SignedOut
        extra?.soleReview == true || reviewFirst && review != null -> AccountState.Review
        extra?.firstReviewPending == true && a?.running == true && review == null -> AccountState.Pending
        else -> a.state()
    }
    val first = AccountUi("First account", firstState, tsServerName(home.tsControlUrl, extra != null),
        a.reported()?.takeUnless { signedOut } ?: extra?.homeIdentity.takeUnless { unfinished },
        devices(a, home.tsDualList, extra?.firstSkipped.orEmpty(), extra?.confirmed.orEmpty()),
        phoneName = phone, method = method)
    val second = extra?.let {
        val state = when {
            it.state == TailnetState.SignedOutBlocked -> AccountState.SignedOut
            b?.backendState == "NeedsLogin" -> if (it.identity != null) AccountState.Expired else AccountState.Pending
            !unfinished || reviewFirst -> b.state()
            b?.backendState == "NeedsMachineAuth" -> AccountState.Approval
            review != null && first.identity.complete() && review.second.complete() &&
                !review.first.sameNetwork(review.second) -> AccountState.Review
            else -> AccountState.Pending
        }
        val cancellable = home.canCancelTailnetSetup(it.id)
        AccountUi(it.label, state, tsServerName(it.controlUrl, true), b.reported() ?: it.identity.takeUnless { unfinished && state != AccountState.Expired },
            devices(secondDevices, it.confirmed, it.skipped, home.tsDualList), phoneName = phone ?: "unbraid", method = it.method,
            canCancel = cancellable, missingOwner = it.identity == null && !cancellable,
            fixedLabel = it.soleBlocked || it.soleReview)
    }
    val exits = routes.mapNotNull { r -> r.tsExit?.let { ExitRoute(if (r.id == defaultRoute) "Default route" else r.name, r.tsName ?: it) } }
    val refusal = problem ?: addTailnetProblem()
    val block = when {
        exits.isNotEmpty() -> null
        refusal != null -> refusal.message()
        !home.tailscale -> "Turn on Reach your tailnet first."
        else -> null
    }
    return AccountFlow(AccountsUi(first, second, home.tailscale || signedOut && second?.active == true, exits, prefs.dnsRules.size,
        home.tsDns?.routes.orEmpty().size, home.subnets, block, review != null, firstLoginProblem,
        reviewFirst, extra?.reviewed == true, reviewStatus), review, unfinished,
        if (reviewFirst) extra.homeIdentity else extra?.identity?.takeIf { extra.state == TailnetState.Pending })
}
