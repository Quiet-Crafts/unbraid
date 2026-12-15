package app.unbraid.ui.tailnets

import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRules
import app.unbraid.data.Profile
import app.unbraid.vpn.Compiler
import app.unbraid.data.Home
import app.unbraid.ui.tsSignedIn
import app.unbraid.data.Setup
import app.unbraid.data.TailnetRemoval
import app.unbraid.data.WIFI

internal data class AccountText(
    val title: String, val notice: Notice?, val identity: List<AccountRow>, val settings: List<AccountRow>,
    val kept: String?, val exits: String?, val limits: List<String>, val actions: List<AccountRow>,
    val limitsTitle: String = "Not in this test build yet",
)

internal fun Home.renameSecond(id: String, label: String): Home {
    val target = tailnets.singleOrNull() ?: return this
    if (target.id != id || target.soleReview || target.soleBlocked || target.promoting || label.isBlank()) return this
    return copy(tailnets = listOf(target.copy(label = label.trim())))
}

internal fun AccountsUi.accountText(index: Int): AccountText {
    val account = accounts[index]
    val other = accounts[1 - index]
    val label = account.label
    val signedOut = account.state == AccountState.SignedOut
    val book = addressBook()
    val identity = buildList {
        add(AccountRow("Name on this phone", label, AccountAction.Rename.takeIf { index == 1 && !account.fixedLabel }))
        account.identity?.let {
            val source = if (signedOut) "Signed out" else "as ${account.server} reports it"
            add(AccountRow(it.loginText, "${it.networkText} · $source"))
        }
        if (!signedOut && !account.missingOwner) add(AccountRow(tsSignedIn(account.method.orEmpty(), null).first,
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
        val note = if (new > 0 && book.canChoose && !reviewing) "$new new, tap to add" else null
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
        if (account.canCancel) {
            add(AccountRow("Cancel setup and add again", "Removes the unfinished sign-in for $label.", AccountAction.Remove))
            return@buildList
        }
        if (!signedOut && !account.missingOwner) add(AccountRow("Sign out of $label",
            "$label's addresses stay blocked until you sign in to it again.", AccountAction.SignOut))
        add(AccountRow("Forget $label", "Removes the account and its addresses. Shows what is affected first.", AccountAction.Forget))
    }
    return AccountText(label, account.notice(other.label, reviewStatus), identity, settings,
        if (signedOut) "Kept for when you are back" else null, EXITS_OFF.takeIf { account.active }, limits, actions)
}

/** The caller supplies all affected entries, including drafts and Wi-Fi profiles, before Forget is offered. */
internal data class ForgetImpact(val routes: List<String>, val profiles: List<String>, val savedRoutes: Boolean = false,
                                 val throughTailscale: Boolean = false)

/** Shared device access does not make an internet route depend on either account.
 * Count removed exits and lookups pinned to this account, including in drafts.
 * Exit labels can be peer names, so never use Route.name for a Tailscale exit. */
internal fun Setup.forgetImpact(first: Boolean): ForgetImpact {
    val extra = home.tailnets.single()
    val filter = prefs.filter
    val via = filter.server(dual = true)?.let { Compiler.homeVia(this, it) }
    val filtered = via != null && Compiler.isTailscaleTag(via)
    val ownsFilter = via == (if (first) Compiler.TS_TAG else "ts-${extra.id}")
    // Direct is a built-in fallback, not a saved route. It depends on this
    // account only when its default lookups use a filter there.
    val direct = filter.direct && ownsFilter
    fun usesDirectFilter(p: Profile) = filter.direct && p.defaultRoute == DIRECT ||
        p.apps.any { (pkg, id) -> id == DIRECT && filter.through(pkg, dual = true) }
    val through = prefs.dnsRules.any { it.via == "ts" || it.via == DnsRules.VIA_TAILNET } ||
        filtered && (filter.routes || (saved + live).any(::usesDirectFilter))
    val removed = TailnetRemoval(this, first, forget = true).exits
    val affected = routes.filter { it.id in removed || it.tsExit == null && filter.routes && ownsFilter }
    val ids = affected.mapTo(mutableSetOf()) { it.id }
    val using = saved.filter { profile ->
        ownsFilter && usesDirectFilter(profile) || profile.own.any { it in ids }
    }
    val used = (using + live).flatMapTo(mutableSetOf()) { it.own }
    val names = buildList {
        if (direct && (using + live).any { it.defaultRoute == DIRECT }) add("Direct (default route)")
        for (route in affected) if (route.id in used) add(when {
            route.id == defaultRoute -> "Default route"
            route.tsExit != null -> "Tailscale exit route"
            else -> route.name
        })
    }
    val wifi = onWifi.values.toSet() + listOfNotNull(onNet[WIFI])
    return ForgetImpact(names, using.map { profile ->
        val kind = listOfNotNull("WiFi".takeIf { profile.name in wifi }, "draft".takeUnless { profile.ready })
        if (kind.isEmpty()) profile.name else profile.name + kind.joinToString(prefix = " (", postfix = ")")
    }, savedRoutes = true, throughTailscale = through)
}

private fun List<String>.names() = when (size) {
    0 -> ""
    1 -> single()
    else -> dropLast(1).joinToString() + " and " + last()
}

internal fun signOutText(label: String) = Confirmation("Sign out of $label?", listOf(
    "This signs you out of $label on this phone.",
    "$label's addresses stay blocked until you sign in to the same account again, also after a restart.",
    "Its list of addresses is kept.",
    "To stop using $label for good, use Forget instead.",
), "Sign out")

internal fun ForgetImpact.forgetText(label: String, remaining: String?): Confirmation {
    val affectedRoutes = if (savedRoutes) {
        if (routes.isEmpty()) "No saved routes use $label." else count(routes.size, "route") + " across your current setup and profiles\n" + routes.joinToString("\n")
    } else when (routes.size) {
        0 -> "No routes reach $label's devices now."
        1 -> "1 route reaches $label's devices now: ${routes.single()}."
        else -> "${routes.size} routes reach $label's devices now: ${routes.names()}."
    }
    val affectedProfiles = when (profiles.size) {
        0 -> "No profiles use $label."
        1 -> "1 profile uses $label\n${profiles.single()}"
        else -> "${profiles.size} profiles use $label\n${profiles.joinToString("\n")}"
    }
    return Confirmation("Forget $label?", listOfNotNull(
        "This removes $label and its list of addresses from this phone.",
        affectedRoutes, affectedProfiles,
        remaining?.takeIf { throughTailscale }?.let { "Rules that used Tailscale now use $it." },
        if (remaining == null) "This releases $label's addresses. Apps may still reach them another way."
        else "This releases $label's addresses. An app using one of them may now reach a device in $remaining.",
        remaining?.let { "You can use $it on its own again, exit nodes included." },
    ), "Forget $label")
}
