package app.unbraid.ui.tailnets

import android.content.Intent
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleResumeEffect
import app.unbraid.data.Setup
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TailnetState
import app.unbraid.ui.Caption
import app.unbraid.ui.Chevron
import app.unbraid.ui.DialogField
import app.unbraid.ui.Gap
import app.unbraid.ui.GroupRow
import app.unbraid.ui.Gutter
import app.unbraid.ui.Icons
import app.unbraid.ui.Ink
import app.unbraid.ui.Page
import app.unbraid.ui.Primary
import app.unbraid.ui.Prompt
import app.unbraid.ui.Secondary
import app.unbraid.ui.SectionLabel
import app.unbraid.ui.SecureWindow
import app.unbraid.ui.Toggle
import app.unbraid.ui.Type
import app.unbraid.ui.Ui
import app.unbraid.vpn.BrowserLogin
import app.unbraid.vpn.VpnState

@Composable
private fun AccountItem(row: AccountRow, i: Int, n: Int, click: (AccountAction) -> Unit) {
    val action = row.action
    val danger = action == AccountAction.SignOut || action == AccountAction.Forget
    val icon = when (action) {
        AccountAction.SignOut -> Icons.logout
        AccountAction.Forget -> Icons.deleteForever
        AccountAction.AddAccount, AccountAction.ShowExits -> Icons.add
        AccountAction.Addresses -> Icons.layers
        AccountAction.Devices -> Icons.phone
        AccountAction.PhoneName -> Icons.edit
        AccountAction.Names -> Icons.lan
        AccountAction.Subnets -> Icons.router
        else -> null
    }
    GroupRow(i, n, row.title, row.sub, titleColor = when {
        danger -> Ink.bad
        action == AccountAction.AddAccount -> Ink.accent
        else -> Ink.text
    }, onClick = action?.let { { click(it) } }, leading = {
        if (action == AccountAction.Open || action == AccountAction.Rename) {
            Box(Modifier.size(40.dp).background(Ink.surfaceTop, RoundedCornerShape(14.dp)), Alignment.Center) {
                Text((if (action == AccountAction.Open) row.title else row.sub.orEmpty()).take(1).uppercase(),
                    style = Type.title, color = Ink.accent)
            }
        } else if (icon != null) Icon(icon, null, tint = if (danger) Ink.bad else Ink.dim)
    }, trailing = {
        if (action == AccountAction.Rename) Icon(Icons.edit, null, tint = Ink.dim)
        else if (action != null && !danger) Chevron()
    })
}

@Composable
private fun AccountNotice(notice: Notice, click: (AccountAction) -> Unit) {
    Column(Modifier.padding(horizontal = Gutter, vertical = 12.dp).fillMaxWidth()
        .background(Ink.accentContainer, RoundedCornerShape(20.dp)).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(notice.text, style = Type.sub, color = Ink.text)
        Primary(notice.button, { click(notice.action) })
        notice.remove?.let { Secondary(it, { click(AccountAction.Remove) }) }
    }
}

@Composable
private fun Confirm(text: Confirmation, cancel: () -> Unit, danger: Boolean = false, proceed: () -> Unit) {
    Prompt(text.title, text.confirm, proceed, cancel, danger = danger) {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            text.paragraphs.forEach { Text(it, style = Type.sub, color = Ink.text) }
        }
    }
}

/** Slot 0 is the original account. Slot 1 is the added account or the free slot. */
@Composable
internal fun AccountsSection(
    input: AccountsUi, onAction: (Int, AccountAction) -> Unit, onReach: (Boolean) -> Unit, openRoutes: () -> Unit,
) {
    val screen = input.accountsText()
    var showExits by remember(input.exits, input.second != null) { mutableStateOf(false) }
    Column {
        screen.reach?.let {
            if (input.first.state == AccountState.SignedOut) AccountItem(it, 0, 1) {}
            else GroupRow(0, 1, it.title, it.sub, checked = input.reach, onClick = { onReach(!input.reach) },
                leading = { Icon(Icons.hub, null, tint = Ink.dim) }, trailing = { Toggle(input.reach) })
        }
        if (input.second != null) SectionLabel(screen.heading) { Text(screen.capacity, style = Type.small, color = Ink.dim) }
        val rows = screen.visibleRows
        rows.forEachIndexed { index, row ->
            AccountItem(row, index, rows.size) {
                if (it == AccountAction.ShowExits) showExits = true else onAction(if (input.second == null) 1 else index, it)
            }
        }
        screen.notices.forEachIndexed { i, notice -> notice?.let { AccountNotice(it) { action -> onAction(i, action) } } }
        if (screen.addresses != null && screen.names != null) {
            Gap(16.dp)
            AccountItem(screen.addresses, 0, 2) { onAction(0, it) }
            AccountItem(screen.names, 1, 2) { onAction(0, it) }
            screen.caption?.let { Caption(it) }
            Caption(EXITS_OFF)
        }
    }
    if (showExits && screen.blocked != null) Confirm(screen.blocked, { showExits = false }) {
        showExits = false
        openRoutes()
    }
}

@Composable
internal fun AddAccount(
    input: AccountsUi, back: () -> Unit, busy: Boolean, error: String?,
    draft: AccountDraft? = null,
    signIn: (label: String, controlUrl: String?, authKey: String?) -> Unit,
) {
    SecureWindow()
    var label by remember(draft) { mutableStateOf(draft?.label.orEmpty()) }
    var server by remember(draft) { mutableStateOf(draft?.server.orEmpty()) }
    var key by remember(server) { mutableStateOf("") }
    val screen = input.addText(label, server, key.isNotBlank(), busy)
    Page(screen.title, back, "Tailscale") {
        item {
            Column(Modifier.padding(horizontal = Gutter), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                DialogField(label, { label = it }, screen.label)
                Text(screen.hint, style = Type.caption, color = Ink.dim)
                DialogField(server, { server = it }, screen.server, screen.defaultServer)
                DialogField(key, { key = it }, screen.key, secret = true)
                Text(screen.keyHint, style = Type.caption, color = Ink.dim)
                (screen.error ?: error)?.let { Text(it, style = Type.caption, color = Ink.bad) }
                Primary(screen.submit, {
                    val submitted = key.trim()
                    key = ""
                    signIn(label.trim(), screen.controlUrl, submitted)
                }, enabled = screen.enabled, busy = busy)
                Gap(4.dp)
            }
        }
        item {
            GroupRow(0, 1, screen.browser.title, screen.browser.sub,
                titleColor = if (screen.browser.action == null) Ink.dim else Ink.accent,
                onClick = screen.browser.action?.let { {
                    key = ""
                    signIn(label.trim(), screen.controlUrl, null)
                } }, leading = { Icon(Icons.external, null, tint = Ink.dim) })
            Caption(screen.caption)
        }
    }
}

@Composable
internal fun BrowserWait(
    ui: Ui, attempt: BrowserLogin.Attempt, account: TailnetAccount, vpn: VpnState, active: Boolean,
    connect: () -> Unit, back: () -> Unit, abandon: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val login = BrowserLogin.shared
    val off = vpn.phase == VpnState.Phase.Off || vpn.phase == VpnState.Phase.Paused
    val reopen = attempt.phase == BrowserLogin.Phase.Browser
    val offer = if (active) login.offer(attempt, account, vpn, reopen) else null
    var tapped by remember(attempt, offer?.binding, offer?.link?.url) { mutableStateOf(false) }
    val action = offer.action(active, tapped)
    Page(if (account.reviewed) "Sign in to ${account.label}" else "Add account", back, "Tailscale") {
        item {
            Caption(browserProgress(attempt.phase))
            Caption(if (account.reviewed) "You'll confirm this account's devices before apps can reach them."
                else "Devices in both accounts stay paused until you choose which addresses to use.")
            if (off && !attempt.finished) Primary("Connect", connect, Modifier.padding(horizontal = Gutter))
            if (action == LinkAction.Reopen)
                Primary("Open the link again", { tapped = true }, Modifier.padding(horizontal = Gutter))
            if (attempt.phase == BrowserLogin.Phase.Failed || attempt.phase == BrowserLogin.Phase.TimedOut)
                Primary("Try again", { abandon(true) }, Modifier.padding(horizontal = Gutter))
            Secondary(if (account.reviewed) "Cancel sign-in" else "Cancel setup", { abandon(false) }, Modifier.padding(horizontal = Gutter))
        }
    }

    if (offer == null) return
    fun open(confirmed: Boolean) {
        tapped = false
        if (ui.tailnetBusy.value) return
        val saved = ui.setup.value.home.tailnets.singleOrNull()
        login.open(attempt, saved, ui.vpn.value, offer, confirmed) { url ->
            val uri = url.toUri()
            openSecondLogin(
                provider = { CustomTabsClient.getPackageName(context, null) },
                supportsPrivate = { CustomTabsClient.isEphemeralBrowsingSupported(context, it) },
                openPrivate = { browser ->
                    val tab = CustomTabsIntent.Builder().setEphemeralBrowsingEnabled(true).build()
                    tab.intent.setPackage(browser)
                    tab.launchUrl(context, uri)
                },
                openDefault = { context.startActivity(Intent(Intent.ACTION_VIEW, uri)) },
            )
        }
    }
    if (action == LinkAction.Ask) {
        Prompt("Open this link?", "Open", { open(true) }, back) {
            Text("Your server sent a link to ${offer.link.destination}. Open it only if you trust that address.")
        }
    } else if (action == LinkAction.Open) {
        LifecycleResumeEffect(attempt, offer.binding, offer.link.url) {
            open(false)
            onPauseOrDispose {}
        }
    }
}

@Composable
internal fun StopAddingAccount(stop: () -> Unit, keepWaiting: () -> Unit) {
    AlertDialog(
        onDismissRequest = keepWaiting, containerColor = Ink.surface,
        title = { Text("Stop adding this account?", style = Type.title, color = Ink.text) },
        confirmButton = { Secondary("Stop", stop, color = Ink.bad) },
        dismissButton = { Secondary("Keep waiting", keepWaiting, color = Ink.dim) },
    )
}

@Composable
internal fun SignInAgain(account: AccountUi, back: () -> Unit, busy: Boolean, error: String?, reach: Boolean, submit: (String?) -> Unit) {
    SecureWindow()
    var key by remember(account.identity) { mutableStateOf("") }
    Page("Sign in to ${account.label}", back, "Tailscale") {
        item {
            Column(Modifier.padding(horizontal = Gutter), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(account.server, style = Type.sub, color = Ink.text)
                Text("Sign in to the same account. You'll check its devices again before apps can reach them.",
                    style = Type.caption, color = Ink.dim)
                if (account.browser) Primary("Sign in with your browser", { key = ""; submit(null) },
                    enabled = !busy && reach)
                DialogField(key, { key = it }, "Auth key", secret = true)
                (if (reach) error else "Turn on Reach your tailnet first.")?.let { Text(it, style = Type.caption, color = Ink.bad) }
                Primary("Sign in with an auth key", {
                    val submitted = key.trim()
                    key = ""
                    submit(submitted)
                }, enabled = !busy && key.isNotBlank() && reach, busy = busy)
            }
        }
    }
}

@Composable
internal fun IdentityCard(
    screen: IdentityText,
    onAction: (IdentityAction) -> Unit,
) {
    AlertDialog(onDismissRequest = { onAction(IdentityAction.Cancel) }, containerColor = Ink.surface,
        title = { Text(screen.title, style = Type.title, color = Ink.text) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                screen.intro?.let { Text(it, style = Type.sub, color = Ink.dim) }
                screen.rows.forEach {
                    Column {
                        Text(it.title, style = Type.caption, color = Ink.dim)
                        Text(it.sub.orEmpty(), style = Type.body, color = Ink.text)
                    }
                }
                Text(screen.message, style = Type.sub, color = Ink.text)
            }
        },
        confirmButton = { Secondary(screen.confirm, { onAction(screen.primary) }) },
        dismissButton = { Secondary(screen.dismiss, { onAction(screen.secondary) }, color = Ink.dim) })
}

/** Keep the same confirmation on both account pages. A changed setup invalidates the preview. */
@Composable
internal fun AccountRemoval(input: AccountsUi, index: Int, setup: Setup, retry: Boolean, onAction: (AccountAction) -> Unit) {
    val screen = input.accountText(index)
    val extra = setup.home.tailnets.single()
    val other = input.accounts[1 - index]
    val impact = remember(setup, index) { setup.forgetImpact(first = index == 0) }
    var confirm by remember(setup, index, input.accounts.map { it.identity }, screen.actions) {
        mutableStateOf<AccountAction?>(null)
    }
    val pending = index == 0 && extra.state == TailnetState.Pending
    val actions = screen.actions.filterNot { pending && it.action == AccountAction.Forget }
    Gap(16.dp)
    if (retry && actions.none { it.action == AccountAction.SignOut } && !extra.promoting &&
        (index == 0 || extra.identity != null))
        Secondary("Retry sign out", { confirm = AccountAction.SignOut })
    actions.forEachIndexed { i, row ->
        AccountItem(row, i, actions.size) { if (it == AccountAction.Remove) onAction(it) else confirm = it }
    }
    if (pending) Caption("Finish setting up the second account or remove it before you forget the first.")
    confirm?.let { action ->
        val text = if (action == AccountAction.SignOut) signOutText(screen.title)
            else impact.forgetText(screen.title, other.label.takeUnless {
                extra.soleBlocked || extra.soleReview || other.state == AccountState.SignedOut })
        Confirm(text, { confirm = null }, danger = true) {
            confirm = null
            onAction(action)
        }
    }
}

@Composable
internal fun AccountPage(
    input: AccountsUi, index: Int, setup: Setup, retry: Boolean, error: String?, back: () -> Unit, onAction: (AccountAction) -> Unit,
) {
    val screen = input.accountText(index)
    Page(screen.title, back, "Tailscale") {
        error?.let { item { Caption(it) } }
        val extra = setup.home.tailnets.single()
        when {
            extra.promoting -> item { Caption("Tap Forget again to finish moving the remaining account.") }
            extra.soleBlocked -> item { Caption("Signed out. These addresses stay blocked until you forget this account.") }
            input.accounts[index].missingOwner -> item { Caption(requireNotNull(screen.notice).text) }
            retry -> item { Caption("The old account is still on this phone. Retry sign out to finish removing it.") }
            else -> screen.notice?.let { item { AccountNotice(it, onAction) } }
        }
        item { screen.identity.forEachIndexed { i, row -> AccountItem(row, i, screen.identity.size, onAction) } }
        item {
            if (screen.kept != null) SectionLabel(screen.kept) else Gap(16.dp)
            screen.settings.forEachIndexed { i, row -> AccountItem(row, i, screen.settings.size, onAction) }
            screen.exits?.let { Caption(it) }
        }
        if (screen.limits.isNotEmpty()) item {
            SectionLabel(screen.limitsTitle)
            screen.limits.forEach { Caption(it) }
        }
        item { AccountRemoval(input, index, setup, retry, onAction) }
    }
}
