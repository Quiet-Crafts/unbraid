package app.unbraid.ui.tailnets

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.dp
import app.unbraid.data.TailnetAccount
import app.unbraid.vpn.TailnetReview
import app.unbraid.vpn.VpnState
import app.unbraid.ui.Caption
import app.unbraid.ui.Gap
import app.unbraid.ui.GroupRow
import app.unbraid.ui.Gutter
import app.unbraid.ui.Ink
import app.unbraid.ui.Page
import app.unbraid.ui.PillField
import app.unbraid.ui.Primary
import app.unbraid.ui.Secondary
import app.unbraid.ui.SectionLabel
import app.unbraid.ui.Type
import kotlinx.coroutines.delay

private fun LazyListScope.addressRows(groups: List<AddressGroup>, add: String? = null, click: (AddressRow) -> Unit) {
    groups.forEach { group ->
        item {
            Column {
                SectionLabel(group.title)
                group.user?.let {
                    Text(it, Modifier.padding(start = 24.dp, end = Gutter, bottom = 8.dp), style = Type.small, color = Ink.dim)
                }
            }
        }
        itemsIndexed(group.rows) { i, row ->
            val tick = row.action == AddressAction.Tick
            GroupRow(i, group.rows.size, row.title, row.sub, onClick = row.action?.let { { click(row) } },
                modifier = if (tick) Modifier.semantics {
                    role = Role.Checkbox
                    toggleableState = ToggleableState(row.checked)
                } else Modifier,
                trailing = {
                    if (tick) Checkbox(row.checked, null)
                    if (row.action == AddressAction.Add && add != null) Text(add, style = Type.title, color = Ink.accent)
                })
        }
    }
}

@Composable
internal fun AccountReview(
    flow: AccountFlow, selection: ReviewSelection?, vpn: VpnState, account: TailnetAccount,
    error: String?, back: () -> Unit, connect: () -> Unit, browser: Boolean, stopping: Boolean, choose: (ReviewSelection) -> Unit,
    abandon: (Boolean) -> Unit, signIn: () -> Unit, use: (TailnetReview?, () -> Unit) -> Unit,
) {
    val input = flow.input
    val candidate = if (input.reviewFirst) input.first else requireNotNull(input.second)
    val second = vpn.tsAccounts["ts-${account.id}"]
    val first = vpn.tsAccounts[app.unbraid.vpn.Compiler.TS_TAG]
    val status = if (input.reviewFirst) first else second
    val current = flow.check()
    val selected = selection?.takeIf { it.checked == current }
    if (input.firstLoginProblem != null) {
        Page("Addresses", back, "Tailscale") {
            item { Caption(input.firstLoginProblem, color = Ink.bad) }
        }
        return
    }
    if (!flow.unfinished || selected != null) {
        UseAddresses(input, back, { a, b -> use(flow.use(selected?.checked, a, b), back) },
            { use(flow.add(it)) {} }, error, selected?.keys.orEmpty()) { keys ->
            if (selected != null) choose(selected.copy(keys = keys))
        }
        return
    }

    val off = vpn.phase == VpnState.Phase.Off || vpn.phase == VpnState.Phase.Paused
    // NeedsLogin is also reported while the engine is still exchanging the key.
    val waitingForKey = !browser && !off && status?.backendState == "NeedsLogin"
    var timedOut by remember(account.id, vpn.engine, waitingForKey) { mutableStateOf(false) }
    LaunchedEffect(account.id, vpn.engine, waitingForKey) {
        if (waitingForKey) {
            delay(60_000)
            timedOut = true
        }
    }
    var lastChecked by remember(account.id) { mutableStateOf<Long?>(null) }
    val identityReady = second?.running == true && second.dnsReady &&
        first?.running == true && first.dnsReady && second.sequence == first.sequence
    val card = flow.card(browser)
    // Capture the choice shown on this card. If a restart interrupts the tap, the selection
    // stays in the view model and reopens only for the same two verified identities.
    val choice = remember(flow, selection) { flow.select(selection) }
    fun anotherKey() = if (flow.expected != null || input.reviewFirst) signIn() else abandon(true)
    Page("Add account", back, "Tailscale") {
        item {
            error?.let { Caption(it, color = Ink.bad) }
            val starting = first?.backendState == "Starting" || second?.backendState == "Starting"
            Caption(reviewProgress(off, if (starting && status?.backendState != "NeedsLogin") "Starting" else status?.backendState, browser, timedOut))
            Caption(input.reviewCaption)
            if (off) Primary("Connect", connect, Modifier.padding(horizontal = Gutter))
            if (!account.reviewed || flow.expected != null) {
                Secondary(if (browser) "Try again" else "Enter the key again", ::anotherKey, Modifier.padding(horizontal = Gutter))
            }
            if (!account.reviewed) Secondary("Cancel setup", { abandon(false) }, Modifier.padding(horizontal = Gutter))
        }
    }
    if (!stopping && !off && (current != null || lastChecked != status?.sequence) &&
        (identityReady || candidate.state == AccountState.Approval) &&
        (choice != null || card.primary != IdentityAction.Use)) {
        IdentityCard(card) { action ->
            when (action) {
                IdentityAction.Use -> choose(requireNotNull(choice))
                IdentityAction.TryAnother, IdentityAction.AnotherKey -> anotherKey()
                IdentityAction.Remove -> abandon(false)
                IdentityAction.Cancel -> if (!browser && card.primary == IdentityAction.AnotherKey && !account.reviewed) abandon(false) else back()
                IdentityAction.Check -> lastChecked = status?.sequence
            }
        }
    }
}

@Composable
internal fun UseAddresses(
    input: AccountsUi, back: () -> Unit, use: (first: List<String>, second: List<String>) -> Unit,
    add: (AddressKey) -> Unit, error: String?, selected: Set<AddressKey>, choose: (Set<AddressKey>) -> Unit,
) {
    val screen = remember(input, selected) { input.addressText(selected) }
    Page(screen.title, back, "Tailscale") {
        error?.let { item { Caption(it, color = Ink.bad) } }
        screen.intro?.let { item { Caption(it, color = Ink.text) } }
        addressRows(screen.groups, screen.add) { row ->
            when (row.action) {
                AddressAction.Tick -> choose(if (row.checked) selected - row.key else selected + row.key)
                AddressAction.Add -> add(row.key)
                else -> Unit
            }
        }
        if (screen.submit != null && screen.dismiss != null) item {
            Gap(16.dp)
            Primary(screen.submit, { use(screen.claims(0), screen.claims(1)) },
                Modifier.padding(horizontal = Gutter), enabled = screen.enabled)
            Secondary(screen.dismiss, back, Modifier.padding(horizontal = Gutter))
        }
        item { Caption(screen.caption) }
    }
}

@Composable
internal fun AccountDevices(input: AccountsUi, back: () -> Unit, copyAddress: (String) -> Unit) {
    val added = requireNotNull(input.second)
    var query by remember(added.identity) { mutableStateOf("") }
    val screen = remember(input, query) { input.devicesText(1, query) }
    Page(screen.title, back, added.label) {
        item { PillField(query, { query = it }, screen.search, Modifier.padding(horizontal = Gutter), form = false) }
        addressRows(screen.groups) { copyAddress(it.key.cidr.removeSuffix("/32")) }
        item { Caption(screen.caption) }
    }
}
