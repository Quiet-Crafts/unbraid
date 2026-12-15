package app.unbraid.ui.tailnets

import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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

private fun LazyListScope.addressRows(groups: List<AddressGroup>, add: String? = null, click: (AddressRow) -> Unit) {
    groups.forEach { group ->
        item {
            SectionLabel(group.title)
            group.user?.let { Text(it, style = Type.small, color = Ink.dim, modifier = Modifier.padding(horizontal = Gutter)) }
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
    flow: AccountFlow, checked: CheckedAccounts?, vpn: VpnState, account: TailnetAccount,
    error: String?, back: () -> Unit, connect: () -> Unit, check: (CheckedAccounts) -> Unit,
    abandon: (Boolean) -> Unit, use: (TailnetReview?, () -> Unit) -> Unit,
) {
    val input = flow.input
    val second = requireNotNull(input.second)
    val status = vpn.tsAccounts["ts-${account.id}"]
    val current = flow.check()
    var selected by remember(checked) { mutableStateOf<Set<AddressKey>?>(null) }
    if (!flow.unfinished || current != null && current == checked) {
        UseAddresses(input, back, { a, b -> use(flow.use(checked, a, b), back) },
            { use(flow.add(it)) {} }, error, selected) { selected = it }
        return
    }

    val off = vpn.phase == VpnState.Phase.Off || vpn.phase == VpnState.Phase.Paused
    var lastChecked by remember(account.id) { mutableStateOf<Long?>(null) }
    val first = vpn.tsAccounts[app.unbraid.vpn.Compiler.TS_TAG]
    val identityReady = status?.running == true && status.dnsReady &&
        first?.dnsReady == true && status.sequence == first.sequence
    val card = identityText(input.first, second)
    Page("Add account", back, "Tailscale") {
        item {
            error?.let { Caption(it, color = Ink.bad) }
            Caption(when {
                off -> "Connect to check both accounts."
                status?.backendState == "NeedsLogin" -> "Sign in has not finished. Check the key and server."
                else -> "Waiting for both accounts to report their devices."
            })
            Caption("Tailnet devices are paused until you confirm both accounts.")
            if (off) Primary("Connect", connect, Modifier.padding(horizontal = Gutter))
            if (!account.reviewed) Secondary("Try another account", { abandon(true) }, Modifier.padding(horizontal = Gutter))
        }
    }
    if (!off && (current != null || lastChecked != status?.sequence) &&
        (identityReady || second.state == AccountState.Approval) &&
        (current != null || card.primary != IdentityAction.Use)) {
        IdentityCard(input.first, second) { action ->
            when (action) {
                IdentityAction.Use -> current?.let(check)
                IdentityAction.TryAnother, IdentityAction.AnotherKey -> abandon(true)
                IdentityAction.Remove -> abandon(false)
                IdentityAction.Cancel -> if (card.primary == IdentityAction.AnotherKey) abandon(false) else back()
                IdentityAction.Check -> lastChecked = status?.sequence
            }
        }
    }
}

@Composable
internal fun UseAddresses(
    input: AccountsUi, back: () -> Unit, use: (first: List<String>, second: List<String>) -> Unit,
    add: (AddressKey) -> Unit, error: String?, selection: Set<AddressKey>?, choose: (Set<AddressKey>) -> Unit,
) {
    val selected = remember(selection) { selection ?: input.addressText().selected.toSet() }
    androidx.compose.runtime.LaunchedEffect(selected) { if (selection == null) choose(selected) }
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
