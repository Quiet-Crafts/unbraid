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
internal fun UseAddresses(
    input: AccountsUi, back: () -> Unit, use: (first: List<String>, second: List<String>) -> Unit,
    add: (AddressKey) -> Unit,
) {
    var selected by remember(input.first.identity, input.second?.identity, input.second?.state == AccountState.Review) {
        mutableStateOf(input.addressText().selected.toSet())
    }
    val screen = remember(input, selected) { input.addressText(selected) }
    Page(screen.title, back, "Tailscale") {
        screen.intro?.let { item { Caption(it, color = Ink.text) } }
        addressRows(screen.groups, screen.add) { row ->
            when (row.action) {
                AddressAction.Tick -> selected = if (row.checked) selected - row.key else selected + row.key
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
