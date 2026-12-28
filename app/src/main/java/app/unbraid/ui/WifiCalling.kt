package app.unbraid.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.unbraid.data.CallingNames
import app.unbraid.data.Setup

/** The Settings row's second line. */
internal fun wifiCallingSummary(names: List<String>) = when (names.size) {
    0 -> "Most carriers work without changes"
    1 -> "1 server added"
    else -> "${names.size} servers added"
}

internal val CARRIER_INFO = Info("Wi-Fi Calling", "Carrier server name", "Wi-Fi Calling needs the real address of your carrier's server. unbraid already recognises most carriers.", listOf(
    "Only add a name if Wi-Fi Calling stops working with unbraid on.",
    "Ask your carrier for its Wi-Fi Calling server name, also called ePDG.",
))

/** Settings › Wi-Fi Calling: the carrier servers the user added by name, one row each (a tap edits it). */
@Composable
internal fun WifiCallingPage(ui: Ui, setup: Setup, tsSuffix: String?, onBack: () -> Unit) {
    // "" opens the sheet to add; a name opens it for that name; null = no sheet.
    var sheet by rememberSaveable { mutableStateOf<String?>(null) }
    val names = setup.prefs.callingNames
    val full = names.size >= CallingNames.MAX
    val rows = names.size + if (full) 0 else 1
    Page("Wi-Fi Calling", onBack) {
        item("label") { SectionLabel("Your server names") }
        item("help") { InfoNote("Only if Wi-Fi Calling fails", CARRIER_INFO, Modifier.padding(start = 24.dp, end = Gutter, bottom = 4.dp)) }
        names.forEachIndexed { i, name ->
            item("name:$name") {
                val held = CallingNames.held(name, setup, tsSuffix)
                GroupRow(i, rows, name, held ?: "Real address, for apps on your default route", subColor = if (held != null) Ink.accent else Ink.dim, onClick = { sheet = name }, trailing = { Chevron() })
            }
        }
        if (full) item("full") { Note("You've added ${CallingNames.MAX} names. Remove one to add another.") }
        else item("add") { GroupRow(names.size, rows, "Add a server name", null, titleColor = Ink.accent, onClick = { sheet = "" }) }
    }
    val open = sheet
    // A restore or another edit may have taken the name away: then its sheet is gone too, for good.
    LaunchedEffect(open, names) { if (!open.isNullOrEmpty() && open !in names) sheet = null }
    if (open != null && (open.isEmpty() || open in names)) NameSheet(names, open.ifEmpty { null }, { raw ->
        sheet = null
        // Checked again against what is saved now.
        ui.setPrefs { it.copy(callingNames = CallingNames.with(it.callingNames, raw, open.ifEmpty { null })) }
    }, {
        sheet = null
        ui.setPrefs { it.copy(callingNames = it.callingNames - open) }
    }, { sheet = null })
}

@Composable
private fun Note(text: String) = Text(text, style = Type.sub, color = Ink.dim, modifier = Modifier.padding(start = 24.dp, end = 24.dp, bottom = 12.dp))

/** Adding a server name, or changing [editing]. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NameSheet(names: List<String>, editing: String?, onSave: (String) -> Unit, onDelete: () -> Unit, onDismiss: () -> Unit) {
    var name by rememberSaveable(editing) { mutableStateOf(editing.orEmpty()) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    val error = CallingNames.error(name, names, editing)
    val ready = error == null && CallingNames.clean(name).let { it != null && it != editing }
    // The keyboard's Done too: never past an error the sheet shows.
    val save = { if (ready) onSave(name) }
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            RuleSheetTitle(if (editing == null) "Add a server name" else "Edit server name", "For Wi-Fi Calling", Icons.phone)
            RuleField(
                name, { name = CallingNames.typed(it) }, "Server name", "wifi.carrier.example", error, "Enter one full server name. Only this name will match.",
                KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done), onDone = save,
            )
            FlowRow(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (editing != null) Secondary("Delete", { deleting = true }, Modifier.align(Alignment.CenterVertically), color = Ink.bad)
                Box(Modifier.weight(1f))
                Secondary("Cancel", onDismiss, Modifier.align(Alignment.CenterVertically), color = Ink.dim)
                // As wide as its text, so it stays beside Cancel.
                Primary(if (editing == null) "Add" else "Save", save, Modifier.widthIn(min = 120.dp).width(IntrinsicSize.Max), enabled = ready)
            }
        }
    }
    if (deleting && editing != null) Prompt("Remove $editing?", "Remove", { deleting = false; onDelete() }, { deleting = false }, danger = true) {}
}
