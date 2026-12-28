package app.unbraid.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

/**
 * What an ⓘ on [page] opens: [lead] is the one plain sentence, [points] at most three short ones, [learnMore] a guide on
 * unbraid.app by its short name.
 */
internal class Info(val page: String, val title: String, val lead: String, val points: List<String> = emptyList(), val learnMore: String? = null)

private val LocalInfo = staticCompositionLocalOf<(Info) -> Unit> { error("No InfoHost") }

/**
 * Around the whole app: the sheet an ⓘ opened is held and drawn here. Held beside its ⓘ it was lost on a turn, as a page's
 * title moves into the list on a short screen and every row then has another place. In memory only: a text can name a host.
 */
@Composable
internal fun InfoHost(content: @Composable () -> Unit) {
    var open by retain { mutableStateOf<Info?>(null) }
    CompositionLocalProvider(LocalInfo provides { open = it }, content)
    open?.let { InfoButtonSheet(it) { open = null } }
}

/** What opens [info]'s sheet. */
@Composable
private fun infoSheet(info: Info): () -> Unit = LocalInfo.current.let { show -> { show(info) } }

/** A few words with ⓘ, which TalkBack reads as the sheet's title; [warn] adds the triangle. [line] may follow the state shown; TalkBack reads [spoken] for it. */
@Composable
internal fun InfoNote(line: String, info: Info, modifier: Modifier = Modifier, warn: Boolean = false, side: Alignment.Horizontal = Alignment.Start, spoken: String = line) =
    Row(modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp, side), Alignment.CenterVertically) {
        if (warn) Icon(WifiIcons.warning, null, Modifier.size(20.dp), tint = Ink.accent)
        Text(line, Modifier.weight(1f, fill = false).semantics { contentDescription = spoken }, style = Type.caption, color = if (warn) Ink.text else Ink.dim)
        InfoTap(info)
    }

/** The ⓘ alone, beside what it explains. */
@Composable
internal fun InfoTap(info: Info) = IconTap(Icons.info, info.title, infoSheet(info), tint = Ink.dim)

/** Flask, "Experimental" and ⓘ as one button, read as "Experimental" and the title. */
@Composable
internal fun ExperimentalMark(info: Info, modifier: Modifier = Modifier) = Row(
    modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(16.dp)).clickable(role = Role.Button, onClick = infoSheet(info)).padding(horizontal = 8.dp),
    Arrangement.spacedBy(8.dp), Alignment.CenterVertically,
) {
    Icon(Icons.flask, null, Modifier.size(20.dp), tint = Ink.accent)
    Text("Experimental", style = Type.sub, color = Ink.text)
    Icon(Icons.info, info.title, Modifier.size(20.dp), tint = Ink.dim)
}

/** The ⓘ beside a [GroupRow] that does something of its own, as high as the row. */
@Composable
internal fun InfoTile(info: Info) = Box(
    Modifier.width(56.dp).fillMaxHeight().clip(RoundedCornerShape(6.dp)).background(Ink.surface).clickable(role = Role.Button, onClick = infoSheet(info)),
    Alignment.Center,
) { Icon(Icons.info, info.title, Modifier.size(24.dp), tint = Ink.dim) }

@Composable
internal fun InfoButtonSheet(info: Info, close: () -> Unit) {
    val context = LocalContext.current
    InfoSheet(Icons.info, info.page, info.title, "Close", close, close, later = null) {
        Text(info.lead, style = Type.sub, color = Ink.text)
        info.points.forEach { point ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("•", Modifier.clearAndSetSemantics {}, style = Type.sub, color = Ink.dim)
                Text(point, style = Type.sub, color = Ink.dim)
            }
        }
        info.learnMore?.let { guide ->
            Row(
                Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(24.dp)).clickable(role = Role.Button) { context.openUrl("https://unbraid.app/guides/$guide/") }.padding(horizontal = 8.dp),
                Arrangement.spacedBy(6.dp), Alignment.CenterVertically,
            ) {
                Text("Learn more", style = Type.sub, color = Ink.accent)
                Icon(Icons.external, null, Modifier.size(18.dp), tint = Ink.accent)
            }
        }
    }
}
