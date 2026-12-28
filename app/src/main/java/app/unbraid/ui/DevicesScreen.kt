package app.unbraid.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.data.Home
import app.unbraid.data.Sites
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.NbStatus
import app.unbraid.vpn.PingState
import app.unbraid.vpn.SendProgress
import app.unbraid.vpn.SendState
import app.unbraid.vpn.TaildropIntake
import app.unbraid.vpn.TsDevice
import app.unbraid.vpn.TsDirectory
import app.unbraid.vpn.TsDevices
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.VpnState.Phase
import app.unbraid.vpn.pingLine
import app.unbraid.vpn.pingSummary

/** What the page says with no directory yet, and whether a Connect button belongs under it. */
internal fun devicesWait(phase: Phase, tsState: String?): Pair<String, Boolean> = when {
    phase == Phase.Off || phase == Phase.Paused -> "Connect to load devices" to true
    tsState == "NeedsLogin" -> "Sign in to Tailscale first" to false
    tsState == "NeedsMachineAuth" -> "Waiting for your administrator to approve this phone" to false
    else -> "Waiting for Tailscale…" to false // connected and starting, or the node is still settling
}

/** [devicesWait] for NetBird's devices. */
internal fun nbDevicesWait(ready: Boolean, phase: Phase, nb: app.unbraid.vpn.NbStatus?): Pair<String, Boolean> = when {
    !ready || nb?.needsLogin == true -> "Sign in to NetBird first" to false
    phase == Phase.Off || phase == Phase.Paused -> "Connect to load devices" to true
    nb?.state == "failed" -> "NetBird couldn't connect" to false
    nb?.untrusted == true -> app.unbraid.vpn.NbSignIn.said(nb.error) to false
    nb?.retrying == true -> "NetBird can't reach its server yet, trying again" to false
    else -> "Waiting for NetBird…" to false
}

/** Settings › Tailscale or NetBird › Devices: this phone, then every other device by owner; a tap opens that device's addresses. */
internal fun LazyListScope.devicesPage(
    dir: TsDirectory?, wait: Pair<String, Boolean>, query: String, onQuery: (String) -> Unit, connect: () -> Unit,
    note: Pair<String, Info>? = null, open: (TsDevice) -> Unit,
) {
    val now = System.currentTimeMillis() / 1000
    if (dir == null) {
        val (text, retry) = wait
        item("devices-wait") {
            Column(
                Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp), horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(text, style = Type.sub, color = Ink.dim, textAlign = TextAlign.Center)
                if (retry) Primary("Connect", connect)
            }
        }
        return
    }
    dir.self?.let { d ->
        item("devices-self-label") { SectionLabel("This phone") }
        item("devices-self") { DeviceRow(d, "This phone", 0, 1, online = deviceDot(d, self = true)) { open(d) } }
    }
    item("devices-search") {
        PillField(query, onQuery, "Search devices", Modifier.padding(horizontal = Gutter, vertical = 8.dp), placeholder = "Search name or address", form = false)
    }
    note?.let { (line, info) -> item("devices-note") { InfoNote(line, info, Modifier.padding(start = 24.dp, end = Gutter)) } }
    val owners = dir.owners.map { o -> o to o.devices.filter { TsDevices.matches(it, query) } }.filter { it.second.isNotEmpty() }
    if (owners.isEmpty()) item("devices-none") {
        Text(
            if (query.isBlank()) "No other devices" else "No matches",
            style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp),
        )
    }
    owners.forEachIndexed { g, (o, list) ->
        item("devices-owner:$g") { SectionLabel("${o.label} · ${list.size}") }
        itemsIndexed(list, key = { _, d -> "device:${d.id}" }) { i, d -> DeviceRow(d, deviceState(d, now), i, list.size, online = deviceDot(d, self = false)) { open(d) } }
    }
}

/** The dot a device row shows: this phone is online whenever the page has a directory; any other device as Tailscale says. */
internal fun deviceDot(d: TsDevice, self: Boolean) = self || d.online

internal fun deviceCanPing(d: TsDevice, selfId: String?) = d.id != selfId && d.ipv4 != null

/** The sheet only points to domains that have a switch in Advanced settings. */
internal fun tsDeviceDomain(home: Home, vpn: VpnState) = vpn.tsAnnounced?.takeIf { home.tailscale && !Compiler.officialTs(home) }

internal fun nbDeviceDomains(home: Home, vpn: VpnState, saved: NbStatus) =
    Compiler.nbSwitches(vpn.nb?.domain ?: saved.domain, home, vpn.tsSuffix)

internal fun tsDeviceNote(d: TsDevice, home: Home, vpn: VpnState): String? {
    val domain = tsDeviceDomain(home, vpn)?.takeUnless { it == home.tsSuffixAllowed } ?: return null
    return deviceNameNote(d, home, vpn, domain, "Tailscale")
}

internal fun nbDeviceNote(d: TsDevice, home: Home, vpn: VpnState, saved: NbStatus): String? {
    if (!home.netbird || !home.netbirdReady) return null
    val domain = nbDeviceDomains(home, vpn, saved).firstOrNull { it != home.nbSuffixAllowed } ?: return null
    return deviceNameNote(d, home, vpn, domain, "NetBird")
}

private fun deviceNameNote(d: TsDevice, home: Home, vpn: VpnState, domain: String, network: String): String? {
    val name = d.dns?.trimEnd('.')?.lowercase() ?: return null
    if (!Sites.under(name, domain) || Compiler.nbAnswers(home, name)) return null
    if (home.tailscale && Compiler.tsDomains(home, vpn.tsSuffix).any { Sites.under(name, it) }) return null
    return "Device names under $domain are off. Review $network → Advanced settings. " +
        "Allowing this lets that server answer every name under $domain."
}

/** One device: a status dot, its name over whether it is reachable now, with its IPv4 where it has one. */
@Composable
private fun DeviceRow(d: TsDevice, sub: String, i: Int, n: Int, online: Boolean, onClick: () -> Unit) {
    val ip = d.ipv4
    GroupRow(i, n, d.name, if (ip == null) sub else "$sub\n$ip", onClick = onClick, leading = { StatusDot(online) })
}

/**
 * Online: a filled green dot. Offline: a grey ring, because a device that is off for days is normal, not an error; the
 * ring also differs in shape, so colour is never the only sign. Decorative: the row's text says Online or Offline.
 */
@Composable
private fun StatusDot(online: Boolean) = Box(
    Modifier.size(8.dp).clip(CircleShape).then(if (online) Modifier.background(Ink.good) else Modifier.border(1.5.dp, Ink.faint, CircleShape)),
)

/** The directory can outlive the page. Work out the age when showing the row or sheet. */
internal fun deviceState(d: TsDevice, now: Long): String {
    val status = d.status ?: if (d.online) "Online" else "Offline"
    val seen = if (!d.online && (d.status == null || d.status == app.unbraid.vpn.NbStatus.NOT_CONNECTED)) TsDevices.seen(d.lastSeen, now) else null
    return listOfNotNull(status, seen, "Exit node".takeIf { d.exitOption }).joinToString(" · ")
}

/** One device's card: what it is, then every address it has, each with its own copy button; a ping where it can answer one. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceSheet(
    d: TsDevice, owner: String?, canPing: Boolean, sendFile: (() -> Unit)?, dnsNote: String?,
    dnsLabel: String = "MagicDNS name", ping: (String, String) -> Unit = { id, ip -> UnbraidVpn.ping(id, ip) }, onDismiss: () -> Unit,
) {
    val now = System.currentTimeMillis() / 1000
    val latest by UnbraidVpn.pinger.state.collectAsStateWithLifecycle()
    val shown = latest?.takeIf { it.peerId == d.id } // the attempt of this device: another one's is never shown here
    // Leaving this device's sheet ends its ping: the engine pings forever, and the sheet shows only this device's attempt.
    DisposableEffect(d.id) { onDispose { UnbraidVpn.stopPing() } }
    // So does the app going away: nothing on screen would say the ping still runs.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { UnbraidVpn.stopPing() }
    ModalBottomSheet(onDismiss, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.padding(horizontal = 24.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(d.name, style = Type.title.copy(fontSize = Type.headline.fontSize * 0.5f))
                Text(listOfNotNull(deviceState(d, now), d.os.takeIf { it.isNotBlank() }, owner).joinToString(" · "), style = Type.caption, color = Ink.dim)
                d.sharedFrom?.let { Text("Shared from $it", style = Type.caption, color = Ink.dim) }
            }
            listOfNotNull(
                d.ipv4?.let { "IPv4" to it },
                d.ipv6?.let { "IPv6" to it },
                d.dns?.let { dnsLabel to it },
            ).forEach { (label, value) -> ValueRow(label, value) }
            dnsNote?.let { note ->
                Row(Modifier.padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.info, null, Modifier.size(20.dp), tint = Ink.dim)
                    Text(note, style = Type.sub, color = Ink.text)
                }
            }
            sendFile?.let { SendBlock(d.id, it) }
            val ip = d.ipv4
            if (canPing && ip != null) PingBlock(shown) { ping(d.id, ip) }
        }
    }
}

private val noSend = kotlinx.coroutines.flow.MutableStateFlow<SendProgress?>(null)

/** "Send file" for this device, and how the send to it stands (its notification has the same Cancel). */
@Composable
private fun SendBlock(deviceId: String, pick: () -> Unit) {
    val p by (UnbraidVpn.taildrop?.progress ?: noSend).collectAsStateWithLifecycle()
    val mine = TaildropIntake.progressFor(p, deviceId)
    Column(Modifier.padding(horizontal = Gutter), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val live = mine?.state is SendState.Sending
        if (live) Secondary("Cancel sending", { TaildropShare.cancel(mine!!.token) }) else Tonal("Send file", Icons.up, pick)
        mine?.let { TaildropIntake.outcome(it, userCancelled = true) }?.let { (title, sub) -> Text("$title · $sub", style = Type.caption, color = Ink.dim) }
    }
}

/** Ping this device, or stop it, then what came back: five replies at most, and a deadline that names no culprit. */
@Composable
private fun PingBlock(ping: PingState?, start: () -> Unit) {
    Column(Modifier.padding(horizontal = Gutter), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (ping != null && !ping.done) Secondary("Stop", { UnbraidVpn.stopPing() }) else Primary("Ping", start)
        ping?.replies?.forEach { Text(pingLine(it), style = Type.code, color = Ink.text) }
        ping?.let { pingSummary(it) }?.let { Text(it, style = Type.caption, color = Ink.dim) }
    }
}

/** [label] over [value] in the mono face: a MagicDNS name is long, so it wraps rather than being cut. */
@Composable
private fun ValueRow(label: String, value: String) {
    val context = LocalContext.current
    Row(
        Modifier.fillMaxWidth().padding(horizontal = Gutter).heightIn(min = 64.dp).clip(RoundedCornerShape(22.dp))
            .background(Ink.surfaceTop).padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(label, style = Type.caption, color = Ink.dim)
            Text(value, style = Type.code, color = Ink.text)
        }
        IconTap(Icons.copy, "Copy $label", { copy(context, label, value) }, tint = Ink.dim)
    }
}

/** Copies [value] as [label]; below Android 13 nothing confirms it, so a Toast says so (13 and up shows its own). */
internal fun copy(context: Context, label: String, value: String) {
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText(label, value))
    if (Build.VERSION.SDK_INT < 33) Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}
