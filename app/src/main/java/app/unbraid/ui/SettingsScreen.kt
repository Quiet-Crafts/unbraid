package app.unbraid.ui

import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import app.unbraid.WORDMARK
import app.unbraid.APP
import app.unbraid.stats.Stats
import app.unbraid.support.Tips
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import app.unbraid.vpn.NbSignIn
import app.unbraid.vpn.UnbraidVpn
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.foundation.clickable
import androidx.compose.foundation.border
import androidx.compose.animation.togetherWith
import androidx.compose.animation.fadeOut
import androidx.compose.animation.fadeIn
import androidx.compose.animation.AnimatedContent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import kotlinx.coroutines.delay
import androidx.compose.runtime.LaunchedEffect
import android.app.UiModeManager
import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import android.widget.Toast
import app.unbraid.vpn.ShareGate
import app.unbraid.vpn.TaildropIntake
import app.unbraid.vpn.inboundState
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Icon
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.unbraid.BuildConfig
import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.JUNK
import app.unbraid.data.Manual
import app.unbraid.data.Setup
import app.unbraid.data.Subscription
import app.unbraid.data.Subscriptions
import app.unbraid.vpn.ListFetch
import app.unbraid.vpn.Redact
import app.unbraid.data.Providers
import app.unbraid.data.disguise
import app.unbraid.vpn.VpnState.Phase
import app.unbraid.vpn.usesLabel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

const val PRIVACY = "https://unbraid.app/privacy"
const val TERMS_URL = "https://unbraid.app/terms"
private const val SOURCE = "https://github.com/quiet-crafts/unbraid"

/** What the APK re-uses, by name, licence and holder; the full texts are tools/notices.sh's assets/notices.txt. */
private val credits = listOfNotNull(
    "sing-box 1.14.11" to "GPL-3.0-or-later · nekohasekai (SagerNet). The VPN engine, with unbraid’s patches",
    "Tailscale" to "BSD-3-Clause · Tailscale Inc. and contributors",
    "NetBird" to "BSD-3-Clause · NetBird GmbH & AUTHORS",
    "wireguard-go" to "MIT · WireGuard LLC",
    "gVisor" to "Apache-2.0 · The gVisor Authors",
    "Go and other modules" to "BSD, MIT, Apache-2.0, ISC and MPL-2.0, each listed in the full texts",
    "AndroidX, Jetpack Compose, Kotlin" to "Apache-2.0 · Google, JetBrains",
    "ZXing" to "Apache-2.0 · ZXing authors. Reads and shows QR codes",
    "Material Symbols" to "Apache-2.0 · Google",
    "Big Shoulders Display, Onest, Martian Mono" to "SIL Open Font License 1.1 · their project authors",
    "gluetun" to "MIT · Quentin McGaw. Server lists, and the ExpressVPN profile",
    "PIA manual-connections" to "MIT · Private Internet Access, Inc.",
    ("Google Play Billing Library" to "Android SDK License · Google. Tips only").takeIf { BuildConfig.FLAVOR == "play" },
    "Measurement Lab (M-Lab)" to "Speed-test servers, used under M-Lab's acceptable use policy",
)

private const val TRADEMARKS = "NordVPN, Mullvad, Proton VPN, Surfshark, ExpressVPN, Private Internet Access, IVPN, Windscribe, AirVPN, " +
    "Tailscale, NetBird, WireGuard, sing-box and M-Lab are names or trademarks of their owners, used only to say what $APP works with. " +
    "$APP is independent: none of them made, endorse or support it. Your provider accounts stay under their own terms. " +
    "\"WireGuard\" and the \"WireGuard\" logo are registered trademarks of Jason A. Donenfeld."

private class Item(
    val title: String, val sub: String?, val onClick: (() -> Unit)? = null, val cta: Boolean = false,
    /** A switch row: the row toggles, its [Toggle] only shows the state. */
    val checked: Boolean? = null,
    /** A leading icon in a squircle (hub and top-level rows). */
    val icon: ImageVector? = null,
    val danger: Boolean = false,
    /** One of a choice (a radio row). */
    val selected: Boolean? = null,
    /** The tour stop this row is the anchor of. */
    val anchor: TourStop? = null,
    /** Read out after the title, e.g. whether a collapsible group is open. */
    val state: String? = null,
    /** An address, in the mono face. */
    val mono: Boolean = false,
    /** What its ⓘ opens, on a tile beside the row; such a row has no [icon]. */
    val info: Info? = null,
    val trailing: (@Composable () -> Unit)? = null,
)

private val THEMES = mapOf(UiModeManager.MODE_NIGHT_AUTO to "System", UiModeManager.MODE_NIGHT_NO to "Light", UiModeManager.MODE_NIGHT_YES to "Dark")

private const val IDLE = "Reach your tailnet from every app"

/** The server a Tailscale sign-in goes to, as the rows name it: Tailscale, or the own server's host. */
internal fun tsServerName(controlUrl: String?) = controlUrl?.let { runCatching { java.net.URI(it.trim()).host }.getOrNull() ?: it } ?: "Tailscale"

/** The Devices row's line: what the last status knew, or why nothing is known yet. NetBird says who is [connected], not who is online. */
private fun devicesSub(dir: app.unbraid.vpn.TsDirectory?, on: Boolean, name: String = "Tailscale", connected: String = "online") = when {
    dir == null && on -> "Waiting for $name"
    dir == null -> "Connect to see them"
    dir.others == 0 -> "This phone only"
    else -> "This phone and ${dir.others} ${if (dir.others == 1) "other" else "others"} · ${dir.online} $connected"
}

/** What signing out of Tailscale does; [restarts] the engine for the other routes, or [stops] the running or paused VPN too, with every other route ([lockdown]: unknown until connected). */
internal fun tsSignOutText(stops: Boolean, lockdown: Boolean?, restarts: Boolean = false) = "Tailscale exit routes are removed. Their apps follow the default route." +
    if (restarts) " Your other routes stay on; connections start again once." else if (!stops) "" else " $APP also turns off, your other routes with it. Until you connect again, apps " + when (lockdown) {
        true -> "have no internet."
        false -> "use your normal connection."
        null -> "have no internet if Android's Block connections without VPN setting is on. Otherwise they use your normal connection."
    }

/**
 * While a route uses a Tailscale exit node and this phone isn't signed in: only the sign-in pages of the server skip the
 * exit, so a page of another company asked for on the way can't load through it. No browser leaves its route without the
 * user's yes ([rememberTsLogin]); [letOut]: one does now, which is said in full.
 */
internal fun tsSignInExitNote(exit: Boolean, signedIn: Boolean, letOut: Boolean = false): Pair<String, Info?>? = if (!exit || signedIn) null else if (letOut)
    "Your browser connects directly until you are signed in, for ten minutes at most." to null else "Sign-in page stuck?" to TS_PAGE_INFO

internal val TS_PAGE_INFO = Info("Tailscale", "Signing in with another company",
    "Pages like Google's or GitHub's can't load through a Tailscale exit node before this phone is signed in.", listOf(
        "If your browser uses one, $APP asks to let it connect directly for the sign-in.",
        "Or set the browser to another route or Direct until you are signed in.",
    ))
internal val HEADSCALE_INFO = Info("Tailscale", "Using Headscale", "Change the server before you sign in.",
    listOf("Both ways to sign in work with Tailscale and with your own server."))
internal val SUBNETS_INFO = Info("Tailscale", "Home subnets", "These are the private ranges your Tailscale subnet router advertises.",
    listOf("They don't change your internet exit."))

/** VPN behaviour: what Android's two switches do, and what no VPN on this phone covers. */
internal val BLOCKING_INFO = Info("VPN behaviour", "How Android blocking works", "Without blocking, apps can use your normal connection. Android decides both switches; $APP can only open their page.", listOf(
    "It happens before you first connect, while $APP is paused, and if $APP stops.",
    LEAK_TRADEOFF,
    "Direct apps stay in $APP when blocking is on or you filter their DNS. $DIRECT_RULES",
), "vpn-kill-switch-android")
internal val SCOPE_INFO = Info("VPN behaviour", "What this doesn't cover", "Private Space and work profiles have separate VPN settings.",
    listOf("Devices on your hotspot usually need their own VPN."), "private-space-work-profile-vpn-android")

internal val LAN_INFO = Info("Local & home access", "What stays reachable", "With this on, printers, casting, network drives and your router can be reached outside the VPN.",
    listOf("Newer Android versions also need the Nearby devices permission for it."))
internal fun blockLanLine(on: Boolean, lockdown: Boolean) = when {
    on -> "Casting and printing may fail"
    lockdown -> "Blocked apps: no local devices"
    else -> blockLanSub(false, false)
}
internal fun blockLanInfo(on: Boolean, lockdown: Boolean) = Info("Local & home access", "Blocked apps on your Wi-Fi", blockLanSub(on, lockdown),
    if (on) emptyList() else listOf("If you turn this on, the local network goes through $APP while an app is blocked: casting or printing may not find devices."), "local-network-media-server-vpn-android")

/** Protection: what each part of the filter reaches. */
internal val DIRECT_FILTER_INFO = Info("Protection", "Filtering Direct apps", "This covers apps on a Direct default.",
    listOf("Filtering even one Direct app also filters Direct sites in all apps through $APP."))
internal val FILTER_ROUTES_INFO = Info("Protection", "Where the filter runs", "On VPN routes the filter is asked inside each route's own tunnel.")
internal val DIRECT_DNS_INFO = Info("Protection", "Direct apps outside $APP", "They use the phone's DNS, not this filter.",
    listOf("Apps stay in $APP if Android blocking is on."))
internal val SEEN_INFO = Info("Protection", "Apps notice the VPN", "Apps that pass through $APP can see a VPN is on.",
    listOf("Some banking and streaming apps refuse to work then."))
internal val KEPT_IN_INFO = Info("Protection", "Android blocking is on", "Block connections without VPN is on, so every app in this profile passes through $APP.")
internal fun otherDnsInfo(host: String) = Info("Protection", "Private DNS for other apps", "Android can send apps outside $APP to $host. It then applies to every app.",
    PRIVATE_DNS_EFFECTS + "Tap the row to copy it and open Android settings.", "private-dns-vpn-android")

internal val EXITS_INFO = Info("Providers & servers", "Where exit nodes are", "Tailscale and NetBird exit nodes are on their own pages in Settings.")
internal val BACKUP_INFO = Info("Backup and restore", "What a backup holds", "Your setup, in a file locked with a passphrase you choose.", listOf(
    BACKUP_HOLDS,
    BACKUP_LEAVES,
    "Backups include profiles assigned to networks but omit your list of trusted networks. Restore works on this phone or another one, with the same version of $APP or a newer one.",
))
internal val HISTORY_INFO = Info("Statistics", "Where your history stays", "It is only on this phone, never uploaded.", listOf("Turning recording off keeps what's saved."))
internal val UPDATE_INFO = Info("About & support", "Update check", "$APP asks unbraid.app for the latest version about once a day.", listOf(
    "It uses your normal connection, not your VPN, so the site sees your own IP address.",
    "If a check fails, $APP can retry after an hour.",
))

/** The browser sign-in row's line: what a tap does now. */
internal fun tsBrowserSub(controlUrl: String?, off: Boolean, waiting: Boolean) = when {
    waiting -> "Getting the sign-in page…"
    off -> "Turns on $APP, then opens the sign-in page"
    controlUrl == null -> "Opens the sign-in page of Tailscale"
    else -> "Follow the steps on ${tsServerName(controlUrl)}. Whoever runs it may need to finish it."
}

/**
 * How the kept node is signed in, as the page shows it: null = not signed in (no node, or it asks to sign in); "" = signed
 * in some way not known (a node from an older version, never seen running since); else [TsLogin.KEY] or BROWSER.
 */
internal fun tsShownSignIn(stored: Boolean, saved: String?, asksNow: Boolean) =
    if (!stored || asksNow || saved == app.unbraid.vpn.TsLogin.NONE) null else saved ?: ""

/** The signed-in row: how (when known), and where. */
internal fun tsSignedIn(method: String, controlUrl: String?) = when (method) {
    app.unbraid.vpn.TsLogin.KEY -> "Signed in with an auth key"
    app.unbraid.vpn.TsLogin.BROWSER -> "Signed in with your browser"
    else -> "Signed in"
} to tsServerName(controlUrl).let { if (method == app.unbraid.vpn.TsLogin.KEY) "$it · the key was erased after sign-in" else it }

/** A key sign-in that still asks to sign in (never while starting or waiting for approval, never a browser one). */
internal fun tsKeySlow(trying: String?, on: Boolean, state: String?) = trying == app.unbraid.vpn.TsLogin.KEY && on && state == "NeedsLogin"

internal suspend fun tsKeyWarning(stillTrying: () -> Boolean, wait: suspend (Long) -> Unit = { delay(it) }): Boolean {
    wait(20_000)
    return stillTrying()
}

internal fun tailscaleSub(enabled: Boolean, connected: Boolean, state: String?, keySaved: Boolean = false) = when {
    !enabled -> IDLE
    !connected && keySaved -> "Key saved · turn on $APP to sign in"
    !connected -> "Connects with $APP"
    state == "NeedsLogin" -> "Sign-in needed"
    state == "NeedsMachineAuth" -> "Waiting for your administrator to approve this phone"
    state == "InUseOtherUser" -> "In use by another user on this device"
    state.isNullOrEmpty() -> "Starting"
    state == "Starting" || state == "NoState" -> "Starting"
    state == "Running" -> "Connected"
    state == "Stopped" -> "Stopped"
    else -> IDLE
}

/** The server a NetBird sign-in goes to, as the rows name it: NetBird's own, or yours. */
internal fun nbServerName(url: String?) = if (nbServerChanges(url, null)) tsServerName(url) else "NetBird"

/** NetBird's state while it is in use. */
internal fun netbirdSub(ready: Boolean, on: Boolean, nb: app.unbraid.vpn.NbStatus?) = when {
    on && nb?.state == "failed" && !nb.needsLogin -> NbSignIn.reason(nb.error.orEmpty()).let { if (it.startsWith("NetBird stopped")) it else "Couldn't connect: ${it.ifEmpty { "unknown error" }}" }
    !ready || nb?.needsLogin == true -> "Sign-in needed"
    !on -> "Connects with $APP"
    nb?.untrusted == true -> NbSignIn.said(nb.error)
    nb?.retrying == true -> "Can't reach its server yet, trying again"
    nb?.running == true -> if (nb.management) "Connected" else "Connected · management server unreachable"
    else -> "Starting"
}

/** The NetBird row of the overview; an exit-node route runs it on its own. */
internal fun netbirdHubSub(reach: Boolean, exitOnly: Boolean, ready: Boolean, state: String) = when {
    reach -> state
    exitOnly -> "Exit node only · $state"
    ready -> "Off"
    else -> "Not signed in"
}

/** [Ui.nbSaved] for the sign-in [home] has now: nothing while another sign-in's map is still the one held. */
@androidx.compose.runtime.Composable
internal fun rememberNbSaved(ui: Ui, home: app.unbraid.data.Home): app.unbraid.vpn.NbStatus {
    val saved by ui.nbSaved.collectAsStateWithLifecycle()
    return saved.second.takeIf { saved.first == home.nbSignedInAs } ?: app.unbraid.vpn.NbStatus()
}

/** Under the sign-in code: what to do if the page differs, and ([letOut]) that the browser skips the VPN meanwhile. */
internal fun nbCodeNote(letOut: Boolean) = "If the page asks for a code, enter this one. If it shows a different code, cancel the sign-in." + if (letOut) " Your browser connects directly until you're signed in." else ""

/** The collapsed line, and the row, for device names under [domain], answered by [server]; [on]: the user allowed it. */
internal fun nbDomainSummary(domain: String, on: Boolean) = "Device names under $domain · ${if (on) "On" else "Off"}"
internal fun nbDomainSub(domain: String, on: Boolean, server: String = "your NetBird server", active: Boolean = true) =
    if (on && !active) "Allowed · used while NetBird is on"
    else if (on) "On · server handles every $domain lookup"
    else "Off · if on, $server sees $domain lookups"

/** Behind "Experimental" on the NetBird page. */
internal val NB_INFO = Info("NetBird", "NetBird in unbraid", "Your apps can reach your own NetBird devices and networks. This is new and experimental.", listOf(
    "For internet through a device, pick it as a route's exit node in Routes.",
    "If you run your own NetBird server, select it before signing in. It needs a publicly trusted certificate. A setup key skips the browser.",
    "Not yet: networks shared by website name or with public addresses. Other devices can't reach this phone.",
), "netbird-and-vpn-android")

/** On NetBird's Devices page: why a device can look offline. */
internal val NB_LINK_INFO = Info("NetBird", "Not connected?", "NetBird links to a device when you first use it. Until then it shows Not connected.")

/** The first key turns Reach on. A replacement keeps it off if the user turned it off. */
internal fun nbKeyWait(s: app.unbraid.data.Setup) = (if (s.home.nbRefused) "To sign in, turn on “Reach your NetBird network”." else "To sign in, turn on “Reach your NetBird network” or use a NetBird exit route.").takeIf {
    s.home.netbirdReady && !s.home.netbird && s.activeRoutes.none { it.nbExit != null && it.via == null }
}

/** NetBird's sign-in: which way, and where. */
internal fun nbSignedIn(s: app.unbraid.data.Setup) = when {
    s.home.nbBrowserSignIn != null -> "Signed in with your browser" to nbServerName(s.home.nbManagementUrl)
    s.home.nbSetupKey != null -> "Setup key saved" to (nbKeyWait(s) ?: "Signs in to ${nbServerName(s.home.nbManagementUrl)} when $APP connects")
    else -> "Signed in with a setup key" to "${nbServerName(s.home.nbManagementUrl)} · the key was erased after sign-in"
}

/** The filter after [id] is chosen: the first choice also switches it on for VPN routes, so it works at once. */
internal fun filterChosen(f: app.unbraid.data.Filter, id: String, value: String = f.value) =
    f.copy(id = id, value = value, routes = f.routes || f.id == null)

/**
 * The own DNS server's line: what was typed, then how it is reached when it lives at home (or what that still needs),
 * else that a plain address isn't encrypted.
 */
internal fun ownDnsSub(s: app.unbraid.data.Setup, reported: String? = null, nb: app.unbraid.vpn.NbStatus? = null): String {
    val d = s.prefs.filter.server()
    // NetBird's networks as the engine gets them ([app.unbraid.vpn.Compiler.compile]).
    val networks = nb?.networks ?: app.unbraid.vpn.Compiler.NbNets()
    val via = { s: app.unbraid.data.Setup -> d?.let { app.unbraid.vpn.Compiler.homeVia(s, it, reported = reported, nb = app.unbraid.vpn.Compiler.nbHome(s, networks)) } }
    val now = via(s)
    return s.prefs.filter.value + when {
        now == app.unbraid.vpn.Compiler.TS_TAG -> " · through Tailscale"
        now == app.unbraid.vpn.Compiler.NB_TAG && d != null && s.home.nbFilter == d.ip &&
            app.unbraid.vpn.Compiler.nbHome(s, networks).all.none { app.unbraid.vpn.Compiler.within(d.ip, it) } ->
            " · through NetBird only · the route is gone, so choose another server or turn off Reach your NetBird network"
        now == app.unbraid.vpn.Compiler.NB_TAG -> " · through NetBird"
        now != null -> " · through your home tunnel"
        via(s.copy(home = s.home.copy(netbird = true))) == app.unbraid.vpn.Compiler.NB_TAG -> " · needs Reach your NetBird network on, under NetBird"
        d != null && app.unbraid.vpn.Compiler.homeVia(s.copy(home = s.home.copy(tailscale = true)), d, reported = reported) != null -> " · needs Reach your tailnet on, under Tailscale"
        d != null && app.unbraid.vpn.Compiler.filterRule(s, d, reported)?.placed == false -> " · its rule in Local names can't run now"
        d?.tls == null && d?.path == null -> " · not encrypted"
        else -> ""
    }
}

/** Where the filter applies, for the Settings overview: its name, then each place that really uses it, or "not applied". */
internal fun filterSummary(f: app.unbraid.data.Filter, defaultRoute: String, apps: Map<String, String>): String? {
    val dns = f.server() ?: return null
    val direct = (f.direct && defaultRoute == app.unbraid.data.DIRECT) || apps.any { (pkg, route) -> route == app.unbraid.data.DIRECT && f.through(pkg) }
    return listOfNotNull(dns.name.takeIf { f.routes || direct }, "VPN routes".takeIf { f.routes }, "Direct".takeIf { direct })
        .ifEmpty { listOf(dns.name, "not applied") }.joinToString(" · ")
}

/** The Tailscale row of the overview: its real state, and when it runs only for an exit-node route, say so. */
internal fun tailscaleHubSub(reach: Boolean, exitOnly: Boolean, state: String) = when {
    reach -> state
    exitOnly -> "Exit node only · $state"
    else -> "Off"
}

internal fun tailscaleHomeSub(state: String, subnets: Int) = when (subnets) {
    0 -> state
    1 -> "$state · 1 home subnet saved"
    else -> "$state · $subnets home subnets saved"
}

/** The file-sharing row on the Tailscale page: [enabled] only with Reach your tailnet on (an exit node alone is not enough). */
internal class TaildropRow(val enabled: Boolean, val checked: Boolean, val sub: String)

/** [shareOff]: the running node itself says Send Files is off for it in the admin console (null: no current status, nothing is said). */
internal fun taildropRow(reach: Boolean, exitNode: Boolean, signedIn: Boolean, choice: Boolean, saveFailed: Boolean, shareOff: Boolean = false): TaildropRow? = when {
    !signedIn -> null
    !reach -> TaildropRow(false, false, if (exitNode) "Off while Reach your tailnet is off. An exit node alone does not turn this on." else "Off while Reach your tailnet is off.")
    saveFailed -> TaildropRow(true, false, "Couldn't save this choice. Try again.")
    choice && shareOff -> TaildropRow(true, true, "On · Send Files is off for this device. Turn on Send Files in your Tailscale admin console.")
    choice -> TaildropRow(true, true, "On · files other devices send arrive in Downloads")
    else -> TaildropRow(true, false, "Send and receive files with your other devices")
}

/** What removing a saved server says: what is removed with it. */
internal fun removeServerText(used: Int, sites: Int = 0, through: List<String> = emptyList(), spare: Boolean = false, lists: Int = 0): String {
    val kept = "Routes that use it as a spare keep their main servers."
    if (used == 0) return if (spare) kept else "It isn't used by any route."
    val gone = if (spare) "Routes that use it as their main server are removed." else "Its routes are removed."
    return listOfNotNull(throughText(through, "it"), "$gone Their apps follow the default route.", sitesLose(sites), listsLose(lists), kept.takeIf { spare }).joinToString(" ")
}

/** The profile whose default a refused removal needs changed: null for the setup in use. */
internal fun defaultHolder(refused: app.unbraid.data.CarriesDefault) = if (refused.live) null else refused.profiles.firstOrNull()

/** Port and Junk packets don't apply while a disguise carries the tunnel: their rows keep the value and take no taps. */
internal fun disguiseIdle(key: String, mode: String?): Boolean =
    mode != null && (key == app.unbraid.data.PORT_OPT || key == app.unbraid.data.JUNK_OPT)

/** Even if IVPN's list fails, the common options arrive once the request finishes. */
internal fun offerDisguiseOff(provider: String, mode: String?, opts: List<app.unbraid.data.Opt>) =
    provider == app.unbraid.data.Ivpn.id && mode != null && opts.isNotEmpty() && opts.none { it.key == DISGUISE_OPT }

/** How a disguised route's tunnel goes, said after its server name; null when no disguise is on. */
internal fun disguiseLabel(mode: String?) = when (mode) {
    "shadowsocks" -> "through Shadowsocks"
    "v2ray" -> "through V2Ray"
    else -> null
}

/** [rise]: the first rows' index on a page that plays the first-load reveal (the hub), or null. */
private fun LazyListScope.group(title: String?, items: List<Item>, rise: Pair<Boolean, Int>? = null, info: Info? = null) {
    item { if (title != null) SectionLabel(title, tall = info != null, trailing = info?.let { { InfoTap(it) } }) else Gap(16.dp) }
    items.forEachIndexed { i, r ->
        item {
          Rise("settings", if (rise == null) 99 else rise.second + i, rise?.first == true) {
            GroupRow(
                i, items.size, r.title, r.sub, if (r.danger) Ink.bad else if (r.cta) Ink.accent else Ink.text, r.onClick, checked = r.checked, selected = r.selected,
                leading = r.icon?.let { ic -> { Box(Modifier.size(40.dp).clip(RoundedCornerShape(14.dp)).background(Ink.surfaceTop), Alignment.Center) { Icon(ic, null, Modifier.size(22.dp), tint = Ink.text) } } },
                trailing = r.trailing, modifier = (r.anchor?.let { tourAnchor(it) } ?: Modifier).then(r.state?.let { st -> Modifier.semantics { stateDescription = st } } ?: Modifier),
                titleStyle = if (r.mono) Type.body.copy(fontFamily = Mono) else Type.body, info = r.info,
            )
          }
        }
    }
}

/** A failed action's message (a provider that couldn't release its device, a control server…), on whichever page is open. */
private fun LazyListScope.notice(ui: Ui, text: String?) = text?.let { n ->
    item(key = "notice") {
        Row(Modifier.padding(start = 24.dp, end = Gutter, top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(n, style = Type.caption, color = Ink.bad, modifier = Modifier.weight(1f))
            Secondary("Dismiss", { ui.dismissNotice() }, color = Ink.dim)
        }
    }
}

private fun LazyListScope.caption(text: String) = item { Caption(text, modifier = Modifier.padding(top = 4.dp)) }
private fun LazyListScope.note(line: String, info: Info, warn: Boolean = false) = item { InfoNote(line, info, Modifier.padding(start = 24.dp, end = Gutter), warn) }

/**
 * The same collapsible "Advanced settings" group on every page that has settings most people never need, just above the
 * page's sign-out: closed it sums up what's set ([summary]), open it lists [rows] under a warning.
 */
private fun LazyListScope.advanced(open: Boolean, toggle: () -> Unit, summary: String, rows: List<Item>) {
    if (rows.isEmpty()) return
    group(null, listOf(Item("Advanced settings", if (open) "Only if something fails. A wrong choice can cut you off" else summary, toggle, icon = Icons.sliders, state = if (open) "Expanded" else "Collapsed") {
        val turn by androidx.compose.animation.core.animateFloatAsState(if (open) 180f else 0f, androidx.compose.material3.MaterialTheme.motionScheme.fastSpatialSpec(), label = "advanced")
        Icon(Icons.expand, null, Modifier.size(24.dp).rotate(turn), tint = Ink.dim)
    }) + if (open) rows else emptyList())
}

private val octet = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)"
private val cidr = Regex("$octet(\\.$octet){3}/([12]?\\d|3[0-2])")
private val separators = Regex("[,\\s]+")
private fun split(s: String) = s.split(separators).filter { it.isNotEmpty() }
/** Licence files are hard-wrapped near 80 columns: a single line break inside a paragraph, but not before a list item. */
private val rewrap = Regex("""[ \t]*(?<!\n)\n(?!\n|[ \t]*([*•-]|\d+[.)]|\([a-z0-9]+\))\s)[ \t]*""")

/**
 * Settings pages: the hub (empty stack), then one page per subject; a provider's page is "provider:<id>". The path
 * outlives the screen, so coming back from Add provider lands where you left.
 */
private var path by mutableStateOf<List<String>>(emptyList())

/** The tour shows the hub: the next time Settings opens, it opens there. */
fun settingsHub() { path = emptyList() }

/** The next time Settings opens, it opens on Providers & servers (VPN providers, proxy and own servers). */
fun settingsProviders() { path = listOf("providers") }

/** The next time Settings opens, it opens on provider [id]'s page. */
fun settingsProvider(id: String) { path = listOf("providers", "provider:$id") }

/** The next time Settings opens, it opens on proxy server [id]'s page. */
fun settingsProxy(id: String) { path = listOf("providers", "proxy:$id") }

/** The next time Settings opens, it opens on Tailscale, or on its Devices page. */
fun settingsTailscale(devices: Boolean) { path = if (devices) listOf("tailscale", "tsdevices") else listOf("tailscale") }

/** The next time Settings opens, it opens on NetBird, or on its Devices page. */
fun settingsNetbird(devices: Boolean) { path = if (devices) listOf("netbird", "nbdevices") else listOf("netbird") }

/** The next time Settings opens, it opens on Profiles by Wi-Fi. */
fun settingsWifiProfiles() { path = listOf("wifiprofiles") }

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(ui: Ui, addProvider: () -> Unit, tour: () -> Unit, connect: () -> Unit, chooseDefault: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val setup by ui.setup.collectAsStateWithLifecycle()
    val tsLogin = rememberTsLogin(setup.home.tsControlUrl)
    val nbLogin = rememberTsLogin(setup.home.nbManagementUrl?.takeIf { nbServerName(it) != "NetBird" }, netbird = true)
    val nbSign by NbSignIn.state.collectAsStateWithLifecycle()
    LaunchedEffect(nbSign?.page) { nbSign?.let { s -> if (s.page != null && !s.opened) { NbSignIn.opened(); nbLogin(s.page) } } }
    val vpn by ui.vpn.collectAsStateWithLifecycle()
    val accounts by ui.accounts.collectAsStateWithLifecycle()
    val protonUpdates by app.unbraid.data.ProtonDirectory.revocations.collectAsStateWithLifecycle()
    val notice by ui.notice.collectAsStateWithLifecycle()
    val theme by ui.theme.collectAsStateWithLifecycle()
    val refreshed by ui.refreshed.collectAsStateWithLifecycle()
    val signedIn = Providers.all.filter { it.id in accounts }
    val prefs = setup.prefs
    val home = setup.home
    var stack by rememberSaveable(path) { mutableStateOf(path) } // a notification can open NetBird while Settings is already on screen
    val tsStored by ui.tsStored.collectAsStateWithLifecycle()
    val tsDirLast by UnbraidVpn.tsDevices.flow.collectAsStateWithLifecycle()
    val wifiStatus by UnbraidVpn.wifiStatus.collectAsStateWithLifecycle()
    val net by app.unbraid.vpn.AutoSwitch.net.collectAsStateWithLifecycle()
    val tsSignIn by ui.tsSignIn.collectAsStateWithLifecycle()
    val tsName by ui.tsName.collectAsStateWithLifecycle()
    val taildrop by ui.taildrop.collectAsStateWithLifecycle()
    val taildropFailed by ui.taildropSaveFailed.collectAsStateWithLifecycle()
    val inboundSaved by ui.inbound.collectAsStateWithLifecycle()
    val inboundFailed by ui.inboundSaveFailed.collectAsStateWithLifecycle()
    val inboundOpen by UnbraidVpn.inboundOpen.collectAsStateWithLifecycle()
    val inboundNoIpv4 by UnbraidVpn.inboundNoIpv4.collectAsStateWithLifecycle()
    val inbound = inboundState(inboundSaved.choice, inboundFailed, vpn.phase, inboundOpen, inboundNoIpv4)
    // A browser sign-in asked for before the engine has its link: opened as soon as the link comes.
    var tsWant by remember { mutableStateOf(false) }
    var tsOldLink by remember { mutableStateOf<String?>(null) } // a link from before a saved key was forgotten: never opened
    val tsDir = tsDirLast.takeIf { vpn.phase == Phase.On } // only while connected: never a list from an engine that stopped
    val tsShown = tsShownSignIn(tsStored, tsSignIn, vpn.phase == Phase.On && vpn.tsState == "NeedsLogin")
    LaunchedEffect(tsWant, vpn.tsLoginUrl, vpn.tsState) {
        if (!tsWant) return@LaunchedEffect
        vpn.tsLoginUrl?.takeIf { it != tsOldLink }?.let { tsWant = false; tsLogin(it) }
        if (vpn.tsState == "Running" || vpn.tsState == "NeedsMachineAuth") tsWant = false
    }
    val tsTrying by UnbraidVpn.tsKeyTry.collectAsStateWithLifecycle()
    val tsLetOut by UnbraidVpn.tsLoginApp.collectAsStateWithLifecycle()
    val tsKeyStuck = setup.tailscale && tsTrying != null && tsKeySlow(app.unbraid.vpn.TsLogin.KEY, vpn.phase == Phase.On, vpn.tsState)
    var tsSlow by remember(tsTrying, tsKeyStuck) { mutableStateOf(false) }
    var tsWaited by remember(tsTrying) { mutableStateOf(false) }
    LaunchedEffect(tsTrying, tsKeyStuck) {
        val attempt = tsTrying
        if (tsKeyStuck && attempt != null) tsSlow = tsKeyWarning({ UnbraidVpn.tsKeyTry.value === attempt })
    }
    LaunchedEffect(tsWant) { if (tsWant) { delay(45_000); tsWant = false } } // a start that never brings a link ends here
    val nbSaved = rememberNbSaved(ui, home)
    LaunchedEffect(stack, setup.tailscale) { ui.checkTailscale() } // a node left behind can be signed out of
    val page = stack.lastOrNull()
    val go = { p: String -> stack = stack + p; path = stack }
    val back = { stack = stack.dropLast(1); path = stack }
    var dialog by rememberSaveable { mutableStateOf<String?>(null) }
    // The default picker for whichever setup carries the default a removal needs changed (the one in use or a saved profile).
    val pickDefault = { r: app.unbraid.data.CarriesDefault -> ui.view(defaultHolder(r)); chooseDefault() }
    // Each page's Advanced settings start closed.
    var advOpen by rememberSaveable(page) { mutableStateOf(false) }
    var wgError by rememberSaveable { mutableStateOf<String?>(null) }
    var tsKeyOpened by remember { mutableStateOf(false) } // false again after a rotation, which closes the dialog holding the key
    // Keyed on the tailnet: a search for one account's devices, and the device it had open, mean nothing in another.
    // Not saved across a restart: a search or an open device must never come back under another account.
    var devicesQuery by remember(tsDirLast?.tailnet) { mutableStateOf("") }
    var devicesOpen by remember(tsDirLast?.tailnet) { mutableStateOf<String?>(null) } // the open device's id
    LaunchedEffect(page) { if (page != "tsdevices") { devicesQuery = ""; devicesOpen = null } }
    // The same for NetBird's.
    val nbDir = remember(vpn.nb, vpn.phase) { vpn.nb?.takeIf { vpn.phase == Phase.On }?.directory() }
    var nbQuery by remember(home.nbSignedInAs) { mutableStateOf("") }
    var nbOpen by remember(home.nbSignedInAs) { mutableStateOf<String?>(null) }
    LaunchedEffect(page) { if (page != "nbdevices") { nbQuery = ""; nbOpen = null } }
    BackHandler(page != null) { back() }
    // Tapping Settings again goes back to the hub, as Back does; on the hub, it scrolls to the top.
    OnReselect(Tab.Settings) { stack = emptyList(); settingsHub() }
    // Own servers are added here and only picked in the location picker.
    val importer = rememberImporter(ui, null) { dialog = null }

    fun start(intent: Intent) = runCatching { context.startActivity(intent) }
    val vpnSettings = { start(Intent(Settings.ACTION_VPN_SETTINGS)); Unit }

    val pickConfig = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val text = withContext(Dispatchers.IO) { readCapped(context.contentResolver, uri) }
            wgError = if (text == null) "Couldn't read that file. Config files can be up to 64 KiB." else ui.importHomeWireGuard(text)
        }
    }

    // Android 17 local network access. Re-checked on resume: it can also be changed in Android's settings.
    val activity = LocalActivity.current
    var lanCheck by remember { mutableStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        lanCheck++
        if (ui.setup.value.home.pauseOnWifi) UnbraidVpn.refreshFlags(context)
        else if (ui.setup.value.perWifi) UnbraidVpn.refreshFlags(context)
    }
    val needsLan = remember(setup, lanCheck, vpn.lockdown) { context.needsLocalNetwork(setup, vpn.lockdown, settings = true) }
    val showLan = android.os.Build.VERSION.SDK_INT >= 37
    val wifiChecks = remember(home.wg != null, home.pauseOnWifi, lanCheck) {
        context.readTrustedWifiChecks(home.wg != null && home.pauseOnWifi)
    }
    val wifiProfileChecks = remember(setup.perWifi, lanCheck) {
        context.readTrustedWifiChecks(setup.perWifi)
    }
    val privateDns = remember(lanCheck) { context.privateDnsHost() }
    var nbAfterLan by rememberSaveable { mutableStateOf(false) } // the NetBird sign-in waits for the answer below
    val askLan = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        Onboarding.nearbyAnswered()
        lanCheck++
        UnbraidVpn.refreshFlags(context)
        if (nbAfterLan) { // whatever the answer: the server may as well be on the internet
            nbAfterLan = false
            ui.signInNetbird()
            return@rememberLauncherForActivityResult
        }
        // No dialog was shown (denied twice before): Android's app page is the only way left.
        if (!granted && activity?.shouldShowRequestPermissionRationale(LOCAL_NETWORK) == false) {
            start(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.fromParts("package", context.packageName, null)))
        }
    }
    /** Android's own dialog asks it: that counts as asked at the level Block is at now, and the sheet waits for the answer. */
    fun askLanNow() { Onboarding.askingNearby(vpn.lockdown); askLan.launch(LOCAL_NETWORK) }
    fun setTailscale(on: Boolean) {
        ui.setHome { it.copy(tailscale = on) }
        if (on && context.needsLocalNetwork(setup.copy(home = home.copy(tailscale = true)))) askLanNow()
    }

    fun setNetbird(on: Boolean) {
        ui.setHome { it.copy(netbird = on) }
        if (on && context.needsLocalNetwork(setup.copy(home = home.copy(netbird = true)))) askLanNow()
    }

    /** The first talk with your own NetBird server comes before any connect: if it is on this network, Android wants this permission first. */
    fun signInNetbird() {
        val own = nbServerName(home.nbManagementUrl) != "NetBird"
        if (own && showLan && context.checkSelfPermission(LOCAL_NETWORK) != android.content.pm.PackageManager.PERMISSION_GRANTED) { nbAfterLan = true; askLanNow() }
        else ui.signInNetbird()
    }

    val updates by ui.updates.collectAsStateWithLifecycle()
    val tips = ui.tips?.tips?.collectAsStateWithLifecycle()?.value.orEmpty()
    val thanked = ui.tips?.thanked?.collectAsStateWithLifecycle()?.value == true
    LaunchedEffect(thanked) { if (thanked) { delay(6_000); ui.tips?.thanked?.value = false } }
    // unbraid asks the store for prices and open purchases when this page opens or comes back.
    LifecycleResumeEffect(page) { if (page == "about") ui.tips?.refresh(); onPauseOrDispose {} }

    val filter = prefs.filter
    val filterDns = filter.server()
    // unbraid's filter on VPN routes replaces each provider's own blocking: those switches show off, their choice kept.
    val silentProxies by rememberSilentProxies(ui, setup.servers.filter { page == "providers" || page == "proxy:${it.id}" })
    val customDns = filterDns != null && filter.routes
    val setFilter = { f: (app.unbraid.data.Filter) -> app.unbraid.data.Filter -> ui.setPrefs { it.copy(filter = f(it.filter)) } }
    // The open provider page's settings and device slot: some come from the provider's server list, so read off the main thread.
    val shown = page?.removePrefix("provider:")?.takeIf { page.startsWith("provider:") }?.let(Providers::get)
    val shownAcc = shown?.let { accounts[it.id] }
    val opts by androidx.compose.runtime.produceState(emptyList<app.unbraid.data.Opt>(), shown, shownAcc) {
        value = shownAcc?.let { a -> withContext(Dispatchers.IO) { listOfNotNull(shown.protection) + runCatching { shown.options(a) }.getOrDefault(emptyList()) + listOfNotNull(app.unbraid.data.MTU.takeIf { shown.protocol != "OpenVPN" }, app.unbraid.data.JUNK.takeIf { shown.protocol != "OpenVPN" }) } }.orEmpty()
    }
    val device by androidx.compose.runtime.produceState<app.unbraid.data.Device?>(null, shown, shownAcc) {
        value = shownAcc?.let { a -> withContext(Dispatchers.IO) { runCatching { shown.device(a) }.getOrNull() } }
    }
    // Asked apart from [device], so a slow provider doesn't hold back the device's own line.
    val inUse by androidx.compose.runtime.produceState<Int?>(null, shown, shownAcc) {
        val own = shown?.let { ownTunnels(it.id) } ?: 0
        value = shownAcc?.let { a -> withContext(Dispatchers.IO) { runCatching { shown.inUse(a) }.getOrNull() } }
        // Kept for the warning before a change, which can't wait for the provider.
        if (shown != null && shownAcc != null) app.unbraid.data.Limits.counted(shown.id, shownAcc, value, own, ownTunnels(shown.id))
    }
    val plan by androidx.compose.runtime.produceState<String?>(null, shown, shownAcc) {
        value = shownAcc?.let { a -> withContext(Dispatchers.IO) { runCatching { shown.plan(a) }.getOrNull() } }
    }
    var statsSize by remember { mutableStateOf(Stats.size()) }
    // Deleting runs on the stats thread: read the size again once it has had time to finish.
    LaunchedEffect(prefs.stats, dialog, page) { statsSize = Stats.size(); delay(800); statsSize = Stats.size() }
    val running = vpn.phase == Phase.On || vpn.phase == Phase.Paused
    val onOff = { b: Boolean -> if (b) "on" else "off" }
    val tsStatus = tailscaleSub(home.tailscale, vpn.phase == Phase.On, vpn.tsState, keySaved = home.tsAuthKey != null && tsShown == null)
    val nbStatus = netbirdSub(home.netbirdReady && !home.nbLoginRefused(vpn.nb), vpn.phase == Phase.On, vpn.nb)
    val homeVia = listOfNotNull("Tailscale".takeIf { home.tailscale }, "NetBird".takeIf { home.netbird && home.netbirdReady }, home.wg?.protocol).joinToString(" and ").ifEmpty { null }

    // A key's setup minute ends while Providers & servers may stay open.
    var tick by remember { mutableStateOf(0) }
    LaunchedEffect(accounts, page) { while (page == "providers" && app.unbraid.data.Providers.settingUp().isNotEmpty()) { delay(5_000); tick++ } }
    val play = firstShow("settings") // the hub's first rows rise in once per session, as on Routes and Stats
    val motion = androidx.compose.material3.MaterialTheme.motionScheme
    AnimatedContent(page, transitionSpec = { fadeIn(motion.fastEffectsSpec()) togetherWith fadeOut(motion.fastEffectsSpec()) }, label = "settings") { p ->
        when {
            p == null -> {
                val hub = rememberLazyListState()
                OnReselect(Tab.Settings) { hub.animateScrollToItem(0) }
                Screen(state = hub, scrollHeader = shortScreen(), overline = "Version ${BuildConfig.VERSION_NAME}", title = "Settings", sub = "", action = { Wordmark() }) {
                    notice(ui, notice)
                    val names = signedIn.map { it.name.removeSuffix(" VPN") }
                    group("Connections", rise = play to 0, items = listOf(
                        Item("Providers & servers", listOfNotNull(
                            (names.take(2).joinToString(", ") + if (names.size > 2) " +${names.size - 2}" else "").ifEmpty { "No provider yet" },
                            setup.servers.size.takeIf { it > 0 }?.let { "$it ${if (it == 1) "server" else "servers"}" },
                        ).joinToString(" · "), { go("providers") }, icon = Icons.vpnKey, anchor = TourStop.Connections) { Chevron() },
                        Item("Tailscale", tailscaleHubSub(home.tailscale, setup.tsExit != null, if (home.tailscale) inboundHub(tsStatus, inbound) else tailscaleSub(true, vpn.phase == Phase.On, vpn.tsState)), { go("tailscale") }, icon = Icons.hub) { Chevron() },
                    ) + listOfNotNull(
                        // Your own server, found without knowing Tailscale's page: until a server is chosen or the phone is signed in.
                        Item("Your own server (Headscale)", "Opens Tailscale with your server picked", { go("tailscale"); dialog = "tsserver-own" }, icon = Icons.dns).takeIf { home.tsControlUrl == null && tsShown == null },
                    ) + listOf(
                        Item("NetBird", netbirdHubSub(home.netbird, setup.nbExit != null && home.netbirdReady, home.netbirdReady, nbStatus), { go("netbird") }, icon = Icons.hub) { Chevron() },
                        Item("Local & home access", listOfNotNull(
                            "Nearby devices permission off · Review".takeIf { needsLan },
                            "Local network ${onOff(prefs.lan)}",
                            homeVia?.let { "home via $it" } ?: "no home access",
                        ).joinToString(" · "), { go("local") }, icon = Icons.home, anchor = TourStop.LocalHome) { Chevron() },
                        wifiProfilesRow(WifiProfilesInput(
                            on = setup.perWifi,
                            count = setup.onWifi.size,
                            fine = wifiProfileChecks.first,
                            background = wifiProfileChecks.second,
                            locationOn = wifiProfileChecks.third,
                        )).let { (sub, problem) ->
                            Item("Profiles by Wi-Fi", sub, { go("wifiprofiles") }, cta = problem, icon = WifiIcons.wifi) { Chevron() }
                        },
                        Item("Wi-Fi Calling", wifiCallingSummary(prefs.callingNames), { go("wificalling") }, icon = Icons.phone) { Chevron() },
                    ))
                    group("Safety", rise = play to 3, items = listOf(
                        // Not leak-proof: the one warning left once the reminders are off.
                        Item("VPN behaviour", when {
                            running && !(vpn.alwaysOn && vpn.lockdown) -> "Not leak-proof: apps go online when $APP is off"
                            running -> "Always-on on · blocking on"
                            else -> "Always-on and blocking, set in Android"
                        }, { go("behaviour") }, icon = Icons.tunnel, cta = running && !(vpn.alwaysOn && vpn.lockdown)) { Chevron() },
                        Item("Protection", (filterSummary(filter, setup.defaultRoute, setup.apps) ?: "Each provider's own blocking") + localNamesHub(setup, vpn), { go("dns") }, icon = Icons.dns) { Chevron() },
                    ))
                    group("This app", listOf(
                        Item("Theme", THEMES[theme], { dialog = "theme" }, icon = Icons.contrast) { Chevron() },
                        Item("Statistics", if (prefs.stats) "Recording · ${"%.1f".format(statsSize / 1e6)} MB" else if (statsSize > 0) "Off · ${"%.1f".format(statsSize / 1e6)} MB saved" else "Off", { go("stats") }, icon = Icons.stats) { Chevron() },
                        Item("Backup and restore", "Save your setup to a file, or bring one back", { go("backup") }, icon = Icons.file) { Chevron() },
                        Item("About & support", "Version ${BuildConfig.VERSION_NAME} · open source", { go("about") }, icon = Icons.info, anchor = TourStop.About) { Chevron() },
                        Item("Legal", "Licences, terms and credits", { go("legal") }, icon = Icons.file) { Chevron() },
                    ))
                    item { Gap(24.dp) }
                }
            }

            p == "providers" -> Page("Providers & servers", back) {
                val listDates = app.unbraid.Unbraid.store.catalogDates.value
                tick.let { }
                notice(ui, notice)
                group("VPN providers", signedIn.map { pr ->
                    val n = setup.routes.count { !it.imported && it.loc.provider == pr.id }
                    val active = setup.activeRoutes.filter { !it.imported && it.loc.provider == pr.id }
                    val on = vpn.phase == Phase.On && active.isNotEmpty()
                    val (tone, words) = providerStatus(
                        pr.name, n > 0, vpn.stuck[pr.id] == true, on && pr.id in app.unbraid.data.Providers.settingUp(), on && vpn.stuck[pr.id] == false,
                        refreshed.let { app.unbraid.Unbraid.store.countriesFresh(pr.id) },
                        // Only the setup the engine runs counts: a route just moved to this provider isn't connected yet.
                        on && active.all { r -> r.id in vpn.servers && UnbraidVpn.running?.route(r.id)?.loc == r.loc },
                        active.firstOrNull { it.id in vpn.dropping }?.takeIf { on }?.let { r -> app.unbraid.data.Limits.dropping(r.name, pr.name, pr.limit(accounts[pr.id].orEmpty())) },
                        pr.listSource?.let { listDates[it] }?.takeIf { System.currentTimeMillis() - it * 1000 > OLD_LIST_MS }?.let(::publishedOn),
                    )
                    Item(pr.name, words + if (n > 0) " · used by $n ${if (n == 1) "route" else "routes"}" else "", { go("provider:${pr.id}") }) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            ToneDot(tone)
                            Gap(8.dp); Chevron()
                        }
                    }
                }.ifEmpty { listOf(Item("No provider yet", "Sign in to one with Add connection", null)) }, info = EXITS_INFO)
                val (proxies, own) = setup.servers.partition { it.socks5 != null }
                if (proxies.isNotEmpty()) group("Proxy servers", proxies.map { sv ->
                    val n = setup.routes.count { it.own == sv.id }
                    val (tone, words) = proxyStatus(setup, sv, vpn, sv.id in silentProxies)
                    Item(sv.name, words + if (n > 0) " · used by $n ${if (n == 1) "route" else "routes"}" else "", { go("proxy:${sv.id}") }) {
                        Row(verticalAlignment = Alignment.CenterVertically) { ToneDot(tone); Gap(8.dp); Chevron() }
                    }
                })
                if (setup.subscriptions.isNotEmpty()) group("Subscriptions", setup.subscriptions.map { sub ->
                    val n = own.count { it.sub == sub.id }
                    val status = when {
                        sub.url == null -> "Add the address again"
                        sub.auto && ListFetch.resolver(sub.via.orEmpty()) == null -> "Waiting for the chosen route"
                        sub.auto -> "Daily refresh on"
                        else -> "Refresh by hand"
                    }
                    Item(sub.name, listOfNotNull("$n ${if (n == 1) "server" else "servers"}", status, sub.usage?.text()).joinToString(" · "),
                        { dialog = "subscription:${sub.id}" }) { Chevron() }
                })
                if (own.isNotEmpty()) group("Own servers", own.map { sv ->
                    val n = setup.routes.count { it.own == sv.id || sv.id in it.spares }
                    val status = if (sv.keyless) "needs its config again" else if (n == 0) "not used" else "used by $n ${if (n == 1) "route" else "routes"}"
                    val panel = if (sv.panel?.gone == true) "No longer in the subscription" else setup.subscriptions.firstOrNull { it.id == sv.sub }?.name
                    Item(sv.name, listOfNotNull(sv.kind, status, panel).joinToString(" · "), { dialog = "server:${sv.id}" }) { Chevron() }
                })
                item { Box(Modifier.padding(horizontal = Gutter, vertical = 16.dp)) { Tonal("Add connection", Icons.add) { importer.error = null; dialog = "add" } } }
                importer.error?.let { e -> item { Text(e, style = Type.caption, color = Ink.bad, modifier = Modifier.padding(start = 24.dp, end = Gutter)) } }
            }

            p.startsWith("proxy:") -> {
                val sv = setup.servers.firstOrNull { it.id == p.removePrefix("proxy:") }
                val px = sv?.socks5
                if (sv == null || px == null) { LaunchedEffect(Unit) { back() }; return@AnimatedContent }
                val (tone, words) = proxyStatus(setup, sv, vpn, sv.id in silentProxies)
                val confirm = sv.keyless || px.needsConfirmation
                val outside = setup.outside(px.packageName)
                val edit = { ui.openProxy(null, sv.id) }
                val app = ui.apps.collectAsStateWithLifecycle().value.proxyLabel(px.packageName)
                Page(sv.name, back, over = "Providers & servers") {
                    notice(ui, notice)
                    group(null, listOfNotNull(
                        Item("Status", words, edit.takeIf { confirm }, icon = Icons.info) { ToneDot(tone) },
                        Item("Proxy app", "$app · " + if (outside) "set to Direct" else "needs Direct, tap to set it", { dialog = "direct:${sv.id}" }.takeUnless { outside }, icon = Icons.apps) { if (!outside) Chevron() },
                        Item("App, port and login", if (confirm) "Confirm them on this phone" else "${px.port} · ${if (px.username.isEmpty()) "no login" else "with a login"}", edit, icon = Icons.vpnKey) { Chevron() },
                    ))
                    group("Options", listOf(Item("Calls and video (UDP)", if (confirm) "Confirm the proxy app first" else if (px.allowUdp) "On · other apps on this phone could interfere" else "Off · websites and messages still work",
                        { if (px.allowUdp) ui.setProxyUdp(sv, false) else dialog = "udp:${sv.id}" }.takeUnless { confirm }, checked = px.allowUdp, icon = Icons.phone) { Toggle(px.allowUdp, enabled = !confirm) }))
                    val routes = setup.routes.filter { it.own == sv.id }
                    if (routes.isEmpty()) caption("Not used yet. In Routes, add a route and choose it under Own servers.")
                    else group("Used by", routes.map { r -> val n = setup.apps.count { it.value == r.id }; Item(r.name, listOfNotNull("Default route".takeIf { r.id == setup.defaultRoute }, "$n ${if (n == 1) "app" else "apps"}".takeIf { n > 0 || r.id != setup.defaultRoute }).joinToString(" · ")) })
                    group(null, listOf(
                        Item("Rename", null, { dialog = "rename:${sv.id}" }, icon = Icons.edit) { Chevron() },
                        Item("Remove proxy server", "Its routes go too", { dialog = "remove:${sv.id}" }, danger = true),
                    ))
                }
            }

            p.startsWith("provider:") -> {
                val pr = Providers.get(p.removePrefix("provider:"))
                // Read once: after a sign-out the list still lays out this page's rows for a moment, with the account gone.
                val acc = pr?.let { accounts[it.id] }
                if (pr == null || acc == null) { LaunchedEffect(Unit) { back() }; return@AnimatedContent }
                val routes = setup.routes.filter { !it.imported && it.loc.provider == pr.id }
                val proton = pr as? app.unbraid.data.ProtonVpn
                val useCatalogue = remember(proton, acc) { proton?.usesCatalogue(acc) == true }
                val savedDirect = remember(proton, acc) { proton?.account(acc)?.protonDirect != null }
                val direct = remember(proton, acc, protonUpdates) { proton?.account(acc)?.let { proton.directCountries(it) != null } == true }
                var confirmCatalogue by remember(acc) { mutableStateOf(false) }
                var protonLogin by retain(acc) { mutableStateOf(false) }
                if (proton != null && protonLogin) ProtonDirectDialog(proton, acc) { protonLogin = false }
                if (proton != null && confirmCatalogue) ProtonCatalogueWarning({
                    confirmCatalogue = false
                    ui.setProtonCatalogue(proton, acc, true)
                }, { confirmCatalogue = false })
                Page(pr.name, back, over = "Providers & servers") {
                    if (proton != null) group(null, listOf(Item(
                        if (savedDirect) "Disconnect Proton server list" else "Sign in for Proton's server list",
                        when {
                            direct -> "Refreshes automatically, including after a restart"
                            savedDirect -> "Waiting for Proton's server list"
                            else -> "Pick servers from Proton with your imported key"
                        },
                        { if (savedDirect) ui.disconnectProtonDirectory(proton, acc) else protonLogin = true },
                        icon = Icons.dns,
                    ) { Chevron() }))
                    if (proton != null) group(null, listOf(Item("Use third-party server list",
                        if (useCatalogue) "From Gluetun · off may block routes" else "Pick Proton servers with one WireGuard key",
                        { if (useCatalogue) ui.setProtonCatalogue(proton, acc, false) else confirmCatalogue = true },
                        checked = useCatalogue, icon = Icons.dns) { Toggle(useCatalogue) }))
                    notice(ui, notice)
                    // Providers that count connections, not devices: each separate tunnel to one of its servers is one.
                    val tunnels = if (running) ownTunnels(pr.id) else 0
                    // The same line for every provider: its limit (the user's own first), and what unbraid uses of it.
                    val lim = pr.limit(acc)
                    val counted = Item(if (lim.unit == "device") "Devices" else "Connections at once", app.unbraid.data.Limits.line(pr.name, app.unbraid.data.Limits.effective(lim, setup.opt(pr.id, app.unbraid.data.LIMIT_OPT)), lim.unit, if (lim.perTunnel) tunnels else 1, device?.used ?: inUse, lim.noFixedCap),
                        { dialog = "limit:${pr.id}" }, icon = Icons.phone) { Chevron() }
                    // A provider whose only server list is gluetun's public one: how old it is.
                    val list = pr.listSource?.let { c -> Item("Server list", "From gluetun's public list" + (app.unbraid.Unbraid.store.catalogDates.value[c]?.let { ", published ${publishedOn(it)}" } ?: ""), null, icon = Icons.dns) }
                    // Set when a key is registered: an account from before it existed gets it with its next new key.
                    val pq = pr.quantumSafe(acc)?.let { on ->
                        Item("Quantum-safe connection", if (on) "On · recorded traffic stays safe from future quantum computers" else "Not yet · it comes with the next new key, when $APP connects", null, icon = Icons.lock)
                    }
                    group(null, listOfNotNull(Item("Account", listOfNotNull("Signed in", plan).joinToString(" · "), null, icon = Icons.vpnKey), pq, counted, list, device?.let { d ->
                        Item("This phone", d.line, d.url?.let { u -> { context.openUrl(u) } }, icon = Icons.info) { if (d.url != null) Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) }
                    }))
                    val protect = pr.protection
                    val disguiseMode = setup.disguise(pr.id)
                    val optItem = { o: app.unbraid.data.Opt ->
                        val v = setup.opt(pr.id, o.key)
                        val idle = disguiseIdle(o.key, disguiseMode)
                        // The value stays as it is; the row says why it no longer applies, and takes no taps.
                        val sub = if (idle) "Not used while Disguise is on" else null
                        if (o.choices.isEmpty()) Item(o.label, sub ?: o.sub, { ui.setOpt(pr.id, o.key, if (v == "on") "off" else "on"); Unit }.takeUnless { idle }, checked = v == "on") { Toggle(v == "on", enabled = !idle) }
                        else Item(o.label, sub ?: o.choices.firstOrNull { it.first == v }?.second ?: v?.takeIf(o::allows)?.let { "UDP $it" } ?: o.sub, { dialog = "opt:${pr.id}:${o.key}" }.takeUnless { idle }) { Chevron() }
                    }
                    // Every provider's own blocking under one name and in one place; unbraid's filter on VPN routes replaces it
                    // (shown off, the choice kept). Without a switch, the row opens the provider's blocking page or Protection.
                    val on = protect != null && setup.opt(pr.id, app.unbraid.data.PROTECT) == "on" && !customDns
                    val blocking = when {
                        protect != null -> Item("${pr.name} blocking", if (customDns) "Off while $APP's filter is on for VPN routes" else "${protect.label}: ${protect.sub.replaceFirstChar(Char::lowercase)}",
                            { ui.setOpt(pr.id, app.unbraid.data.PROTECT, if (on) "off" else "on"); Unit }.takeUnless { customDns }, checked = on, icon = Icons.shield) { Toggle(on, enabled = !customDns) }
                        else -> pr.blockingUrl?.takeUnless { customDns }.let { u ->
                            Item("${pr.name} blocking", if (customDns) "$APP's filter is on for VPN routes" else pr.blockingNote, { if (u != null) context.openUrl(u) else go("dns") }, icon = Icons.shield) {
                                if (u != null) Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) else Chevron()
                            }
                        }
                    }
                    val shownOpts = opts.filter { it.key != app.unbraid.data.PROTECT }
                    val off = if (offerDisguiseOff(pr.id, disguiseMode, shownOpts))
                        Item("Turn Disguise off", "Use WireGuard without V2Ray on all IVPN routes.",
                            { ui.setOpt(pr.id, DISGUISE_OPT, "off") }, cta = true) else null
                    group("${pr.name} settings", listOfNotNull(blocking, off) + shownOpts.filter { !it.advanced }.map(optItem))
                    if (routes.isNotEmpty()) group("Used by", routes.map { r ->
                        val apps = setup.apps.count { it.value == r.id }
                        val sites = app.unbraid.data.Sites.applied(setup, reported = vpn.tsSuffix).count { it.value == r.id }
                        val lists = setup.rules.count { it.on && it.to == r.id }
                        val default = r.id == setup.defaultRoute
                        val uses = if (default && sites + lists == 0) null else usesLabel(if (default) 0 else apps, sites, lists = lists)
                        // A route that turned the provider's blocking on or off for itself says so.
                        val own = r.filter?.takeIf { protect != null }?.let { "${protect!!.label} ${if (it) "on" else "off"} here" }
                        Item(r.name, listOfNotNull("Default route".takeIf { default }, uses, vpn.servers[r.id]?.name, disguiseLabel(disguiseMode), own).joinToString(" · ")) { RouteMark(r.code, Ink.route(r.hue), Modifier.clearAndSetSemantics {}, hops = r.hops) }
                    })
                    val adv = shownOpts.filter { it.advanced }
                    // How the key was made, read from its config, and where configs are managed: shown, never changed here.
                    val facts = pr.facts(acc)
                    advanced(advOpen, { advOpen = !advOpen },
                        (adv.map { o -> setup.opt(pr.id, o.key).let { v -> "${o.label}: ${o.choices.firstOrNull { it.first == v }?.second ?: v}" } } + listOfNotNull(facts?.let { "Set in your config: ${it.ifEmpty { "not known" }}" })).joinToString(" · "),
                        adv.map(optItem) + listOfNotNull(
                            facts?.let { Item("Set in your config", it.ifEmpty { "Not known: sign in with the whole .conf to see them" }) },
                            pr.configHelp?.let { (text, url) -> Item("In your ${pr.name} account", text, { context.openUrl(url) }) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) } },
                        ))
                    group(null, listOf(Item("Sign out of ${pr.name}", when {
                        accounts.size == 1 && setup.servers.isEmpty() && setup.routes.none { it.imported } && !home.tailscale && !home.netbird && !home.netbirdReady && home.wg == null && home.nbHost == null && home.tsAuthKey == null && !app.unbraid.Unbraid.store.tsStored && tsName == null -> "It's your only connection: you'll be back at sign-in"
                        routes.isEmpty() -> "No route uses it"
                        else -> "Apps on its routes are blocked until you sign in again or move them; other routes keep running"
                    }, { dialog = "signout:${pr.id}" }, danger = true)))
                }
            }

            p == "tailscale" -> Page("Tailscale", back) {
                notice(ui, notice)
                if (tsSlow && tsKeyStuck && !tsWaited) item(key = "tsslow") {
                    Column(Modifier.padding(start = 24.dp, end = Gutter, top = 8.dp)) {
                        Text("Sign-in hasn't finished. The key may have expired or been used already. If it is new, check your connection and the server address.", style = Type.caption, color = Ink.accent)
                        Row { Secondary("Keep waiting", { tsWaited = true }); Secondary("Use another key", { tsKeyOpened = true; dialog = "tskey" }) }
                    }
                }
                group(null, listOfNotNull(
                    Item("Reach your tailnet", when {
                        home.tailscale -> tsStatus
                        setup.tsExit != null -> "Off · Tailscale still runs for your exit-node route"
                        tsShown == null && vpn.tsState != "NeedsMachineAuth" -> "Turn on to sign in by browser or auth key."
                        else -> "From apps routed through unbraid"
                    }, { setTailscale(!home.tailscale) }, checked = home.tailscale, icon = Icons.hub) { Toggle(home.tailscale) },
                ) + when {
                    !setup.tailscale -> emptyList()
                    // Signed in: one row says how and where. Changing either is a sign-out first (its caption says so).
                    tsShown != null -> tsSignedIn(tsShown, home.tsControlUrl).let { (t, sub) -> listOf(Item(t, sub, icon = Icons.vpnKey)) }
                    // Signed in, waiting for the server's approval: nothing to do on the phone.
                    vpn.phase == Phase.On && vpn.tsState == "NeedsMachineAuth" -> emptyList()
                    else -> listOf(
                        Item("Server", tsServerName(home.tsControlUrl), { dialog = "tsserver" }, icon = Icons.dns) { Chevron() },
                        Item(if (home.tsControlUrl == null) "Sign in with your browser" else "Open registration page",
                            tsBrowserSub(home.tsControlUrl, vpn.phase != Phase.On, tsWant), cta = true, onClick = {
                                val url = vpn.tsLoginUrl
                                if (url == null && tsLetOut != null) return@Item // its new link is on the way and opens by itself
                                // With a saved key just forgotten, the engine brings a fresh link: wait for that one.
                                tsOldLink = url.takeIf { home.tsAuthKey != null }
                                ui.forgetTsKey()
                                if (url != null && tsOldLink == null) tsLogin(url) else { tsWant = true; if (vpn.phase == Phase.Off || vpn.phase == Phase.Paused) connect() }
                            }) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) },
                        Item("Sign in with an auth key", if (home.tsAuthKey != null && vpn.phase != Phase.On) "Key saved · tap to use another one" else "No browser: paste a key",
                            { tsKeyOpened = true; dialog = "tskey" }, icon = Icons.vpnKey) { Chevron() },
                    )
                } + listOfNotNull(
                    // Chosen before signing in too: it is what the tailnet shows once this phone joins it.
                    (Item("This phone's name", "${tsName ?: "unbraid"} · the name it asks your tailnet for", { dialog = "tsname" }, icon = Icons.edit) { Chevron() }).takeIf { setup.tailscale },
                    Item("Devices", devicesSub(tsDir, vpn.phase == Phase.On), { go("tsdevices") }, icon = Icons.phone) { Chevron() }
                        .takeIf { setup.tailscale && tsShown != null },
                    Item("Local names", localNamesSummary(setup, vpn), { go("localnames") }, icon = Icons.lan) { Chevron() }.takeIf { setup.tailscale },
                    Item("Home subnets", home.subnets.joinToString(", ").ifEmpty { "None" }, { dialog = "subnets" }, info = SUBNETS_INFO) { Chevron() },
                ))
                if (vpn.tsState != "NeedsMachineAuth") tsSignInExitNote(setup.tsExit != null, tsShown != null, tsLetOut != null)?.let { (line, info) -> if (info == null) caption(line) else note(line, info) }
                taildropRow(home.tailscale, setup.tsExit != null, tsShown != null, taildrop.choice, taildropFailed, shareOff = tsDir?.canShareFiles == false)?.let { r ->
                    group("Files", listOf(Item("Send and receive files", r.sub, { ui.setTaildrop(!r.checked) }.takeIf { r.enabled }, checked = r.checked, icon = Icons.file) { Toggle(r.checked, enabled = r.enabled) }))
                }
                inboundRow(home.tailscale, setup.tsExit != null, tsShown != null, inbound, vpn.refused == setup.hashCode())?.let { r ->
                    val address = inboundOpen.takeIf { r.open }
                    group(INBOUND, listOfNotNull(
                        Item(INBOUND_SWITCH, r.sub, { if (r.checked) ui.setInbound(false) else { dialog = "inbound" } }.takeIf { r.enabled }, checked = r.checked, icon = Icons.input) { Toggle(r.checked, enabled = r.enabled) },
                        address?.let { Item(it, "This phone's tailnet address · tap to copy", { copy(context, "Address", it) }, icon = Icons.copy, mono = true) },
                        Item(INBOUND_HELP, null, { dialog = "inboundhelp" }, icon = Icons.info) { Chevron() },
                    ))
                    item { ExperimentalMark(inboundInfo(address), Modifier.padding(start = 16.dp)) }
                    if (address != null) caption(INBOUND_ADDRESS)
                }
                if (setup.tailscale && tsShown == null && vpn.tsState != "NeedsMachineAuth") note("Headscale? Change server first", HEADSCALE_INFO)
                if (setup.tailscale && vpn.tsExitNodes.isNotEmpty()) group("Exit nodes", vpn.tsExitNodes.sortedByDescending { it.online }.map { n ->
                    val used = setup.routes.count { it.tsExit == n.ip }
                    Item(n.name, "${if (n.online) "Online" else "Offline"} · ${if (used == 0) "not used" else "used by $used ${if (used == 1) "route" else "routes"}"}")
                })
                if (setup.tailscale) caption("Pick an exit node for a route in Routes.")
                // A Headscale server can name any domain: its devices' names answer apps only once the user allows that suffix.
                val sfx = tsDeviceDomain(home, vpn)
                if (sfx != null) advanced(advOpen, { advOpen = !advOpen }, nbDomainSummary(sfx, home.tsSuffixAllowed == sfx), listOfNotNull(
                    sfx.let { d ->
                        val on = home.tsSuffixAllowed == d
                        Item("Device names under $d", nbDomainSub(d, on, "your server"),
                            { ui.setHome { it.copy(tsSuffixAllowed = if (on) null else d) } }, checked = on) { Toggle(on) }
                    },
                ))
                // Whatever the sign-in's state, and also with Tailscale off while its node is still kept on the phone.
                if (setup.tailscale || tsStored) group(null, listOf(ui.signOutTailscaleRefused().let { no -> Item("Sign out of Tailscale", no?.text ?: "Its exit routes are removed; their apps follow the default route. Sign out to change the server or how you sign in.", { dialog = "tsout" }.takeIf { no == null }, danger = true) }))
            }

            p == "tsdevices" -> Page("Devices", back, over = "Tailscale") {
                devicesPage(tsDir, devicesWait(vpn.phase, vpn.tsState), devicesQuery, { devicesQuery = it }, connect) { devicesOpen = it.id }
            }

            p == "netbird" -> Page("NetBird", back) {
                item { ExperimentalMark(NB_INFO, Modifier.padding(start = 16.dp)) }
                notice(ui, notice)
                val nb = vpn.nb
                val failed = nb?.state == "failed" || home.nbLoginRefused(nb) // the refusal outlives the connection it came on
                val wait = nbSign?.takeIf { it.waiting }
                val code = wait?.takeIf { it.page != null && it.code.isNotEmpty() } // large, on its own card
                group(null, listOfNotNull(
                    Item("Reach your NetBird network", if (home.netbird || failed) nbStatus else if (setup.nbExit != null && home.netbirdReady) "Off · NetBird still runs for your exit-node route" else "Peers and their networks, from apps routed through $APP",
                        { setNetbird(!home.netbird) }, checked = home.netbird, icon = Icons.hub) { Toggle(home.netbird) }.takeIf { home.netbird || home.netbirdReady },
                ) + when {
                    code != null -> emptyList()
                    wait != null -> listOf(
                        if (wait.page == null) Item("Getting the sign-in page…", nbServerName(home.nbManagementUrl), icon = Icons.vpnKey)
                        else Item("Waiting for your browser", (if (home.nbSignInApp == null) "" else "This browser connects directly until then. ") + "Tap to open it again", { nbLogin(wait.page) }, cta = true, icon = Icons.vpnKey) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) },
                        Item("Cancel sign-in", null, { NbSignIn.cancel() }),
                    )
                    // Its server no longer takes this phone, or never did (a wrong key): the same phone signs in there again.
                    !home.netbirdReady || home.nbNew || failed -> listOfNotNull(
                        nbSignedIn(setup).let { (t, sub) -> Item(t, sub, icon = Icons.vpnKey) }.takeIf { home.nbSetupKey != null && nb?.state != "failed" },
                        Item("Server", nbServerName(home.nbManagementUrl), { dialog = "nbserver" }.takeIf { !home.netbirdReady || home.nbNew }, icon = Icons.dns, trailing = if (home.netbirdReady && !home.nbNew) null else ({ Chevron() })),
                        Item(if (home.netbirdReady && !home.nbNew) "Sign in again with your browser" else "Sign in with your browser", nbSign?.error ?: "Opens the sign-in page of ${nbServerName(home.nbManagementUrl)}", { signInNetbird() }, cta = true, icon = Icons.phone) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) },
                        Item(if (home.netbirdReady) "Use another setup key" else "Sign in with a setup key", "No browser: paste a key", { tsKeyOpened = true; dialog = "nbkey" }, icon = Icons.vpnKey) { Chevron() }.takeIf { home.nbBrowserSignIn == null },
                        Item("This phone's name", "${home.nbHost ?: "unbraid"} · the name it gets in your NetBird network", { dialog = "nbname" }, icon = Icons.edit) { Chevron() }.takeIf { !home.netbirdReady || home.nbNew },
                    )
                    else -> nbSignedIn(setup).let { (t, sub) -> listOfNotNull(
                        Item(t, sub, icon = Icons.vpnKey),
                        Item("Devices", devicesSub(nbDir, vpn.phase == Phase.On, "NetBird", "connected"), { go("nbdevices") }, icon = Icons.phone) { Chevron() }.takeIf { setup.netbird },
                    ) }
                } + listOfNotNull(
                    Item("Local names", localNamesSummary(setup, vpn), { go("localnames") }, icon = Icons.lan) { Chevron() }.takeIf { home.netbirdReady },
                ))
                if (code != null) {
                    item {
                        Column(Modifier.padding(horizontal = Gutter).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink.hero).padding(20.dp).semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("SIGN-IN CODE", style = Type.overline, color = Ink.dim)
                            Text(code.code, style = Type.code.copy(fontSize = 32.sp, lineHeight = 40.sp, letterSpacing = 2.sp), color = Ink.text)
                            Text(nbCodeNote(home.nbSignInApp != null), style = Type.sub, color = Ink.dim)
                        }
                    }
                    group(null, listOf(
                        Item("Open the page again", null, { code.page?.let { nbLogin(it) } }, cta = true) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) },
                        Item("Cancel sign-in", null, { NbSignIn.cancel() }),
                    ))
                }
                // A self-hosted server can name any domain: its devices' names answer apps only once the user allows it.
                val domains = nbDeviceDomains(home, vpn, nbSaved)
                if (domains.isNotEmpty() && home.netbirdReady) {
                    advanced(advOpen, { advOpen = !advOpen }, nbDomainSummary(domains.first(), home.nbSuffixAllowed == domains.first()), domains.map { domain ->
                        val on = home.nbSuffixAllowed == domain
                        Item("Device names under $domain", nbDomainSub(domain, on, active = home.netbird), { ui.setHome { it.copy(nbSuffixAllowed = if (on) null else domain) } }, checked = on) { Toggle(on) }
                    })
                }
                nb?.exitNodes?.takeIf { it.isNotEmpty() }?.let { nodes -> group("Exit nodes", nodes.map { n ->
                    val used = setup.routes.count { it.nbExit == n.id }
                    Item(n.label, "${if (n.online) "Connected" else "Not connected"} · ${if (n.id == n.label) "" else "${n.id} · "}${if (used == 0) "not used" else "used by $used ${if (used == 1) "route" else "routes"}"}")
                }) }
                val leave: () -> Unit = { if (home.netbirdReady || setup.nbRouteIds.isNotEmpty()) { dialog = "nbout" } else { ui.signOutNetbird() } }
                if (home.netbird || home.netbirdReady) group(null, listOf(ui.signOutNetbirdRefused().let { no ->
                    Item(if (home.netbirdReady) "Sign out of NetBird" else "Stop using NetBird", no?.text ?: if (home.netbirdReady) "Its exit routes are removed; their apps follow the default route." + (if (home.nbNew) "" else " Sign out to change the server or this phone's name.") else "Not signed in",
                        leave.takeIf { no == null }, danger = true)
                }))
            }

            p == "nbdevices" -> Page("Devices", back, over = "NetBird") {
                devicesPage(nbDir, nbDevicesWait(home.netbirdReady && !home.nbLoginRefused(vpn.nb), vpn.phase, vpn.nb), nbQuery, { nbQuery = it }, connect, "Connects on first use" to NB_LINK_INFO) { nbOpen = it.id }
            }

            p == "local" -> {
                val trustedRow = home.wg?.let {
                    trustedWifiRow(TrustedWifiInput(
                        on = home.pauseOnWifi,
                        trusted = home.trustedWifi,
                        fine = wifiChecks.first,
                        background = wifiChecks.second,
                        locationOn = wifiChecks.third,
                        showLocalNetwork = showLan,
                        localNetwork = !showLan || !needsLan,
                        vpnOn = vpn.phase == Phase.On,
                        wifiStatus = wifiStatus,
                        mobile = net?.kind == app.unbraid.data.MOBILE,
                    ))
                }
                Page("Local & home access", back) {
                    notice(ui, notice)
                    group("This network", listOfNotNull(
                        Item("Local network bypasses the VPN", if (prefs.lan) "On · allows local access" else "Off", { ui.setPrefs { it.copy(lan = !it.lan) } }, checked = prefs.lan, info = LAN_INFO) { Toggle(prefs.lan) },
                        // For apps on Block, where the local network bypasses the VPN: whether it is cut off for them too.
                        Item(BLOCK_LAN, blockLanLine(prefs.blockLan, vpn.lockdown), { ui.setPrefs { it.copy(blockLan = !it.blockLan) } }, checked = prefs.blockLan, info = blockLanInfo(prefs.blockLan, vpn.lockdown)) { Toggle(prefs.blockLan) }.takeIf { prefs.lan },
                        Item(
                            "Allow Nearby devices",
                            nearbyReason(setup, vpn.lockdown, settings = true),
                            { askLanNow() }, cta = true,
                        ) { Chevron() }.takeIf { needsLan },
                    ))
                    group("Home, from anywhere", listOfNotNull(
                        Item("Through Tailscale", tailscaleHomeSub(if (home.tailscale) tsStatus else "Off", home.subnets.size), { go("tailscale") }, icon = Icons.hub) { Chevron() },
                        Item("Through NetBird", if (home.netbird) nbStatus else "Off", { go("netbird") }, icon = Icons.hub) { Chevron() },
                        Item("Home ${home.wg?.protocol ?: "WireGuard"} tunnel", home.wg?.let { "${it.name} · ${it.endpoint}" } ?: "Not set up · import your router's .conf", { context.openSystemScreen(NO_FILE_PICKER) { pickConfig.launch(arrayOf("*/*")) } }, icon = Icons.tunnel) {
                            if (home.wg != null) Secondary("Remove", { dialog = "wgremove" }, color = Ink.bad) else Chevron()
                        },
                        trustedRow?.let { (sub, problem) ->
                            Item("Pause on trusted Wi-Fi", sub, { go("trustedwifi") }, cta = problem, icon = WifiIcons.wifi) { Chevron() }
                        },
                    ))
                    wgError?.let { e -> item { Text(e, style = Type.caption, color = Ink.bad, modifier = Modifier.padding(start = 24.dp, end = Gutter, top = 8.dp)) } }
                }
            }

            p == "trustedwifi" -> {
                if (home.wg == null) { LaunchedEffect(Unit) { back() }; return@AnimatedContent }
                TrustedWifiPage(
                    ui = ui,
                    home = home,
                    vpnOn = vpn.phase == Phase.On,
                    vpnNet = net,
                    wifiStatus = wifiStatus,
                    checks = wifiChecks,
                    checkTick = lanCheck,
                    showLocalNetwork = showLan,
                    localNetwork = !showLan || !needsLan,
                    onAskLocalNetwork = { askLanNow() },
                    onRecheck = { lanCheck++; UnbraidVpn.refreshFlags(context) },
                    onBack = back,
                )
            }

            p == "wifiprofiles" -> WifiProfilesPage(
                ui = ui,
                perWifi = setup.perWifi,
                checks = wifiProfileChecks,
                onRecheck = { lanCheck++; UnbraidVpn.refreshFlags(context) },
                onBack = back,
            )

            p == "wificalling" -> WifiCallingPage(ui, setup, vpn.tsSuffix, back)

            p == "localnames" -> LocalNamesPage(
                ui, setup, vpn, tsStored, privateDns,
                // Back goes where the page was opened from: Protection, Tailscale or NetBird.
                over = when (stack.getOrNull(stack.size - 2)) { "tailscale" -> "Tailscale"; "netbird" -> "NetBird"; else -> "Protection" },
                onBack = back, onHome = { go("local") },
            )

            p == "behaviour" -> Page("VPN behaviour", back) {
                notice(ui, notice)
                item {
                    Column(Modifier.padding(horizontal = Gutter).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink.hero).padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        val done = listOf(vpn.alwaysOn, vpn.lockdown).count { it }
                        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) { // at large text the state goes below, not over the label
                            Text("LEAK-PROOF", style = Type.overline, color = Ink.dim)
                            Text(if (!running) "CONNECT TO CHECK" else "$done OF 2", style = Type.code, color = if (!running) Ink.dim else if (done == 2) Ink.good else Ink.accent)
                        }
                        Text(if (setup.usesProxy) "Android blocking stops local proxy routes" else "Set in Android", style = Type.body.copy(fontWeight = FontWeight.Normal), color = Ink.text)
                        FlagRow(Icons.power, "Always-on VPN", "Starts with the phone", vpn.alwaysOn.takeIf { running })
                        FlagRow(Icons.block, "Block connections without VPN", "If on: no internet without $APP", vpn.lockdown.takeIf { running })
                        InfoNote("Not for Private Space, work apps or hotspot devices", SCOPE_INFO)
                        Primary("Open Android VPN settings", vpnSettings)
                    }
                }
                val blocks = vpn.phase == Phase.On && vpn.lockdown // only Android's own word counts, and paused it says nothing
                note(if (blocks) "Blocking is on" else "Apps can bypass the VPN", BLOCKING_INFO, warn = !blocks)
                group("Ping", listOf(Item(DIRECT_PING, directPingSub(prefs.directPing), { ui.setPrefs { it.copy(directPing = !it.directPing) } }, checked = prefs.directPing, info = directPingInfo(prefs.directPing)) { Toggle(prefs.directPing) }))
            }

            p == "dns" -> Page("Protection", back) {
                notice(ui, notice)
                // Each filter once, alphabetical, with what it blocks in its own words; none is suggested.
                group("unbraid's filter", listOf(
                    Item("None", "Each provider's own blocking, set on its page. Direct apps use the phone's DNS", { setFilter { it.copy(id = null) } }, selected = filter.id == null) { Radio(filter.id == null) },
                ) + app.unbraid.data.Filters.all.map { d ->
                    val on = filter.id == d.id
                    Item(d.name, d.blocks + if (d.id == "nextdns") " · profile ${if (on) filter.value.ifBlank { "not set" } else "needed"}" else "",
                        { if (d.id == "nextdns") dialog = "filter:nextdns" else setFilter { filterChosen(it, d.id) } }, selected = on) { Radio(on) }
                } + Item("Own DNS server", if (filter.id == app.unbraid.data.Filters.OWN) ownDnsSub(setup, vpn.tsSuffix, vpn.nb?.takeIf { it.networks.all.isNotEmpty() } ?: nbSaved) else "https://… (DNS over HTTPS) or tls://… (DNS over TLS)",
                    { dialog = "filter:own" }, selected = filter.id == app.unbraid.data.Filters.OWN) { Radio(filter.id == app.unbraid.data.Filters.OWN) })
                if (filterDns != null) {
                    // Your own server at home is asked through the home tunnel, whatever the route.
                    val atHome = filter.id == app.unbraid.data.Filters.OWN && " · through " in ownDnsSub(setup, vpn.tsSuffix, vpn.nb?.takeIf { it.networks.all.isNotEmpty() } ?: nbSaved)
                    val providers = signedIn.mapNotNull { pr -> pr.protection?.takeIf { setup.opt(pr.id, app.unbraid.data.PROTECT) == "on" }?.label }
                    group("Where it applies", listOf(
                        Item("VPN routes", if (filter.routes) "Replaces each provider's own blocking" + (if (providers.isNotEmpty()) " (${providers.joinToString()})" else "")
                            else "Off · each route uses its provider's own DNS and blocking", { setFilter { it.copy(routes = !it.routes) } }, checked = filter.routes) { Toggle(filter.routes) },
                        Item("Direct traffic through $APP", "Filters apps using Direct by default", { setFilter { it.copy(direct = !it.direct) } }, checked = filter.direct, info = DIRECT_FILTER_INFO) { Toggle(filter.direct) },
                    ), info = FILTER_ROUTES_INFO.takeIf { filter.routes && !atHome })
                    group("Apps set to Direct", listOf(
                        Item("Outside $APP", "Uses the phone's DNS", { setFilter { it.copy(directApps = false) } }, selected = !filter.directApps) { Radio(!filter.directApps) },
                        Item("Through $APP", "Use this DNS filter. $DIRECT_RULES",
                            { setFilter { it.copy(directApps = true) } }, selected = filter.directApps) { Radio(filter.directApps) },
                    ), info = DIRECT_DNS_INFO)
                    if (filter.directApps) note("Apps can see the VPN", SEEN_INFO)
                    if (vpn.lockdown && running) note("Android keeps Direct apps in $APP", KEPT_IN_INFO) else caption("Each Direct app can be set on its own in Apps.")
                    filterDns.privateDns?.takeIf { !filter.directApps }?.let { host ->
                        group(null, listOf(Item("Private DNS for apps outside $APP", "Would change DNS for every app", info = otherDnsInfo(host), onClick = {
                            context.getSystemService(android.content.ClipboardManager::class.java)?.setPrimaryClip(android.content.ClipData.newPlainText("Private DNS", host))
                            start(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                        }) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) }))
                    }
                }
                privateDns?.let { item { PrivateDnsNote(it) } }
                // The user's own local names, last: names only the home network answers.
                group(null, listOf(Item("Local names", localNamesSummary(setup, vpn), { go("localnames") }) { Chevron() }))
            }

            p == "stats" -> Page("Statistics", back) {
                notice(ui, notice)
                group(null, listOfNotNull(
                    Item("Record usage statistics", if (prefs.stats) "On this phone only" else "History stays here when recording stops", { if (prefs.stats) ui.setStats(false) else dialog = "statsConsent" }, checked = prefs.stats, info = HISTORY_INFO) { Toggle(prefs.stats) },
                    Item("Saved history", "${"%.1f".format(statsSize / 1e6)} MB · hourly for 9 days, daily for 400 days", null).takeIf { statsSize > 0 },
                    Item("Delete saved history", "Erase everything recorded so far", { dialog = "statsDelete" }, danger = true) { Icon(Icons.deleteForever, null, Modifier.size(24.dp), tint = Ink.bad) }.takeIf { statsSize > 0 },
                ))
            }

            p == "legal" -> Page("Legal", back) {
                val link = @Composable { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) }
                group(null, listOf(
                    Item("Licence", "GNU GPL v3.0 or later: free to use, share and change. No warranty.", { go("notices") }, icon = Icons.file) { Chevron() },
                    Item("Source code", SOURCE.removePrefix("https://"), { context.openUrl(SOURCE) }, trailing = link),
                    Item("Terms of use", TERMS_URL.removePrefix("https://"), { context.openUrl(TERMS_URL) }, trailing = link),
                    Item("Privacy policy", PRIVACY.removePrefix("https://"), { context.openUrl(PRIVACY) }, trailing = link),
                ))
                group("Built with", credits.map { (name, sub) -> Item(name, sub) } + Item("All licence texts", "In full, as the licences require", { go("notices") }) { Chevron() })
                caption(TRADEMARKS)
            }

            p == "notices" -> {
                // The texts are long (about 200 KB): read and reflowed off the main thread, one item per notice (title, text).
                val notices by androidx.compose.runtime.produceState(emptyList<Pair<String, String>>()) {
                    value = withContext(Dispatchers.IO) {
                        context.assets.open("notices.txt").bufferedReader().use { it.readText() }.split("\n=== ").map { n ->
                            // Reflow each paragraph to the screen, keeping list items apart.
                            n.removePrefix("=== ").let { it.substringBefore('\n') to it.substringAfter('\n').trim().replace(rewrap, " ") }
                        }
                    }
                }
                Page("Licences", back, over = "Legal") {
                    notices.forEach { (title, text) ->
                        item {
                            SectionLabel(title)
                            Text(text, style = Type.caption, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp))
                        }
                    }
                }
            }

            p == "backup" -> Page("Backup and restore", back) {
                notice(ui, notice)
                group(null, listOf(
                    Item("Back up settings", "Passphrase-locked file", { ui.backup.startSave() }) { Chevron() },
                    Item("Restore settings", "Replaces this setup", { ui.backup.startRestore() }) { Chevron() },
                ))
                note("Sign-ins aren't saved", BACKUP_INFO)
            }

            p == "about" -> Page("About & support", back) {
                notice(ui, notice)
                // Play build: tips through Play Billing (Play allows no other way to take money, nor links to one).
                // GitHub build: a plain link to the donation page.
                val jar = ui.tips
                group(null, listOf(
                    Item("Take the tour", "How $APP works, in ${TourStop.entries.size} stops", tour, icon = Icons.routes) { Chevron() },
                    Item("$WORDMARK ${BuildConfig.VERSION_NAME}", "sing-box 1.14 · GPL-3.0", icon = Icons.info),
                    Item("Privacy policy", "No analytics, no account with us", { context.openUrl(PRIVACY) }) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) },
                    Item("Terms of use", TERMS_URL.removePrefix("https://"), { context.openUrl(TERMS_URL) }) { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) },
                ))
                if (BuildConfig.UPDATE_CHECK) {
                    val newer = app.unbraid.data.Updates.newer(updates, BuildConfig.VERSION_CODE)
                    // Only a release the app has really read says what is newest; otherwise just the installed version.
                    val line = newer?.let { "Version ${it.versionName} is out" } ?: if (updates.latest != null) "You have the latest version" else "Version ${BuildConfig.VERSION_NAME}"
                    group(null, listOfNotNull(
                        Item("Updates", line, newer?.let { { context.openUrl(app.unbraid.data.Updates.DOWNLOAD) } },
                            trailing = newer?.let { { Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim) } }).takeIf { updates.enabled },
                        Item("Check for updates", "About once a day",
                            { ui.setUpdateCheck(!updates.enabled) }, checked = updates.enabled) { Toggle(updates.enabled) },
                    ))
                    note("The check bypasses your VPN", UPDATE_INFO, warn = true)
                }
                group("Support", listOf(
                    when {
                        jar == null && Tips.sponsors != null -> Item("Free and open source", "Made by one person. A donation helps keep it going.", { context.openUrl(Tips.sponsors) }) {
                            Icon(Icons.external, null, Modifier.size(20.dp), tint = Ink.dim)
                        }
                        jar == null || tips.isEmpty() -> Item("Free and open source", "Made by one person in spare time.")
                        else -> Item("Support $APP", if (thanked) "Thank you for the tip!" else "Free and made by one person. A tip keeps it going.")
                    },
                    Item("Copy a report", "For bug reports. No keys, accounts, addresses or app names.", { ui.copyReport() }),
                ))
                if (jar != null && tips.isNotEmpty()) item {
                    Row(Modifier.padding(horizontal = Gutter, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        tips.forEach { t ->
                            Box(
                                Modifier.weight(1f).height(48.dp).clip(RoundedCornerShape(24.dp)).background(Ink.surfaceTop)
                                    .tap({ activity?.let { jar.buy(it, t.id) } }, "Tip ${t.price}"),
                                contentAlignment = Alignment.Center,
                            ) { Text(t.price, style = Type.title, color = Ink.text) }
                        }
                    }
                }
                caption("A report lists your phone model, Android version, the providers and countries you use, and app counts.")
            }
        }
    }

    when (dialog) {
        "filter:nextdns", "filter:own" -> {
            val own = dialog == "filter:own"
            var text by rememberSaveable { mutableStateOf(filter.value.takeIf { filter.id == if (own) app.unbraid.data.Filters.OWN else "nextdns" }.orEmpty()) }
            val ok = if (own) app.unbraid.data.Filters.own(text) != null else app.unbraid.data.Filter("nextdns", text).server() != null
            Prompt(if (own) "Own DNS server" else "NextDNS profile", "Save", { dialog = null; setFilter { filterChosen(it, if (own) app.unbraid.data.Filters.OWN else "nextdns", text.trim()) } }, { dialog = null }, enabled = ok) {
                Text(if (own) "A DNS over HTTPS address (https://dns.example.com/dns-query), DNS over TLS (tls://dns.example.com), or a plain IPv4 address, which isn't encrypted. A server on your tailnet, NetBird network or home tunnel is reached through it." else "The ID of your profile, as on my.nextdns.io (6 characters).", style = Type.sub)
                DialogField(text, { text = it.take(200) }, if (own) "Server" else "Profile ID", if (own) "https://dns.example.com/dns-query" else "abc123")
            }
        }
        "wgremove" -> Prompt("Remove the home tunnel?", "Remove", { dialog = null; wgError = null; ui.setHome { it.copy(wg = null) } }, { dialog = null }, danger = true) {
            Text("$APP forgets this tunnel's config and key. To use it again you need your router's .conf file.", style = Type.sub)
        }
        "tsout" -> Prompt("Sign out of Tailscale?", "Sign out", { dialog = null; ui.signOutTailscale()?.let { ui.notice.value = it.text } }, { dialog = null }, danger = true) {
            val runs = app.unbraid.vpn.signOutStopsVpn(setup.tailscale, vpn.tsRouting) && vpn.phase != Phase.Off
            val stays = app.unbraid.vpn.signOutKeepsVpn(vpn.phase, withoutTailscale(setup))
            Text(tsSignOutText(runs && !stays, vpn.lockdown.takeUnless { vpn.phase == Phase.Connecting }, restarts = runs && stays), style = Type.sub)
            listsLose(setup.removedListCount(setup.tsRouteIds))?.let { Text(it, style = Type.sub) }
        }
        // Asked for a phone that can turn it on: a sign-out meanwhile takes the question away.
        "inbound" -> if (page == "tailscale" && home.tailscale && tsShown != null) InboundSheet({ dialog = null; ui.setInbound(true) }, { dialog = null }) else LaunchedEffect(Unit) { dialog = null }
        "inboundhelp" -> InboundHelp { dialog = null }
        "tsserver", "tsserver-own" -> {
            var own by rememberSaveable { mutableStateOf(home.tsControlUrl != null || dialog == "tsserver-own") }
            var url by rememberSaveable { mutableStateOf(home.tsControlUrl.orEmpty()) }
            val ok = !own || app.unbraid.vpn.TsLogin.control(url) != null
            Prompt("Server", "Save", { dialog = null; ui.setTailscaleServer(url.trim().takeIf { own }, null)?.let { ui.notice.value = it.text } }, { dialog = null }, enabled = ok) {
                ServerChoice(own, { own = it }, url, { url = it }, ok, "Tailscale", "Headscale or another compatible server", "https://headscale.example.com")
                if (home.tsAuthKey != null && !app.unbraid.vpn.TsLogin.sameServer(url.trim().takeIf { own }, home.tsControlUrl)) Text("Changing the server forgets the key you saved.", style = Type.caption, color = Ink.accent)
                if (tsServerDropsRoutes(url.trim().takeIf { own }, home, tsStored, setup.tsRouteIds)) Text(listOfNotNull("Routes through the old server's exit nodes are removed; their apps follow the default route.", listsLose(setup.removedListCount(setup.tsRouteIds))).joinToString(" "), style = Type.caption, color = Ink.accent)
            }
        }
        "tskey" -> if (!tsKeyOpened) LaunchedEffect(Unit) { dialog = null } else {
            var key by remember { mutableStateOf("") }
            val off = vpn.phase != Phase.On
            val validServer = home.tsControlUrl?.let { app.unbraid.vpn.TsLogin.control(it) != null } ?: true
            Prompt("Sign in with an auth key", if (off) "Save key" else "Sign in", {
                dialog = null; ui.setTailscaleServer(home.tsControlUrl, key.trim())
            }, { dialog = null }, enabled = key.isNotBlank() && validServer, secure = true) {
                if (!validServer) Text(app.unbraid.vpn.TsLogin.CONTROL_ERROR, style = Type.sub, color = Ink.bad)
                Text("Signs in to ${tsServerName(home.tsControlUrl)}." + if (off) " $APP is off, so the key is saved and used when it connects." else "", style = Type.sub)
                DialogField(key, { key = it }, "Auth key", "Paste the key", secret = true)
                Text("Where to get one: Tailscale admin console › Settings › Keys. On your own server, ask whoever runs it. A single-use key is enough.", style = Type.caption, color = Ink.dim)
                Text("For a personal phone, use a key without a tag, and not Ephemeral. A tagged key can limit which devices and exit nodes this phone can use. An ephemeral one is removed whenever the phone goes offline.", style = Type.caption, color = Ink.accent)
            }
        }
        "tsname" -> {
            var text by rememberSaveable { mutableStateOf(tsName.orEmpty()) }
            val name = app.unbraid.vpn.TsLogin.phoneName(text)
            Prompt("This phone's name", "Save", { dialog = null; ui.setTsName(name) }, { dialog = null }, enabled = name != null) {
                DialogField(text, { text = it.take(63) }, "Name", "e.g. my-phone")
                if (name == null && text.isNotBlank()) Text("Letters, digits and hyphens, up to 63", style = Type.caption, color = Ink.bad)
                Text("Shown in your tailnet. If an admin renamed this phone in Tailscale, that name stays. Changing it reconnects Tailscale for a moment.", style = Type.caption, color = Ink.dim)
                if (tsName != null) Secondary("Use unbraid", { dialog = null; ui.setTsName(null) })
            }
        }
        "nbout" -> Prompt(if (home.netbirdReady) "Sign out of NetBird?" else "Stop using NetBird?", if (home.netbirdReady) "Sign out" else "Stop using it", { dialog = null; ui.signOutNetbird()?.let { ui.notice.value = it.text } }, { dialog = null }, danger = true) {
            Text("NetBird exit routes are removed. Their apps follow the default route." + if (home.netbirdReady) " This phone is removed from your NetBird network." else "", style = Type.sub)
            listsLose(setup.removedListCount(setup.nbRouteIds))?.let { Text(it, style = Type.sub) }
        }
        "nbserver" -> {
            var own by rememberSaveable { mutableStateOf(nbServerName(home.nbManagementUrl) != "NetBird") }
            var url by rememberSaveable { mutableStateOf(home.nbManagementUrl?.takeIf { own }.orEmpty()) }
            val address = NbSignIn.server(url)
            val ok = !own || address != null
            val next = address.takeIf { own }
            Prompt("Server", "Save", { dialog = null; ui.setNetbirdServer(next)?.let { ui.notice.value = it.text } }, { dialog = null }, enabled = ok) {
                ServerChoice(own, { own = it }, url, { url = it }, ok, "NetBird", "NetBird running on your own server", "https://netbird.example.com")
                if (ok && home.nbSetupKey != null && nbServerChanges(next, home.nbManagementUrl)) Text("Changing the server forgets the key you saved.", style = Type.caption, color = Ink.accent)
                if (ok && nbServerDropsRoutes(next, home, setup.nbRouteIds)) Text(listOfNotNull("Routes through the old server's exit nodes are removed; their apps follow the default route.", listsLose(setup.removedListCount(setup.nbRouteIds))).joinToString(" "), style = Type.caption, color = Ink.accent)
            }
        }
        "nbkey" -> if (!tsKeyOpened) LaunchedEffect(Unit) { dialog = null } else {
            var key by remember { mutableStateOf("") }
            val off = vpn.phase != Phase.On
            val wait = nbKeyWait(setup)
            Prompt("Sign in with a setup key", if (off || wait != null) "Save key" else "Sign in", { dialog = null; ui.setNetbird(key.trim()) }, { dialog = null }, enabled = key.isNotBlank(), secure = true) {
                if (wait != null) Text("The key is saved for ${nbServerName(home.nbManagementUrl)}. $wait", style = Type.sub)
                else Text("Signs in to ${nbServerName(home.nbManagementUrl)}." + if (off) " $APP is off, so the key is saved and used when it connects." else "", style = Type.sub)
                DialogField(key, { key = it }, "Setup key", "Paste the key", secret = true)
                Text("Where to get one: NetBird dashboard › Setup Keys. On your own server, ask whoever runs it. A one-off key is enough.", style = Type.caption, color = Ink.dim)
            }
        }
        "nbname" -> {
            var text by rememberSaveable { mutableStateOf(home.nbHost.orEmpty()) }
            val name = app.unbraid.vpn.TsLogin.phoneName(text)
            Prompt("This phone's name", "Save", { dialog = null; ui.setNbHost(name) }, { dialog = null }, enabled = name != null) {
                DialogField(text, { text = it.take(63) }, "Name", "e.g. my-phone")
                if (name == null && text.isNotBlank()) Text("Letters, digits and hyphens, up to 63", style = Type.caption, color = Ink.bad)
                Text("Shown in your NetBird network. Once signed in, it is changed in the NetBird dashboard.", style = Type.caption, color = Ink.dim)
                if (home.nbHost != null) Secondary("Use unbraid", { dialog = null; ui.setNbHost(null) })
            }
        }
        "subnets" -> HomeSubnetsDialog(home.subnets, ui, { dialog = null })
        "statsConsent" -> StatsConsent({ dialog = null }) { dialog = null; ui.setStats(true) }
        "statsDelete" -> Prompt("Delete statistics?", "Delete statistics", { dialog = null; ui.deleteStats() }, { dialog = null }, danger = true) {
            Text("All recorded data, sessions and speed tests are erased from this phone. This can't be undone." + if (prefs.stats) " Recording stays on." else "", style = Type.sub)
        }
        "add" -> ModalBottomSheet({ dialog = null }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 16.dp)) {
                Text("Add connection", style = Type.title, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
                val opts = listOf(
                    Triple("Sign in to a provider", Providers.all.filter { it.id !in accounts }.take(4).joinToString(", ") { it.name } + " and more") { dialog = null; addProvider() },
                    Triple("Proxy server", PROXY_ABOUT) { dialog = null; ui.openProxy(null) },
                    Triple("Import a config file", CONFIG_FORMATS) { dialog = null; importer.file() },
                    Triple(SERVER_INPUT, SERVER_FORMATS) { dialog = null; importer.serverLink() },
                    Triple("Shadowsocks link", "Paste an ss:// access key") { dialog = null; importer.shadowsocks() },
                                        Triple("Provider without an app here?", Providers.imports.joinToString(", ") { it.name } + ": download, then import") { dialog = "guides" },
                )
                opts.forEachIndexed { i, (t, sub, go) -> GroupRow(i, opts.size, t, sub, onClick = go, trailing = { Chevron() }) }
            }
        }
        "theme" -> ModalBottomSheet({ dialog = null }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 16.dp)) {
                Text("Theme", style = Type.title, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
                THEMES.entries.forEachIndexed { i, (mode, label) ->
                    GroupRow(i, THEMES.size, label, null, onClick = { dialog = null; ui.setTheme(mode) }, selected = theme == mode, trailing = { Radio(theme == mode) })
                }
            }
        }
        "guides" -> ModalBottomSheet({ dialog = null }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 16.dp)) {
                Text("From another provider", style = Type.title, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
                Providers.imports.forEachIndexed { i, g -> GroupRow(i, Providers.imports.size, g.name, g.where, onClick = { dialog = "guide:${g.id}" }, trailing = { Chevron() }) }
            }
        }
        else -> {
            val d = dialog.orEmpty()
            val arg = d.substringAfter(':')
            when {
                d.startsWith("opt:") -> opts.firstOrNull { "opt:${shown?.id}:${it.key}" == d }?.let { o ->
                    ModalBottomSheet({ dialog = null }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
                        Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 16.dp)) {
                            Text(o.label, style = Type.title, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
                            Text(o.sub, style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 24.dp).padding(bottom = 8.dp))
                            val v = shown?.let { setup.opt(it.id, o.key) }
                            val rows = o.choices.size + if (o.custom.isEmpty()) 0 else 1
                            o.choices.forEachIndexed { i, (value, label) ->
                                GroupRow(i, rows, label, null, onClick = { shown?.let { ui.setOpt(it.id, o.key, value) }; dialog = null; Unit }, selected = v == value, trailing = { Radio(v == value) })
                            }
                            // A number of the user's own, within the ranges the provider takes.
                            if (o.custom.isNotEmpty()) {
                                val typed = v != null && o.choices.none { it.first == v } && o.allows(v)
                                GroupRow(rows - 1, rows, "Another port", if (typed) "UDP $v" else o.custom.joinToString(" or ") { "${it.first}–${it.last}" }, onClick = { dialog = "num:${d.substringAfter(':')}"; Unit }, selected = typed, trailing = { Radio(typed) })
                            }
                        }
                    }
                }
                d.startsWith("num:") -> opts.firstOrNull { "num:${shown?.id}:${it.key}" == d }?.let { o ->
                    var text by rememberSaveable(d) { mutableStateOf(shown?.let { setup.opt(it.id, o.key) }?.takeIf(o::allows).orEmpty()) }
                    val ranges = o.custom.joinToString(" or ") { "${it.first}–${it.last}" }
                    Prompt("Another port", "Save", { shown?.let { ui.setOpt(it.id, o.key, text) }; dialog = null }, { dialog = null }, enabled = o.allows(text)) {
                        Text("${shown?.name} also answers on any UDP port from $ranges. Try one when a network blocks the listed ports.", style = Type.sub)
                        DialogField(text, { t -> text = t.trim().take(6) }, "Port", "e.g. 12345")
                    }
                }
                d.startsWith("limit:") -> Providers.get(arg)?.let { pr -> accounts[pr.id]?.let { pr to it } }?.let { (pr, acc) ->
                    val lim = pr.limit(acc)
                    var text by rememberSaveable(arg) { mutableStateOf(setup.opt(pr.id, app.unbraid.data.LIMIT_OPT).orEmpty()) }
                    Prompt(if (lim.noFixedCap) "Connection warning" else "Your plan's limit", "Save", { dialog = null; ui.setOpt(pr.id, app.unbraid.data.LIMIT_OPT, text) }, { dialog = null }, enabled = text.isEmpty() || (text.toIntOrNull() ?: 0) in 1..999) {
                        Text(if (lim.noFixedCap) "Choose how many connections to use at once. $APP warns before you go over that number. Leave empty for no warning."
                        else "How many ${lim.unit}s your ${pr.name} plan allows at once. $APP warns before a change would go over it. " +
                            (lim.value?.let { "Leave empty for ${pr.name}'s own figure, $it." } ?: "${pr.name} doesn't tell $APP, so leave empty if you don't know."), style = Type.sub)
                        DialogField(text, { t -> text = t.filter(Char::isDigit).take(3) }, "${lim.unit.replaceFirstChar(Char::uppercase)}s", lim.value?.toString() ?: "e.g. 5")
                    }
                }
                d.startsWith("signout:") -> Prompt("Sign out of ${Providers.get(arg)?.name ?: arg}?", "Sign out", { dialog = null; ui.signOut(arg) }, { dialog = null }, danger = true) {
                    Text("Routes and app choices stay on this phone. While connected, apps on its routes are blocked until you sign in again or move them to another route.", style = Type.sub)
                }
                d.startsWith("guide:") -> Providers.imports.firstOrNull { it.id == arg }?.let { g ->
                    ModalBottomSheet({ dialog = null }, sheetState = fullSheet(), containerColor = Ink.surface, contentColor = Ink.text) {
                        Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = Gutter).padding(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(g.name, style = Type.title, modifier = Modifier.padding(horizontal = 8.dp))
                            Text(g.where, style = Type.sub, color = Ink.dim, modifier = Modifier.padding(horizontal = 8.dp))
                            g.note?.let { Text(it, style = Type.sub, color = Ink.accent, modifier = Modifier.padding(horizontal = 8.dp)) }
                            Primary("Download the config from ${g.name}", { context.openUrl(g.url) })
                            Secondary("Import file", { importer.file(if (g.openVpn) "ovpn" else "wg", g.name) }, Modifier.fillMaxWidth())
                            importer.error?.let { Text(it, style = Type.caption, color = Ink.bad, modifier = Modifier.padding(horizontal = 8.dp)) }
                        }
                    }
                }
                d.startsWith("subscription:") -> setup.subscriptions.firstOrNull { it.id == arg }?.let { sub ->
                    SubscriptionDialog(ui, setup, sub, vpn.phase, { dialog = null }, pickDefault)
                }
                d.startsWith("server:") -> setup.servers.firstOrNull { it.id == arg }?.let { s ->
                    var name by retain(s.id) { mutableStateOf(s.name) } // may hold a password pasted by mistake: never in saved state
                    var junk by rememberSaveable(s.id) { mutableStateOf(s.junkPackets) }
                    var fp by rememberSaveable(s.id) { mutableStateOf(s.relay?.fingerprint ?: s.ss?.shadow?.fingerprint) }
                    var split by rememberSaveable(s.id) { mutableStateOf(s.relay?.split) }
                    var mux by rememberSaveable(s.id) { mutableStateOf(s.relay?.mux ?: s.ss?.mux) }
                    val relay = s.relay?.let { it.withFingerprint(fp ?: it.fingerprint).copy(split = split, mux = mux) }
                    val ss = s.ss?.let { p -> p.copy(mux = mux, shadow = p.shadow?.let { it.copy(fingerprint = fp ?: it.fingerprint) }) }
                    var showQr by remember(s.id) { mutableStateOf(false) }
                    val used = setup.routes.count { it.own == s.id || s.id in it.spares }
                    if (showQr) ServerQrSheet(s.copy(relay = relay)) { showQr = false }
                    else Prompt(s.name, "Save", { ui.editServer(s.id, name, junk, relay, ss); dialog = null }, { dialog = null }, enabled = name.isNotBlank()) {
                        Text("${s.kind}${if (used > 0) " · used by ${if (used == 1) "1 route" else "$used routes"}" else ""}", style = Type.sub)
                        DialogField(name, { name = it.asServerName() }, "Name", "e.g. Home VPS")
                        if (s.keyless) {
                            Text("Restored without its config.${setup.missingUses(listOf(s))}", style = Type.caption, color = Ink.bad)
                            Secondary("Add its config again", {
                                dialog = null
                                when {
                                    s.relay != null || s.ss != null -> importer.serverLink(refill = s.id)
                                    else -> importer.file(if (s.wg != null) "wg" else "ovpn", refill = s.id)
                                }
                            })
                        }
                        if (!s.keyless && (s.ss != null || s.relay != null)) {
                            if (relay != null) {
                                val choices = remember(s) { Manual.fingerprints(relay) }
                                if (choices.size > 1) LinkChoice("Browser fingerprint", relay.fingerprint, choices) { fp = it }
                                if (remember(s) { Manual.canSplit(relay) }) {
                                    LinkChoice("Split the first packet", split.orEmpty(), listOf("", "record_fragment", "fragment")) { split = it.ifEmpty { null } }
                                }
                            }
                            ss?.shadow?.let {
                                Text("ShadowTLS v3 carries TCP only.", style = Type.caption)
                                LinkChoice("Browser fingerprint", it.fingerprint, Manual.SHADOW_FINGERPRINTS) { fp = it }
                                if (it.fingerprint != "unsafe") Text("Set this fingerprint separately on the phone that scans the QR code.", style = Type.caption)
                            }
                            if (ss != null || relay?.canMux == true) {
                                LinkChoice("Multiplex", mux.orEmpty(), listOf("") + Manual.MUXES) { mux = it.ifEmpty { null } }
                                Text("To use multiplex, the server must run sing-box with multiplex enabled.", style = Type.caption)
                            }
                            if (split != null || mux != null) Text("The QR code leaves out packet splitting and multiplex.", style = Type.caption)
                            Secondary("Show QR code", { showQr = true })
                        }
                        if (s.plainWireGuard) {
                            var expanded by rememberSaveable(s.id) { mutableStateOf(false) }
                            GroupRow(0, 1, "Advanced settings", if (expanded) null else "${JUNK.label}: ${onOff(junk)}",
                                onClick = { expanded = !expanded }, modifier = Modifier.semantics { stateDescription = if (expanded) "Expanded" else "Collapsed" },
                                trailing = { Icon(Icons.expand, null, Modifier.size(24.dp).rotate(if (expanded) 180f else 0f), tint = Ink.dim) })
                            if (expanded) GroupRow(0, 1, JUNK.label, JUNK.sub, onClick = { junk = !junk }, checked = junk, trailing = { Toggle(junk) })
                        }
                        ui.removeServerRefused(s.id).let { no ->
                            if (no == null) Secondary("Remove server", { dialog = "remove:${s.id}" }, color = Ink.bad)
                            else {
                                Text(no.text, style = Type.caption, color = Ink.bad)
                                Secondary("Choose default", { dialog = null; pickDefault(no) })
                            }
                        }
                    }
                }
                d.startsWith("rename:") -> setup.servers.firstOrNull { it.id == arg }?.let { s ->
                    var name by retain(s.id) { mutableStateOf(s.name) } // may hold a password pasted by mistake: never in saved state
                    Prompt("Rename", "Save", { ui.editServer(s.id, name); dialog = null }, { dialog = null }, enabled = name.isNotBlank()) { DialogField(name, { name = it.asServerName() }, "Name") }
                }
                d.startsWith("direct:") -> setup.servers.firstOrNull { it.id == arg }?.let { s ->
                    val pkg = s.socks5?.packageName.orEmpty()
                    val app = ui.apps.collectAsStateWithLifecycle().value.proxyLabel(pkg)
                    val direct = remember(setup, s) { ui.proxyDirect(s) }
                    val grant = direct is ProxyDirect.Grant
                    Prompt("Proxy app on Direct", if (grant) "Set to Direct" else "OK", { dialog = null; ui.setProxyDirect(s, direct) }, { dialog = null }) {
                        Text(directText(setup, pkg, app, direct), style = Type.sub)
                    }
                }
                d.startsWith("udp:") -> {
                    // What is shown is what is allowed: a server changed while this is open stays off.
                    val shown = remember { setup.servers.firstOrNull { it.id == arg } }
                    if (shown != null) InfoSheet(Icons.phone, "UDP", "Allow calls and video?", "Allow", { dialog = null; ui.setProxyUdp(shown, true) }, { dialog = null }, later = "Keep off",
                        foot = "The proxy app must support SOCKS5 UDP. Changing its app, port or login turns this off again.") {
                        SheetLine(Icons.apps, "Apps on ${shown.name} can then send UDP: calls, video and some games.")
                        SheetLine(Icons.error, "Another app on this phone could take over the proxy's UDP port, read that traffic or fake replies. $APP checks, but can't rule it out.")
                    }
                }
                d.startsWith("remove:") -> setup.servers.firstOrNull { it.id == arg }?.let { s ->
                    val used = setup.routes.filter { it.own == s.id }.map { it.id }.toSet()
                    val refused = ui.removeServerRefused(s.id)
                    // Refused: nothing picks another default by itself, so the way to choose one is offered here.
                    if (refused != null) Prompt("Choose another default first", "Choose default", { dialog = null; pickDefault(refused) }, { dialog = null }) {
                        Text(refused.text, style = Type.sub)
                    } else Prompt("Remove ${s.name}?", "Remove", { dialog = null; ui.removeServer(s.id)?.let { ui.notice.value = it.text } }, { dialog = null }, danger = true) {
                        Text(removeServerText(used.size, setup.removedSiteCount(used), setup.routes.filter { it.via in used && it.id !in used }.map { it.name },
                            setup.routes.any { s.id in it.spares }, setup.removedListCount(used)) +
                            if (s.socks5 != null) " Its proxy app keeps its own route." else "", style = Type.sub)
                    }
                }
            }
        }
    }
    // The open device's sheet follows the newest directory: a device Tailscale no longer reports closes it.
    val devicesSheet = devicesOpen?.let { id -> tsDir?.let { dir ->
        dir.self?.takeIf { it.id == id }?.let { dev -> dev to null }
            ?: dir.owners.firstNotNullOfOrNull { o -> o.devices.firstOrNull { it.id == id }?.let { dev -> dev to o.label } }
    } }
    LaunchedEffect(devicesOpen, devicesSheet) { if (devicesOpen != null && devicesSheet == null) devicesOpen = null }
    // "Send file" on a device card: the files are chosen with Android's own picker, which grants this app just those.
    // Saved, unlike the open device: the phone may turn while the picker is open. The id only says where the files go.
    var sendTo by rememberSaveable { mutableStateOf<String?>(null) }
    var sendSeen by rememberSaveable { mutableStateOf(0L) } // the permission as it stood when the button was tapped
    val pickFiles = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val peer = sendTo
        sendTo = null
        if (peer != null && uris.isNotEmpty()) scope.launch {
            TaildropShare.sendPicked(context, peer, uris, sendSeen)?.let { Toast.makeText(context, it, Toast.LENGTH_LONG).show() }
        }
    }
    devicesSheet?.let { (dev, owner) ->
        // File sharing: the same gate the share screen uses, and only a device that can take files and is on right now.
        val canSend = dev.id != tsDir?.self?.id && dev.canReceiveFiles && dev.online &&
            TaildropIntake.gate(Onboarding.termsOk, false, taildrop.choice, setup.home.tailscale, vpn.phase, tsStored, vpn.tsState) == ShareGate.Ready
        DeviceSheet(dev, owner, canPing = vpn.phase == Phase.On && vpn.tsState == "Running" && deviceCanPing(dev, tsDir?.self?.id),
            dnsNote = tsDeviceNote(dev, home, vpn),
            sendFile = if (canSend) { { sendTo = dev.id; sendSeen = ui.taildropGeneration(); context.openSystemScreen(NO_FILE_PICKER) { pickFiles.launch(arrayOf("*/*")) } } } else null) { devicesOpen = null }
    }
    nbOpen?.let { id ->
        val dev = nbDir?.let { d -> (listOfNotNull(d.self) + d.owners.flatMap { it.devices }).firstOrNull { it.id == id } }
        if (dev == null) LaunchedEffect(Unit) { nbOpen = null }
        else DeviceSheet(dev, null, canPing = deviceCanPing(dev, nbDir?.self?.id), sendFile = null,
            dnsNote = nbDeviceNote(dev, home, vpn, nbSaved), dnsLabel = "NetBird name",
            ping = { id, ip -> UnbraidVpn.pingNetbird(id, ip) }) { nbOpen = null }
    }
    importer.Dialogs()
}

/** A sub-page of Settings: back at the top-leading corner, the parent's name above the title. */
@Composable
internal fun Page(title: String, back: () -> Unit, over: String = "Settings", content: LazyListScope.() -> Unit) =
    Screen(overline = over, title = title, sub = "", navigation = { IconTap(Icons.back, "Back", back) }, scrollHeader = shortScreen()) { content(); item { Gap(24.dp) } }

/** The tonal M3E button for a page's main action (Add connection). */
@Composable
internal fun Tonal(text: String, icon: ImageVector, onClick: () -> Unit) = Row(
    Modifier.fillMaxWidth().height(56.dp).clip(RoundedCornerShape(28.dp)).background(Ink.accentContainer).clickable(role = Role.Button, onClick = onClick),
    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
) { Icon(icon, null, Modifier.size(22.dp), tint = Ink.accent); Text("  $text", style = Type.body, color = Ink.text) }

@Composable
private fun SubscriptionDialog(ui: Ui, setup: Setup, sub: Subscription, phase: Phase, dismiss: () -> Unit,
                               pickDefault: (app.unbraid.data.CarriesDefault) -> Unit) {
    val scope = rememberCoroutineScope()
    var via by remember(sub) { mutableStateOf(sub.via) }
    var auto by remember(sub) { mutableStateOf(sub.auto) }
    var address by remember(sub) { mutableStateOf("") }
    var removing by remember { mutableStateOf(false) }
    var removeServers by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    var preview by remember { mutableStateOf<Subscriptions.Plan?>(null) }
    val plan = preview
    if (removing) {
        val ids = setup.servers.filter { it.sub == sub.id }.mapTo(mutableSetOf()) { it.id }
        val used = setup.routes.filter { it.own in ids }.mapTo(mutableSetOf()) { it.id }
        val refused = if (removeServers) setup.refusesRemoving(used, sub.name) else null
        Prompt("Remove ${sub.name}?", if (refused == null) "Remove" else "Choose default", {
            dismiss()
            if (refused != null) pickDefault(refused) else ui.removeSubscription(sub, removeServers)?.let { ui.notice.value = it.text }
        }, { removing = false }, danger = refused == null) {
            GroupRow(0, 1, "Remove its servers too", "Otherwise they stay as saved servers.", onClick = { removeServers = !removeServers },
                checked = removeServers, trailing = { Toggle(removeServers) })
            if (removeServers) Text(refused?.text ?: removeServerText(used.size, setup.removedSiteCount(used),
                setup.routes.filter { it.via in used && it.id !in used }.map { it.name }, setup.routes.any { r -> r.spares.any { it in ids } }, setup.removedListCount(used)), style = Type.sub)
        }
    } else if (plan != null) {
        Prompt("Refresh ${sub.name}?", "Apply changes", {
            try { ui.applySubscription(plan); dismiss() }
            catch (_: IllegalArgumentException) { preview = null; problem = "The saved servers or routes changed. Refresh again." }
        }, { preview = null }, secure = true) {
            plan.next.usage?.let { Text(it.text(), style = Type.sub) }
            if (plan.partial) Text("Some links couldn't be read. All existing servers stay.", style = Type.sub)
            for ((title, servers) in listOf("Added" to plan.added, "Changed" to plan.changed, "Removed" to plan.removed,
                "No longer listed, kept for routes" to plan.kept)) {
                Text("$title · ${servers.size}", style = Type.body, color = Ink.text)
                if (servers.isNotEmpty()) Text(servers.joinToString { it.name }, style = Type.sub)
            }
            val affected = plan.before.routes.filter { r -> plan.changed.any { it.id == r.own || it.id in r.spares } }
            if (affected.isNotEmpty()) Text("Routes using changed servers · ${affected.joinToString { it.name }}", style = Type.sub)
        }
    } else {
        val routes = setup.routes.filter { it.socks5 == null }
        val phone = phase == Phase.Off
        val changed = auto != sub.auto || via != sub.via || sub.url == null
        val ready = phase == Phase.On && via?.let(ListFetch::resolver) != null
        Prompt(sub.name, "Save", {
            val url = sub.url ?: runCatching { Manual.subscription(address)?.toString() }.getOrNull()
            if (url == null) problem = "Enter the HTTPS address of the subscription."
            else {
                val saved = ui.saveSubscription(sub.copy(url = url, via = via, auto = auto))
                if (saved && address.isNotEmpty()) ui.clearClipboardIf(address)
                dismiss()
            }
        }, dismiss, enabled = !busy && (sub.url != null || address.isNotBlank()), secure = true) {
            if (sub.url == null) {
                Text("Enter the address again to refresh these servers.", style = Type.sub)
                val privacy = if (address.isBlank()) Modifier else Modifier.clearAndSetSemantics { contentDescription = "Subscription address entered" }
                Box(privacy) { DialogField(address, { address = it }, "HTTPS address", secret = true) }
            } else Text(sub.host.orEmpty(), style = Type.sub)
            sub.usage?.let { Text(it.text(), style = Type.sub) }
            if (sub.refreshed > 0) Text("Last refreshed ${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(sub.refreshed))}", style = Type.caption)
            Text("Refresh through", style = Type.body)
            if (routes.isEmpty()) Text("Add a VPN route for daily refresh.", style = Type.sub)
            routes.forEachIndexed { i, r ->
                GroupRow(i, routes.size, r.name, if (ListFetch.resolver(r.id) == null) "Not running" else "Running",
                    onClick = { via = r.id }.takeUnless { busy }, selected = via == r.id, trailing = { Radio(via == r.id) })
            }
            GroupRow(0, 1, "Refresh every day", "While the chosen route runs, apply changes without asking. This can change where your traffic goes.",
                onClick = { auto = !auto }.takeIf { !busy && via != null }, checked = auto, trailing = { Toggle(auto, enabled = !busy && via != null) })
            Text(when {
                changed -> "Save these settings before refreshing."
                phone -> "The VPN is off. Refresh now uses your phone's connection. ${sub.host} sees your phone's IP address."
                !ready -> "Connect the chosen route first."
                else -> "Review the changes before applying them."
            }, style = Type.sub)
            Secondary(if (busy) "Refreshing…" else "Refresh now", {
                busy = true
                problem = null
                scope.launch {
                    try {
                        preview = ui.refreshSubscription(sub, phone)
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        problem = Redact.message(e, "Couldn't refresh the list. Check the address and connection. Your servers haven't changed.")
                    } finally { busy = false }
                }
            }, enabled = !busy && !changed && (phone || ready))
            problem?.let { Text(it, style = Type.sub, color = Ink.bad) }
            Secondary("Remove subscription", { removing = true }, color = Ink.bad, enabled = !busy)
        }
    }
}

@Composable
private fun LinkChoice(title: String, current: String, choices: List<String>, choose: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    GroupRow(0, 1, title, linkOption(current), onClick = { open = !open },
        modifier = Modifier.semantics { stateDescription = if (open) "Expanded" else "Collapsed" },
        trailing = { Icon(Icons.expand, null, Modifier.size(24.dp).rotate(if (open) 180f else 0f), tint = Ink.dim) })
    if (open) choices.forEachIndexed { i, value ->
        GroupRow(i, choices.size, linkOption(value), null, onClick = { choose(value); open = false },
            selected = value == current, trailing = { Radio(value == current) })
    }
}

internal fun linkOption(value: String) = when (value) {
    "" -> "Off"
    "record_fragment" -> "TLS records"
    "fragment" -> "TCP packets"
    in Manual.MUXES -> value
    "unsafe" -> "Standard TLS"
    "ios" -> "iOS"
    "qq" -> "QQ"
    else -> value.replaceFirstChar { it.uppercase() }
}

/** A radio mark for a single-choice row (the row itself is the target). */
@Composable
internal fun Radio(on: Boolean) = Box(Modifier.size(24.dp).clip(RoundedCornerShape(12.dp)).border(if (on) 7.dp else 2.dp, if (on) Ink.accent else Ink.dim, RoundedCornerShape(12.dp)))

/** Which server a network signs in at: [name]'s own, or the user's at [url]. */
@Composable
private fun ServerChoice(own: Boolean, onOwn: (Boolean) -> Unit, url: String, onUrl: (String) -> Unit, ok: Boolean, name: String, ownSub: String, placeholder: String) {
    Text("Where this phone signs in.", style = Type.sub)
    Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        listOf(false to (name to "The official service"), true to ("My own server" to ownSub)).forEachIndexed { i, (mine, t) ->
            Row(Modifier.fillMaxWidth().clip(groupShape(i, 2)).background(Ink.surfaceHigh).selectable(own == mine, role = Role.RadioButton) { onOwn(mine) }.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                androidx.compose.material3.RadioButton(own == mine, null, colors = androidx.compose.material3.RadioButtonDefaults.colors(selectedColor = Ink.text, unselectedColor = Ink.dim))
                Column { Text(t.first, style = Type.body, color = Ink.text); Text(t.second, style = Type.caption.copy(fontSize = 12.sp), color = Ink.dim) }
            }
        }
    }
    if (own) {
        DialogField(url, onUrl, "Server address", placeholder, uri = true)
        Text(if (url.isBlank() || ok) "The full https:// address. Ask whoever runs the server." else "Use a full https:// address${if (name == "NetBird") ", without a path" else ""}", style = Type.caption, color = if (url.isBlank() || ok) Ink.dim else Ink.bad)
    }
}

@Composable
private fun HomeSubnetsDialog(current: List<String>, ui: Ui, onDismiss: () -> Unit) {
    var text by rememberSaveable { mutableStateOf(current.joinToString(", ")) }
    val bad = split(text).any { !cidr.matches(it) || !app.unbraid.vpn.Compiler.isPrivate(it) }
    Prompt("Home subnets", "Save", { val l = split(text); ui.setHome { it.copy(subnets = l.mapNotNull(app.unbraid.vpn.Compiler::canonical).distinct()) }; onDismiss() }, onDismiss, enabled = !bad) {
        OutlinedTextField(
            text, { text = it }, isError = bad, textStyle = Type.body.copy(fontFamily = Mono, fontSize = 14.sp),
            placeholder = { Text("192.168.178.0/24", style = Type.body.copy(fontFamily = Mono, fontSize = 14.sp)) },
            supportingText = { Text(if (bad) "Private ranges only, in CIDR notation, e.g. 192.168.178.0/24" else "Your Tailscale subnet router's ranges, separated by commas.", style = Type.caption) },
            colors = inkFieldColors(),
        )
    }
}

/** Separate tunnels the engine runs now to [provider]. */
internal fun ownTunnels(provider: String) =
    UnbraidVpn.tags.filterKeys { id -> UnbraidVpn.running?.route(id)?.let { !it.imported && it.loc.provider == provider } == true }.values.toSet().size
