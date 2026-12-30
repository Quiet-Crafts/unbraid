package app.unbraid.support

import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.Filters
import app.unbraid.data.Nord
import app.unbraid.data.Providers
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.UDP443
import app.unbraid.vpn.AfterUpdate
import app.unbraid.vpn.VpnState

/**
 * The plain-text report people can paste into a bug report. Built only from fixed labels, counts, yes/no answers and
 * validated codes: nothing the user typed or a server sent (names, keys, addresses, ports, app packages, error text)
 * is ever copied in, so there is nothing to scrub.
 */
object Report {
    private val code = Regex("[A-Za-z]{2}")
    private val tailscale = setOf("Running", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "NoState", "InUseOtherUser")

    /** Version, Android and model labels come from the system; anything unusual is dropped anyway. */
    private fun plain(s: String) = s.filter { it.isLetterOrDigit() || it in " .-_()" }.take(40)

    private fun kind(r: Route) = when {
        r.relay != null -> "Own ${r.relay.kind}"
        r.wg != null -> "Own ${r.wg.protocol}"; r.ovpn != null -> "Own OpenVPN"; r.ss != null -> "Own Shadowsocks"; r.socks5 != null -> "Own SOCKS5"; r.tsExit != null -> "Tailscale exit"; r.nbExit != null -> "NetBird exit"
        r.loc.provider == Nord.id -> "NordVPN " + when (Nord.tech(r.loc)) {
            "wireguard_udp" -> "NordLynx"
            "openvpn_udp" -> "OpenVPN UDP"
            "openvpn_tcp" -> "OpenVPN TCP"
            else -> "unknown protocol"
        }
        else -> Providers.get(r.loc.provider)?.name ?: "Other provider"
    }

    private fun on(b: Boolean) = if (b) "on" else "off"

    enum class Exit(val label: String) {
        Offline("offline"), Withdrawn("withdrawn"), Stalled("stalled"), NotAnswering("not answering"),
        Seen("address seen"), Failed("last check failed"), Unchecked("unchecked"),
    }

    /**
     * [setup] is what the user has now, [running] what the engine runs (null = not running); the report describes the
     * running one and says when they differ. [installed] is how many apps are known, null until the user allowed reading them.
     * Count [verifiedApps] as installed, but compare the saved choices when looking for unapplied edits.
     */
    fun build(app: String, flavor: String, android: String, device: String, setup: Setup, vpn: VpnState, running: Setup?, installed: Int?,
              verifiedApps: Map<String, String>? = null, nearby: Boolean? = null, exits: Map<String, Exit> = emptyMap(),
              blockedKin: Set<String> = emptySet()): String {
        val s = if (running != null && verifiedApps != null) running.copy(apps = verifiedApps) else running ?: setup
        val held = if (running == null) 0 else s.apps.count { (pkg, id) -> id == BLOCK && running.apps[pkg] != BLOCK }
        // Websites whose rule applies in what runs: a saved one a lookup rule answers first carries nothing.
        val sites = Sites.applied(s, reported = vpn.tsSuffix)
        // Lists by where the rules that are on send them, and how much they hold together: counts only, like websites.
        val listed = s.rules.filter { it.on && it.list != UDP443 }
        val lists = listed.groupingBy { it.to }.eachCount()
        val terms = s.lists.filter { l -> listed.any { it.list == l.id } }.sumOf { it.names + it.addresses }
        val used = s.activeRoutes.map { it.id }.toSet()
        // On the default route: the apps that follow it plus those chosen for it.
        fun apps(id: String): String =
            if (id == s.defaultRoute) "the rest of the apps" + installed?.let { " (${(it - s.apps.size).coerceAtLeast(0) + s.apps.count { a -> a.value == id }})" }.orEmpty()
            else s.apps.count { it.value == id }.let { if (it == 1) "1 app" else "$it apps" } +
                sites.count { it.value == id }.let { if (it == 0) "" else if (it == 1) ", 1 website" else ", $it websites" } + // a count only, never an address
                (lists[id] ?: 0).let { if (it == 0) "" else if (it == 1) ", 1 list" else ", $it lists" }
        val nb = vpn.nb
        val routes = s.routes.mapIndexed { i, r ->
            val nbReason = if (running != null && vpn.phase == VpnState.Phase.On && r.id in used && r.nbExit != null) when {
                !s.home.netbirdReady || nb?.needsLogin == true ||
                    s.home.nbRefused && nb?.running != true && !(nb?.state == "starting" && nb.registered) -> "sign-in needed"
                nb?.state == "failed" || nb?.retrying == true -> "unreachable"
                nb?.running == true && nb.exitNodes.none { it.id == r.nbExit } -> "no longer offered"
                else -> null
            } else null
            val status = nbReason ?: when {
                vpn.phase == VpnState.Phase.On && r.id in used && r.id !in vpn.servers -> "no tunnel"
                r.id in vpn.notAnswering -> "not answering"
                r.id in vpn.dropping -> "dropping"
                r.id in used -> exits[r.id]?.label ?: "active"
                else -> "unused"
            }
            val place = if (r.imported) "n/a" else r.loc.countryCode?.takeIf(code::matches)?.uppercase() ?: "unknown"
            val actual = s.runningRoute(r, vpn.servers)
            val label = kind(actual) + if (actual === r) "" else " on spare"
            "${i + 1}. $label, $place, $status, ${apps(r.id)}" + (r.socks5?.let { ", UDP ${on(it.allowUdp)}" } ?: "")
        }
        val direct = listOfNotNull("- Direct, active, ${apps(DIRECT)}".takeIf { s.defaultRoute == DIRECT || DIRECT in s.apps.values || DIRECT in sites.values || DIRECT in lists })
        val pending = if (held == 0) "" else ", $held pending verification"
        val block = listOfNotNull("- Block, active, ${apps(BLOCK)}$pending".takeIf { BLOCK in s.apps.values || BLOCK in sites.values || BLOCK in lists })
        val filter = s.prefs.filter
        val directDefault = s.defaultRoute == DIRECT && filter.direct && filter.server() != null
        // Use the choices before grouping apps to report website filtering.
        val filtered = s.apps.filter { (pkg, id) -> id == DIRECT && filter.through(pkg) }
        // Count the Direct rules in use after grouping apps by Android user ID.
        val directApps = filtered.keys.count { it !in blockedKin }
        val directSites = listOfNotNull("websites".takeIf { DIRECT in sites.values }, "lists".takeIf { DIRECT in lists }).joinToString(" and ")
            .let { if (it.isEmpty()) "" else ", Direct $it ${on(directDefault || filtered.isNotEmpty())}" }
        val filterKind = when (filter.id) { null -> "off"; Filters.OWN -> "own server"; "nextdns" -> "personal profile"; else -> "public resolver" }
        fun flag(value: Boolean) = when (vpn.phase) {
            VpnState.Phase.On, VpnState.Phase.Paused -> on(value)
            VpnState.Phase.Off, VpnState.Phase.Connecting -> "unknown"
        }
        return (listOfNotNull(
            "unbraid report",
            "App: ${plain(app)} (${plain(flavor)} build)",
            "Android: ${plain(android)}",
            "Device: ${plain(device)}",
            "VPN: ${vpn.phase.name.lowercase()}",
            "Unapplied changes: " + if (running != null && running != setup.copy(favorites = running.favorites, profiles = running.profiles, profile = running.profile, added = running.added, servers = running.servers, version = running.version, testing = running.testing, fetching = running.fetching)) "yes" else "no",
            "",
            "Settings",
            "Local network bypasses the VPN: ${on(s.prefs.lan)}",
            nearby?.let { "Nearby devices: " + if (it) "granted" else "not granted" },
            "Protection filter: $filterKind" + if (filter.id == null) "" else
                " (VPN routes ${on(filter.routes)}, Direct default ${on(directDefault)}, filtered Direct apps: $directApps$directSites)",
            "Block connections without VPN: ${flag(vpn.lockdown)}",
            "Always-on VPN: ${flag(vpn.alwaysOn)}",
            "Tailscale: ${on(s.tailscale)}" + vpn.tsState?.takeIf { it in tailscale }?.let { " ($it)" }.orEmpty(),
            "NetBird: ${on(s.netbird)}" + vpn.nb?.state?.takeIf { it in setOf("starting", "running", "failed") }?.let { " ($it${if (vpn.nb?.needsLogin == true) ", needs sign-in" else ""})" }.orEmpty(),
            "Home ${s.home.wg?.protocol ?: "WireGuard"}: ${on(s.home.wg != null)}",
            "Profiles: ${s.profiles.size}",
            "Local name rules: ${s.prefs.dnsRules.size}", // a count only, never a name, a server or a tunnel
            "List rules on: ${listed.size}" + (if (listed.isEmpty()) "" else " ($terms names and addresses)") + if (s.rules.any { it.on && it.list == UDP443 }) ", QUIC blocked" else "",
            "",
            "Problems",
            "Current error: " + when (vpn.error) {
                AfterUpdate.RESUME -> "automatic resume failed"
                AfterUpdate.OFF -> "reconnect after update failed"
                null -> "none"
                else -> "yes"
            },
            "Providers needing sign-in: ${vpn.stuck.values.count { it }}, without a tunnel: ${vpn.stuck.size}",
            "",
            "Routes (default: " + (if (s.defaultRoute == DIRECT) "Direct" else s.routes.indexOfFirst { it.id == s.defaultRoute }.let { if (it >= 0) "#${it + 1}" else "none" }) + ")",
        ) + routes + direct + block).joinToString("\n")
    }
}
