package app.unbraid.vpn

import app.unbraid.APP
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.builtIn
import app.unbraid.data.DnsRules
import app.unbraid.data.permitsApp
import app.unbraid.data.Filters
import app.unbraid.data.Home
import app.unbraid.data.Link
import app.unbraid.data.Manual
import app.unbraid.data.OvpnLink
import app.unbraid.data.Socks5Link
import app.unbraid.data.SsLink
import app.unbraid.data.TailnetState
import app.unbraid.data.TailnetClaims
import app.unbraid.data.tailnetExitProblem
import app.unbraid.data.tailnetHosts
import app.unbraid.data.tailnetId
import app.unbraid.data.TsLink
import app.unbraid.data.validWgKey
import app.unbraid.data.WgLink
import app.unbraid.data.Route
import app.unbraid.data.SavedSites
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.WgPeer
import app.unbraid.data.WgConf
import java.io.File
import java.net.InetAddress
import java.net.URI
import java.security.MessageDigest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Turns a [Setup] into a sing-box config.
 *
 * Order of decisions for every connection: DNS → home networks → LAN → the website's route → the app's route → default route.
 * Apps on Direct are excluded from the VPN at OS level, so they never see it; under system lockdown
 * (where Android would cut excluded apps off) they are routed through `direct` instead.
 */
object Compiler {
    const val NORD_DNS = "103.86.96.100"
    const val NORD_TP = "103.86.96.108"
    /** The first account only. Account operations always use the exact endpoint tag. */
    const val TS_TAG = "home-ts"

    internal fun isTailscaleTag(tag: String) = tag == TS_TAG || tag.startsWith("ts-") && tailnetId.matches(tag.substring(3))

    /** Deny inbound connections on every endpoint, including accounts with no exit route. */
    internal fun inboundTags(endpoints: JsonArray) = endpoints.map { entry ->
        val endpoint = entry.jsonObject
        val tag = endpoint.getValue("tag") as JsonPrimitive
        check(isTailscaleTag(tag.content) == (endpoint["type"] == JsonPrimitive("tailscale")))
        tag
    }

    /** Marker the app hands the engine only on a trusted Wi-Fi; real network names never enter the config. */
    const val TRUSTED_WIFI = "unbraid-trusted"
    /** The tunnel's own address and prefix, as [UnbraidVpn] gives them to Android. */
    const val TUN_ADDR = "172.19.0.1"
    const val TUN_PREFIX = 30
    /** The address in the tunnel the engine answers the phone's lookups on: Android's DNS server, the peer beside [TUN_ADDR]. */
    const val TUN_DNS = "172.19.0.2"
    /** Apps set to Direct that pass through unbraid for its filter, as one group of app rules. */
    private const val FILTERED = "direct+filter"
    private val LAN = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
    private const val TAILNET = "100.64.0.0/10"
    private const val TAILNET6 = "fd7a:115c:a1e0::/48"
    /**
     * The fake-IP pool (198.18.0.0/15) in eight blocks: each new domain table takes the next one and refuses the other
     * seven ([Input.fakeBlock]), so an address an app kept from an old table names nothing until eight tables later. Each holds 16,381 addresses.
     */
    val FAKE_RANGES = (0 until 8).map { "198.${18 + it / 4}.${it % 4 * 64}.0/18" }

    /** The block a new table takes after [last]; a reload of the [open] table keeps its own. */
    fun nextBlock(last: Int, open: Boolean) = (if (open) last else last + 1).mod(FAKE_RANGES.size)

    /**
     * Older versions alternated two /16 halves: count the last one as its final block, so the next table starts in the
     * other half and nothing an app kept from it is handed out again.
     */
    fun blockAfterHalf(half: Int?) = if (half == 1) FAKE_RANGES.size - 1 else FAKE_RANGES.size / 2 - 1

    /** Credentials for the engine's TCP connection to the service-owned bridge. */
    data class SocksBridge(val port: Int, val username: String, val password: String, val allowUdp: Boolean = false)

    class Input(
        val setup: Setup,
        val links: Map<String, Link>,
        val selfPackage: String,
        val lockdown: Boolean,
        val tsDir: String,
        val cacheFile: String,
        /** The tailnet's MagicDNS domain, if known. */
        val tsSuffix: String? = null,
        /** Loopback port and password of the app's own way into each exit ([PROBE]); null = none. */
        val probe: Pair<Int, String>? = null,
        /** Index into [FAKE_RANGES] of the block this engine hands out; the others are refused. */
        val fakeBlock: Int = 0,
        /** Routes with no tunnel right now (signed out, unreachable): their apps' traffic and lookups are refused. */
        val blocked: Set<String> = emptySet(),
        /** Tailscale asks the user to sign in (it gave a login link): only then do its sign-in pages skip the exit. */
        val tsLoginPending: Boolean = false,
        /**
         * Apps on Direct that share their Android user id with an app that keeps them from going Direct alone ([keptIn]).
         * Android leaves an app outside the VPN by user id, so none of these may be left outside (it would take a blocked
         * or routed app out with it); inside, the engine knows the user id, not which of its apps asked, so they go as that app does.
         */
        val blockedKin: Set<String> = emptySet(),
        val socksBridges: Map<String, SocksBridge> = emptyMap(),
        /** The name this phone shows in the tailnet ([TsLogin.phoneName] checked it); null = "unbraid". */
        val tsName: String? = null,
    ) {
        private val socksPolicy by lazy {
            if (setup.routes.none { it.socks5 != null }) SocksPolicy()
            else socksPolicy(this, setup.activeRoutes)
        }
        val unavailableSocks: Set<String> get() = socksPolicy.unavailable

        /** The companion must enter the TUN so Android can identify its sockets for the bridge. */
        val socksCompanions: Set<String> get() = socksPolicy.companions

        /** Apps outside Android's VPN cannot reach either private account through it. */
        val excludedApps: List<String> get() = if (lockdown) emptyList() else setup.apps.keys.filter {
            setup.outside(it) && it !in blockedKin && it !in socksCompanions
        }.sorted()
    }

    private class SocksPolicy(val unavailable: Set<String> = emptySet(), val companions: Set<String> = emptySet())

    private fun socksPolicy(i: Input, routed: List<Route>): SocksPolicy {
        val unavailable = HashSet<String>()
        val companions = HashSet<String>()
        for (r in routed) {
            val profile = r.socks5 ?: continue
            val problem = socksPolicyProblem(i.setup, r, i.selfPackage, i.lockdown, i.blockedKin, i.tsSuffix)
            // Its app keeps its place also while the route can't be used: moved out of the tunnel and back, Android would
            // end one tunnel before the next starts.
            if (problem == null) companions.add(profile.packageName)
            if (problem != null || r.id in i.blocked || i.links[r.id] !is Socks5Link || i.socksBridges[r.id]?.allowUdp != profile.allowUdp) unavailable.add(r.id)
        }
        return SocksPolicy(unavailable, companions)
    }

    @OptIn(SavedSites::class)
    fun socksRouteProblem(setup: Setup, route: Route): String? {
        val profile = route.socks5 ?: return null
        return when {
            route.keyless || profile.needsConfirmation || setup.servers.any { it.id == route.own && it.keyless } ->
                "Confirm its proxy app in Settings, Providers & servers"
            runCatching(profile::checked).isFailure -> "Its proxy server settings are damaged"
            route.id in setup.sites.values -> "A proxy server can't be used for websites"
            route.via != null -> "A proxy server can't use Via"
            !setup.outside(profile.packageName) -> "Set its proxy app to Direct, without the DNS filter"
            else -> null
        }
    }

    fun socksPolicyProblem(setup: Setup, route: Route, selfPackage: String, lockdown: Boolean,
        blockedKin: Set<String>, tsSuffix: String? = null): String? {
        val profile = route.socks5 ?: return null
        return socksRouteProblem(setup, route) ?: when {
            lockdown -> "Android's Block connections without VPN is on, and a proxy server can't be used with it"
            profile.packageName == selfPackage || profile.packageName in blockedKin -> "Its proxy app can't go Direct on its own, as it shares its Android user ID"
            setup.prefs.filter.routes && setup.prefs.filter.server()?.let { homeVia(setup, it, tsDomains(setup.home, tsSuffix)) } != null ->
                "A proxy server can't use a DNS filter in your home network"
            else -> null
        }
    }

    /**
     * Whether [other], an app of Direct app [p]'s Android user id, keeps [p] from going Direct on its own: it goes through
     * a route, is blocked or follows a VPN default; or [p] would be left outside and take [other] out of unbraid with it.
     */
    fun keeps(s: Setup, p: String, other: String) = s.routeOf(other) != DIRECT || s.outside(p) && !s.outside(other)

    /**
     * The apps on Direct that another app of their Android user id [keeps], as [Input.blockedKin]. [kin] gives every app
     * of an app's user id, null when that can't be told: then it is kept too.
     */
    fun keptIn(s: Setup, kin: (String) -> Set<String>?): Set<String> = s.apps.keys.filterTo(HashSet()) { p -> s.apps[p] == DIRECT && kin(p)?.any { keeps(s, p, it) } != false }

    /**
     * Inbound tag of the app's own way into a chosen exit, for speed and health tests: a proxy on 127.0.0.1 whose
     * user name is the exit's tunnel tag. The app itself is excluded from the VPN, so this is its only path into a
     * tunnel; the password is random per connection, so no other app on the phone can use it.
     */
    const val PROBE = "probe"

    /** Platform owner label for an assigned app whose signing identity changed since the config was compiled. */
    internal const val UNVERIFIED_OWNER = "@unverified"

    /** [alone]: proxy apps let straight out inside the tunnel: refused ([UNVERIFIED_OWNER] added, so Block still names its own) for an app that came to share their user id. */
    internal fun ownerNames(s: Setup, names: List<String>, alone: Set<String> = emptySet(), identity: (String) -> app.unbraid.data.AppIdentity?): List<String> =
        if (names.size > 1 && names.any(alone::contains)) names + UNVERIFIED_OWNER else if (names.any { it in s.apps && s.apps[it] != BLOCK && !s.permitsApp(it, identity) }) listOf(UNVERIFIED_OWNER) else names

    /** Android excludes the entire UID. Every explicitly granted sibling must still own its grant. */
    internal fun mayExclude(s: Setup, pkg: String, kin: Set<String>?, identity: (String) -> app.unbraid.data.AppIdentity?): Boolean =
        s.outside(pkg) && kin != null && pkg in kin && kin.none { keeps(s, pkg, it) || it in s.apps && !s.permitsApp(it, identity) }

    /** The apps a tunnel with no engine may leave out: Direct by choice now, verified, and none when Android blocks everything outside. */
    internal fun mayStayOut(s: Setup, lockdown: Boolean, kin: (String) -> Set<String>?, identity: (String) -> app.unbraid.data.AppIdentity?): Set<String> =
        if (lockdown) emptySet() else s.apps.keys.filterTo(HashSet()) { mayExclude(s, it, kin(it), identity) }

    /** Route id → the tunnel tag it runs on: routes that resolve to one server with one login share a tunnel. */
    fun shared(s: Setup, links: Map<String, Link>, blocked: Set<String> = emptySet()): Map<String, String> =
        shared(s, links, blocked, s.activeRoutes)

    private fun shared(s: Setup, links: Map<String, Link>, blocked: Set<String>, routed: List<Route>): Map<String, String> {
        val owners = HashMap<String, String>()
        val routes = routed.filter { it.tsExit == null && it.id !in blocked }
        require(clashes(s, links, routed).isEmpty()) { CLASH } // [LinkPicker] blocks them first
        return routes.associate { r ->
            val link = links[r.id] ?: error("No server for ${r.name}")
            // A tunnel through another route is a tunnel of its own, never shared with one that goes straight there.
            r.id to owners.getOrPut(linkKey(r, link) + "|via=" + r.via.orEmpty()) { "r-${r.id}" }
        }
    }

    const val MISSING_DEFAULT = "Your default route no longer exists. Choose one in $APP."

    /** The setup's default route names a route it no longer has: nothing starts, so no app ends up on the normal connection. */
    class MissingDefault : Fail(MISSING_DEFAULT)

    /** Route ids that apps or websites are set to but the setup no longer has: their traffic is refused, never sent to the default. */
    @OptIn(SavedSites::class) // a website's rule is refused whether it applies or not
    fun missing(s: Setup): Set<String> = (s.apps.values + s.sites.values).filterTo(HashSet()) { !builtIn(it) && s.route(it) == null }

    /**
     * A config that refuses every app's connections and lookups ($APP itself stays outside the VPN, as always): what runs
     * while the saved settings can't be read, so no app falls back to the normal connection. Built as a setup whose only
     * route, the default, has no tunnel: the same config a signed-out default gets.
     */
    fun blockAll(selfPackage: String, cacheFile: String, fakeBlock: Int, lookups: Boolean = true): String {
        val none = Route("unreadable", app.unbraid.data.Location())
        val s = Setup(routes = listOf(none), defaultRoute = none.id, home = Home(), prefs = app.unbraid.data.Prefs(lan = false))
        val json = compile(Input(s, emptyMap(), selfPackage, false, "", cacheFile, fakeBlock = fakeBlock, blocked = setOf(none.id)))
        if (lookups) return json
        // [lookups] false (the app's storage failed): no stand-in address is handed out, as one from a block not noted down
        // could come again, and no cache file is opened, so the hold doesn't depend on storage either.
        val o = Json.parseToJsonElement(json).jsonObject
        val dns = o["dns"]!!.jsonObject
        val rules = buildJsonArray { add(obj("action" to "reject")); dns["rules"]?.jsonArray?.forEach { add(it) } }
        val experimental = o["experimental"]?.jsonObject?.let { JsonObject(it - "cache_file") }
        return JsonObject(o + ("dns" to JsonObject(dns + ("rules" to rules))) + (experimental?.let { mapOf("experimental" to it) } ?: emptyMap())).toString()
    }

    /**
     * [i]'s setup as compiled, its proxy policy, and the routes that get no tunnel. An app on Direct kept inside for another
     * app of its user id ([Input.blockedKin]) has no rule of its own, filtered or not: the engine knows the user id, not
     * which of its apps asked, so its rule would take the other app Direct too. Blocked routes ([Input.blocked], a proxy that
     * can't be used and the routes riding it) get no tunnel, DNS server or probe; their apps still match, to be refused.
     */
    private fun tunnels(i: Input): Triple<Setup, SocksPolicy, Set<String>> {
        val s = i.setup.let { it.copy(apps = it.apps.filter { (p, r) -> r != DIRECT || p !in i.blockedKin }) }
        val socksIds = s.routes.mapNotNull { route -> route.id.takeIf { route.socks5 != null } }.toSet()
        // A named exit must never borrow the first account's endpoint, even during a restore.
        val blocked = i.blocked + s.routes.mapNotNull { r -> r.id.takeIf { s.tailnetExitProblem(r) != null } }
        if (socksIds.isEmpty()) return Triple(s, SocksPolicy(), blocked)
        val socks = socksPolicy(i, s.activeRoutes)
        return Triple(s, socks, blocked + socks.unavailable + s.activeRoutes.mapNotNull { route -> route.id.takeIf { route.via in socksIds } })
    }

    /** Routes [i] compiles with no tunnel, as the compiler refuses them: blocked, missing and Block. */
    fun refused(i: Input) = tunnels(i).let { (s, _, blocked) -> blocked + missing(s) + BLOCK }

    /** The endpoint and routes allowed to use it in the compiled setup. Null means no endpoint. */
    data class TailscaleRouting(val exit: String?, val routes: Set<String>)

    private fun tailscaleRouting(setup: Setup, active: List<Route>): TailscaleRouting? {
        val exits = active.filter { it.tsExit != null }
        require(exits.map { it.tsExit }.distinct().size <= 1) {
            "Tailscale allows one exit node at a time. Use the same node for every Tailscale route."
        }
        if (!setup.home.tailscale && exits.isEmpty()) return null
        return TailscaleRouting(exits.firstOrNull()?.tsExit, exits.mapTo(linkedSetOf()) { it.id })
    }

    /** Reuses the compiler's reductions for publication after this input starts. */
    fun tailscaleRouting(i: Input): TailscaleRouting? {
        val (setup, _, blocked) = tunnels(i)
        return tailscaleRouting(setup, setup.activeRoutes.filter { it.id !in blocked })
    }

    fun compile(i: Input): String = forEngine(i)

    /** In dual mode the first endpoint answers its own names. Only user rules need separate resolvers. */
    internal fun selectedDnsRules(s: Setup, suffix: String?, refused: Set<String>, dual: Boolean = s.home.tailnets.isNotEmpty()) =
        if (dual) s.prefs.dnsRules else DnsRules.all(s, suffix, refused)

    /** Never resolve a name here. Only a literal outside the shared ranges can be used without a grant. */
    internal fun peerResolver(address: String, magic: Boolean): Boolean {
        val raw = address.trim()
        val host = if (WgConf.ipv6(raw)) raw else {
            val url = "://" in raw
            val uri = runCatching { URI(if (url) raw else "//$raw") }.getOrNull() ?: return true
            if (url && uri.scheme == null) return true
            if (!url && (!uri.rawPath.isNullOrEmpty() || uri.rawQuery != null || uri.rawFragment != null)) return true
            if (uri.rawUserInfo != null || uri.rawAuthority?.endsWith(':') != false ||
                uri.port != -1 && uri.port !in 1..65535) return true
            uri.host?.removeSurrounding("[", "]") ?: return true
        }
        val ip = if (':' !in host) {
            if (ipv4(host) == null) return true
            host
        } else {
            // Validate before calling InetAddress so it can only decode a numeric literal.
            if (!WgConf.ipv6(host)) return true
            val bytes = runCatching { InetAddress.getByName(host).address }.getOrNull() ?: return true
            if (host.startsWith(TAILNET6.substringBefore("::") + ":", ignoreCase = true)) {
                // Compare the decoded address so expanded and compressed spellings agree.
                return !magic || bytes.size != 16 || (6..14).any { bytes[it].toInt() != 0 } || bytes[15].toInt() != 0x53
            }
            // Some runtimes return four bytes for mapped addresses. Others keep the ::ffff: prefix.
            if (bytes.size == 16) {
                if ((0..9).any { bytes[it].toInt() != 0 }) return false
                val prefix = (bytes[10].toInt() and 255) * 256 + (bytes[11].toInt() and 255)
                if (prefix != 0 && prefix != 0xffff) return false
            }
            bytes.takeLast(4).joinToString(".") { (it.toInt() and 255).toString() }
        }
        return within(ip, TAILNET) && !(magic && ip == DnsRules.TAILNET_DNS)
    }

    /** A current child reopens only its own branch of a retired first-account suffix. */
    private fun historyRules(retired: Set<String>, active: List<String>) = buildList {
        if (retired.isEmpty()) return@buildList
        val children = mutableMapOf<String, MutableList<String>>()
        for (domain in active) {
            var parent = domain
            while ('.' in parent) {
                parent = parent.substringAfter('.')
                if (parent in retired) children.getOrPut(parent) { mutableListOf() }.add(domain)
            }
        }
        val closed = retired - children.keys
        if (closed.isNotEmpty()) add(obj("domain_suffix" to arr(*closed.toTypedArray()), "action" to "reject"))
        for ((parent, names) in children) add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(
            obj("domain_suffix" to arr(parent)),
            obj("domain_suffix" to arr(*names.toTypedArray()), "invert" to true)
        )), "action" to "reject"))
    }

    /** One owner table for ordinary traffic and resolvers that dial through a fixed tunnel. */
    internal class TailnetGrants(home: Home) {
        private val other = home.tailnets.singleOrNull()
        val firstOpen = home.tailscale && home.confirmedFirst() != null
        private val excluded = other?.let { it.reserved.toSet() + it.disputed }.orEmpty()
        private fun grants(home: Home, hosts: List<String>, peer: List<String>) =
            (hosts.toSet() - excluded - peer.toSet()).filterTo(linkedSetOf()) {
                it.endsWith("/32") && TailnetClaims.reason(it, home = home.wg) == null
            }
        val first = if (firstOpen) grants(home, home.tsDualList, other!!.confirmed) else emptySet()
        val second = if (other?.confirmedExtra() == true) grants(home, other.confirmed, home.tsDualList) else emptySet()

        fun owner(ip: String) = when ("$ip/32") {
            in first -> TS_TAG
            in second -> "ts-${other!!.id}"
            else -> null
        }
    }

    internal fun forEngine(i: Input,
        lookup: (String, String) -> List<String> = { _, _ -> emptyList() }): String {
        val (s, socks, blocked) = tunnels(i)
        if (s.defaultMissing) throw MissingDefault()
        // Apps on a route that no longer exists are refused too.
        val activeRoutes = s.activeRoutes
        val socksIds = s.routes.mapNotNull { route -> route.id.takeIf { route.socks5 != null } }.toSet()
        val socksCompanions = socks.companions
        val companionPackages = JsonArray(socksCompanions.sorted().map(::JsonPrimitive))
        val refused = blocked + missing(s) + BLOCK
        // Apps on Block: refused before anything else is decided for them, a website's route, the home network and the LAN included.
        val barred = JsonArray(s.apps.filterValues { it == BLOCK }.keys.sorted().map(::JsonPrimitive))
        // A named owner whose signature changed gets an exact rejection. Matching grants keep the usual unnamed policy.
        val deniedOwners = if (socksIds.isNotEmpty() || i.setup.apps.any { (pkg, route) -> route != BLOCK && pkg in i.setup.appSigners })
            JsonArray(barred + JsonPrimitive(UNVERIFIED_OWNER)) else barred
        val active = activeRoutes.filter { it.id !in blocked }
        val defaultBlocked = s.defaultRoute in blocked
        // Its own app is an exception inside the tunnel: what Android can't name the app of may be that app's, and would loop.
        val socksDefault = s.defaultRoute in socksIds
        val tailscale = tailscaleRouting(s, active)
        // Tailscale-exit routes have no tunnel of their own: they ride the Tailscale endpoint, whose exit node is set below.
        // Routes that resolve to the same server with the same credentials share one tunnel: two with one key would fight over it.
        val shared = shared(s, i.links, blocked, activeRoutes)
        val tag = { id: String -> if (id == DIRECT || id == FILTERED) "direct" else if (s.route(id)?.tsExit != null) TS_TAG else shared[id] ?: "r-$id" }
        val dual = s.home.tailnets.isNotEmpty()
        val extras = s.home.tailnets.filter { it.state != TailnetState.SignedOutBlocked }
        val other = s.home.tailnets.singleOrNull()
        // An extra account closes both ranges before either endpoint starts. Only the
        // combined review can carve individual, undisputed device addresses back out.
        val grants = TailnetGrants(s.home)
        val first = grants.first
        val second = grants.second
        val allowed = first + second
        // A provider's internal resolver lives inside that tunnel's address space.
        // Only a local or tailnet detour can dial a device on one of our networks.
        fun incompatible(ip: String, via: String) = dual && (via == "direct" || via == "home-wg" || isTailscaleTag(via)) &&
            (ip.startsWith("fd7a:115c:a1e0:", ignoreCase = true) || within(ip, TAILNET) && grants.owner(ip) != via)
        val ranges = obj("ip_cidr" to arr(TAILNET, TAILNET6))
        val denied = when {
            !dual -> null
            allowed.isEmpty() -> ranges
            else -> obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(
                ranges, obj("ip_cidr" to arr(*allowed.toTypedArray()), "invert" to true))))
        }
        val sharedDenial = allowed.isNotEmpty()
        val refuseAddress = denied?.let {
            val match = if (sharedDenial) obj("rule_set" to arr("tailnet-reserved")) else it
            JsonObject(match + obj("action" to "reject", "no_drop" to true))
        }
        // ip_cidr matches any answer. Inverting it would miss a second, unauthorized
        // address alongside an allowed one. Match both sides of each split positively.
        fun both(a: JsonObject, b: JsonObject) =
            obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(a, b)))
        val mixed = buildList {
            if (allowed.isNotEmpty()) add(both(ranges, obj("ip_cidr" to outsideHosts(allowed))))
            if (first.isNotEmpty() && second.isNotEmpty()) add(both(
                obj("ip_cidr" to arr(*first.toTypedArray())), obj("ip_cidr" to arr(*second.toTypedArray()))))
        }
        // Share the potentially large complement across all resolve paths.
        val mixedMatch = if (allowed.size > 1) obj("rule_set" to arr("tailnet-mixed")) else mixed.singleOrNull()
        val magic = tsDomains(s.home, i.tsSuffix)
        val firstRoutes = s.home.tsDns?.routes.orEmpty()
        val peerDomains = if (!dual) emptySet() else buildSet {
            s.home.tailnets.forEach { addAll(it.firstPeerDns) }
            // Also cover a saved snapshot from before the second account was added.
            val approved = trustedSuffix(i.tsSuffix, s.home)
            for (route in firstRoutes) if (route.servers.any { peerResolver(it.addr, route.names == approved) }) add(route.names)
        }
        val tsDomains = when {
            !dual -> magic
            !grants.firstOpen -> emptyList()
            !s.prefs.tailnetDns -> magic
            else -> {
                // A reported split or search name cannot authorize an unapproved
                // MagicDNS suffix or broaden the exception under ts.net.
                val reported = tsSuffix(i.tsSuffix)
                val learned = other!!.firstDns + firstRoutes.filter { it.applies }.map { it.names }
                (magic + learned.filterNot { name -> name in peerDomains || name == reported || TsDns.isReverse(name) || Sites.under(name, "ts.net") })
                    .mapNotNull(TsDns::reservation).distinct()
            }
        }
        val firstHistory = if (!dual) emptySet() else buildSet {
            for (account in s.home.tailnets) {
                addAll(account.firstDomains)
                account.firstNames?.suffix?.let { add(it) }
                addAll(account.firstDns)
            }
            firstRoutes.forEach { add(it.names) }
        }.mapNotNull(TsDns::reservation).toSet() - tsDomains.toSet()
        // The second account's claims and current peer resolvers admit no history exceptions.
        val closedNames = if (!dual) emptyList() else buildSet {
            addAll(peerDomains)
            for (account in s.home.tailnets) {
                account.suffix?.let { add(it) }
                addAll(account.suffixHistory)
                if (account.reviewed) {
                    addAll(account.searchDomains)
                    account.splitDns.forEach { add(it.names) }
                }
            }
            for (octet in 64..127) add("$octet.100.in-addr.arpa")
            add("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa")
            tsSuffix(i.tsSuffix)?.takeIf { !s.home.tailscale || it !in tsDomains }?.let { add(it) }
        }.mapNotNull(TsDns::reservation).distinct()
        val refusedNames = closedNames + firstHistory
        // Older builds saved Headscale's login host as a suffix. Either account can
        // also advertise a parent as split DNS. Exempt only the exact login names
        // and their parents, even when signed out. Sibling devices stay private.
        val controlNames = if (!dual) emptySet() else buildSet {
            val domains = (refusedNames + tsDomains + "ts.net").toSet()
            val hosts = TsLogin.controlHosts(s.home.tsControlUrl) + s.home.tailnets.flatMap { TsLogin.controlHosts(it.controlUrl) }
            for (host in hosts) {
                val names = generateSequence(host) { it.substringAfter('.', "").ifEmpty { null } }.toList()
                if (names.any { it in domains }) addAll(names)
            }
        }
        fun exceptControls(rule: JsonObject): JsonObject {
            if (controlNames.isEmpty()) return rule
            val match = rule.filterKeys { it in MATCH || it == "type" || it == "mode" || it == "rules" }
            val except = obj("domain" to arr(*controlNames.toTypedArray()), "invert" to true)
            return JsonObject(both(JsonObject(match), except) + (rule - match.keys))
        }
        // OpenVPN routes use the DNS their server pushes, except NordVPN's own routes: those keep Nord's
        // (Threat Protection) resolvers through the tunnel.
        // unbraid's filter, when set: on VPN routes (through each route's tunnel) it replaces their own DNS and blocking.
        val filter = s.prefs.filter.server(dual)
        val filterRoutes = filter != null && s.prefs.filter.routes
        val pushedDns = { r: app.unbraid.data.Route -> !filterRoutes && (r.imported || r.loc.provider != "nord") }
        val direct = s.apps.filterValues { it == DIRECT }.keys.sorted()
        // Direct apps that pass through unbraid for the filter: still straight out, but not left out of the VPN.
        val through = direct.filter { s.prefs.filter.through(it, dual) }.toSet()
        val homeWg = s.home.wg
        val tsExit = tailscale?.exit
        val ts = tailscale != null
        val tsControl = s.home.tsControlUrl?.takeIf { ts }?.let {
            requireNotNull(TsLogin.control(it)) { TsLogin.CONTROL_ERROR }
        }
        // An exit keeps the endpoint running, but only the home toggle grants every app tailnet access.
        val homeTs = s.home.tailscale
        // A filter that lives in a home network is asked through that tunnel, as any connection to its address goes.
        val filterVia = filter?.let { homeVia(s, it, tsDomains, grants) }
        // A route on its OpenVPN server's pushed DNS asks that tunnel's one DNS server (the engine allows one per tunnel).
        val ovpnDns = { id: String -> i.links[id] is OvpnLink && s.route(id)?.let(pushedDns) == true }
        // A filter reached by name, on an imported OpenVPN route, is looked up with that tunnel's pushed DNS (it may only be known there).
        val ovpnBoot = { id: String -> !dual && filterRoutes && filterVia == null && Filters.byName(filter) && i.links[id] is OvpnLink && s.route(id)?.imported == true }
        // A Shadowsocks plugin (obfs-local, v2ray-plugin) carries TCP only: the engine sends UDP straight to the server,
        // past the plugin, where a server behind one often doesn't answer. Such routes look names up over TCP and carry no UDP.
        val tcpOnly = { id: String ->
            i.links[id] is Socks5Link && i.socksBridges[id]?.allowUdp != true ||
                (i.links[id] as? SsLink)?.profile?.plugin != null
        }
        // Keep SOCKS DNS independent of UDP relay availability so TCP still works with a TCP-only companion.
        val tcpDns = { id: String -> i.links[id] is Socks5Link || tcpOnly(id) }
        val dnsFor = { id: String -> if (id == FILTERED) "dns-filter" else if (id == DIRECT) "local" else if (ovpnDns(id)) "dns-ovpn-${tag(id)}" else "dns-r-$id" }
        val directFiltered = filter != null && s.prefs.filter.direct && s.defaultRoute == DIRECT
        // Direct websites are looked up with the filter when Direct traffic passing through is: also when the only filtered
        // Direct app lost its rule above, kept inside for another app of its user id.
        val directSitesFiltered = directFiltered || through.isNotEmpty() || i.setup.apps.any { (p, r) -> r == DIRECT && s.prefs.filter.through(p, dual) }
        // A transport's explicit bootstrap bypasses both DNS and connection rules.
        // Pin Direct addresses and keep provider bootstraps inside their original tunnel.
        val unavailable = mutableSetOf<String>()
        val pins = mutableMapOf<String, Filters.Dns?>()
        fun checkedFilter(d: Filters.Dns, via: String, server: String): Filters.Dns? {
            if (!dual) return d
            if (via !in pins) pins[via] = when {
                // A user's filter belongs to the confirmed device even on a provider route.
                tailnetFilter(d) && grants.owner(d.ip) != via -> null
                (refusedNames + tsDomains + "ts.net").any { name ->
                    Sites.under(d.ip, name) || d.tls?.let { Sites.under(it, name) } == true
                } -> null
                !Filters.byName(d) -> d.takeUnless { incompatible(it.ip, via) }
                // Resolve provider filters inside their own tunnel. A bootstrap on the
                // phone would disclose the name and could select the wrong address.
                via.startsWith("r-") -> d
                else -> lookup(via, d.ip).takeUnless { answers -> answers.any { incompatible(it, via) } }
                    ?.firstOrNull { Filters.IPV4.matches(it) }?.let { d.copy(ip = it) }
            }
            return pins[via] ?: run { unavailable += server; null }
        }
        // Pause on trusted Wi-Fi: a filter inside the home ranges ([filterVia]) is asked straight on the network there, by
        // a twin of every server that names it ([twin]) with no tunnel, as if it were out on the internet. Decided by the
        // switch alone, as the home ranges' own rule is: naming a network leaves the config as it is (an empty list
        // reports the marker for no network, so a twin never runs). A filter out on the internet keeps none: only a tunnel reaches it.
        val filterLan = filterVia == "home-wg" && s.home.pauseOnWifi
        val twin: Map<String, String> = if (!filterLan) emptyMap() else buildMap {
            if (filterRoutes) active.filter { !ovpnDns(it.id) }.forEach { put("dns-r-${it.id}", "dns-r-${it.id}-lan") }
            if (directSitesFiltered) put("dns-filter", "dns-filter-lan")
        }
        val defaultDns = if (directFiltered && !defaultBlocked) "dns-filter" else if (s.defaultRoute == DIRECT || defaultBlocked || active.isEmpty()) "local" else dnsFor(s.defaultRoute)
        // Every tunnel the app can test, with the DNS of a route on it; Tailscale even without an exit route (its nodes).
        val probeTags = active.groupBy { tag(it.id) }.mapValues { (_, rs) -> dnsFor(rs.first().id) }.toMutableMap()
            .apply { if (!dual && (ts || s.tailscale)) putIfAbsent(TS_TAG, defaultDns); if (app.unbraid.BuildConfig.DEBUG) put("direct", "local") } // debug: the line itself, for comparisons
        // Apps with their own route, grouped. Direct only appears here under lockdown (otherwise excluded at OS level); also
        // on the Direct default while that asks the filter, as those apps' lookups go to the phone's DNS.
        val perApp = s.apps.entries.groupBy({ if (it.key in through) FILTERED else it.value }, { it.key }).toSortedMap()
            .filterKeys { id -> (id != s.defaultRoute || id == DIRECT && directFiltered) && when (id) { DIRECT -> i.lockdown; BLOCK -> false; else -> true } }
            .mapValues { (_, p) -> JsonArray(p.sorted().map(::JsonPrimitive)) }
        // With Direct as the default, what Android can't name the app of may be an app kept on a VPN: refused, connections and lookups.
        val unnamedRefused = s.defaultRoute == DIRECT && perApp.keys.any { it != DIRECT && it != FILTERED }
        // A lookup of the phone's apps that Android names no app for (the tailnet's own lookups come in another way and name
        // none either). Android often can't name the app of an ordinary app's lookup (seen for about a quarter of a
        // browser's), so addresses are answered with stand-ins as for every app, and their connections are decided by the
        // app they turn out to be from. Any other type would go where no app's rule sends it, so while an app has a rule
        // of its own: HTTPS and SVCB answered empty (only hints are lost), the rest refused.
        val unnamedOdd = barred.isNotEmpty() || perApp.isNotEmpty() || socksDefault
        val unnamed = listOf(obj("inbound" to arr("tun")), obj("package_name_regex" to arr("."), "invert" to true))
        val unnamedLookups = listOf(
            obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + obj("query_type" to arr("HTTPS", "SVCB"))), "action" to "predefined", "rcode" to "NOERROR"),
            obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + obj("query_type" to arr("A", "AAAA"), "invert" to true)), "action" to "reject"))
        // Destination rules that beat any app rule. Repeated after every resolve, because fake-IP connections
        // only get a real address there.
        val deviceRoutes = buildList {
            if (allowed.isNotEmpty()) {
                mixedMatch?.let { add(JsonObject(it + obj("action" to "reject", "no_drop" to true))) }
                add(obj("network" to "icmp", "ip_cidr" to arr(TAILNET), "action" to "reject"))
                if (first.isNotEmpty()) add(obj("ip_cidr" to arr(*first.toTypedArray()), "outbound" to TS_TAG))
                if (second.isNotEmpty()) add(obj("ip_cidr" to arr(*second.toTypedArray()), "outbound" to "ts-${other!!.id}"))
            }
        }
        val network = buildList {
            refuseAddress?.let { add(it) }
            addAll(deviceRoutes)
            homeWg?.let { w ->
                homeCidrs(w).takeIf { it.isNotEmpty() }?.let { cidrs ->
                    val ranges = JsonArray(cidrs.map(::JsonPrimitive))
                    // On a trusted Wi-Fi the home ranges go straight on the local network instead of through the tunnel.
                    // Decided by the switch alone: no Wi-Fi name enters the config, so editing the list of names leaves it
                    // as it is and no reload follows (an empty list never matches, so the rule simply never fires).
                    if (s.home.pauseOnWifi)
                        add(obj("ip_cidr" to ranges, "wifi_ssid" to arr(TRUSTED_WIFI), "outbound" to "direct"))
                    add(obj("ip_cidr" to ranges, "outbound" to "home-wg"))
                }
            }
            if (homeTs) {
                val subnets = if (dual) homeSubnets(s).filterNot { within(it, TAILNET) } else listOf(TAILNET) + homeSubnets(s)
                if (subnets.isNotEmpty()) add(obj("ip_cidr" to JsonArray(subnets.map(::JsonPrimitive)), "outbound" to TS_TAG))
            }
            if (s.prefs.lan) add(obj("ip_cidr" to JsonArray(LAN.map(::JsonPrimitive)), "outbound" to "direct"))
        }

        // A Direct website is looked up like other Direct traffic that passes through: with the filter where one applies to it.
        val siteDns = { id: String -> if (id == DIRECT && filter != null && directSitesFiltered) "dns-filter" else dnsFor(id) }
        // Websites with a route of their own: each run matches its names and every name under them. A rule for a name the
        // tailnet's or the local network's lookup rule answers first is left out: it could never apply.
        val match = { names: List<String> -> arrayOf<Pair<String, Any>>("domain" to JsonArray(names.map(::JsonPrimitive)), "domain_suffix" to JsonArray(names.map { JsonPrimitive(".$it") })) }
        val runs = Sites.runs(Sites.applied(s, reported = i.tsSuffix))
        val sites = runs.map { (id, names) -> id to match(names) }
        // The most specific rule wins, Block included: a name with a route or Direct of its own under a blocked website is
        // left to its own rule, as a blocked name under a routed website is blocked. A website a rule of yours answers is
        // no website rule any more, but it stays a block's exception (the block never sees a name a rule answers), unless
        // its own route can't run: then the block stands, as it would for the website's own rule.
        val routed = runs.filter { it.first != BLOCK }.flatMap { it.second } +
            @OptIn(SavedSites::class) (s.sites.filter { (n, id) -> id !in refused && Sites.off(n, id, s, reported = i.tsSuffix)?.by.let {
                it == Sites.Off.By.RULE || dual && it == Sites.Off.By.TAILNET
            } }.keys)
        val except = { names: List<String> -> routed.filter { r -> names.any { r.endsWith(".$it") } } }
        // Where a saved website and an ending the tailnet's or the local network's lookup rule answers overlap (the website
        // itself, or such an ending under it), lookups get a plain address there. A connection that still carries such a
        // name came by a stand-in address handed out while a website rule covered it (the domain table outlives a reload):
        // refused, so the app looks the name up again and gets what applies now, never the route of a website above it.
        val answered = (if (homeTs) tsDomains else emptyList()) + (if (s.prefs.lan) LOCAL_NAMES else emptyList())
        @OptIn(SavedSites::class) val retired = s.sites.filterValues { it != BLOCK }.keys
            .flatMap { n -> answered.mapNotNull { x -> if (Sites.under(n, x)) n else x.takeIf { Sites.under(it, n) } } }.distinct().sorted()

        // The user's own rules, then the tailnet's ([DnsRules.all]): names ending in a rule's own names are answered by its
        // server through the tunnel it goes by ("ts" or "wg", the same tags the home routes use; a tailnet rule's Tailscale,
        // or the default route's tunnel for a server out on the internet), never through another one that happens to cover
        // the address. A rule whose tunnel can't reach its server answers nothing: its names are refused, never left to a
        // stand-in or to the route's own resolver (that would hand the name to the provider).
        // Keep the single-account split resolvers out of the dual name policy.
        val dnsRules = selectedDnsRules(s, i.tsSuffix, refused)
        val ruleNames = dnsRules.map { it.names }
        val ruleTag = dnsRules.map { when (it.via) { "wg" -> "home-wg"; DnsRules.VIA_EXIT -> tag(s.defaultRoute); else -> TS_TAG } }
        // Quad100 is the first endpoint's own resolver, never an address granted to a device.
        val ruleDns = dnsRules.mapIndexed { n, r ->
            if (r.server == DnsRules.TAILNET_DNS && (r.via == DnsRules.VIA_TAILNET || dual && r.via == "ts"))
                "dns-tailnet" else "dns-rule-$n"
        }
        val placed = dnsRules.mapIndexed { n, rule ->
            if (dual && ruleDns[n] == "dns-tailnet") grants.firstOpen
            else DnsRules.placeable(rule, s, refused) && !incompatible(rule.server, ruleTag[n])
        }
        // Pause on trusted Wi-Fi: a rule of yours that goes via the home tunnel and asks a server inside the home ranges is
        // asked straight on the network there, by a twin of that server ([lanDns]) with no tunnel. A server out on the
        // internet keeps none: only the tunnel reaches it. Decided by the switch alone, as the ranges' own rule is: naming
        // a network leaves the config as it is (an empty list reports the marker for no network, so the twin never runs).
        val lan = dnsRules.map { r ->
            r.via == "wg" && s.home.pauseOnWifi &&
                homeWg?.let { w -> homeCidrs(w).any { within(r.server, it) } } == true
        }
        val lanDns = dnsRules.indices.map { "dns-rule-$it-lan" }
        // What one branch of a paused rule is gated on: the trusted Wi-Fi, or any network but it.
        fun wifi(trusted: Boolean) = if (trusted) obj("wifi_ssid" to arr(TRUSTED_WIFI)) else obj("wifi_ssid" to arr(TRUSTED_WIFI), "invert" to true)
        // [rule] as it is, or, when [tag] names a server with a twin here, the two rules that choose between them: one per
        // Wi-Fi state, so a lookup is asked once and never left to the phone's DNS.
        fun byWifi(rule: JsonObject, tag: String): List<JsonObject> {
            if (tag in unavailable) {
                // Refuse the lookup, including old stand-ins. A literal destination needs no DNS.
                val match = rule - "server" - "action"
                val names = if (rule["action"] == JsonPrimitive("resolve") && "domain" !in match)
                    mapOf("domain_regex" to arr(".+")) else emptyMap()
                return listOf(JsonObject(match + names + ("action" to JsonPrimitive("reject"))))
            }
            return twin[tag]?.let { lan ->
                val match = JsonObject(rule.filterKeys { it != "server" && it != "action" })
                fun branch(to: String, only: JsonObject) = JsonObject(rule.filterKeys { it == "action" } + mapOf(
                    "server" to JsonPrimitive(to), "type" to JsonPrimitive("logical"), "mode" to JsonPrimitive("and"),
                    "rules" to JsonArray(listOfNotNull(match.takeIf { it.isNotEmpty() }, only))))
                listOf(branch(lan, wifi(true)), branch(tag, wifi(false)))
            } ?: listOf(rule)
        }
        // The home network's own ranges, as a rule that matches them is written.
        val homeRanges = JsonArray((homeWg?.let(::homeCidrs) ?: emptyList()).map(::JsonPrimitive))
        // A tailnet rule above a Headscale MagicDNS domain the user hasn't allowed leaves that domain's names to their
        // usual way, at the lookup and at the connection: each of its rules matches its names and NOT that domain's.
        val carved = DnsRules.carved(s, i.tsSuffix)
        val cuts = dnsRules.map { r -> carved?.takeIf { DnsRules.tailnets(r, s) && Sites.under(it, r.names) } }
        // [also]: further conditions the rule's names must meet too (a logical "and": in one rule the engine ORs names and addresses).
        fun cut(n: Int, r: JsonObject, vararg also: JsonObject?): JsonObject {
            val more = also.filterNotNull() + listOfNotNull(cuts[n]?.let { c -> obj("domain_suffix" to arr(c), "invert" to true) })
            return if (more.isEmpty()) r else JsonObject(r.filterKeys { it !in MATCH } + mapOf("type" to JsonPrimitive("logical"), "mode" to JsonPrimitive("and"),
                "rules" to JsonArray(listOf(JsonObject(r.filterKeys { it in MATCH })) + more)))
        }
        // The addresses a rule's tunnel carries, its names' answers checked against them after the resolve; null = every
        // address (a peer that routes all, Tailscale with an exit node, the default route's tunnel). IPv4 only: so is the resolve.
        // Tailscale: every private range (the tailnet, Home subnets, and any subnet route it advertises: accept_routes).
        val carries = dnsRules.map { r -> when {
            r.via == "wg" -> homeWg?.let { w -> (w.allowedIps.mapNotNull(::canonical) + homeCidrs(w)).distinct() }
            r.via == DnsRules.VIA_EXIT || tsExit != null -> null
            else -> PRIVATE
        }?.takeUnless { "0.0.0.0/0" in it } }
        // The longest ending first: a name under two of them is answered by the more specific rule, whatever the list order.
        val bySpecificity = dnsRules.indices.sortedByDescending { dnsRules[it].names.length }
        // A setup with rules of its own gets new rules on the connection side; without them every rule stays as it was.
        val ruled = dnsRules.isNotEmpty()
        // A blocked website's names, its names with a route of their own under them aside: refused, at the lookup and at
        // the connection (where `no_drop` is added: never dropped).
        val banned = { names: List<String> -> except(names).let { own ->
            if (own.isEmpty()) obj(*match(names), "action" to "reject")
            else obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj(*match(names)), obj(*match(own), "invert" to true))), "action" to "reject")
        } }

        val protectedReply = obj("match_response" to true, "ip_cidr" to arr(TAILNET, TAILNET6))
        val wrongFirstReply by lazy {
            if (first.isEmpty()) protectedReply
            else both(protectedReply, obj("match_response" to true, "ip_cidr" to outsideHosts(first)))
        }

        // These resolvers return real addresses. Once the app chooses one, the route
        // no longer sees the rest of the answer or which resolver supplied it.
        fun realAnswers(match: Pair<String, Any>, server: String) = buildList {
            if (dual) {
                if (server == "dns-tailnet") add(obj(match, "query_type" to arr("AAAA"), "action" to "predefined", "rcode" to "NOERROR"))
                val types = "query_type" to arr("A", "AAAA")
                // Keep Android's cached device answers short across sign-out and account changes.
                val evaluate = obj(match, types, "action" to "evaluate", "server" to server, "disable_optimistic_cache" to true)
                add(if (server == "dns-tailnet") JsonObject(evaluate + obj("rewrite_ttl" to 1)) else evaluate)
                val conflict = if (server == "dns-tailnet") wrongFirstReply else protectedReply
                add(JsonObject(both(obj(match, types), conflict) + obj("action" to "reject")))
                add(obj(match, types, "match_response" to true, "action" to "respond"))
                // A failed evaluation must not retry the same question through the ordinary resolver.
                add(JsonObject(both(obj(match), obj(types)) + obj("action" to "reject")))
                add(obj(match, "query_type" to arr("HTTPS", "SVCB"), "action" to "predefined", "rcode" to "NOERROR"))
            }
            add(obj(match, "server" to server))
        }

        fun tailnetLookups() = buildList {
            if (homeTs && tsDomains.isNotEmpty()) {
                val names = "domain_suffix" to arr(*tsDomains.toTypedArray())
                if (barred.isNotEmpty()) add(obj("type" to "logical", "mode" to "and",
                    "rules" to JsonArray(unnamed + obj(names)), "action" to "reject"))
                addAll(realAnswers(names, "dns-tailnet"))
            }
        }

        return buildJsonObject {
            putJsonObject("log") { put("level", "warn"); put("timestamp", false) }
            putJsonObject("dns") {
                putJsonArray("servers") {
                    add(obj("type" to "fakeip", "tag" to "fake", "inet4_range" to FAKE_RANGES[i.fakeBlock]))
                    add(obj("type" to "local", "tag" to "local"))
                    // One per rule that can run, through the tunnel that rule chose.
                    bySpecificity.filter { placed[it] && ruleDns[it] != "dns-tailnet" }.forEach { n ->
                        val tcp = dnsRules[n].via == DnsRules.VIA_EXIT && tcpDns(s.defaultRoute) // as the route's own lookups go
                        add(obj("type" to if (tcp) "tcp" else "udp", "tag" to ruleDns[n], "server" to dnsRules[n].server, "detour" to ruleTag[n]))
                        // The same server asked straight on the network, for the trusted Wi-Fi: nothing changed but the tunnel.
                        if (lan[n]) add(obj("type" to if (tcp) "tcp" else "udp", "tag" to lanDns[n], "server" to dnsRules[n].server))
                    }
                    val boots = HashSet<String>() // one lookup server per tunnel: the engine allows one OpenVPN DNS server per endpoint
                    active.filter { !ovpnDns(it.id) }.forEach { r ->
                        val boot = "boot-${tag(r.id)}"
                        val ip = dnsServer(s, r, i.links[r.id])
                        val own = obj("type" to if (tcpDns(r.id)) "tcp" else "udp", "tag" to "dns-r-${r.id}", "server" to ip, "detour" to tag(r.id))
                        if (filter == null || !filterRoutes) {
                            if (incompatible(ip, tag(r.id))) unavailable += "dns-r-${r.id}" else add(own)
                        } else if (dual) {
                            val server = "dns-r-${r.id}"
                            val via = filterVia ?: tag(r.id)
                            val pin = checkedFilter(filter, via, server) ?: return@forEach
                            if (Filters.byName(pin) && boots.add(boot))
                                add(JsonObject(own + ("tag" to JsonPrimitive(boot))))
                            add(filterDns(pin, server, via, boot, filterVia == null && tcpDns(r.id)))
                            if (filterLan) add(filterDns(pin, "$server-lan", "direct", "local"))
                        } else if (filterVia != null) {
                            add(filterDns(filter, "dns-r-${r.id}", filterVia, "dns-tailnet"))
                            // The same filter asked straight on the network, for the trusted Wi-Fi: nothing changed but the tunnel.
                            if (filterLan) add(filterDns(filter, "dns-r-${r.id}-lan", "direct", "local"))
                        } else {
                            // A filter reached by name is looked up first through the same tunnel, with the route's own resolver.
                            if (Filters.byName(filter) && boots.add(boot)) add(
                                if (ovpnBoot(r.id)) obj("type" to "openvpn", "tag" to boot, "endpoint" to tag(r.id), "accept_default_resolvers" to true, "fallback_server" to "9.9.9.9")
                                else JsonObject(own + ("tag" to JsonPrimitive(boot))),
                            )
                            add(filterDns(filter, "dns-r-${r.id}", tag(r.id), boot, tcpDns(r.id)))
                        }
                    }
                    // Direct traffic the filter applies to goes to it straight, not through a tunnel.
                    if (filter != null && directSitesFiltered) {
                        checkedFilter(filter, filterVia ?: "direct", "dns-filter")?.let { pin ->
                            add(filterDns(pin, "dns-filter", filterVia ?: "direct", if (filterVia != null) "dns-tailnet" else "local"))
                            if (filterLan) add(filterDns(pin, "dns-filter-lan", "direct", "local"))
                        }
                    }
                    active.filter { ovpnDns(it.id) }.map { tag(it.id) }.distinct().forEach { t ->
                        // The OpenVPN server supplies this address after compilation. In dual
                        // mode we cannot verify it before the transport bypasses routing.
                        if (dual) {
                            unavailable += "dns-ovpn-$t"
                            return@forEach
                        }
                        // A server that pushes no DNS at all is answered by Quad9 through the same tunnel (an engine patch).
                        add(obj("type" to "openvpn", "tag" to "dns-ovpn-$t", "endpoint" to t, "accept_default_resolvers" to true, "fallback_server" to "9.9.9.9"))
                    }
                    if (homeTs) add(obj("type" to "tailscale", "tag" to "dns-tailnet", "endpoint" to TS_TAG, "accept_default_resolvers" to false))
                }
                putJsonArray("rules") {
                    // Same-user peer queries reach the DNS router directly. Preserve single-account service.
                    if (dual) {
                        val peers = listOfNotNull(TS_TAG.takeIf { ts }) + extras.map { "ts-${it.id}" }
                        if (peers.isNotEmpty()) add(obj("inbound" to arr(*peers.toTypedArray()), "action" to "reject"))
                    }
                    // Block comes first: no name is looked up for a blocked app, nor a blocked website's for anyone, except a
                    // name under it with a route of its own, which its own rule below answers.
                    if (deniedOwners.isNotEmpty()) add(obj("package_name" to deniedOwners, "action" to "reject"))
                    if (dual) {
                        if (closedNames.isNotEmpty()) add(exceptControls(obj("domain_suffix" to arr(*closedNames.toTypedArray()), "action" to "reject")))
                        historyRules(firstHistory, tsDomains).forEach { add(exceptControls(it)) }
                        val official = tsDomains.filter { Sites.under(it, "ts.net") }
                        if (official.isEmpty()) add(exceptControls(obj("domain_suffix" to arr("ts.net"), "action" to "reject")))
                        else add(exceptControls(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(
                            obj("domain_suffix" to arr("ts.net")),
                            obj("domain_suffix" to arr(*official.toTypedArray()), "invert" to true)
                        )), "action" to "reject")))
                        // A permitted child may itself contain a blocked site. Its exception belongs
                        // only to its ancestors, never to another blocked name in the same run.
                        for ((id, names) in runs) if (id == BLOCK) for (name in names) add(banned(listOf(name)))
                        tailnetLookups().forEach { add(exceptControls(it)) }
                    }
                    // A proxy companion's own lookups go to the phone's resolver, but never a rule's names: those are the
                    // rule's server's own to answer, so this comes before the `local` rule for the companion.
                    if (socksCompanions.isNotEmpty() && ruleNames.isNotEmpty())
                        add(obj("package_name" to companionPackages, "domain_suffix" to arr(*ruleNames.toTypedArray()), "action" to "reject"))
                    if (socksCompanions.isNotEmpty()) realAnswers("package_name" to companionPackages, "local").forEach { add(it) }
                    if (!dual) for ((id, names) in runs) if (id == BLOCK) add(banned(names))
                    // The tailnet's own names come before any rule's: a MagicDNS suffix a rule's ending covers (a Headscale
                    // suffix under a rule for the name above it) stays with the tailnet, which answers those names already.
                    if (!dual) tailnetLookups().forEach { add(it) }
                    // The user's own rules, after the tailnet's and before the local network's and the stand-ins: an
                    // unidentified lookup may be a blocked app's, so while one is blocked a rule's names are refused whole
                    // (the tailnet's own lookups have no TUN inbound).
                    if (barred.isNotEmpty() && ruleNames.isNotEmpty()) add(obj("type" to "logical", "mode" to "and",
                        "rules" to JsonArray(unnamed + obj("domain_suffix" to arr(*ruleNames.toTypedArray()))), "action" to "reject"))
                    for (n in bySpecificity) {
                        val names = "domain_suffix" to arr(dnsRules[n].names)
                        val addresses = "query_type" to arr("A", "AAAA")
                        // Never "no rule": without one the name would fall to a stand-in or to the route's resolver.
                        if (!placed[n]) { add(cut(n, obj(names, "action" to "reject"))); continue }
                        if (dual && ruleTag[n] == TS_TAG)
                            add(cut(n, obj(names, "query_type" to arr("AAAA"), "action" to "predefined", "rcode" to "NOERROR")))
                        // A hint a program would connect to as it is: answered empty, so the connection goes by the name.
                        add(cut(n, obj(names, "query_type" to arr("HTTPS", "SVCB"), "action" to "predefined", "rcode" to "NOERROR")))
                        // A paused rule asks its twin on a trusted Wi-Fi and its own server elsewhere: one rule per branch,
                        // so a name is never asked twice and never left to the phone's DNS.
                        val paths = if (lan[n]) listOf(lanDns[n] to wifi(true), ruleDns[n] to wifi(false)) else listOf(ruleDns[n] to null)
                        for ((dns, only) in paths)
                            add(cut(n, obj(names, addresses, "action" to "evaluate", "server" to dns, "disable_optimistic_cache" to true), only))
                        // Refuse the initial answer too. A later resolve may see a different reply.
                        if (dual) add(cut(n, obj(names, addresses, "action" to "reject"),
                            if (ruleTag[n] == TS_TAG) wrongFirstReply else protectedReply))
                        // Answered with an address: a stand-in that carries the name on to the rule's tunnel. The address
                        // test is a rule of its own: beside the names it would be either-or (sing-box), so no such name got one too.
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOfNotNull(obj(names, addresses),
                            cuts[n]?.let { obj("domain_suffix" to arr(it), "invert" to true) }, obj("match_response" to true, "ip_accept_any" to true))),
                            "server" to "fake", "rewrite_ttl" to 1))
                        // Answered with no such name or no address: `respond` hands the answer on as it is, a SERVFAIL
                        // included, never another resolver's answer.
                        add(cut(n, obj(names, addresses, "match_response" to true, "action" to "respond")))
                        // No answer at all (a timeout, the tunnel down or its server unreachable): the lookup fails, it
                        // never becomes a stand-in.
                        add(cut(n, obj(names, addresses, "action" to "reject")))
                        // Any other type (TXT, SRV, PTR…) is the rule's server's to answer, and only its.
                        for ((dns, only) in paths) add(cut(n, obj(names, "server" to dns, "disable_cache" to true), only))
                    }
                    // With the local network blocked too for blocked apps, a local name Android names no app for may be a blocked
                    // app's: never asked of the local network's resolver.
                    if (s.prefs.lan && barred.isNotEmpty() && s.prefs.blockLan)
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + obj("domain_suffix" to arr(*LOCAL_NAMES.toTypedArray()))), "action" to "reject"))
                    if (s.prefs.lan) realAnswers("domain_suffix" to arr(*LOCAL_NAMES.toTypedArray()), "local").forEach { add(it) }
                    // While an app is blocked, a lookup Android names no app for may be that app's: other than an address (or
                    // a local name allowed above), answered empty or refused before the remaining website rules.
                    if (barred.isNotEmpty()) unnamedLookups.forEach { add(it) }
                    if (unavailable.isNotEmpty()) {
                        // Select the website, then the app, before handing out a stand-in for an unusable filter.
                        fun address(dns: String, vararg match: Pair<String, Any>) =
                            if (dns in unavailable) obj(*match, "query_type" to arr("A", "AAAA"), "action" to "reject")
                            else obj(*match, "query_type" to arr("A", "AAAA"), "server" to "fake", "rewrite_ttl" to 1)
                        for ((id, names) in sites) if (id != BLOCK) add(address(siteDns(id), *names))
                        for ((id, pkgs) in perApp) add(address(dnsFor(id), "package_name" to pkgs))
                        add(address(defaultDns))
                    } else add(obj("query_type" to arr("A", "AAAA"), "server" to "fake", "rewrite_ttl" to 1))
                    // HTTPS and SVCB records can carry address hints, which a program would connect to as they are: not stand-in
                    // addresses, so the website's rule would be skipped. They are answered empty, which costs the hints,
                    // protocol parameters and Encrypted Client Hello keys. Other types (TXT…) go to the website's exit, else
                    // to the asking app's own, never the ISP.
                    for ((id, names) in sites) if (id != BLOCK) {
                        if (id !in refused && siteDns(id) !in unavailable) add(obj(*names, "query_type" to arr("HTTPS", "SVCB"), "action" to "predefined", "rcode" to "NOERROR"))
                        if (id in refused) add(obj(*names, "action" to "reject")) else byWifi(obj(*names, "server" to siteDns(id)), siteDns(id)).forEach { add(it) }
                    }
                    for ((id, pkgs) in perApp) {
                        if (id in refused) add(obj("package_name" to pkgs, "action" to "reject"))
                        else byWifi(obj("package_name" to pkgs, "server" to dnsFor(id)), dnsFor(id)).forEach { add(it) }
                    }
                    // A lookup Android names no app for matches no app rule: an address one got a stand-in above (its connection
                    // is decided by the app it is from); any other type would go to the default's resolver.
                    if (unnamedOdd && barred.isEmpty()) unnamedLookups.forEach { add(it) }
                    // A blocked default never falls back to another resolver: the phone's network would see the names.
                    if (defaultBlocked || defaultDns in unavailable) add(obj("action" to "reject"))
                    // `final` can't choose by Wi-Fi: where it names a server with a twin, the same two rules stand here instead.
                    if (defaultDns in twin && defaultDns !in unavailable) byWifi(obj(), defaultDns).forEach { add(it) }
                }
                // The engine requires a real default even behind the unconditional rejection above.
                put("final", if (defaultDns in unavailable) "local" else defaultDns)
                put("strategy", "ipv4_only")
                // A slow or re-handshaking exit must not hold every app's new connections: answer from the cache
                // (stale if need be) and refresh in the background, and give up on a lookup sooner than the 10 s default.
                put("optimistic", buildJsonObject { put("enabled", true); put("timeout", "1h") }) // stale at most an hour, not the 3-day default
                put("timeout", "5s")
                put("cache_capacity", 4096)
            }
            putJsonArray("inbounds") {
                add(buildJsonObject {
                    put("type", "tun"); put("tag", "tun")
                    put("address", arr("$TUN_ADDR/$TUN_PREFIX"))
                    put("mtu", 9000)
                    put("auto_route", true)
                    put("strict_route", true)
                    // gVisor: on Android 17 the kernel TCP path of "mixed" never answered (Direct and Shadowsocks timed
                    // out on the emulator; cf. sing-tun#98). WireGuard, OpenVPN and Tailscale forward their flows past
                    // the stack either way, at the same speed.
                    put("stack", "gvisor")
                    // Forwarded flows and UDP are forgotten after udp_timeout idle (5 min by default), which silently
                    // kills idle long-lived connections like push (FCM heartbeats run up to ~28 min apart).
                    put("udp_timeout", "30m")
                    // Under system lockdown Android drops anything that bypasses the TUN, so LAN goes through `direct` instead.
                    // With an app on Block too, unless the user lets the LAN be: it stays inside (and goes out through `direct`),
                    // or that app could still reach the devices around it past every rule here.
                    val bypass = s.prefs.lan && !i.lockdown && (barred.isEmpty() || !s.prefs.blockLan)
                    if (dual || bypass) {
                        // LAN never enters the tunnel: Android sends it straight to Wi-Fi. Home subnets reached
                        // through a tunnel stay routed, because the more specific route wins.
                        val home = (if (homeTs) homeSubnets(s) else emptyList()) + (homeWg?.let(::homeCidrs) ?: emptyList())
                        val routes = listOf("0.0.0.0/0") + home
                        val capture = if (dual) (routes + TAILNET + s.home.tailnetHosts()).distinct() else routes
                        put("route_address", JsonArray(capture.map(::JsonPrimitive)))
                        // Android applies exclusions after inclusions, so an exclusion equal to a home prefix would win.
                        if (bypass) put("route_exclude_address", JsonArray((LAN - home.toSet()).map(::JsonPrimitive)))
                    }
                    // Left out by Android: the apps the setup calls outside, so the screens and the engine follow one rule.
                    put("exclude_package", JsonArray((i.excludedApps + i.selfPackage).map(::JsonPrimitive)))
                })
                // No tunnel to test, no inbound: sing-box would run a proxy with an empty user list unauthenticated.
                i.probe?.takeIf { probeTags.isNotEmpty() }?.let { (port, password) ->
                    add(buildJsonObject {
                        put("type", "mixed"); put("tag", PROBE); put("listen", "127.0.0.1"); put("listen_port", port)
                        putJsonArray("users") { probeTags.keys.forEach { t -> add(obj("username" to t, "password" to password)) } }
                    })
                }
            }
            val endpoints = buildJsonArray {
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r ->
                    when (val l = i.links.getValue(r.id)) {
                        // The provider's own multi-hop is one ordinary tunnel to the entry's server: no detour.
                        is WgLink -> add(wg(tag(r.id), l.peer, r.name, r.via?.takeIf { !r.viaNative }?.let { v -> shared[v] ?: error("${r.name}: its Via isn't connected") }))
                        // Keeps the pushed DNS if any route on this tunnel uses it, not only the route that owns it.
                        is OvpnLink -> Manual.ovpnEndpoint(tag(r.id), l.profile).let { e -> add(if (active.any { tag(it.id) == tag(r.id) && (ovpnDns(it.id) || ovpnBoot(it.id)) }) openVpn(e) else e) }
                        is Socks5Link, is SsLink, is TsLink -> Unit
                    }
                }
                homeWg?.let { add(wg("home-wg", it.copy(mtu = minOf(it.mtu, app.unbraid.data.MTU_MIN)), "the home network")) }
                if (ts) add(buildJsonObject {
                    put("type", "tailscale"); put("tag", TS_TAG)
                    put("state_directory", i.tsDir)
                    put("hostname", i.tsName ?: "unbraid")
                    put("accept_routes", true)
                    s.home.tsAuthKey?.let { put("auth_key", it) }
                    tsControl?.let { put("control_url", it.url) }
                    // A speed test can temporarily select an exit on a Home-only endpoint.
                    put("exit_node_allow_lan_access", s.prefs.lan)
                    tsExit?.let { put("exit_node", it) }
                })
                for (account in extras) add(buildJsonObject {
                    require(tailnetId.matches(account.id))
                    put("type", "tailscale"); put("tag", "ts-${account.id}")
                    put("state_directory", File(File(i.tsDir).parentFile, "tailscale-more/${account.id}").path)
                    put("hostname", i.tsName ?: "unbraid")
                    put("accept_routes", false)
                    account.controlUrl?.let { put("control_url", requireNotNull(TsLogin.control(it)) { TsLogin.CONTROL_ERROR }.url) }
                })
            }
            put("endpoints", endpoints)
            putJsonArray("outbounds") {
                add(obj("type" to "direct", "tag" to "direct"))
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? WgLink)?.peer?.vmess?.let { add(vmess(tag(r.id), it)) } }
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? WgLink)?.peer?.ss?.let { add(ss(tag(r.id), it)) } }
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? SsLink)?.let {
                    add(Manual.ssOutbound(tag(r.id), it.profile).let { o -> if (tcpOnly(r.id)) JsonObject(o + ("network" to JsonPrimitive("tcp"))) else o })
                } }
                active.forEach { r ->
                    if (i.links[r.id] is Socks5Link) i.socksBridges.getValue(r.id).let { bridge ->
                        val outbound = obj("type" to "socks", "tag" to tag(r.id), "server" to "127.0.0.1", "server_port" to bridge.port,
                            "version" to "5", "username" to bridge.username, "password" to bridge.password)
                        // Carry engine datagrams on the authenticated local stream. The bridge uses UDP to the companion.
                        val transport = if (bridge.allowUdp) "udp_over_tcp" to JsonPrimitive(true)
                            else "network" to JsonPrimitive("tcp")
                        add(JsonObject(outbound + transport))
                    }
                }
            }
            putJsonObject("route") {
                if (sharedDenial) putJsonArray("rule_set") {
                    add(obj("type" to "inline", "tag" to "tailnet-reserved", "rules" to JsonArray(listOfNotNull(denied))))
                    if (allowed.size > 1) add(obj("type" to "inline", "tag" to "tailnet-mixed", "rules" to JsonArray(mixed)))
                }
                putJsonArray("rules") {
                    // The tunnels carry the phone's own connections and their replies, never new ones a server or peer
                    // opens: those would reach the phone, its network and the home network through another route.
                    val tunnels = inboundTags(endpoints)
                    if (tunnels.isNotEmpty()) add(obj("inbound" to JsonArray(tunnels), "action" to "reject"))
                    refuseAddress?.let { add(it) }
                    // Old stand-ins must not trigger an explicit resolve past the DNS refusals.
                    if (dual) add(exceptControls(obj("domain_suffix" to arr(*(refusedNames + tsDomains + "ts.net").distinct().toTypedArray()),
                        "action" to "reject", "no_drop" to true)))
                    // An app on Block gets nothing, on any route: before its lookups are taken over, the home network, the LAN, a
                    // website's route and its own.
                    if (deniedOwners.isNotEmpty()) add(obj("package_name" to deniedOwners, "action" to "reject", "no_drop" to true))
                    if (allowed.isNotEmpty()) {
                        // Pinned paths can't switch tunnels. Check literals before even the DNS hijack.
                        if (socksCompanions.isNotEmpty()) {
                            add(obj("package_name" to companionPackages, "ip_cidr" to arr(TAILNET, TAILNET6), "action" to "reject"))
                        }
                        if (i.probe != null) add(obj("inbound" to PROBE, "ip_cidr" to arr(TAILNET, TAILNET6), "action" to "reject"))
                        if (barred.isNotEmpty()) {
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + ranges), "action" to "reject"))
                        }
                        // Keep port 53 under the same name policy even on granted hosts.
                        add(obj("ip_cidr" to arr(TAILNET), "port" to 53, "network" to "tcp", "action" to "reject", "no_drop" to true))
                    }
                    // With rules of your own, the tunnel's own DNS address is refused over TCP too: it answers no TCP
                    // connection (the engine takes over UDP lookups only), so nothing may wait on one there.
                    if (ruled) add(obj("ip_cidr" to arr("$TUN_DNS/32"), "port" to 53, "network" to "tcp", "action" to "reject", "no_drop" to true))
                    add(obj("inbound" to arr("tun"), "protocol" to "dns", "action" to "hijack-dns"))
                    // UDP only: the engine never completes a hijacked TCP connection, and apps test "am I online?" by
                    // opening TCP to 8.8.8.8:53. That TCP goes out through the app's own exit like any other connection.
                    add(obj("inbound" to arr("tun"), "port" to 53, "network" to "udp", "action" to "hijack-dns"))
                    deviceRoutes.forEach { add(it) }
                    // With an app on Block, what can't be told apart from its traffic goes too, here already (the LAN and home rules
                    // come later): pings, which have no app, and connections Android names no app for. After the lookups above,
                    // which every app needs and which are answered by who asks. Only from the phone's apps: the app's own tests
                    // come in another way and name no app either.
                    if (barred.isNotEmpty()) {
                        add(obj("inbound" to arr("tun"), "network" to "icmp", "action" to "reject"))
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj("inbound" to arr("tun")), obj("package_name_regex" to arr("."), "invert" to true))), "action" to "reject"))
                    }
                    // Fake IPs an app kept from the previous domain table name nothing now: refused at once, so the app
                    // looks the name up again instead of waiting on a dead address.
                    add(obj("ip_cidr" to JsonArray((FAKE_RANGES - FAKE_RANGES[i.fakeBlock]).map(::JsonPrimitive)), "action" to "reject", "no_drop" to true))
                    // The companion's upstream must never return through its own SOCKS5 listener.
                    if (socksCompanions.isNotEmpty()) {
                        // A companion's own connection to a rule's name is refused: only the rule's tunnel may reach it,
                        // never the phone's resolver this rule gives the companion just below.
                        if (ruled) add(obj("package_name" to companionPackages, "domain_suffix" to arr(*ruleNames.toTypedArray()), "action" to "reject", "no_drop" to true))
                        add(obj("inbound" to arr("tun"), "package_name" to companionPackages, "action" to "resolve", "server" to "local"))
                        refuseAddress?.let { add(it) }
                        if (dual) add(obj("inbound" to arr("tun"), "package_name" to companionPackages,
                            "ip_cidr" to arr(TAILNET, TAILNET6), "action" to "reject"))
                        add(obj("inbound" to arr("tun"), "package_name" to companionPackages, "outbound" to "direct"))
                    }
                    // The app's own tests: each proxy user goes out through its exit only, names resolved there too.
                    if (i.probe != null) probeTags.forEach { (t, dns) -> // nothing to add when there is no tunnel
                        byWifi(obj("inbound" to PROBE, "auth_user" to arr(t), "action" to "resolve", "server" to dns), dns).forEach { add(it) }
                        refuseAddress?.let { add(it) }
                        if (dual) add(obj("inbound" to PROBE, "auth_user" to arr(t),
                            "ip_cidr" to arr(TAILNET, TAILNET6), "action" to "reject"))
                        add(obj("inbound" to PROBE, "auth_user" to arr(t), "outbound" to t))
                    }
                    // The home and LAN address rules stand here only without rules of your own: with some, they wait until
                    // below them, so a name is resolved at its own rule's server before any address decides where it goes.
                    if (!ruled) network.forEach { add(it) }
                    // While Tailscale waits for a sign-in, its login pages skip the tailnet for apps on a Tailscale exit: the
                    // exit node can't carry them before the sign-in. Other apps keep their own exits, and once signed in
                    // these sites follow the exit too (the engine's own control traffic never needs the rule).
                    val tsLogin = if (!ts || !i.tsLoginPending) emptyList() else listOfNotNull(
                        ("domain_suffix" to arr("tailscale.com", "tailscale.io")).takeIf { tsExit != null && officialTs(s.home) },
                        // An address only when it truly is one (no lookup): "1hs.example.com" is a name.
                        tsControl?.host?.let { h ->
                            when {
                                ipv4(h) != null -> "ip_cidr" to arr("$h/32")
                                h.startsWith("[") -> h.trim('[', ']').takeIf { '%' !in it }?.let { "ip_cidr" to arr("$it/128") } // a zone can't be routed on
                                else -> "domain" to arr(h)
                            }
                        },
                    )
                    val onTs = { id: String -> s.route(id)?.tsExit != null }
                    // A blocked website's names are refused before any rule for your own names has its say: one under it
                    // stays refused, its names with a route of their own aside (they reach their own rule below).
                    if (ruled) for ((id, names) in runs) if (id == BLOCK) add(JsonObject(banned(names) + ("no_drop" to JsonPrimitive(true))))
                    // The tailnet's names are the tailnet's to answer, its own lookup rule above any rule of yours: a
                    // stand-in an app kept for one is refused, so the app looks the name up again instead of reaching it
                    // through a rule's tunnel (a Headscale suffix under a rule for the name above it).
                    if (ruled && homeTs && tsDomains.isNotEmpty())
                        add(exceptControls(obj("domain_suffix" to arr(*tsDomains.toTypedArray()), "action" to "reject", "no_drop" to true)))
                    // A name you gave a rule is resolved again at that rule's own server and sent only into its own tunnel:
                    // never the route of its app or of a website, the home network by address or the LAN straight out. A
                    // rule that can't run refuses its names here, never leaving them to another resolver. An answer its
                    // tunnel can't carry is refused at once too, never sent in to hang there.
                    if (ruled) for (n in bySpecificity) {
                        val names = "domain_suffix" to arr(dnsRules[n].names)
                        if (!placed[n]) { add(cut(n, obj(names, "action" to "reject", "no_drop" to true))); continue }
                        // Resolved by the server its Wi-Fi state reaches, as its own lookup was.
                        val paths = if (lan[n]) listOf(lanDns[n] to wifi(true), ruleDns[n] to wifi(false)) else listOf(ruleDns[n] to null)
                        for ((dns, only) in paths)
                            add(cut(n, obj(names, "action" to "resolve", "server" to dns, "strategy" to "ipv4_only", "disable_optimistic_cache" to true), only))
                        refuseAddress?.let { add(it) }
                        if (allowed.isNotEmpty()) {
                            // A local name is pinned to one tunnel. Never hand a conflicting
                            // reply to the ordinary device rules, even on trusted Wi-Fi.
                            val conflict = if (ruleTag[n] == TS_TAG) second else allowed
                            if (conflict.isNotEmpty()) add(cut(n, obj(names, "action" to "reject", "no_drop" to true),
                                obj("ip_cidr" to arr(*conflict.toTypedArray()))))
                        }
                        deviceRoutes.forEach { add(it) }
                        // On a trusted Wi-Fi the home answers of a paused rule go straight on the network; every other
                        // answer stays the tunnel's, or is refused, exactly as without the pause.
                        if (lan[n]) add(cut(n, obj(names, "outbound" to "direct"), obj("ip_cidr" to homeRanges), wifi(true)))
                        val within = carries[n]?.let { obj("ip_cidr" to JsonArray(it.map(::JsonPrimitive))) }
                        add(cut(n, obj(names, "outbound" to ruleTag[n]), within))
                        if (within != null) add(cut(n, obj(names, "action" to "reject", "no_drop" to true)))
                    }
                    // Never a name a rule of yours answers: that rule decided it above.
                    if (retired.isNotEmpty()) add(if (ruleNames.isEmpty()) obj(*match(retired), "action" to "reject", "no_drop" to true)
                        else obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj(*match(retired)), obj(*match(ruleNames), "invert" to true))),
                            "action" to "reject", "no_drop" to true))
                    if (ruled) network.forEach { add(it) }
                    if (sites.isNotEmpty()) {
                        // Matched on the name the lookup gave (a fake-IP connection reaches these rules as that name), never on
                        // one read off the connection: an app could write any name there and take a website's route, Direct
                        // included, to an address of its choosing. So an app that looks names up itself keeps its own route.
                        // A website's route beats its app's. Looked up at its exit, then the home and LAN rules, as for an app.
                        // The most specific first, Block included: a blocked website's names go nowhere, except one under it
                        // with a route of its own, which comes before it.
                        for ((id, names) in sites) {
                            // A blocked website was refused above when rules of your own exist: its routed exceptions reach
                            // their own rule here.
                            if (id == BLOCK && ruled) continue
                            if (id in refused) { add(obj(*names, "action" to "reject", "no_drop" to true)); continue }
                            // A website on a Tailscale exit that is itself a sign-in page skips the exit while the sign-in waits, as for an app.
                            if (onTs(id)) tsLogin.forEach { add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj(*names), obj(it))), "outbound" to "direct")) }
                            byWifi(obj(*names, "action" to "resolve", "server" to siteDns(id)), siteDns(id)).forEach { add(it) }
                            network.forEach { add(it) }
                            add(obj(*names, "outbound" to tag(id)))
                        }
                    }
                    for ((id, p) in perApp) {
                        if (id in refused) { add(obj("package_name" to p, "action" to "reject", "no_drop" to true)); continue }
                        if (i.links[id] is Socks5Link && tcpOnly(id))
                            add(obj("package_name" to p, "network" to "udp", "action" to "reject", "no_drop" to true))
                        // Before its exit's DNS, which an exit node not yet signed in can't answer; Direct resolves locally.
                        if (onTs(id)) tsLogin.forEach { add(obj("package_name" to p, it, "outbound" to "direct")) }
                        byWifi(obj("package_name" to p, "action" to "resolve", "server" to dnsFor(id)), dnsFor(id)).forEach { add(it) }
                        network.forEach { add(it) }
                        add(obj("package_name" to p, "outbound" to tag(id)))
                    }
                    // Everything left follows the default: refused while it has no tunnel, after the LAN and home rules above.
                    if (defaultBlocked) { add(obj("action" to "reject", "no_drop" to true)); return@putJsonArray }
                    // A socket without an owner could belong to an app assigned another exit or one that's unavailable.
                    // Hold it before the default's sign-in exception and DNS. Ping follows the VPN default by design.
                    if (s.defaultRoute != DIRECT && (perApp.isNotEmpty() || socksDefault) && barred.isEmpty())
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + obj("network" to "icmp", "invert" to true)), "action" to "reject"))
                    if (onTs(s.defaultRoute)) tsLogin.forEach { add(obj(it, "outbound" to "direct")) }
                    // A connection Android can't name the app of matches no app rule. With Direct as the default it may
                    // be one of an app kept on a VPN, so it is refused rather than sent out on the phone's own connection.
                    // After the LAN and home rules for addresses, before the default's lookup, so its name isn't asked
                    // on the normal connection. Lookups were answered above: a stand-in address as for every app, other types refused.
                    // A ping has no name either: when the user lets ping out on the normal connection, this rule holds
                    // back other connections and leaves ICMP to the rules below, which send it out there (named "not
                    // icmp", as the hold above does, so it holds whatever other network the engine is handed).
                    if (unnamedRefused) add(if (s.prefs.directPing)
                        obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj("package_name_regex" to arr("."), "invert" to true), obj("network" to "icmp", "invert" to true))), "action" to "reject")
                    else obj("package_name_regex" to arr("."), "invert" to true, "action" to "reject"))
                    byWifi(obj("action" to "resolve", "server" to defaultDns), defaultDns).forEach { add(it) }
                    network.forEach { add(it) }
                    // A proxy carries no ping, and no UDP unless it is allowed. After the LAN and home rules, names resolved.
                    if (socksDefault) {
                        add(obj("network" to "icmp", "action" to "reject"))
                        if (tcpOnly(s.defaultRoute)) add(obj("network" to "udp", "action" to "reject", "no_drop" to true))
                    }
                    // Ping has no owner the engine can look up, so it never matches an app's rule and lands here: with
                    // Direct as the default, an app kept on a VPN could ping out from the phone's own address. Refused
                    // unless the user lets ping out on the normal connection, after the LAN and home rules (names
                    // resolved), so pinging the router or a home box still works.
                    if (s.defaultRoute == DIRECT && perApp.keys.any { it != DIRECT } && !s.prefs.directPing) add(obj("network" to "icmp", "action" to "reject"))
                }
                put("final", if (active.isEmpty() || defaultBlocked) "direct" else tag(s.defaultRoute)) // blocked: never reached
                put("auto_detect_interface", true)
                put("default_domain_resolver", "local")
            }
            putJsonObject("experimental") {
                putJsonObject("cache_file") { put("enabled", true); put("path", i.cacheFile); put("store_fakeip", true) }
            }
        }.toString()
    }

    /** Private ranges only: a home tunnel must never capture public traffic meant for an exit. */
    private val PRIVATE = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")

    private val IPV4 = Regex("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?:/(\\d{1,2}))?")

    /** An IPv4 address or CIDR (no prefix = /32) as address and prefix length; null unless strictly that. */
    fun ipv4(cidr: String): Pair<Long, Int>? {
        val g = IPV4.matchEntire(cidr.trim())?.groupValues ?: return null
        val o = g.subList(1, 5).map { it.toInt() }
        val len = g[5].ifEmpty { "32" }.toInt()
        // Leading zeros ("010") read as octal in some parsers and are refused by the engine's.
        if (o.any { it > 255 } || len > 32 || g.subList(1, 6).any { it.length > 1 && it.startsWith('0') }) return null
        return o.fold(0L) { a, v -> a shl 8 or v.toLong() } to len
    }

    /** [cidr] with its host bits cleared ("192.168.1.0/16" → "192.168.0.0/16"), as Android reads it; null if not IPv4. */
    fun canonical(cidr: String): String? = ipv4(cidr)?.let { (a, len) ->
        val v = if (len == 0) 0L else a and (0xFFFFFFFFL shl (32 - len)) and 0xFFFFFFFFL
        (3 downTo 0).joinToString(".") { (v shr (it * 8) and 255).toString() } + "/$len"
    }

    /** Partition the gaps between sorted IPv4 hosts into aligned CIDRs. No IPv6 host is granted. */
    private fun outsideHosts(hosts: Set<String>) = buildJsonArray {
        add(JsonPrimitive("::/0"))
        var start = 0L
        for (end in hosts.map { ipv4(it)!!.first }.sorted() + (1L shl 32)) {
            while (start < end) {
                val bits = minOf(start.countTrailingZeroBits(), 63 - (end - start).countLeadingZeroBits())
                val ip = (3 downTo 0).joinToString(".") { ((start shr (it * 8)) and 255).toString() }
                add(JsonPrimitive("$ip/${32 - bits}"))
                start += 1L shl bits
            }
            start = end + 1
        }
    }

    /** Home subnets behind Tailscale, private only, as Android will route them. */
    private fun homeSubnets(s: Setup) = s.home.subnets.mapNotNull(::canonical).filter(::isPrivate).distinct()

    /** True when the whole of [cidr] lies inside a private IPv4 range. */
    fun isPrivate(cidr: String) = PRIVATE.any { within(cidr, it) }

    /** True when the whole of IPv4 address or network [cidr] lies inside [range]. */
    private fun within(cidr: String, range: String): Boolean {
        val (a, l) = ipv4(cidr) ?: return false
        val (b, m) = ipv4(range) ?: return false
        return l >= m && (a xor b) shr (32 - m) == 0L
    }

    /**
     * The home tunnel that reaches DNS server [d], or null when it is out on the internet: the home WireGuard tunnel or
     * the tailnet for an address inside it, the tailnet for a name its DNS answers ([tsDomains]). The same order as for
     * an app's connection to that address. The local network is left out: there the address is whoever holds it.
     */
    fun homeVia(s: Setup, d: Filters.Dns, tsDomains: List<String> = listOfNotNull(if (officialTs(s.home)) "ts.net" else s.home.tsSuffixAllowed)): String? =
        homeVia(s, d, tsDomains, TailnetGrants(s.home))

    internal fun tailnetFilter(d: Filters.Dns) = within(d.ip, TAILNET) ||
        d.ip.startsWith("fd7a:115c:a1e0:", ignoreCase = true)

    private fun homeVia(s: Setup, d: Filters.Dns, tsDomains: List<String>, grants: TailnetGrants): String? = when {
        s.home.tailnets.isNotEmpty() && tailnetFilter(d) -> grants.owner(d.ip)
        s.home.wg?.let(::homeCidrs).orEmpty().any { within(d.ip, it) } -> "home-wg"
        !s.home.tailscale -> null
        (homeSubnets(s) + TAILNET).any { within(d.ip, it) } || Filters.byName(d) && tsDomains.any { d.ip.endsWith(".$it") } -> TS_TAG
        else -> null
    }

    /** Adding a second account takes over the whole shared range, even before review. */
    internal fun overlapsTailnet(peer: WgPeer) = homeCidrs(peer).any { within(it, TAILNET) }

    /** Networks to send through the home tunnel: its private AllowedIPs; else the interface's own subnet. */
    fun homeCidrs(p: WgPeer): List<String> = p.allowedIps.mapNotNull(::canonical).filter(::isPrivate).distinct().ifEmpty {
        p.address.mapNotNull(::canonical).filter(::isPrivate).distinct()
    }

    /** A DNS server in the engine for filter [d]: over HTTPS or TLS by its address and TLS name, or plain (over TCP if [tcp]); [boot] looks up a name. */
    private fun filterDns(d: Filters.Dns, tag: String, detour: String, boot: String, tcp: Boolean = false) = buildJsonObject {
        put("type", if (d.path != null) "https" else if (d.tls != null) "tls" else if (tcp) "tcp" else "udp"); put("tag", tag)
        put("server", d.ip); put("server_port", d.port)
        d.path?.let { put("path", it) }
        if (d.path != null || d.tls != null) putJsonObject("tls") { put("enabled", true); d.tls?.let { put("server_name", it) } }
        if (Filters.byName(d)) put("domain_resolver", boot)
        if (detour != "direct") put("detour", detour)
    }

    /** Resolver inside a route's tunnel: the provider's blocking resolver if on, else the tunnel's own, else Nord's, else Quad9. */
    private fun dnsServer(s: Setup, r: app.unbraid.data.Route, link: Link?): String {
        val provider = r.takeIf { !it.imported }?.loc?.provider
        return provider?.takeIf { s.protects(r) }?.let { p -> app.unbraid.data.Providers.get(p)?.blockingDns { s.opt(p, it) } }
            ?: (link as? WgLink)?.peer?.dns?.firstOrNull()
            ?: if (provider == "nord") NORD_DNS else "9.9.9.9"
    }

    /** The engine's error for a bad key quotes it, so every key is checked here and never named. */
    /** [detour]: the tunnel this one goes through (Via). */
    private fun wg(tag: String, p: WgPeer, name: String, detour: String? = null) = buildJsonObject {
        require(validWgKey(p.privateKey) && validWgKey(p.publicKey) && p.presharedKey?.let(::validWgKey) != false) { "Invalid WireGuard key for $name" }
        put("type", "wireguard"); put("tag", tag)
        // 1280 fits every mobile path (cellular, 464XLAT); 1420 makes 1480-byte packets that stall big uploads there.
        // [LinkPicker.ported] sets it: a provider page's MTU, imports at most 1280.
        put("mtu", minOf(p.mtu, app.unbraid.data.MTU_MAX))
        if (p.junk > 0) put("junk", minOf(p.junk, 16))
        put("address", JsonArray(p.address.map(::JsonPrimitive)))
        put("private_key", p.privateKey)
        putJsonArray("peers") {
            add(buildJsonObject {
                val host = if (p.ss != null) "127.0.0.1" else p.endpoint.substringBeforeLast(':').removePrefix("[").removeSuffix("]")
                val port = p.endpoint.substringAfterLast(':').toIntOrNull()
                // A Shadowsocks hop goes to the endpoint's own port: no hop reaches a default instead.
                if (p.ss != null) require(port != null && port in 1..65535) { "$name: Invalid WireGuard port for its Shadowsocks hop" }
                put("address", host)
                put("port", port ?: 51820)
                put("public_key", p.publicKey)
                p.presharedKey?.let { put("pre_shared_key", it) }
                put("allowed_ips", arr("0.0.0.0/0"))
                // Keeps the path's NAT open when idle; 25 s is WireGuard's own advice. An imported config's value wins.
                put("persistent_keepalive_interval", keepalive(p))
            })
        }
        // A disguised tunnel goes through its V2Ray or Shadowsocks hop; Via with a disguise is refused before this ([LinkPicker]).
        require((p.vmess == null && p.ss == null) || detour == null) { "$name: Disguise doesn't work with Via yet" }
        require(p.vmess == null || p.ss == null) { "$name: A tunnel can't use two disguises" }
        (p.ss?.let { "ss-$tag" } ?: p.vmess?.let { "v2-$tag" } ?: detour)?.let { put("detour", it) }
    }

    /**
     * The V2Ray hop a disguised tunnel ([WgPeer.vmess]) goes through: VMess over plain TCP with an HTTP request header,
     * as IVPN's own apps send it.
     */
    private fun vmess(tag: String, v: app.unbraid.data.Vmess) = buildJsonObject {
        require(app.unbraid.data.Addr.server(v.server) && v.port in 1..65535 && VMESS_ID.matches(v.uuid)) { "Invalid V2Ray server" }
        put("type", "vmess"); put("tag", "v2-$tag")
        put("server", v.server); put("server_port", v.port); put("uuid", v.uuid)
        put("security", "none"); put("alter_id", 0)
        putJsonObject("transport") {
            put("type", "http"); put("method", "GET"); put("path", "/"); put("host", arr("www.inet-telecom.com"))
            putJsonObject("headers") {
                put("Accept-Encoding", "gzip, deflate"); put("Connection", "keep-alive"); put("Pragma", "no-cache")
                put("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2785.143 Safari/537.36")
            }
        }
    }

    private val VMESS_ID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

    /** The UDP Shadowsocks hop a disguised tunnel ([WgPeer.ss]) goes through; its WireGuard peer is at the relay itself. */
    private fun ss(tag: String, s: app.unbraid.data.SsHop) = buildJsonObject {
        require(s.valid()) { "Invalid Shadowsocks hop" }
        put("type", "shadowsocks"); put("tag", "ss-$tag")
        put("server", s.server); put("server_port", s.port); put("method", s.method); put("password", s.password)
        put("network", "udp")
    }

    private val OPENVPN_ROUTING = listOf("route ", "route-ipv6 ", "route-metric", "redirect-gateway", "redirect-private", "block-ipv6", "block-outside-dns")

    /**
     * Manual builds OpenVPN endpoints with `route_no_pull`, which also drops the pushed DNS. Here the server's routes
     * stay ignored (sing-box's own rules steer traffic) but its DNS is kept, for the `openvpn` DNS server.
     */
    private fun openVpn(e: JsonObject) = JsonObject(
        e.filterKeys { it != "route_no_pull" } + ("pull_filters" to JsonArray(
            // First match wins: the app's ignores go first, so a profile's own accept filter can't let pushed routes through.
            OPENVPN_ROUTING.map { obj("action" to "ignore", "text" to it) } + ((e["pull_filters"] as? JsonArray) ?: JsonArray(emptyList())),
        )),
    )

    /** Two or more DNS labels: letters, digits and inner hyphens, 63 characters each at most. */
    private val DOMAIN = Regex("(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")

    /** A MagicDNS suffix as Tailscale reports it ("tail1234.ts.net." or a Headscale base domain), or null if unusable. */
    fun tsSuffix(raw: String?): String? = raw?.trim()?.lowercase()?.trim('.')?.takeIf { it.matches(DOMAIN) && it != "ts.net" }

    /** Tailscale's own control server (none set, or one on tailscale.com) rather than a Headscale. */
    fun officialTs(h: Home) = h.tsControlUrl == null ||
        TsLogin.control(h.tsControlUrl)?.host?.let(TsLogin::tailscaleHost) == true

    /**
     * The suffix the tailnet's DNS may answer for every app: a tailnet's own under ts.net on Tailscale's server; on
     * Headscale (which can name any domain, even a whole top-level one) only the one the user allowed.
     */
    fun trustedSuffix(raw: String?, h: Home) = tsSuffix(raw)?.takeIf { if (officialTs(h)) it.endsWith(".ts.net") else it == h.tsSuffixAllowed }

    /** The DNS search domain Android's tunnel gets for [i]: short tailnet names ("nas") expand to it, as with the Tailscale app. */
    fun searchDomain(i: Input?) = i?.let { trustedSuffix(it.tsSuffix, it.setup.home)?.takeIf { _ -> it.setup.home.tailscale && it.setup.home.tailnets.isEmpty() } }

    /**
     * Domains whose lookups the tailnet's DNS answers while Reach your tailnet is on, [reported] being the tailnet domain
     * Tailscale gave. Only a single official account may answer all of ts.net. A website rule under them never applies then ([Sites.off]).
     */
    fun tsDomains(h: Home, reported: String?) = listOfNotNull("ts.net".takeIf { h.tailnets.isEmpty() && officialTs(h) }, trustedSuffix(reported, h)).distinct()

    /** Name endings the local network answers while it bypasses the VPN, before any website rule ([Sites.off]). */
    val LOCAL_NAMES = listOf("local", "lan", "home.arpa", "fritz.box")

    private fun sha(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    /**
     * Tunnel tag → the DNS server its probe user resolves with, read back from a compiled [config]. Where the trusted
     * Wi-Fi chooses between two servers, the user sits in the first sub-rule and the server in the rule itself: the last
     * branch, the one every other network takes, is the one known here, as a health check can't tell the Wi-Fi apart.
     */
    fun probeDns(config: String): Map<String, String> = kotlinx.serialization.json.Json.parseToJsonElement(config).let { c ->
        ((c as JsonObject)["route"] as JsonObject)["rules"].let { it as JsonArray }.map { it as JsonObject }
            .map { r -> r to if (r["inbound"] == JsonPrimitive(PROBE)) r else (r["rules"] as? JsonArray)?.firstOrNull() as? JsonObject }
            .filter { (r, user) -> user?.get("inbound") == JsonPrimitive(PROBE) && r["action"] == JsonPrimitive("resolve") }
            .associate { (r, user) -> ((user!!["auth_user"] as JsonArray)[0] as JsonPrimitive).content to (r["server"] as JsonPrimitive).content }
    }

    /** Tunnel tags that carry TCP only, read back from a compiled [config] so probes can omit UDP. */
    fun tcpOnly(config: String): Set<String> = kotlinx.serialization.json.Json.parseToJsonElement(config).let { c ->
        ((c as JsonObject)["outbounds"] as? JsonArray).orEmpty().map { it as JsonObject }
            .filter { it["network"] == JsonPrimitive("tcp") }.mapNotNull { (it["tag"] as? JsonPrimitive)?.content }.toSet()
    }

    /** Same key = same physical exit with the same credentials, whichever route asked for it. */
    internal fun linkKey(r: Route, l: Link): String = when (l) {
        // Everything the engine's WireGuard device is built from, whichever provider or import it came through.
        is WgLink -> listOf(wgKey(l.peer))
        // Same remotes but another protocol, CA or login is another tunnel: compare the whole profile.
        is OvpnLink -> listOf("ovpn", sha(l.profile.config), l.profile.username, sha(l.profile.password))
        // The plugin and its options (TLS, certificate, host) are part of the tunnel too.
        is SsLink -> listOf("ss", l.profile.server, l.profile.port.toString(), l.profile.method, sha(l.profile.password), l.profile.plugin.orEmpty(), sha(l.profile.pluginOpts.orEmpty()))
        is Socks5Link -> listOf("socks5", r.id)
        is TsLink -> listOf("ts")
    }.joinToString("|")

    private fun wgIdentity(p: WgPeer) = listOf(p.endpoint.lowercase(), p.publicKey, sha(p.privateKey)).joinToString("|")
    // Address order too: the engine sends from the last IPv4 address.
    // With its disguise too: a disguised tunnel and a plain one to the same server are never one shared tunnel.
    private fun wgKey(p: WgPeer) = listOf("wg", wgIdentity(p), sha(p.presharedKey.orEmpty()), p.address.joinToString(","), minOf(p.mtu, app.unbraid.data.MTU_MAX), keepalive(p), p.junk, p.vmess?.let { sha(it.toString()) }.orEmpty(), p.ss?.let { sha(it.toString()) }.orEmpty()).joinToString("|")
    private fun keepalive(p: WgPeer) = p.keepalive ?: 25

    const val CLASH = "Another of your WireGuard connections uses this key on the same server with other settings. Use one config for both."

    /**
     * Routes whose WireGuard identity (client key on one server) is already taken, with other settings, by an earlier
     * route or the home tunnel: one identity can be one tunnel only, two would knock each other off.
     */
    fun clashes(s: Setup, links: Map<String, Link>): Set<String> = clashes(s, links, s.activeRoutes)

    private fun clashes(s: Setup, links: Map<String, Link>, routed: List<Route>): Set<String> {
        val seen = HashMap<String, String>().apply { s.home.wg?.let { put(wgIdentity(it), "home") } }
        val active by lazy { routed.map { it.id } }
        return routed.filter { it.tsExit == null }.mapNotNullTo(HashSet()) { r ->
            val p = (links[r.id] as? WgLink)?.peer ?: return@mapNotNullTo null
            // The same key on the same server by another path (Via or not) clashes too.
            val key = wgKey(p) + "|via=" + r.via.orEmpty()
            // The same key to the same exit server, straight and by the provider's multi-hop (another address, the same
            // server key): the server can't tell them apart, so they clash too.
            // Two multi-hop paths to one exit (through two entries) likewise: the later one gives way.
            val hop = (links[r.id] as? WgLink)?.hopEntry != null
            val twin = hop && links.any { (id, o) -> id != r.id && id in active && o is WgLink && o.peer.publicKey == p.publicKey && o.peer.privateKey == p.privateKey &&
                o.peer.endpoint != p.endpoint && (o.hopEntry == null || active.indexOf(id) < active.indexOf(r.id)) }
            r.id.takeIf { twin || seen.getOrPut(wgIdentity(p)) { key }.let { it == "home" || it != key } }
        }
    }

    /** The fields of a rule that say which lookups it matches, as against what it does with them. */
    private val MATCH = setOf("domain_suffix", "query_type", "match_response")

    private fun arr(vararg v: String) = JsonArray(v.map(::JsonPrimitive))

    private fun obj(vararg kv: Pair<String, Any>) = JsonObject(kv.associate { (k, v) ->
        k to when (v) {
            is String -> JsonPrimitive(v)
            is Number -> JsonPrimitive(v)
            is Boolean -> JsonPrimitive(v)
            is JsonArray -> v
            else -> error("unsupported $v")
        }
    })
}
