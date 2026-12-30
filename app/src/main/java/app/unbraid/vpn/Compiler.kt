package app.unbraid.vpn

import app.unbraid.APP
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.builtIn
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.permitsApp
import app.unbraid.data.Filters
import app.unbraid.data.Home
import app.unbraid.data.Link
import app.unbraid.data.ListFiles
import app.unbraid.data.ListRule
import app.unbraid.data.Lists
import app.unbraid.data.Manual
import app.unbraid.data.OvpnLink
import app.unbraid.data.OwnServer
import app.unbraid.data.Socks5Link
import app.unbraid.data.RelayLink
import app.unbraid.data.RelayProfile
import app.unbraid.data.SsLink
import app.unbraid.data.SsProfile
import app.unbraid.data.TsLink
import app.unbraid.data.NbLink
import app.unbraid.data.validWgKey
import app.unbraid.data.WgLink
import app.unbraid.data.Route
import app.unbraid.data.RuleList
import app.unbraid.data.SavedSites
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.UDP443
import app.unbraid.data.WgConf
import app.unbraid.data.WgPeer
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
 * Order of decisions for every connection: DNS → home networks → LAN → the website's route → the lists' routes, in their order → the app's route → default route.
 * Apps on Direct are excluded from the VPN at OS level, so they never see it; under system lockdown
 * (where Android would cut excluded apps off) they are routed through `direct` instead.
 */
object Compiler {
    const val NORD_DNS = "103.86.96.100"
    const val NORD_TP = "103.86.96.108"
    const val TS_TAG = "home-ts"
    /** Tailscale's UDP port, the same for every engine: after a reload the other devices still send to the last one for some seconds. Another is used if it is taken. */
    private val TS_PORT = kotlin.random.Random.nextInt(49_152, 65_536)
    /** The engine's own floor too (1 GiB): a received file never leaves the phone with less. */
    const val TAILDROP_MIN_FREE = 1L shl 30
    /** Marker the app hands the engine only on a trusted Wi-Fi; real network names never enter the config. */
    const val TRUSTED_WIFI = "unbraid-trusted"
    /** The tunnel's own address and prefix, as [UnbraidVpn] gives them to Android. */
    const val TUN_ADDR = "172.19.0.1"
    const val TUN_PREFIX = 30
    /** The address in the tunnel the engine answers the phone's lookups on: Android's DNS server, the peer beside [TUN_ADDR]. */
    const val TUN_DNS = "172.19.0.2"
    /** The user id of Android's own resolver (AID_DNS), which no app can have. */
    private const val ANDROID_DNS = 1051
    const val NB_TAG = "home-nb"
    /** The set of the websites typed by hand that the lists' lookup rules leave alone. */
    private const val TYPED = "websites"
    /** Apps set to Direct that pass through unbraid for its filter, as one group of app rules. */
    private const val FILTERED = "direct+filter"
    private val LAN = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
    private const val TAILNET = "100.64.0.0/10"
    /** An address in Tailscale's own IPv6 range, fd7a:115c:a1e0::/48, as the engine writes it. Read as text only: nothing is looked up. */
    private fun tailnet6(ip: String): Boolean {
        val halves = ip.split("::"); val groups = halves.filter(String::isNotEmpty).flatMap { it.split(':') }
        return ip.startsWith("fd7a:115c:a1e0:") && groups.all(TAILNET6_GROUP::matches) && (halves.size == 1 && groups.size == 8 || halves.size == 2 && groups.size <= 7)
    }
    private val TAILNET6_GROUP = Regex("[0-9a-f]{1,4}")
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

    /**
     * This phone in its tailnet, while the user lets the other devices open connections to its apps
     * ([app.unbraid.data.Store.inboundSnapshot]): its addresses there, the node and user they belong to, and the count of
     * the choice they were read at. Made only by [of]. No data class: nothing prints it.
     */
    class Inbound private constructor(val ip4: String, val ip6: String?, val node: String, val user: Long, val generation: Long) {
        companion object {
            /** Null unless [ip4] is a tailnet address; an [ip6] outside Tailscale's own range is left out. */
            fun of(ip4: String, ip6: String?, node: String, user: Long, generation: Long): Inbound? =
                if ('/' in ip4 || !within(ip4, TAILNET) || node.isEmpty() || (ip4 + node).any(Char::isWhitespace)) null
                else Inbound(canonical(ip4)!!.removeSuffix("/32"), ip6?.takeIf(::tailnet6), node, user, generation)
        }
    }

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
        /** This phone's Taildrop switch as read for this compile ([app.unbraid.data.Store.taildropSnapshot]): receives only with Reach your tailnet. */
        val taildrop: app.unbraid.data.TaildropSnapshot = app.unbraid.data.TaildropSnapshot(false, 0),
        /** Free space a received file must leave on the phone. */
        val taildropMinFree: Long = TAILDROP_MIN_FREE,
        /** Set while the tailnet's devices may open connections to this phone's apps; acts only with Reach your tailnet. */
        val inbound: Inbound? = null,
        /** The browser the user let connect directly until Tailscale is signed in ([UnbraidVpn.letOut]): only while it waits, and only one that goes through its exit node. */
        val tsLoginApp: String? = null,
        /** NetBird's networks as its server reports them. */
        val nbNets: NbNets = NbNets(),
        /** The route Android's own resolver moved to when the one it used stopped answering; it goes first while it can carry it ([phoneDns]). */
        val dnsRoute: String? = null,
        /** Where the lists' files are ([ListFiles.path]). */
        val listDir: String = "",
    ) {
        /** Keep exactly what ran for comparison and rollback, with the accepted key gone. */
        internal fun afterNbRegistration(account: String, key: String): Input {
            val accepted = setup.afterNbRegistration(account, key)
            if (accepted === setup) return this
            return Input(accepted, links, selfPackage, lockdown, tsDir, cacheFile, tsSuffix, probe, fakeBlock, blocked,
                tsLoginPending, blockedKin, socksBridges, tsName, taildrop, taildropMinFree, inbound, tsLoginApp, nbNets, dnsRoute, listDir)
        }

        private val socksPolicy by lazy {
            if (setup.routes.none { it.socks5 != null }) SocksPolicy()
            else socksPolicy(this, setup.activeRoutes)
        }
        val unavailableSocks: Set<String> get() = socksPolicy.unavailable

        /** The companion must enter the TUN so Android can identify its sockets for the bridge. */
        val socksCompanions: Set<String> get() = socksPolicy.companions
    }

    private class SocksPolicy(val unavailable: Set<String> = emptySet(), val companions: Set<String> = emptySet())

    private fun socksPolicy(i: Input, routed: List<Route>): SocksPolicy {
        val unavailable = HashSet<String>()
        val companions = HashSet<String>()
        for (r in routed) {
            val profile = r.socks5 ?: continue
            val problem = socksPolicyProblem(i.setup, r, i.selfPackage, i.lockdown, i.blockedKin, i.tsSuffix, nbHome(i.setup, i.nbNets))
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
            setup.rules.any { it.on && it.to == route.id } -> "A proxy server can't be used for lists"
            route.via != null -> "A proxy server can't use Via"
            !setup.outside(profile.packageName) -> "Set its proxy app to Direct, without the DNS filter"
            else -> null
        }
    }

    fun socksPolicyProblem(setup: Setup, route: Route, selfPackage: String, lockdown: Boolean,
        blockedKin: Set<String>, tsSuffix: String? = null, nb: NbNets = NbNets()): String? {
        val profile = route.socks5 ?: return null
        return socksRouteProblem(setup, route) ?: when {
            lockdown -> "Android's Block connections without VPN is on, and a proxy server can't be used with it"
            profile.packageName == selfPackage || profile.packageName in blockedKin -> "Its proxy app can't go Direct on its own, as it shares its Android user ID"
            setup.prefs.filter.routes && setup.prefs.filter.server()?.let { homeVia(setup, it, tsSuffix, tsDomains(setup.home, tsSuffix), nb) } != null ->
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

    internal const val CHECK = "r-check"

    /** One saved server with its usual transport and DNS. Only the authenticated loopback check can enter it. */
    internal fun serverCheck(s: OwnServer, filter: app.unbraid.data.Filter, probe: Pair<Int, String>, cache: String): String {
        require(!s.keyless && s.socks5 == null && cache.isNotEmpty())
        val r = Route("check", wg = s.wg, ovpn = s.ovpn, ss = s.ss, relay = s.relay, own = s.id)
        require(r.imported)
        val setup = Setup(listOf(r), r.id, servers = listOf(s), prefs = app.unbraid.data.Prefs(lan = false, filter = filter))
        val links = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }.links
        val input = Input(setup, LinkPicker.ported(setup, links, emptyMap()), "", true, "", cache, probe = probe)
        val config = Json.parseToJsonElement(compile(input)).jsonObject
        val proxy = config.getValue("inbounds").jsonArray.single { it.jsonObject["tag"] == JsonPrimitive(PROBE) }.jsonObject
        // Debug builds have a Direct test user too. Keep only the one for this server, and reject everything else.
        val user = proxy.getValue("users").jsonArray.single { it.jsonObject["username"] == JsonPrimitive(CHECK) }
        val dns = config.getValue("dns").jsonObject
        val resolvers = dns.getValue("servers").jsonArray.filterNot { it.jsonObject["type"] == JsonPrimitive("fakeip") }
        val route = config.getValue("route").jsonObject
        val rules = route.getValue("rules").jsonArray.filter { it.jsonObject["auth_user"] == arr(CHECK) }
        require(rules.size == 2 && rules.first().jsonObject["action"] == JsonPrimitive("resolve") && rules.last().jsonObject["outbound"] == JsonPrimitive(CHECK))
        return JsonObject(config + mapOf(
            "log" to obj("disabled" to true),
            "dns" to JsonObject(dns - "rules" + ("servers" to JsonArray(resolvers))),
            "inbounds" to JsonArray(listOf(JsonObject(proxy + ("users" to JsonArray(listOf(user)))))),
            "route" to JsonObject(route + ("rules" to JsonArray(rules + obj("action" to "reject")))),
            "experimental" to buildJsonObject { put("cache_file", obj("enabled" to true, "path" to cache)) },
        )).toString()
    }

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
        val routes = routed.filter { !it.meshExit && it.id !in blocked }
        require(clashes(s, links, routed).isEmpty()) { CLASH } // [LinkPicker] blocks them first
        return routes.associate { r ->
            val link = links[r.id] ?: error("No server for ${r.relay?.kind ?: Redact.routeLabel(r)}")
            // A tunnel through another route is a tunnel of its own, never shared with one that goes straight there.
            r.id to owners.getOrPut(linkKey(r, link) + "|via=" + r.via.orEmpty()) { "r-${r.id}" }
        }
    }

    const val MISSING_DEFAULT = "Your default route no longer exists. Choose one in $APP."

    /** The setup's default route names a route it no longer has: nothing starts, so no app ends up on the normal connection. */
    class MissingDefault : Fail(MISSING_DEFAULT)

    /** A rule is on whose list isn't all on this phone: nothing starts, as without it that traffic would go where the rule doesn't let it. */
    class MissingList(list: RuleList?) : Fail(Lists.absent(list))

    /** Route ids that apps, websites or rules are set to but the setup no longer has: their traffic is refused, never sent to the default. */
    @OptIn(SavedSites::class) // a website's rule is refused whether it applies or not
    fun missing(s: Setup): Set<String> = (s.apps.values + s.sites.values + s.rules.filter { it.on }.map { it.to }).filterTo(HashSet()) { !builtIn(it) && s.route(it) == null }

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
     * can't be used and the routes riding it, an exit whose node isn't the one used: [otherNodes]) get no tunnel, DNS server or probe; their apps still match, to be refused.
     */
    private fun tunnels(i: Input): Triple<Setup, SocksPolicy, Set<String>> {
        val s = i.setup.let { it.copy(apps = it.apps.filter { (p, r) -> r != DIRECT || p !in i.blockedKin }) }
        val socksIds = s.routes.mapNotNull { route -> route.id.takeIf { route.socks5 != null } }.toSet()
        val without = i.blocked + otherNodes(s).keys
        if (socksIds.isEmpty()) return Triple(s, SocksPolicy(), without)
        val socks = socksPolicy(i, s.activeRoutes)
        return Triple(s, socks, without + socks.unavailable + s.activeRoutes.mapNotNull { route -> route.id.takeIf { route.via in socksIds } })
    }

    /**
     * Active exit routes left without their node, each with the route whose node is used instead: Tailscale and NetBird have
     * one exit node at a time. The default route's comes first, then the first route's; the others are blocked, never sent
     * out through it. From the setup alone, so [LinkPicker] and the compiler always choose the same.
     */
    fun otherNodes(s: Setup): Map<String, Route> = listOf<(Route) -> String?>({ it.tsExit }, { it.nbExit }).flatMap { node ->
        val exits = s.activeRoutes.filter { node(it) != null }
        val able = exits.filter { s.viaProblem(it) == null }.ifEmpty { exits }
        val used = able.firstOrNull { it.id == s.defaultRoute } ?: able.firstOrNull()
        exits.filter { node(it) != used?.let(node) }.map { it.id to used!! }
    }.toMap()

    /** Routes [i] compiles with no tunnel, as the compiler refuses them: blocked, missing and Block. */
    fun refused(i: Input) = tunnels(i).let { (s, _, blocked) -> blocked + missing(s) + BLOCK }

    /**
     * Whether the tailnet's devices may NOT reach the apps of Android user id [uid], [names]: asked of the setup that runs
     * and of the one [saved] now, and one refused name refuses them all. Refused: no name, $APP itself, a changed signature
     * ([ownerNames]), the app of a saved proxy server whatever its route is, an app set to Block or Direct, and an app whose
     * route has no tunnel or isn't one the running engine uses. An app that only follows Direct as the default is inside the
     * tunnel and may be reached.
     */
    internal fun inboundRefused(running: Input, saved: Setup, uid: Int, names: List<String>, identity: (Setup, String) -> app.unbraid.data.AppIdentity?): Boolean {
        if (uid <= 0 || names.isEmpty() || running.selfPackage in names) return true
        val refused = refused(running); val used = running.setup.activeRoutes.mapTo(HashSet()) { it.id }
        return listOf(running.setup, saved).any { s ->
            (s.routes.map { it.socks5 } + s.servers.map { it.socks5 }).any { it != null && it.packageName in names } ||
            ownerNames(s, names) { identity(s, it) }.any { p ->
                val route = s.routeOf(p)
                p == UNVERIFIED_OWNER || s.apps[p] == DIRECT || route in refused || !builtIn(route) && route !in used
            }
        }
    }

    /** The endpoint and routes allowed to use it in the compiled setup. Null means no endpoint. */
    data class TailscaleRouting(val exit: String?, val routes: Set<String>)

    private fun tailscaleRouting(setup: Setup, active: List<Route>): TailscaleRouting? {
        val exits = active.filter { it.tsExit != null }
        if (!setup.home.tailscale && exits.isEmpty()) return null
        return TailscaleRouting(exits.firstOrNull()?.tsExit, exits.mapTo(linkedSetOf()) { it.id })
    }

    /** NetBird exit routes in the compiled setup: active and not blocked, as [compile] sends them to the endpoint. */
    fun netbirdRoutes(i: Input): Set<String> =
        tunnels(i).let { (s, _, blocked) -> s.activeRoutes.filter { it.nbExit != null && it.id !in blocked }.mapTo(HashSet()) { it.id } }

    /** Reuses the compiler's reductions for publication after this input starts. */
    fun tailscaleRouting(i: Input): TailscaleRouting? {
        val (setup, _, blocked) = tunnels(i)
        return tailscaleRouting(setup, setup.activeRoutes.filter { it.id !in blocked })
    }

    /**
     * With Direct as the default and an app on a VPN: the routes that may carry Android's own resolver, best first. A lookup
     * may be that app's, so never Direct. An exit device goes last: it may be off or not signed in. Never a proxy app's
     * route: the proxy may need the answer itself to connect.
     */
    fun phoneDnsRoutes(i: Input): List<String> = tunnels(i).let { (s, _, blocked) ->
        if (s.defaultRoute != DIRECT) emptyList() else
            s.activeRoutes.filter { it.id in s.apps.values && it.id !in blocked && it.socks5 == null }.sortedBy { it.meshExit }.map { it.id }
    }

    /** The one of [phoneDnsRoutes] that carries it. */
    fun phoneDns(i: Input): String? = phoneDnsRoutes(i).let { r -> i.dnsRoute?.takeIf { it in r } ?: r.firstOrNull() }

    /** The route that carries it, whatever the default is; null on Direct, or while none can. */
    fun phoneDnsRoute(i: Input): String? = i.setup.defaultRoute.takeIf { it != DIRECT } ?: phoneDns(i)

    /** Whether [compile] refuses Android's own resolver for now: its route is a proxy or has no tunnel, or none may carry it. */
    fun phoneDnsBarred(i: Input): Boolean = tunnels(i).let { (s, _, blocked) ->
        if (s.defaultRoute != DIRECT) s.defaultRoute in blocked || s.route(s.defaultRoute)?.socks5 != null else s.apps.values.any { it != DIRECT && it != BLOCK } && phoneDns(i) == null
    }

    fun compile(i: Input): String {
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
        val tag = { id: String -> if (id == DIRECT || id == FILTERED) "direct" else if (s.route(id)?.tsExit != null) TS_TAG else if (s.route(id)?.nbExit != null) NB_TAG else shared[id] ?: "r-$id" }
        val tsDomains = tsDomains(s.home, i.tsSuffix)
        // OpenVPN routes use the DNS their server pushes, except NordVPN's own routes: those keep Nord's
        // (Threat Protection) resolvers through the tunnel.
        // unbraid's filter, when set: on VPN routes (through each route's tunnel) it replaces their own DNS and blocking.
        val filter = s.prefs.filter.server()
        val filterRoutes = filter != null && s.prefs.filter.routes
        val pushedDns = { r: app.unbraid.data.Route -> !filterRoutes && (r.imported || r.loc.provider != "nord") }
        val direct = s.apps.filterValues { it == DIRECT }.keys.sorted()
        // Direct apps that pass through unbraid for the filter: still straight out, but not left out of the VPN.
        val through = direct.filter(s.prefs.filter::through).toSet()
        val homeWg = s.home.wg
        val tsExit = tailscale?.exit
        val ts = tailscale != null
        val tsControl = s.home.tsControlUrl?.takeIf { ts }?.let {
            requireNotNull(TsLogin.control(it)) { TsLogin.CONTROL_ERROR }
        }
        // An exit keeps the endpoint running, but only the home toggle grants every app tailnet access.
        val homeTs = s.home.tailscale
        val inbound = i.inbound?.takeIf { homeTs }
        // The same for NetBird: its peers and routed networks for every app only with the home toggle on.
        // Keep the client able to learn when a blocked exit is offered again.
        val nb = s.netbird
        val nbNets = nbHome(s, i.nbNets)
        // The lookups NetBird answers ([nbAnswers]): its server and sign-in page, under its own domain, keep their usual way.
        val nbNames = nbDomains(s.home).takeIf { it.isNotEmpty() }?.let { d ->
            val names = obj("domain_suffix" to arr(*d.toTypedArray()))
            val hosts = nbHosts(s.home).filter { h -> d.any { Sites.under(h, it) } }
            if (hosts.isEmpty()) names else obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(names, obj("domain" to arr(*hosts.toTypedArray()), "invert" to true))))
        }
        // A route on its OpenVPN server's pushed DNS asks that tunnel's one DNS server (the engine allows one per tunnel).
        val ovpnDns = { id: String -> i.links[id] is OvpnLink && s.route(id)?.let(pushedDns) == true }
        fun shadow(id: String) = (i.links[id] as? SsLink)?.profile?.shadowTls == true
        // A Shadowsocks plugin carries TCP only: the engine sends UDP straight to the server,
        // past the plugin, where a server behind one often doesn't answer. Such routes look names up over TCP and carry no UDP.
        val tcpOnly = { id: String ->
            i.links[id] is Socks5Link && i.socksBridges[id]?.allowUdp != true ||
                (i.links[id] as? SsLink)?.profile?.plugin != null
        }
        // A SOCKS companion or a link's server may carry TCP only, and nothing says so beforehand: names never depend on its UDP.
        val tcpDns = { id: String -> i.links[id] is Socks5Link || i.links[id] is RelayLink || tcpOnly(id) }
        val dnsFor = { id: String -> if (id == FILTERED) "dns-filter" else if (id == DIRECT) "local" else if (ovpnDns(id)) "dns-ovpn-${tag(id)}" else "dns-r-$id" }
        val directFiltered = filter != null && s.prefs.filter.direct && s.defaultRoute == DIRECT
        // Direct websites are looked up with the filter when Direct traffic passing through is: also when the only filtered
        // Direct app lost its rule above, kept inside for another app of its user id.
        val directSitesFiltered = directFiltered || through.isNotEmpty() || i.setup.apps.any { (p, r) -> r == DIRECT && s.prefs.filter.through(p) }
        val defaultDns = if (directFiltered && !defaultBlocked) "dns-filter" else if (s.defaultRoute == DIRECT || defaultBlocked || active.isEmpty()) "local" else dnsFor(s.defaultRoute)
        // Every tunnel the app can test, with the DNS of a route on it; Tailscale even without an exit route (its nodes).
        val byTunnel = active.groupBy { tag(it.id) }
        val probeTags = byTunnel.mapValues { (_, rs) -> dnsFor(rs.first().id) }.toMutableMap()
            .apply { if (s.tailscale) putIfAbsent(TS_TAG, defaultDns); if (nb) putIfAbsent(NB_TAG, defaultDns); if (app.unbraid.BuildConfig.DEBUG) put("direct", "local") } // debug: the line itself, for comparisons
        // On a shared tunnel each leg of a combined test names its own route in the connection events.
        val probeUsers = probeTags.keys.associateWith { t ->
            val routes = byTunnel[t].orEmpty()
            if (routes.size > 1) listOf(t) + routes.map { "$t/${it.id}" } else listOf(t)
        }
        // Apps with their own route, grouped. Direct only appears here under lockdown (otherwise excluded at OS level); also
        // on the Direct default while that asks the filter, as those apps' lookups go to the phone's DNS.
        val perApp = s.apps.entries.groupBy({ if (it.key in through) FILTERED else it.value }, { it.key }).toSortedMap()
            .filterKeys { id -> (id != s.defaultRoute || id == DIRECT && directFiltered) && when (id) { DIRECT -> i.lockdown; BLOCK -> false; else -> true } }
            .mapValues { (_, p) -> JsonArray(p.sorted().map(::JsonPrimitive)) }
        // With Direct as the default, what Android can't name the app of may be an app kept on a VPN: refused, connections and lookups.
        val unnamedRefused = s.defaultRoute == DIRECT && perApp.keys.any { it != DIRECT && it != FILTERED }
        // Android's own resolver asks a Private DNS server for every app and names none: refused with the rest, no app's names
        // would load. It takes the default, or on Direct, while an app uses a VPN, one of those routes ([phoneDns]).
        // Null, refused: no such route is up.
        val phoneDns = (if (defaultBlocked) null else if (!unnamedRefused) s.defaultRoute else phoneDns(i))
            ?.takeIf { it !in socksIds }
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
        val network = buildList {
            homeWg?.let { w ->
                homeCidrs(w).takeIf { it.isNotEmpty() }?.let { cidrs ->
                    val ranges = JsonArray(cidrs.map(::JsonPrimitive))
                    // On a trusted Wi-Fi the home ranges go straight on the local network instead of through the tunnel.
                    // Decided by the switch alone: no Wi-Fi name enters the config, so editing the list of names leaves it
                    // as it is and no reload follows (an empty list never matches, so the rule simply never fires).
                    if (s.home.pauseOnWifi) lanCidrs(w).takeIf { it.isNotEmpty() }?.let { lan ->
                        add(obj("ip_cidr" to JsonArray(lan.map(::JsonPrimitive)), "wifi_ssid" to arr(TRUSTED_WIFI), "outbound" to "direct"))
                    }
                    add(obj("ip_cidr" to ranges, "outbound" to "home-wg"))
                }
            }
            // Before the tailnet: NetBird's own network is a part of the same 100.64.0.0/10.
            nbNets.own?.let { add(obj("ip_cidr" to arr(it), "outbound" to NB_TAG)) }
            if (homeTs) add(obj("ip_cidr" to JsonArray((listOf(TAILNET) + homeSubnets(s)).map(::JsonPrimitive)), "outbound" to TS_TAG))
            // After every network you set up yourself: a NetBird server may name any private range, and never takes one of those.
            if (nbNets.routed.isNotEmpty()) add(obj("ip_cidr" to JsonArray(nbNets.routed.map(::JsonPrimitive)), "outbound" to NB_TAG))
            if (s.prefs.lan) add(obj("ip_cidr" to JsonArray(LAN.map(::JsonPrimitive)), "outbound" to "direct"))
        }

        // A Direct website is looked up like other Direct traffic that passes through: with the filter where one applies to it.
        val siteDns = { id: String -> if (id == DIRECT && filter != null && directSitesFiltered) "dns-filter" else dnsFor(id) }
        // Websites with a route of their own: each run matches its names and every name under them. A rule for a name the
        // tailnet's or the local network's lookup rule answers first is left out: it could never apply.
        val match = { names: List<String> -> arrayOf<Pair<String, Any>>("domain" to JsonArray(names.map(::JsonPrimitive)), "domain_suffix" to JsonArray(names.map { JsonPrimitive(".$it") })) }
        // A bare suffix matches the name and its children. Avoid repeating a whole imported block list.
        val blockMatch = { names: List<String> ->
            if (names.size == 1) match(names) else arrayOf<Pair<String, Any>>("domain_suffix" to JsonArray(names.map(::JsonPrimitive)))
        }
        val runs = Sites.runs(Sites.applied(s, reported = i.tsSuffix))
        val sites = runs.map { (id, names) -> id to if (id == BLOCK) blockMatch(names) else match(names) }
        // The rules that are on, each with its list; none for UDP to port 443.
        val listed = s.rules.filter { it.on }.map { r ->
            val list = s.lists.firstOrNull { it.id == r.list }
            if (r.list != UDP443 && (list == null || list.names + list.addresses == 0)) throw MissingList(list)
            r to list
        }
        // What a rule says about its list's addresses. A name that isn't looked up yet has none, so before the lookup only a
        // connection to an address the app dialled matches, also one Android names no app for: the address decides, whoever asks.
        // Pings and the tunnel's own addresses never do, and Android's own resolver never gets this far.
        fun byAddress(rule: ListRule, list: RuleList?): List<JsonObject> {
            if (list == null || list.addresses == 0) return emptyList()
            val held = listOf(obj("inbound" to arr("tun"), "network" to arr("tcp", "udp")),
                obj("ip_cidr" to arr(canonical("$TUN_ADDR/$TUN_PREFIX")!!), "invert" to true), obj("rule_set" to arr(Lists.tag(list.digest, names = false))))
            fun all(rules: List<JsonObject>, vararg then: Pair<String, Any>) = obj("type" to "logical", "mode" to "and", "rules" to JsonArray(rules), *then)
            if (rule.to in refused) return listOf(all(held, "action" to "reject", "no_drop" to true))
            return listOfNotNull(all(held + obj("network" to "udp"), "action" to "reject", "no_drop" to true).takeIf { tcpOnly(rule.to) }, all(held, "outbound" to tag(rule.to)))
        }
        // Repeated after the lookup at an app's or the default's exit: a website no name rule has goes by its addresses there.
        val listAddresses = listed.filter { it.second?.noResolve == false }.flatMap { (r, l) -> byAddress(r, l) }
        val listNames = listed.mapNotNull { (r, l) -> l?.takeIf { it.names > 0 }?.let { r.to to obj("rule_set" to arr(Lists.tag(it.digest, names = true))) } }
        // A website typed by hand wins over every list. The connections come to it first; a lookup is kept out of the lists by
        // one shared set of these names, as thousands of them would otherwise stand in every list's rules.
        val typed = if (listNames.isEmpty()) emptyList() else runs.filter { it.first != BLOCK }.flatMap { it.second }
        fun untyped(names: JsonObject, vararg then: Pair<String, Any>) = if (typed.isEmpty()) JsonObject(names + obj(*then))
            else obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(names, obj("rule_set" to arr(TYPED), "invert" to true))), *then)
        // The user's own rules, then the tailnet's ([DnsRules.all]): names ending in a rule's own names are answered by its
        // server through the tunnel it goes by ("ts" or "wg", the same tags the home routes use; a tailnet rule's Tailscale,
        // or the default route's tunnel for a server out on the internet), never through another one that happens to cover
        // the address. A rule whose tunnel can't reach its server answers nothing: its names are refused, never left to a
        // stand-in or to the route's own resolver (that would hand the name to the provider).
        val dnsRules = DnsRules.all(s, i.tsSuffix, refused)
        // The most specific rule wins, Block included: a name with a route or Direct of its own under a blocked website is
        // left to its own rule, as a blocked name under a routed website is blocked. A website a rule of yours answers is
        // no website rule any more, but it stays a block's exception (the block never sees a name a rule answers), unless
        // its own route can't run: then the block stands, as it would for the website's own rule. So it does for a website
        // on such a route when, with NetBird on, a rule or a NetBird domain answers its name or one under it.
        val routed = runs.filter { it.first != BLOCK }.flatMap { (id, names) -> names.filter { n -> id !in refused || nbNames == null ||
                (nbDomains(s.home) + dnsRules.map { it.names.removePrefix("*.") }).none { Sites.under(n, it) || Sites.under(it, n) } } } +
            @OptIn(SavedSites::class) (s.sites.filter { (n, id) -> id !in refused && Sites.off(n, id, s, reported = i.tsSuffix)?.by == Sites.Off.By.RULE }.keys)
        // Where a saved website and an ending the tailnet's or the local network's lookup rule answers overlap (the website
        // itself, or such an ending under it), lookups get a plain address there. A connection that still carries such a
        // name came by a stand-in address handed out while a website rule covered it (the domain table outlives a reload):
        // refused, so the app looks the name up again and gets what applies now, never the route of a website above it.
        val answered = (if (homeTs) tsDomains else emptyList()) + (if (s.prefs.lan) LOCAL_NAMES else emptyList())
        // Names the meshes answer themselves, with the server that does: one's domain under the other's comes first, and
        // the tailnet's where both have the same.
        val meshNames = listOfNotNull(nbNames?.to("dns-netbird"), obj("domain_suffix" to arr(*tsDomains.toTypedArray())).takeIf { homeTs && tsDomains.isNotEmpty() }?.to("dns-tailnet"))
            .let { l -> if (tsDomains.any { t -> nbDomains(s.home).any { Sites.under(t, it) } }) l.reversed() else l }
        val overlap = nbNets.own?.takeIf { homeTs && tsDomains.isNotEmpty() }
        // What a list holds isn't known here, so with one on every name the local network answers counts.
        @OptIn(SavedSites::class) val retired = (s.sites.filterValues { it != BLOCK }.keys
            .flatMap { n -> answered.mapNotNull { x -> if (Sites.under(n, x)) n else x.takeIf { Sites.under(it, n) } } } +
            if (s.prefs.lan && listNames.isNotEmpty()) LOCAL_NAMES else emptyList()).distinct().sorted()

        val ruleNames = dnsRules.map { it.names }
        val ruleTag = dnsRules.map { when (it.via) { "wg" -> "home-wg"; DnsRules.VIA_NB -> NB_TAG; DnsRules.VIA_EXIT -> tag(s.defaultRoute); else -> TS_TAG } }
        val placed = dnsRules.map { DnsRules.placeable(it, s, refused) }
        // A rule Tailscale or NetBird answers itself is asked of that network's own DNS; every other rule of its own server.
        val ruleDns = dnsRules.mapIndexed { n, r -> if (r.via == DnsRules.VIA_TAILNET && r.server == DnsRules.TAILNET_DNS) "dns-tailnet"
            else if (DnsRules.record(r)) "dns-netbird" else "dns-rule-$n" }
        // Pause on trusted Wi-Fi: a rule of yours that goes via the home tunnel and asks a server inside the home ranges is
        // asked straight on the network there, by a twin of that server ([lanDns]) with no tunnel. A server out on the
        // internet keeps none: only the tunnel reaches it. Decided by the switch alone, as the ranges' own rule is: naming
        // a network leaves the config as it is (an empty list reports the marker for no network, so the twin never runs).
        val lan = dnsRules.map { r ->
            r.via == "wg" && s.home.pauseOnWifi &&
                homeWg?.let { w -> lanCidrs(w).any { within(r.server, it) } } == true
        }
        val lanDns = dnsRules.indices.map { "dns-rule-$it-lan" }
        // A tailnet rule above a Headscale MagicDNS domain the user hasn't allowed leaves that domain's names to their
        // usual way, at the lookup and at the connection: each of its rules matches its names and NOT that domain's.
        val carved = DnsRules.carved(s, i.tsSuffix)
        val cuts = dnsRules.map { r -> carved?.takeIf { DnsRules.tailnets(r, s, i.tsSuffix, refused) && Sites.under(it, r.names) } }
        // The longest ending first: a name under two of them is answered by the more specific rule, whatever the list order.
        val bySpecificity = dnsRules.indices.sortedByDescending { DnsRules.rank(dnsRules[it]) }
        // A filter reached by name is looked up as any app would look that name up: by the rule that answers it, never by a
        // route's own resolver or the phone's.
        val filterRule = filter?.takeIf { Filters.byName(it) && homeVia(s, it, tsDomains = tsDomains, nb = nbNets, rule = null) == null }?.let { f ->
            bySpecificity.firstOrNull { n -> DnsRules.covers(dnsRules[n], f.ip) && cuts[n]?.let { Sites.under(f.ip, it) } != true }
        }
        // A filter that lives in a home network is asked through that tunnel, as any connection to its address goes.
        val filterVia = filter?.let { homeVia(s, it, tsDomains = tsDomains, nb = nbNets, rule = filterRule?.takeIf(placed::get)?.let(dnsRules::get)) }
        // What looks its name up: the rule's server (nothing, when the rule can't run), or the DNS of the home tunnel it is
        // reached through; otherwise Direct looks it up with the phone's DNS.
        val filterBoot = if (filterRule != null) (if (placed[filterRule]) ruleDns[filterRule] else "dns-none") else when (filterVia) { NB_TAG -> "dns-netbird"; TS_TAG -> "dns-tailnet"; else -> null }
        // A device on this network is known only here. An own server may know its network's .internal names.
        val filterName = filter?.takeIf { Filters.byName(it) && filterVia == null && filterBoot == null }?.ip
        val localFilter = filterName != null && (LOCAL_NAMES + listOf("localhost", "arpa")).any { Sites.under(filterName, it) }
        val internalFilter = filterName != null && Sites.under(filterName, "internal")
        fun filterBootFor(r: Route) = filterBoot ?: "dns-none".takeIf { localFilter || internalFilter && !r.imported }
        // A filter reached by name, on an imported OpenVPN route, is looked up with that tunnel's pushed DNS (it may only be known there).
        fun ovpnBoot(r: Route) = filterRoutes && filter != null && filterBootFor(r) == null && Filters.byName(filter) && i.links[r.id] is OvpnLink && r.imported
        val tunnelDns = active.filter { ovpnDns(it.id) || ovpnBoot(it) }.distinctBy { tag(it.id) }
            .associate { tag(it.id) to Manual.ovpnDns((i.links.getValue(it.id) as OvpnLink).profile) }
        fun openVpnDns(endpoint: String, name: String) = obj("type" to "openvpn", "tag" to name, "endpoint" to endpoint,
            "accept_default_resolvers" to true, "fallback_server" to (tunnelDns.getValue(endpoint).fallback ?: "9.9.9.9"))
        // Pause on trusted Wi-Fi: a filter inside the home ranges ([filterVia]) is asked straight on the network there, by
        // a twin of every server that names it ([twin]) with no tunnel, as if it were out on the internet. Decided by the
        // switch alone, as the home ranges' own rule is: naming a network leaves the config as it is (an empty list
        // reports the marker for no network, so a twin never runs). A filter out on the internet keeps none: only a tunnel reaches it.
        // Nor does one a rule names: what address its name has isn't known here, so it stays in the tunnel on any network.
        val filterLan = filterVia == "home-wg" && s.home.pauseOnWifi && filterRule == null && !within(filter.ip, TAILNET)
        val twin: Map<String, String> = if (!filterLan) emptyMap() else buildMap {
            if (filterRoutes) active.filter { !ovpnDns(it.id) }.forEach { put("dns-r-${it.id}", "dns-r-${it.id}-lan") }
            if (directSitesFiltered) put("dns-filter", "dns-filter-lan")
        }
        // What one branch of a paused rule is gated on: the trusted Wi-Fi, or any network but it.
        fun wifi(trusted: Boolean) = if (trusted) obj("wifi_ssid" to arr(TRUSTED_WIFI)) else obj("wifi_ssid" to arr(TRUSTED_WIFI), "invert" to true)
        // [rule] as it is, or, when [tag] names a server with a twin here, the two rules that choose between them: one per
        // Wi-Fi state, so a lookup is asked once and never left to the phone's DNS.
        fun byWifi(rule: JsonObject, tag: String): List<JsonObject> = twin[tag]?.let { lan ->
            val match = JsonObject(rule.filterKeys { it != "server" && it != "action" })
            fun branch(to: String, only: JsonObject) = JsonObject(rule.filterKeys { it == "action" } + mapOf(
                "server" to JsonPrimitive(to), "type" to JsonPrimitive("logical"), "mode" to JsonPrimitive("and"),
                "rules" to JsonArray(listOfNotNull(match.takeIf { it.isNotEmpty() }, only))))
            listOf(branch(lan, wifi(true)), branch(tag, wifi(false)))
        } ?: listOf(rule)
        // The home network's own ranges on a trusted Wi-Fi, as a rule that matches them is written.
        val homeRanges = JsonArray((homeWg?.let(::lanCidrs) ?: emptyList()).map(::JsonPrimitive))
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
            r.via == DnsRules.VIA_NB -> PRIVATE.takeIf { active.none { a -> a.nbExit != null } }
            r.via == DnsRules.VIA_EXIT || tsExit != null -> null
            else -> PRIVATE
        }?.takeUnless { "0.0.0.0/0" in it } }
        // A setup with rules of its own gets new rules on the connection side; without them every rule stays as it was.
        val ruled = dnsRules.isNotEmpty()
        // A routed exception separates two blocks even where a DNS rule answers it: the block under it has no such exception.
        @OptIn(SavedSites::class) val blockRuns = Sites.runs(s.sites).filter { it.first == BLOCK }.map { it.second }
        val exceptions = blockExceptions(blockRuns, routed)
        // Refuse the lookup and the connection (where `no_drop` is added) except for names with a route of their own.
        val blocks = blockRuns.mapIndexed { index, names ->
            val own = exceptions[index]
            if (own.isEmpty()) obj(*blockMatch(names), "action" to "reject")
            else obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj(*blockMatch(names)), obj(*match(own), "invert" to true))), "action" to "reject")
        }

        return buildJsonObject {
            putJsonObject("log") { put("level", "warn"); put("timestamp", false) }
            putJsonObject("dns") {
                putJsonArray("servers") {
                    add(obj("type" to "fakeip", "tag" to "fake", "inet4_range" to FAKE_RANGES[i.fakeBlock]))
                    add(obj("type" to "local", "tag" to "local"))
                    // One per rule that can run, through the tunnel that rule chose.
                    bySpecificity.filter { placed[it] && ruleDns[it] != "dns-tailnet" && ruleDns[it] != "dns-netbird" }.forEach { n ->
                        val tcp = dnsRules[n].via == DnsRules.VIA_EXIT && tcpDns(s.defaultRoute) // as the route's own lookups go
                        add(obj("type" to if (tcp) "tcp" else "udp", "tag" to ruleDns[n], "server" to dnsRules[n].server, "detour" to ruleTag[n]))
                        // The same server asked straight on the network, for the trusted Wi-Fi: nothing changed but the tunnel.
                        if (lan[n]) add(obj("type" to if (tcp) "tcp" else "udp", "tag" to lanDns[n], "server" to dnsRules[n].server))
                    }
                    val boots = HashSet<String>() // one lookup server per tunnel: the engine allows one OpenVPN DNS server per endpoint
                    active.filter { !ovpnDns(it.id) }.forEach { r ->
                        val boot = "boot-${tag(r.id)}"
                        val own = obj("type" to if (tcpDns(r.id)) "tcp" else "udp", "tag" to "dns-r-${r.id}", "server" to dnsServer(s, r, i.links[r.id]), "detour" to tag(r.id))
                        if (filter == null || !filterRoutes) add(own) else if (filterVia != null) {
                            add(filterDns(filter, "dns-r-${r.id}", filterVia, filterBoot ?: "local"))
                            // The same filter asked straight on the network, for the trusted Wi-Fi: nothing changed but the tunnel.
                            if (filterLan) add(filterDns(filter, "dns-r-${r.id}-lan", "direct", "local"))
                        } else {
                            // Other names use the route's own resolver through the same tunnel.
                            val resolver = filterBootFor(r)
                            if (Filters.byName(filter) && resolver == null && boots.add(boot)) add(
                                if (ovpnBoot(r)) openVpnDns(tag(r.id), boot)
                                else JsonObject(own + ("tag" to JsonPrimitive(boot))),
                            )
                            add(filterDns(filter, "dns-r-${r.id}", tag(r.id), resolver ?: boot, tcpDns(r.id)))
                        }
                    }
                    // Direct traffic the filter applies to goes to it straight, not through a tunnel.
                    if (filter != null && directSitesFiltered) {
                        add(filterDns(filter, "dns-filter", filterVia ?: "direct", filterBoot ?: "local"))
                        if (filterLan) add(filterDns(filter, "dns-filter-lan", "direct", "local"))
                    }
                    // Refused filter names get no address and are never passed to another resolver.
                    if (filter != null && (directSitesFiltered && filterBoot == "dns-none" || filterRoutes && active.any { filterBootFor(it) == "dns-none" }))
                        add(JsonObject(obj("type" to "hosts", "tag" to "dns-none") + ("predefined" to obj(filter.ip to arr()))))
                    active.filter { ovpnDns(it.id) }.map { tag(it.id) }.distinct().forEach { t ->
                        add(openVpnDns(t, "dns-ovpn-$t"))
                    }
                    if (homeTs) add(obj("type" to "tailscale", "tag" to "dns-tailnet", "endpoint" to TS_TAG, "accept_default_resolvers" to false))
                    if (nbNames != null || dnsRules.indices.any { placed[it] && ruleDns[it] == "dns-netbird" }) add(obj("type" to "netbird", "tag" to "dns-netbird", "endpoint" to NB_TAG))
                }
                putJsonArray("rules") {
                    // Block comes first: no name is looked up for a blocked app, nor a blocked website's for anyone, except a
                    // name under it with a route of its own, which its own rule below answers.
                    if (deniedOwners.isNotEmpty()) add(obj("package_name" to deniedOwners, "action" to "reject"))
                    // A proxy companion's own lookups go to the phone's resolver, but never a rule's names: those are the
                    // rule's server's own to answer, so this comes before the `local` rule for the companion.
                    if (socksCompanions.isNotEmpty() && ruleNames.isNotEmpty())
                        add(obj("package_name" to companionPackages, *named(dnsRules), "action" to "reject"))
                    if (socksCompanions.isNotEmpty() && nbNames != null)
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj("package_name" to companionPackages), nbNames)), "action" to "reject"))
                    if (socksCompanions.isNotEmpty()) add(obj("package_name" to companionPackages, "server" to "local"))
                    blocks.forEach { add(it) }
                    // The tailnet's own names, and NetBird's, come before any rule's: a MagicDNS suffix a rule's ending covers
                    // (a Headscale suffix under a rule for the name above it) stays with the tailnet, which answers those names
                    // already. Every name under NetBird's domain too, a peer's or not: one it doesn't know has no address, and
                    // is never asked of another resolver.
                    for ((names, server) in meshNames) {
                        // An unidentified app may be blocked. The tailnet's own lookups have no TUN inbound, nor have NetBird's.
                        if (barred.isNotEmpty()) add(obj("type" to "logical", "mode" to "and",
                            "rules" to JsonArray(unnamed + names), "action" to "reject"))
                        // A tailnet address in NetBird's own range needs a stand-in to keep its name. An address the
                        // app gives itself still goes to NetBird. The engine's own lookups need the real address.
                        if (server == "dns-tailnet" && overlap != null) {
                            val ask = JsonObject(names + obj("inbound" to arr("tun"), "query_type" to arr("A")))
                            add(JsonObject(ask + obj("action" to "evaluate", "server" to server, "disable_optimistic_cache" to true)))
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(ask,
                                obj("match_response" to true, "ip_cidr" to arr(overlap)))), "server" to "fake", "rewrite_ttl" to 1))
                            add(JsonObject(ask + obj("match_response" to true, "action" to "respond")))
                            add(JsonObject(ask + obj("action" to "reject")))
                        }
                        // NetBird can answer for a new map before the phone has its routes. Give an app a peer's
                        // address only if the first address rule for it in this config sends it to NetBird.
                        if (server == "dns-netbird") {
                            val ask = listOf(names, obj("inbound" to arr("tun"), "query_type" to arr("A")))
                            // A record under the same domain may point anywhere. NetBird leaves peers out of this list.
                            val domains = nbDomains(s.home)
                            val records = s.home.nbDns.takeIf { s.prefs.netbirdDns }.orEmpty()
                                .filter { r -> r.servers.isEmpty() && domains.any { r.names.removePrefix("*.").endsWith(".$it") } }
                                .map { DnsRule(it.names, "", DnsRules.VIA_NB) }
                            if (records.isNotEmpty()) add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(ask + obj(*named(records))), "server" to server))
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(ask),
                                "action" to "evaluate", "server" to server, "disable_optimistic_cache" to true))
                            for (r in network) {
                                val inside = obj("match_response" to true, "ip_cidr" to r.getValue("ip_cidr"))
                                add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(ask + inside),
                                    "action" to if (r["outbound"] == JsonPrimitive(NB_TAG)) "respond" else "reject"))
                            }
                            // An answer without an address is still NetBird's to give.
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(ask + obj("match_response" to true, "ip_accept_any" to true)), "action" to "reject"))
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(ask + obj("match_response" to true)), "action" to "respond"))
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(ask), "action" to "reject"))
                        }
                        add(JsonObject(names + ("server" to JsonPrimitive(server))))
                    }
                    // The user's own rules, after the tailnet's and before the local network's and the stand-ins: an
                    // unidentified lookup may be a blocked app's, so while one is blocked a rule's names are refused whole
                    // (the tailnet's own lookups have no TUN inbound).
                    if (barred.isNotEmpty() && ruleNames.isNotEmpty()) add(obj("type" to "logical", "mode" to "and",
                        "rules" to JsonArray(unnamed + obj(*named(dnsRules))), "action" to "reject"))
                    for (n in bySpecificity) {
                        val names = named(dnsRules[n])
                        val addresses = "query_type" to arr("A", "AAAA")
                        // Never "no rule": without one the name would fall to a stand-in or to the route's resolver.
                        if (!placed[n]) { add(cut(n, obj(*names, "action" to "reject"))); continue }
                        // A hint a program would connect to as it is: answered empty, so the connection goes by the name.
                        add(cut(n, obj(*names, "query_type" to arr("HTTPS", "SVCB"), "action" to "predefined", "rcode" to "NOERROR")))
                        // A paused rule asks its twin on a trusted Wi-Fi and its own server elsewhere: one rule per branch,
                        // so a name is never asked twice and never left to the phone's DNS.
                        val paths = if (lan[n]) listOf(lanDns[n] to wifi(true), ruleDns[n] to wifi(false)) else listOf(ruleDns[n] to null)
                        for ((dns, only) in paths)
                            add(cut(n, obj(*names, addresses, "action" to "evaluate", "server" to dns, "disable_optimistic_cache" to true), only))
                        // Answered with an address: a stand-in that carries the name on to the rule's tunnel. The address
                        // test is a rule of its own: beside the names it would be either-or (sing-box), so no such name got one too.
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOfNotNull(obj(*names, addresses),
                            cuts[n]?.let { obj("domain_suffix" to arr(it), "invert" to true) }, obj("match_response" to true, "ip_accept_any" to true))),
                            "server" to "fake", "rewrite_ttl" to 1))
                        // Answered with no such name or no address: `respond` hands the answer on as it is, a SERVFAIL
                        // included, never another resolver's answer.
                        add(cut(n, obj(*names, addresses, "match_response" to true, "action" to "respond")))
                        // No answer at all (a timeout, the tunnel down or its server unreachable): the lookup fails, it
                        // never becomes a stand-in.
                        add(cut(n, obj(*names, addresses, "action" to "reject")))
                        // Any other type (TXT, SRV, PTR…) is the rule's server's to answer, and only its.
                        for ((dns, only) in paths) add(cut(n, obj(*names, "server" to dns, "disable_cache" to true), only))
                    }
                    // With the local network blocked too for blocked apps, a local name Android names no app for may be a blocked
                    // app's: never asked of the local network's resolver.
                    if (s.prefs.lan && barred.isNotEmpty() && s.prefs.blockLan)
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + obj("domain_suffix" to arr(*LOCAL_NAMES.toTypedArray()))), "action" to "reject"))
                    if (s.prefs.lan) add(obj("domain_suffix" to arr(*LOCAL_NAMES.toTypedArray()), "server" to "local"))
                    // While an app is blocked, a lookup Android names no app for may be that app's: other than an address (or
                    // a local name allowed above), answered empty or refused before the remaining website rules.
                    if (barred.isNotEmpty()) unnamedLookups.forEach { add(it) }
                    // Wi-Fi Calling: the phone's calling service looks its carrier's gateway up here but connects outside the
                    // VPN, where a stand-in address leads nowhere. These names get their real address, from the default's own
                    // resolver, so nobody else learns them. A name a website rule of the user's covers keeps the stand-in (a rule for
                    // a whole ending, such as org, doesn't: it isn't about the carrier, and neither is a list), and so does an
                    // app with a route or resolver of its own, or, while one has, a lookup Android names no app for.
                    if (!defaultBlocked) {
                        val own = perApp.values.flatten()
                        val ruled = runs.filter { it.first != BLOCK }.flatMap { it.second }.filterNot(Sites::wide).sorted()
                        val all = listOfNotNull(obj(*listOfNotNull(("domain" to arr(*s.prefs.callingNames.toTypedArray())).takeIf { s.prefs.callingNames.isNotEmpty() },
                            "domain_suffix" to arr(*CARRIERS.toTypedArray()), "domain_regex" to arr(GATEWAY)).toTypedArray()),
                            obj(*match(ruled), "invert" to true).takeIf { ruled.isNotEmpty() },
                            // Your own Tailscale server's name: its sign-in page's way out goes by it.
                            tsControl?.host?.let { obj("domain" to arr(it), "invert" to true) }, obj("package_name_regex" to arr(".")).takeIf { unnamedOdd },
                            obj("package_name" to JsonArray(own), "invert" to true).takeIf { own.isNotEmpty() })
                        val match = all.singleOrNull() ?: obj("type" to "logical", "mode" to "and", "rules" to JsonArray(all))
                        byWifi(JsonObject(match + ("server" to JsonPrimitive(defaultDns))), defaultDns).forEach { add(it) }
                    }
                    // The lists' names, the upper rule first, as a website's below: a stand-in for an address, hints answered
                    // empty, the rest from the list's exit, and nothing at all where that is blocked or can't run. Before
                    // whatever answers for the default or an app.
                    for ((id, names) in listNames) {
                        if (id in refused) { add(untyped(names, "action" to "reject")); continue }
                        add(untyped(JsonObject(names + obj("query_type" to arr("A", "AAAA"))), "server" to "fake", "rewrite_ttl" to 1))
                        add(untyped(JsonObject(names + obj("query_type" to arr("HTTPS", "SVCB"))), "action" to "predefined", "rcode" to "NOERROR"))
                        byWifi(untyped(names, "server" to siteDns(id)), siteDns(id)).forEach { add(it) }
                    }
                    add(obj("query_type" to arr("A", "AAAA"), "server" to "fake", "rewrite_ttl" to 1))
                    // HTTPS and SVCB records can carry address hints, which a program would connect to as they are: not stand-in
                    // addresses, so the website's rule would be skipped. They are answered empty, which costs the hints,
                    // protocol parameters and Encrypted Client Hello keys. Other types (TXT…) go to the website's exit, else
                    // to the asking app's own, never the ISP.
                    for ((id, names) in sites) if (id != BLOCK) {
                        if (id !in refused) add(obj(*names, "query_type" to arr("HTTPS", "SVCB"), "action" to "predefined", "rcode" to "NOERROR"))
                        if (id in refused) add(obj(*names, "action" to "reject")) else byWifi(obj(*names, "server" to siteDns(id)), siteDns(id)).forEach { add(it) }
                    }
                    for ((id, pkgs) in perApp) if (id in refused) add(obj("package_name" to pkgs, "action" to "reject"))
                    else byWifi(obj("package_name" to pkgs, "server" to dnsFor(id)), dnsFor(id)).forEach { add(it) }
                    // A lookup Android names no app for matches no app rule: an address one got a stand-in above (its connection
                    // is decided by the app it is from); any other type would go to the default's resolver. An address asked
                    // here is one the engine looks up itself to complete such a lookup (a NetBird record that points to
                    // another name). It gets no stand-in, and no app is known to choose its resolver: refused too.
                    if (unnamedOdd && barred.isEmpty()) {
                        add(unnamedLookups[0])
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed), "action" to "reject"))
                    }
                    // A blocked default never falls back to another resolver: the phone's network would see the names.
                    if (defaultBlocked) add(obj("action" to "reject"))
                    // `final` can't choose by Wi-Fi: where it names a server with a twin, the same two rules stand here instead.
                    if (defaultDns in twin) byWifi(obj(), defaultDns).forEach { add(it) }
                }
                put("final", defaultDns)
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
                    // Reached from the tailnet, the tunnel has the phone's IPv4 address there too: incoming connections use IPv4.
                    // Its own stays first: the DNS address and the broadcast address follow from it.
                    put("address", JsonArray(listOfNotNull("$TUN_ADDR/$TUN_PREFIX", inbound?.let { "${it.ip4}/32" }).map(::JsonPrimitive)))
                    put("mtu", if (inbound == null) 9000 else 1280) // the tailnet's own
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
                    if (s.prefs.lan && !i.lockdown && (barred.isEmpty() || !s.prefs.blockLan)) {
                        // LAN never enters the tunnel: Android sends it straight to Wi-Fi. Home subnets reached
                        // through a tunnel stay routed, because the more specific route wins.
                        val home = homeSubnets(s) + nbNets.all + (homeWg?.let(::homeCidrs) ?: emptyList())
                        put("route_address", JsonArray((listOf("0.0.0.0/0") + home).map(::JsonPrimitive)))
                        // Android applies exclusions after inclusions, so an exclusion equal to a home prefix would win.
                        put("route_exclude_address", JsonArray((LAN - home.toSet()).map(::JsonPrimitive)))
                    }
                    // Left out by Android: the apps the setup calls outside, so the screens and the engine follow one rule.
                    put("exclude_package", JsonArray(((if (i.lockdown) emptyList() else s.apps.keys.filter { s.outside(it) && it !in i.blockedKin && it !in socksCompanions }.sorted()) + i.selfPackage).map(::JsonPrimitive)))
                })
                // No tunnel to test, no inbound: sing-box would run a proxy with an empty user list unauthenticated.
                i.probe?.takeIf { probeTags.isNotEmpty() }?.let { (port, password) ->
                    add(buildJsonObject {
                        put("type", "mixed"); put("tag", PROBE); put("listen", "127.0.0.1"); put("listen_port", port)
                        putJsonArray("users") { probeUsers.values.flatten().forEach { t -> add(obj("username" to t, "password" to password)) } }
                    })
                }
            }
            putJsonArray("endpoints") {
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r ->
                    when (val l = i.links.getValue(r.id)) {
                        // The provider's own multi-hop is one ordinary tunnel to the entry's server: no detour.
                        is WgLink -> add(wg(tag(r.id), l.peer, Redact.routeLabel(r), r.via?.takeIf { !r.viaNative }?.let { v -> shared[v] ?: error("${Redact.routeLabel(r)}: its Via isn't connected") }))
                        // Keep pushed DNS when a route on this tunnel uses it and the profile allows it.
                        is OvpnLink -> Manual.ovpnEndpoint(tag(r.id), l.profile).resolveServer().let { e -> add(if (tunnelDns[tag(r.id)]?.noPull == false) openVpn(e) else e) }
                        is Socks5Link, is RelayLink, is SsLink, is TsLink, is NbLink -> Unit
                    }
                }
                homeWg?.let { add(wg("home-wg", it.copy(mtu = minOf(it.mtu, app.unbraid.data.MTU_MIN)), "the home network")) }
                if (ts) add(buildJsonObject {
                    put("type", "tailscale"); put("tag", TS_TAG)
                    put("state_directory", i.tsDir)
                    put("listen_port", TS_PORT)
                    put("hostname", i.tsName ?: "unbraid")
                    put("accept_routes", true)
                    s.home.tsAuthKey?.let { put("auth_key", it) }
                    tsControl?.let { put("control_url", it.url) }
                    // A speed test can temporarily select an exit on a Home-only endpoint.
                    put("exit_node_allow_lan_access", s.prefs.lan)
                    tsExit?.let { put("exit_node", it) }
                    if (homeTs && i.taildrop.allowed) { put("taildrop_receive", true); put("taildrop_min_free_bytes", i.taildropMinFree) }
                    if (inbound != null) put("inbound", true)
                })
                if (nb) add(buildJsonObject {
                    put("type", "netbird"); put("tag", NB_TAG)
                    val url = s.home.nbManagementUrl!!
                    // Over plain HTTP a network attacker could act as the management server and hand out the network.
                    require(url.startsWith("https://")) { "NetBird needs an https:// management address. Change it in Settings." }
                    put("management_url", url)
                    s.home.nbSetupKey?.let { put("setup_key", it) }
                    // Checked here so the engine's error for a bad key can't quote it.
                    require(validWgKey(s.home.nbPrivateKey!!)) { "Invalid NetBird key. Sign out of NetBird in Settings and sign in again." }
                    put("private_key", s.home.nbPrivateKey)
                    put("hostname", s.home.nbHost ?: "unbraid")
                    // From the routes that passed the checks, as the one-node check above: a blocked one names no node.
                    active.firstNotNullOfOrNull { it.nbExit }?.let { put("exit_node", it) }
                })
            }
            putJsonArray("outbounds") {
                add(obj("type" to "direct", "tag" to "direct"))
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? WgLink)?.peer?.vmess?.let { add(vmess(tag(r.id), it)) } }
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? WgLink)?.peer?.ss?.let { add(ss(tag(r.id), it)) } }
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? RelayLink)?.let {
                    add(Manual.relayOutbound(tag(r.id), it.profile).resolveServer())
                } }
                active.filter { shared[it.id] == "r-${it.id}" }.forEach { r -> (i.links[r.id] as? SsLink)?.let {
                    val out = Manual.ssOutbound(tag(r.id), it.profile)
                    if (it.profile.shadowTls) {
                        add(Manual.shadowOutbound(tag(r.id), it.profile).resolveServer())
                        add(out)
                    } else add(out.resolveServer().let { o -> if (tcpOnly(r.id)) JsonObject(o + ("network" to JsonPrimitive("tcp"))) else o })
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
                putJsonArray("rules") {
                    // The tunnels carry the phone's own connections and their replies, never new ones a server or peer
                    // opens: those would reach the phone, its network and the home network through another route.
                    val tunnels = active.filter { shared[it.id] == "r-${it.id}" && (i.links[it.id] is WgLink || i.links[it.id] is OvpnLink) }.map { tag(it.id) } +
                        listOfNotNull("home-wg".takeIf { homeWg != null }, TS_TAG.takeIf { ts }, NB_TAG.takeIf { nb })
                    if (tunnels.isNotEmpty()) add(obj("inbound" to JsonArray(tunnels.map(::JsonPrimitive)), "action" to "reject"))
                    // An app on Block gets nothing, on any route: before its lookups are taken over, the home network, the LAN, a
                    // website's route and its own.
                    if (deniedOwners.isNotEmpty()) add(obj("package_name" to deniedOwners, "action" to "reject", "no_drop" to true))
                    // With rules of your own, the tunnel's own DNS address is refused over TCP too: it answers no TCP
                    // connection (the engine takes over UDP lookups only), so nothing may wait on one there.
                    if (ruled) add(obj("ip_cidr" to arr("$TUN_DNS/32"), "port" to 53, "network" to "tcp", "action" to "reject", "no_drop" to true))
                    add(obj("inbound" to arr("tun"), "protocol" to "dns", "action" to "hijack-dns"))
                    // UDP only: the engine never completes a hijacked TCP connection, and apps test "am I online?" by
                    // opening TCP to 8.8.8.8:53. That TCP goes out through the app's own exit like any other connection.
                    add(obj("inbound" to arr("tun"), "port" to 53, "network" to "udp", "action" to "hijack-dns"))
                    // With an app on Block, what can't be told apart from its traffic goes too, here already (the LAN and home rules
                    // come later): pings, which have no app, and connections Android names no app for. After the lookups above,
                    // which every app needs and which are answered by who asks. Only from the phone's apps: the app's own tests
                    // come in another way and name no app either.
                    if (barred.isNotEmpty()) {
                        add(obj("inbound" to arr("tun"), "network" to "icmp", "action" to "reject"))
                        // Android's own resolver has its rule below.
                        add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + listOfNotNull(obj("user_id" to ANDROID_DNS, "invert" to true).takeIf { phoneDns != null })), "action" to "reject"))
                    }
                    // Fake IPs an app kept from the previous domain table name nothing now: refused at once, so the app
                    // looks the name up again instead of waiting on a dead address.
                    add(obj("ip_cidr" to JsonArray((FAKE_RANGES - FAKE_RANGES[i.fakeBlock]).map(::JsonPrimitive)), "action" to "reject", "no_drop" to true))
                    // Android on Automatic looks for a Private DNS server at the tunnel's own address: there is none.
                    if (phoneDns != null && (barred.isNotEmpty() || perApp.isNotEmpty())) add(obj("user_id" to ANDROID_DNS, "ip_cidr" to arr("$TUN_DNS/32"), "action" to "reject"))
                    // The companion's upstream must never return through its own SOCKS5 listener.
                    if (socksCompanions.isNotEmpty()) {
                        // A companion's own connection to a rule's name is refused: only the rule's tunnel may reach it,
                        // never the phone's resolver this rule gives the companion just below.
                        if (ruled) add(obj("package_name" to companionPackages, *named(dnsRules), "action" to "reject", "no_drop" to true))
                        if (nbNames != null) add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj("package_name" to companionPackages), nbNames)), "action" to "reject", "no_drop" to true))
                        add(obj("inbound" to arr("tun"), "package_name" to companionPackages, "action" to "resolve", "server" to "local"))
                        add(obj("inbound" to arr("tun"), "package_name" to companionPackages, "outbound" to "direct"))
                    }
                    // The app's own tests: each proxy user goes out through its exit only, names resolved there too.
                    if (i.probe != null) probeTags.forEach { (t, dns) -> // nothing to add when there is no tunnel
                        val users = arr(*probeUsers.getValue(t).toTypedArray())
                        byWifi(obj("inbound" to PROBE, "auth_user" to users, "action" to "resolve", "server" to dns), dns).forEach { add(it) }
                        add(obj("inbound" to PROBE, "auth_user" to users, "outbound" to t))
                    }
                    // The home and LAN address rules stand here only without rules of your own: with some, they wait until
                    // below them, so a name is resolved at its own rule's server before any address decides where it goes.
                    if (!ruled) network.forEach { add(it) }
                    // A sign-in page's host as a rule names it. An address only when it truly is one (no lookup): "1hs.example.com" is a name.
                    fun page(h: String) = when {
                        ipv4(h) != null -> "ip_cidr" to arr("$h/32")
                        h.startsWith("[") -> h.trim('[', ']').takeIf { '%' !in it }?.let { "ip_cidr" to arr("$it/128") } // a zone can't be routed on
                        else -> "domain" to arr(h)
                    }
                    // While Tailscale waits for a sign-in, its login pages skip the tailnet for apps on a Tailscale exit: the
                    // exit node can't carry them before the sign-in. Other apps keep their own exits, and once signed in
                    // these sites follow the exit too (the engine's own control traffic never needs the rule).
                    val tsLogin = if (!ts || !i.tsLoginPending) emptyList() else listOfNotNull(
                        ("domain_suffix" to arr("tailscale.com", "tailscale.io")).takeIf { tsExit != null && officialTs(s.home) },
                        tsControl?.host?.let(::page),
                    )
                    val onTs = { id: String -> s.route(id)?.tsExit != null }
                    // The browser the user let out for that sign-in, whose pages may be another company's (Google, GitHub).
                    val letOut = i.tsLoginApp?.takeIf { ts && i.tsLoginPending && tsExit != null && onTs(s.routeOf(it)) }
                    // NetBird's the same for apps on its exit, only while the user has its sign-in page open: that page, which may
                    // be on another host, and its server. The exit may be gone, or refused because this phone isn't signed in.
                    val nbLogin = if (s.home.nbSignInHost == null) emptyList() else nbHosts(s.home).mapNotNull(::page)
                    val login = { id: String -> s.route(id).let { r -> if (r?.tsExit != null) tsLogin else if (r?.nbExit != null) nbLogin else emptyList() } }
                    val signIn = { id: String -> if (s.route(id)?.nbExit != null) nbLogin else emptyList() }
                    // A blocked website's names are refused before any rule for your own names has its say: one under it
                    // stays refused, its names with a route of their own aside (they reach their own rule below).
                    if (ruled || overlap != null) for (block in blocks) add(JsonObject(block + ("no_drop" to JsonPrimitive(true))))
                    // Only the tailnet gives out stand-ins here, for addresses NetBird would take. Ask it again,
                    // in the same order as at the lookup. Any other stand-in is stale and refused before the app's exit.
                    for ((names, server) in meshNames) {
                        if (server == "dns-tailnet" && overlap != null) {
                            add(JsonObject(names + obj("inbound" to arr("tun"), "action" to "resolve", "server" to server, "strategy" to "ipv4_only", "disable_optimistic_cache" to true)))
                            add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(names, obj("ip_cidr" to arr(overlap)))), "outbound" to TS_TAG))
                        }
                        add(JsonObject(names + obj("action" to "reject", "no_drop" to true)))
                    }
                    // A name you gave a rule is resolved again at that rule's own server and sent only into its own tunnel:
                    // never the route of its app or of a website, the home network by address or the LAN straight out. A
                    // rule that can't run refuses its names here, never leaving them to another resolver. An answer its
                    // tunnel can't carry is refused at once too, never sent in to hang there.
                    if (ruled) for (n in bySpecificity) {
                        val names = named(dnsRules[n])
                        if (!placed[n]) { add(cut(n, obj(*names, "action" to "reject", "no_drop" to true))); continue }
                        // Resolved by the server its Wi-Fi state reaches, as its own lookup was.
                        val paths = if (lan[n]) listOf(lanDns[n] to wifi(true), ruleDns[n] to wifi(false)) else listOf(ruleDns[n] to null)
                        for ((dns, only) in paths)
                            add(cut(n, obj(*names, "action" to "resolve", "server" to dns, "strategy" to "ipv4_only", "disable_optimistic_cache" to true), only))
                        // On a trusted Wi-Fi the home answers of a paused rule go straight on the network; every other
                        // answer stays the tunnel's, or is refused, exactly as without the pause.
                        if (lan[n]) add(cut(n, obj(*names, "outbound" to "direct"), obj("ip_cidr" to homeRanges), wifi(true)))
                        val within = carries[n]?.let { obj("ip_cidr" to JsonArray(it.map(::JsonPrimitive))) }
                        add(cut(n, obj(*names, "outbound" to ruleTag[n]), within))
                        if (within != null) add(cut(n, obj(*names, "action" to "reject", "no_drop" to true)))
                    }
                    // Never a name a rule of yours answers: that rule decided it above.
                    if (retired.isNotEmpty()) add(if (ruleNames.isEmpty()) obj(*match(retired), "action" to "reject", "no_drop" to true)
                        else obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(obj(*match(retired)), obj(*named(dnsRules), "invert" to true))),
                            "action" to "reject", "no_drop" to true))
                    if (ruled) network.forEach { add(it) }
                    // Private DNS on a VPN route goes before the websites: one on Direct may cover the DNS server's own name.
                    val ownDns = barred.isNotEmpty() || perApp.isNotEmpty() || phoneDns != DIRECT && sites.any { it.first == DIRECT }
                    fun privateDns() {
                        if (phoneDns == null) return
                        val dns = if (phoneDns == s.defaultRoute) defaultDns else dnsFor(phoneDns)
                        byWifi(obj("user_id" to ANDROID_DNS, "action" to "resolve", "server" to dns), dns).forEach { add(it) }
                        network.forEach { add(it) }
                        if (tcpOnly(phoneDns)) add(obj("user_id" to ANDROID_DNS, "network" to "udp", "action" to "reject", "no_drop" to true))
                        add(obj("user_id" to ANDROID_DNS, "outbound" to tag(phoneDns)))
                    }
                    if (ownDns && phoneDns != DIRECT) privateDns()
                    // Matched on the name the lookup gave (a fake-IP connection reaches these rules as that name), never on
                    // one read off the connection: an app could write any name there and take a website's route, Direct
                    // included, to an address of its choosing. So an app that looks names up itself keeps its own route.
                    // A website's or a list's route beats the app's. Looked up at its exit, then the home and LAN rules, as for an app.
                    fun byName(id: String, names: JsonObject) {
                        // One on a Tailscale or NetBird exit that is itself its sign-in page skips the exit, as for an app.
                        (if (id in refused) signIn(id) else login(id)).forEach { add(obj("type" to "logical", "mode" to "and", "rules" to JsonArray(listOf(names, obj(it))), "outbound" to "direct")) }
                        if (id in refused) { add(JsonObject(names + obj("action" to "reject", "no_drop" to true))); return }
                        byWifi(JsonObject(names + obj("action" to "resolve", "server" to siteDns(id))), siteDns(id)).forEach { add(it) }
                        network.forEach { add(it) }
                        if (tcpOnly(id)) add(JsonObject(names + obj("network" to "udp", "action" to "reject", "no_drop" to true)))
                        add(JsonObject(names + obj("outbound" to tag(id))))
                    }
                    // The most specific website first, Block included: a blocked website's names go nowhere, except one under it
                    // with a route of its own, which comes before it.
                    for ((id, names) in sites) {
                        // A blocked website was refused above when rules of your own exist: its routed exceptions reach
                        // their own rule here.
                        if (id == BLOCK && (ruled || overlap != null)) continue
                        // Android's own resolver never goes Direct while the VPN route it takes is down.
                        if (id == DIRECT && phoneDns == null) add(obj(*names, "user_id" to ANDROID_DNS, "action" to "reject", "no_drop" to true))
                        byName(id, obj(*names))
                    }
                    // No list ever takes Android's own resolver, which asks for every app: its Private DNS server may be in one.
                    if (listed.isNotEmpty()) {
                        if (phoneDns == null) add(obj("user_id" to ANDROID_DNS, "action" to "reject", "no_drop" to true))
                        else if (!ownDns || phoneDns == DIRECT) privateDns()
                    }
                    for ((rule, list) in listed) {
                        // Whatever the name or address: the app falls back to TCP, where it can.
                        if (list == null) { add(obj("inbound" to arr("tun"), "network" to "udp", "port" to 443, "action" to "reject", "no_drop" to true)); continue }
                        if (list.names > 0) byName(rule.to, obj("rule_set" to arr(Lists.tag(list.digest, names = true))))
                        byAddress(rule, list).forEach { add(it) }
                    }
                    // The browser the user let out directly while NetBird's sign-in page is open: that page may send it on to any host.
                    s.home.nbSignInApp?.takeIf { s.route(s.routeOf(it))?.nbExit != null }?.let { add(obj("package_name" to arr(it), "outbound" to "direct")) }
                    for ((id, p) in perApp) {
                        if (id in refused) {
                            signIn(id).forEach { add(obj("package_name" to p, it, "outbound" to "direct")) }
                            add(obj("package_name" to p, "action" to "reject", "no_drop" to true)); continue
                        }
                        val noUdp = obj("package_name" to p, "network" to "udp", "action" to "reject", "no_drop" to true).takeIf { shadow(id) || i.links[id] is Socks5Link && tcpOnly(id) }
                        // Lists may send a website's address to a route that does carry UDP: they come first then.
                        if (listAddresses.isEmpty()) noUdp?.let { add(it) }
                        // Before its exit's DNS, which an exit node not yet signed in can't answer; Direct resolves locally.
                        login(id).forEach { add(obj("package_name" to p, it, "outbound" to "direct")) }
                        if (letOut != null && s.apps[letOut] == id) add(obj("package_name" to arr(letOut), "outbound" to "direct"))
                        byWifi(obj("package_name" to p, "action" to "resolve", "server" to dnsFor(id)), dnsFor(id)).forEach { add(it) }
                        network.forEach { add(it) }
                        listAddresses.forEach { add(it) }
                        if (listAddresses.isNotEmpty()) noUdp?.let { add(it) }
                        add(obj("package_name" to p, "outbound" to tag(id)))
                    }
                    // Everything left follows the default: refused while it has no tunnel, after the LAN and home rules above.
                    val ownerless = obj("type" to "logical", "mode" to "and", "rules" to JsonArray(unnamed + obj("network" to "icmp", "invert" to true)), "action" to "reject")
                    if (defaultBlocked) {
                        val pages = signIn(s.defaultRoute)
                        if (pages.isNotEmpty() && barred.isEmpty()) add(ownerless) // it may be an app of another route
                        pages.forEach { add(obj(it, "outbound" to "direct")) }
                        add(obj("action" to "reject", "no_drop" to true)); return@putJsonArray
                    }
                    if (ownDns && phoneDns == DIRECT && listed.isEmpty()) privateDns()
                    // A socket without an owner could belong to an app assigned another exit or one that's unavailable.
                    // Hold it before the default's sign-in exception and DNS. Ping follows the VPN default by design.
                    if (s.defaultRoute != DIRECT && (perApp.isNotEmpty() || socksDefault) && barred.isEmpty())
                        add(ownerless)
                    login(s.defaultRoute).forEach { add(obj(it, "outbound" to "direct")) }
                    if (letOut != null && s.routeOf(letOut) == s.defaultRoute) add(obj("package_name" to arr(letOut), "outbound" to "direct"))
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
                    listAddresses.forEach { add(it) }
                    // A proxy carries no ping, and no UDP unless it is allowed. After the LAN and home rules, names resolved.
                    if (socksDefault || shadow(s.defaultRoute)) {
                        add(obj("network" to "icmp", "action" to "reject"))
                        if (tcpOnly(s.defaultRoute)) add(obj("network" to "udp", "action" to "reject", "no_drop" to true))
                    }
                    // Ping has no owner the engine can look up, so it never matches an app's rule and lands here: with
                    // Direct as the default, an app kept on a VPN could ping out from the phone's own address. Refused
                    // unless the user lets ping out on the normal connection, after the LAN and home rules (names
                    // resolved), so pinging the router or a home box still works.
                    if (s.defaultRoute == DIRECT && perApp.keys.any { it != DIRECT } && !s.prefs.directPing) add(obj("network" to "icmp", "action" to "reject"))
                }
                val sets = listed.mapNotNull { it.second }.distinctBy { it.digest }
                if (sets.isNotEmpty()) putJsonArray("rule_set") {
                    for (l in sets) {
                        fun file(names: Boolean, name: String) = add(obj("type" to "local", "tag" to Lists.tag(l.digest, names), "format" to "source", "path" to "${i.listDir}/$name"))
                        if (l.names > 0) file(true, ListFiles.names(l.digest))
                        if (l.addresses > 0) file(false, ListFiles.ips(l.digest))
                    }
                    if (typed.isNotEmpty()) add(obj("type" to "inline", "tag" to TYPED, "rules" to JsonArray(listOf(obj(*blockMatch(typed))))))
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

    /** Home subnets behind Tailscale, private only, as Android will route them. */
    internal fun homeSubnets(s: Setup) = if (s.home.tailscale) s.home.subnets.mapNotNull(::canonical).filter(::isPrivate).distinct() else emptyList()

    /** True when the whole of [cidr] lies inside a private IPv4 range. */
    fun isPrivate(cidr: String) = PRIVATE.any { within(cidr, it) }

    /** True when the whole of IPv4 address or network [cidr] lies inside [range]. */
    internal fun within(cidr: String, range: String): Boolean {
        val (a, l) = ipv4(cidr) ?: return false
        val (b, m) = ipv4(range) ?: return false
        return l >= m && (a xor b) shr (32 - m) == 0L
    }

    /** [homeCidrs] that a trusted Wi-Fi may be the home of: never Tailscale's own range, whose addresses stay in a tunnel on any network. */
    private fun lanCidrs(p: WgPeer) = homeCidrs(p).filterNot { within(it, TAILNET) }

    /** Does a trusted Wi-Fi take every network from this tunnel? */
    internal fun pausesInFull(p: WgPeer) = homeCidrs(p).none { within(it, TAILNET) }

    /** Whether IPv4 address [ip] lies in the home WireGuard networks of [s], as the rules have them. */
    internal fun inHomeWg(s: Setup, ip: String) = s.home.wg?.let(::homeCidrs).orEmpty().any { within(ip, it) }

    /** What the rules of [s] use of the networks NetBird reported ([nbUsed]): nothing with the home toggle off. */
    fun nbHome(s: Setup, nets: NbNets): NbNets {
        if (!s.netbird || !s.home.netbird) return NbNets()
        val used = nbUsed(nets)
        // Android may need the more specific route for LAN bypass. Otherwise one outbound covers both.
        if (s.prefs.lan || used.routed.size < 2) return used
        val ranges = used.routed.map { ipv4(it)!! }
        val prefixes = ranges.toHashSet()
        val lengths = ranges.map { it.second }.distinct()
        return used.copy(routed = used.routed.filterIndexed { i, _ ->
            val (address, length) = ranges[i]
            lengths.none { bits -> bits < length && ((address and (0xFFFFFFFFL shl (32 - bits))) to bits) in prefixes }
        })
    }

    /** Whether IPv4 address [ip] lies in the NetBird network [i] routes to NetBird ahead of the tailnet's range. */
    internal fun inNetbird(i: Input, ip: String) = nbHome(i.setup, i.nbNets).own?.let { within(ip, it) } == true

    /** The filter address to keep on NetBird when its map changes, never an address on the local network alone. */
    internal fun nbFilter(i: Input): String? {
        val s = i.setup
        val f = s.prefs.filter
        val d = f.server()?.takeIf { isPrivate(it.ip) } ?: return null
        if (homeVia(s, d, nb = nbHome(s, i.nbNets)) != NB_TAG) return null
        return d.ip.takeIf { s.home.nbFilter == it || f.routes && s.activeRoutes.any { r -> r.id !in i.blocked } ||
            f.direct && s.defaultRoute == DIRECT || s.apps.any { (p, r) -> r == DIRECT && f.through(p) } }
    }

    /**
     * The home tunnel that reaches DNS server [d], or null when it is out on the internet: the home WireGuard tunnel,
     * NetBird or the tailnet for an address inside it, NetBird or the tailnet for a name their DNS answers ([nbFirst],
     * [tsDomains]), or the tunnel of the name rule that answers it ([rule]). The same order as for an app's connection to
     * that address. The local network is left out: there the address is whoever holds it. [reported] is the tailnet domain
     * Tailscale gave.
     */
    fun homeVia(s: Setup, d: Filters.Dns, reported: String? = null,
                tsDomains: List<String> = if (reported != null) tsDomains(s.home, reported) else listOfNotNull(if (officialTs(s.home)) "ts.net" else s.home.tsSuffixAllowed),
                nb: NbNets = NbNets(),
                rule: app.unbraid.data.DnsRule? = filterRule(s, d, reported)?.takeIf { it.placed }?.rule): String? = when {
        inHomeWg(s, d.ip) -> "home-wg"
        nb.own?.let { within(d.ip, it) } == true || Filters.byName(d) && nbFirst(s.home, d.ip.lowercase().trimEnd('.'), tsDomains) -> NB_TAG
        s.home.tailscale && ((homeSubnets(s) + TAILNET).any { within(d.ip, it) } || Filters.byName(d) && tsDomains.any { Sites.under(d.ip, it) }) -> TS_TAG
        // Remembered from before its network went: still NetBird's, unless a tunnel above holds it now.
        s.home.netbird && s.home.netbirdReady && s.home.nbFilter == d.ip || nb.routed.any { within(d.ip, it) } -> NB_TAG
        else -> when (rule?.via) { "wg" -> "home-wg"; DnsRules.VIA_NB -> NB_TAG; "ts", DnsRules.VIA_TAILNET -> TS_TAG; else -> null }
    }

    /** The name rule that looks up DNS server [d], as it answers any app ([DnsRules.answer]); null for one reached by address. */
    fun filterRule(s: Setup, d: Filters.Dns, reported: String? = null) = d.takeIf(Filters::byName)?.let { DnsRules.answer(it.ip, s, reported) }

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

    /** Only the server on the phone's network can use IPv6. App lookups and Via stay IPv4-only. */
    private val SERVER_RESOLVER = obj("server" to "local", "strategy" to "prefer_ipv4")
    private fun serverByName(host: String) = ':' !in host && ipv4(host) == null

    /** One resolver per outbound, including OpenVPN profiles with several remotes. */
    private fun JsonObject.resolveServer(): JsonObject {
        fun needsResolver(remote: JsonObject) = when ((remote["network"] as? JsonPrimitive)?.content) {
            "udp4", "tcp4" -> false
            else -> serverByName((remote.getValue("server") as JsonPrimitive).content)
        }
        val needed = (this["servers"] as? JsonArray)?.any { needsResolver(it.jsonObject) } ?: needsResolver(this)
        return if (needed) JsonObject(this + ("domain_resolver" to SERVER_RESOLVER)) else this
    }

    /** The engine's error for a bad key quotes it, so every key is checked here and never named. */
    /** [detour]: the tunnel this one goes through (Via). */
    private fun wg(tag: String, p: WgPeer, name: String, detour: String? = null) = buildJsonObject {
        require(validWgKey(p.privateKey) && validWgKey(p.publicKey) && p.presharedKey?.let(::validWgKey) != false) { "Invalid WireGuard key for $name" }
        put("type", "wireguard"); put("tag", tag)
        // 1280 fits every mobile path (cellular, 464XLAT); 1420 makes 1480-byte packets that stall big uploads there.
        // [LinkPicker.ported] sets it: a provider page's MTU, imports at most 1280.
        // AmneziaWG adds S4 to every transport packet, including on the home tunnel.
        put("mtu", minOf(p.mtu, app.unbraid.data.MTU_MAX) - p.transportPadding)
        if (p.amnezia.isNotEmpty()) {
            WgConf.checkAmnezia(p.amnezia)
            putJsonObject("amnezia") { for ((k, v) in p.amnezia) put(k, v) }
        }
        if (p.junk > 0) put("junk", minOf(p.junk, 16))
        put("address", JsonArray(p.address.map(::JsonPrimitive)))
        put("private_key", p.privateKey)
        val host = if (p.ss != null) "127.0.0.1" else p.endpoint.substringBeforeLast(':').removePrefix("[").removeSuffix("]")
        putJsonArray("peers") {
            add(buildJsonObject {
                val port = p.endpoint.substringAfterLast(':').toIntOrNull()
                // A Shadowsocks hop goes to the endpoint's own port: no hop reaches a default instead.
                if (p.ss != null) require(port != null && port in 1..65535) { "$name: Invalid WireGuard port for its Shadowsocks hop" }
                put("address", host)
                put("port", port ?: 51820)
                put("public_key", p.publicKey)
                p.presharedKey?.let { put("pre_shared_key", it) }
                put("allowed_ips", arr("0.0.0.0/0"))
                // Keeps the path's NAT open when idle; 25 s is WireGuard's own advice. An imported config's value wins.
                if ("PersistentKeepalive" !in p.amnezia) put("persistent_keepalive_interval", keepalive(p))
            })
        }
        // A disguised tunnel goes through its V2Ray or Shadowsocks hop; Via with a disguise is refused before this ([LinkPicker]).
        require((p.vmess == null && p.ss == null) || detour == null) { "$name: Disguise doesn't work with Via yet" }
        require(p.vmess == null || p.ss == null) { "$name: A tunnel can't use two disguises" }
        val via = p.ss?.let { "ss-$tag" } ?: p.vmess?.let { "v2-$tag" } ?: detour
        if (via != null) put("detour", via) else if (serverByName(host)) put("domain_resolver", SERVER_RESOLVER)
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

    /**
     * NetBird's networks: its [own], where its peers are, and those behind its routing peers ([routed]). The first comes
     * before the tailnet's range, which holds it; the others after every network the user set up.
     */
    data class NbNets(val own: String? = null, val routed: List<String> = emptyList()) { val all get() = listOfNotNull(own) + routed }

    /**
     * What the rules use of [nets]: private networks only, as Android routes them. One that a server gives as its own
     * goes before the tailnet only as what NetBird gives out, a /16 or less of 100.64.0.0/10: else it is a routed one.
     */
    fun nbUsed(nets: NbNets): NbNets {
        val own = nets.own?.let(::canonical)?.takeIf { within(it, TAILNET) && it.substringAfter('/').toInt() >= 16 }
        return NbNets(own, nets.all.mapNotNull(::canonical).filter { isPrivate(it) && it != own }.distinct())
    }

    /** The domains NetBird names peers under: on its own servers, and by default on your own. No website is in either. */
    private val NB_DOMAINS = listOf("netbird.cloud", "netbird.selfhosted")

    /**
     * Domains whose lookups NetBird answers while Reach your NetBird network is on: its own two, and the one the user
     * allowed ([Home.nbSuffixAllowed]), as a server of your own can name any domain, even a public website's.
     */
    fun nbDomains(h: Home) = if (h.netbird && h.netbirdReady) (NB_DOMAINS + listOfNotNull(nbSuffix(h.nbSuffixAllowed))).distinct() else emptyList()

    /** NetBird's own server, and the sign-in page open now: a domain of yours may hold them too, and NetBird's DNS doesn't know them. */
    private fun nbHosts(h: Home) = listOfNotNull(h.nbManagementUrl?.let(TsLogin::control)?.host, h.nbSignInHost).distinct()

    /** Whether NetBird answers [name] itself, a peer's or not ([nbDomains]). */
    fun nbAnswers(h: Home, name: String) = nbDomains(h).any { Sites.under(name, it) } && name !in nbHosts(h)

    /** Whether NetBird answers [name] rather than the tailnet, whose domains are [ts]: the one with the domain further inside does, the tailnet for the same one. */
    internal fun nbFirst(h: Home, name: String, ts: List<String>) = nbAnswers(h, name) &&
        (!h.tailscale || ts.none { t -> Sites.under(name, t) && nbDomains(h).none { it.length > t.length && Sites.under(name, it) } })

    /** A split rule still applies if it answers NetBird's own server or the open sign-in page. */
    internal fun nbCoversGroup(s: Setup, names: String, reported: String?) = nbFirst(s.home, names, tsDomains(s.home, reported)) &&
        nbHosts(s.home).none { Sites.under(it, names) && DnsRules.answer(it, s, reported)?.rule?.names == names }

    /** A domain NetBird may answer whole once the user says so, or null: never ts.net nor an ending many websites share. */
    private fun nbSuffix(raw: String?) = raw?.trim()?.lowercase()?.trim('.')?.takeIf { it.matches(DOMAIN) && !Sites.under(it, "ts.net") && !Sites.shares(it) }

    /**
     * The domain [reported] by NetBird that needs the user's yes, given or not ([Home.nbSuffixAllowed]); null for NetBird's
     * own, one a yes can't open ([nbSuffix]) and the tailnet's ([tsReported] now, or allowed before).
     */
    fun nbSuffixAsk(reported: String?, h: Home, tsReported: String? = null) = nbSuffix(reported)
        ?.takeIf { d -> NB_DOMAINS.none { Sites.under(d, it) } && d != tsSuffix(tsReported) && d != h.tsSuffixAllowed }

    /** The domains to show a switch for: the one allowed stays until taken back, even when the server reports another. */
    fun nbSwitches(reported: String?, h: Home, tsReported: String?) =
        listOfNotNull(nbSuffix(h.nbSuffixAllowed), nbSuffixAsk(reported, h, tsReported)).distinct()

    /** Tailscale's own control server (none set, or one on tailscale.com) rather than a Headscale. */
    fun officialTs(h: Home) = h.tsControlUrl == null ||
        TsLogin.control(h.tsControlUrl)?.host?.let(TsLogin::tailscaleHost) == true

    /**
     * The suffix the tailnet's DNS may answer for every app: a tailnet's own under ts.net on Tailscale's server; on
     * Headscale (which can name any domain, even a whole top-level one) only the one the user allowed.
     */
    fun trustedSuffix(raw: String?, h: Home) = tsSuffix(raw)?.takeIf { if (officialTs(h)) it.endsWith(".ts.net") else it == h.tsSuffixAllowed }

    /** The DNS search domain Android's tunnel gets for [i]: short tailnet names ("nas") expand to it, as with the Tailscale app. */
    fun searchDomain(i: Input?) = i?.let { trustedSuffix(it.tsSuffix, it.setup.home)?.takeIf { _ -> it.setup.home.tailscale } }

    /** All of them for [i]: the tailnet's ([searchDomain]) and NetBird's, as the NetBird app sets it. */
    fun searchDomains(i: Input?) = i?.let { listOfNotNull(searchDomain(it), nbSearch(it.setup.home)) }.orEmpty()

    /** The domain a short name is tried under: the one the user allowed, else the one NetBird's servers, or your own, use unless told otherwise. */
    private fun nbSearch(h: Home) = if (nbDomains(h).isEmpty()) null
        else nbSuffix(h.nbSuffixAllowed) ?: NB_DOMAINS[if (h.nbManagementUrl?.let(TsLogin::control)?.host?.let(TsLogin::netbirdHost) == true) 0 else 1]

    /**
     * Domains whose lookups the tailnet's DNS answers while Reach your tailnet is on, [reported] being the tailnet domain
     * Tailscale gave: all of ts.net on Tailscale's own server, else only the allowed one. A website rule under them never applies then ([Sites.off]).
     */
    fun tsDomains(h: Home, reported: String?) = listOfNotNull("ts.net".takeIf { officialTs(h) }, trustedSuffix(reported, h)).distinct()

    /** Whether [host] is a name only a private network of [s] knows, or one its name rules answer: a server's name is looked up by the phone's own DNS, which must never get it. */
    fun privateServer(s: Setup, host: String) = host.lowercase().trimEnd('.').let { n ->
        val h = s.home
        !app.unbraid.data.Addr.linkServer(n) || h.tailscale && h.tsSuffixAllowed?.let { Sites.under(n, it) } == true || nbAnswers(h, n) || DnsRules.all(s).any { DnsRules.covers(it, n) }
    }
    const val PRIVATE_SERVER = "its server is in your private network, which a server link can't reach"

    /**
     * Why the server of a link can't be used in [s], or null. A Shadowsocks server may keep a name that a name rule answers:
     * home servers were saved that way before links had this check.
     */
    fun linkProblem(s: Setup, relay: RelayProfile?, ss: SsProfile?): String? = when {
        relay != null -> PRIVATE_SERVER.takeIf { privateServer(s, relay.server) }
        ss != null -> app.unbraid.data.Addr.LINK_SERVER.takeIf { !app.unbraid.data.Addr.linkServer(ss.server) }
        else -> null
    }

    /** Name endings the local network answers while it bypasses the VPN, before any website rule ([Sites.off]). */
    val LOCAL_NAMES = listOf("local", "lan", "home.arpa", "fritz.box")

    /**
     * Where Wi-Fi Calling finds its gateway: the names every mobile carrier shares (3GPP TS 23.003), then Verizon's, which has
     * neither those nor a [GATEWAY] name.
     */
    val CARRIERS = listOf("pub.3gppnetwork.org", "wo.vzwwo.com")

    /** A gateway under a carrier's own domain: a part "epdg" (the gateway's technical name), epdgpub, epdg01 or epdg-lc, as in epdg.carrier.example; not epdgroup.example. */
    const val GATEWAY = """(^|\.)epdg(pub|[-0-9][^.]*)?\.[^.]+\."""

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
        // Include the plugin, its options and multiplex without the display name or route tag.
        is SsLink -> listOfNotNull("ss", sha(Manual.ssOutbound("", l.profile).toString()),
            if (l.profile.shadowTls) sha(Manual.shadowOutbound("", l.profile).toString()) else null)
        // Every transport and TLS setting, without the display name or route tag.
        is RelayLink -> listOf("relay", relayKey(l.profile))
        is Socks5Link -> listOf("socks5", r.id)
        is TsLink -> listOf("ts")
        is NbLink -> listOf("nb")
    }.joinToString("|")

    internal fun relayKey(p: RelayProfile) = sha(Manual.relayOutbound("", p).toString())

    private fun wgIdentity(p: WgPeer) = listOf(p.endpoint.lowercase(), p.publicKey, sha(p.privateKey)).joinToString("|")
    // Address order too: the engine sends from the last IPv4 address.
    // With its disguise too: a disguised tunnel and a plain one to the same server are never one shared tunnel.
    private fun wgKey(p: WgPeer) = listOf("wg", wgIdentity(p), sha(p.presharedKey.orEmpty()), p.address.joinToString(","),
        minOf(p.mtu, app.unbraid.data.MTU_MAX), keepalive(p), p.junk, p.vmess?.let { sha(it.toString()) }.orEmpty(),
        p.ss?.let { sha(it.toString()) }.orEmpty()).joinToString("|") +
        if (p.amnezia.isEmpty()) "" else "|" + sha(p.amnezia.toSortedMap().toString())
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
        return routed.filter { !it.meshExit }.mapNotNullTo(HashSet()) { r ->
            val link = links[r.id] as? WgLink ?: return@mapNotNullTo null
            val p = link.peer
            fun sameKeys(other: WgPeer) = other.publicKey == p.publicKey && other.privateKey == p.privateKey
            // A spare must not start a second device for the same peer, even on another address or port.
            if (link.server.spare != null && (s.home.wg?.let(::sameKeys) == true || links.any { (id, other) ->
                other is WgLink && sameKeys(other.peer) && !other.peer.endpoint.equals(p.endpoint, true) && id in active
            })) return@mapNotNullTo r.id
            // The same key on the same server by another path (Via or not) clashes too.
            val key = wgKey(p) + "|via=" + r.via.orEmpty()
            // The same key to the same exit server, straight and by the provider's multi-hop (another address, the same
            // server key): the server can't tell them apart, so they clash too.
            // Two multi-hop paths to one exit (through two entries) likewise: the later one gives way.
            val twin = link.hopEntry != null && links.any { (id, o) -> id != r.id && id in active && o is WgLink && sameKeys(o.peer) &&
                o.peer.endpoint != p.endpoint && (o.hopEntry == null || active.indexOf(id) < active.indexOf(r.id)) }
            r.id.takeIf { twin || seen.getOrPut(wgIdentity(p)) { key }.let { it == "home" || it != key } }
        }
    }

    /** Walk each routed name's parents once, keeping the routed order in every block run it belongs to. */
    private fun blockExceptions(blocked: List<List<String>>, routed: List<String>): List<List<String>> {
        val exceptions = List(blocked.size) { mutableListOf<String>() }
        if (blocked.isEmpty() || routed.isEmpty()) return exceptions
        val byName = HashMap<String, MutableList<String>>()
        blocked.forEachIndexed { i, names -> for (name in names) byName[name] = exceptions[i] }
        for (name in routed) {
            var dot = name.indexOf('.')
            while (dot >= 0) {
                val own = byName[name.substring(dot + 1)]
                // Two parents in the same run give it just one exception.
                if (own != null && own.lastOrNull() != name) own.add(name)
                dot = name.indexOf('.', dot + 1)
            }
        }
        return exceptions
    }

    /** The fields of a rule that say which lookups it matches, as against what it does with them. */
    private val MATCH = setOf("domain", "domain_suffix", "query_type", "match_response")

    /** What matches the names of [rules], as [DnsRules.covers] reads them. */
    private fun named(rules: List<DnsRule>): Array<Pair<String, Any>> {
        val (exact, under) = rules.partition { DnsRules.record(it) && !it.names.startsWith("*.") }
        return buildList<Pair<String, Any>> {
            if (exact.isNotEmpty()) add("domain" to arr(*exact.map { it.names }.toTypedArray()))
            if (under.isNotEmpty()) add("domain_suffix" to arr(*under.map { it.names.removePrefix("*") }.toTypedArray()))
        }.toTypedArray()
    }

    private fun named(rule: DnsRule) = named(listOf(rule))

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
