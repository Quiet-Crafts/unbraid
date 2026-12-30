package app.unbraid.vpn

import app.unbraid.data.Addr
import app.unbraid.data.AUTO_PROTOCOL
import app.unbraid.data.AuthException
import app.unbraid.data.AutoProtocol
import app.unbraid.data.BLOCK
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRules
import app.unbraid.data.Ivpn
import app.unbraid.data.Link
import app.unbraid.data.Manual
import app.unbraid.data.Mullvad
import app.unbraid.data.Nord
import app.unbraid.data.OvpnLink
import app.unbraid.data.Provider
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.Sites
import app.unbraid.data.Socks5Link
import app.unbraid.data.SsHop
import app.unbraid.data.RelayLink
import app.unbraid.data.SsLink
import app.unbraid.data.TsLink
import app.unbraid.data.NbLink
import app.unbraid.data.WgLink
import app.unbraid.data.disguise
import app.unbraid.data.listRoutes

/** Chooses the tunnel each active route runs. Kept free of Android so it can be tested. */
object LinkPicker {
    /** An offline pick's route that needs its provider for a tunnel. */
    open class Waiting : Fail("waiting for a server")

    /** A running tunnel a provider setting now rules out: its apps wait blocked while a replacement is found. */
    class Unsuited : Waiting()

    /** A one-tunnel multi-hop whose entry's pinned server is no longer offered ([gone]): remembered for the entry too. */
    class EntryGone(message: String, val gone: Exception) : Fail(message)

    /** A route restored without its keys: blocked, never retried, until its own server gets its config again. */
    class KeyLeftOut(name: String) : AuthException("Add the config for $name again in Settings, Providers & servers")

    /** [blocked]: routes that got no tunnel, with why; their apps are blocked until one is found ([Compiler.Input.blocked]). */
    class Result(val links: Map<String, Link>, val remember: Map<String, Link>, val blocked: Map<String, Exception> = emptyMap())

    /**
     * A tunnel's server identity, provider and server address: whether routes share its server ([alone]), the port steps of
     * Automatic ([stepOf]) and the servers to avoid. The fallback-cache key is [cacheKey].
     */
    fun serverKey(r: Route, l: Link) = "${r.loc.provider}|${serverId(l.server)}"

    /**
     * Route [r]'s own count of Automatic's port steps, carried when a dead route moves to another server ([stepOf]). Tied to
     * where it goes: a route the user moves to another provider or place starts over.
     */
    fun routeStepKey(r: Route) = r.loc.run { "route|${r.id}|$provider|$countryCode|$countryId|$cityId|$region|$group" }

    /**
     * The port step tunnel [l] of route [r] takes: its server's, or the step the route brought from a dead server when it
     * is [alone] on this one. Routes sharing a server always take the server's step, so they never get two ports.
     */
    fun stepOf(step: Map<String, Int>, r: Route, l: Link, alone: Boolean) = (step[serverKey(r, l)] ?: 0).let { s -> if (alone) maxOf(s, step[routeStepKey(r)] ?: 0) else s }

    /** Whether route [id]'s WireGuard tunnel is alone on its server for port steps. */
    fun alone(setup: Setup, links: Map<String, Link>, id: String): Boolean {
        val r = setup.route(id) ?: return true
        val key = (links[id] as? WgLink)?.let { serverKey(r, it) } ?: return true
        return links.count { (o, l) -> l is WgLink && setup.route(o)?.let { serverKey(it, l) } == key } <= 1
    }

    /** A dead standard NordLynx pin can get a new address or key from the public list for the same host. */
    internal fun nordPinsToRefresh(setup: Setup, links: Map<String, Link>, dead: Collection<String>) =
        dead.filterTo(mutableSetOf()) { id ->
            val r = setup.route(id) ?: return@filterTo false
            !r.imported && links[id] is WgLink && r.loc.provider == "nord" && r.loc.pinned != null &&
                (r.loc.group == null || r.loc.group == "legacy_standard")
        }

    /** A failed pinned Mullvad tunnel changes only its Shadowsocks hop. All routes sharing it move together. */
    internal fun retryPinnedMullvad(
        running: Setup,
        pending: Setup,
        links: Map<String, Link>,
        routeIds: Collection<String>,
        tried: Set<SsHop>,
        appliedAccount: String?,
        activeAccount: String?,
    ): Map<String, WgLink> {
        if (appliedAccount.isNullOrEmpty() || appliedAccount != activeAccount || running.profile != pending.profile ||
            running.disguise("mullvad") != "shadowsocks" || pending.disguise("mullvad") != "shadowsocks") return emptyMap()

        val active = pending.activeRoutes.associateBy { it.id }
        val group = linkedMapOf<String, WgLink>()
        var pinLink: WgLink? = null
        for (id in routeIds) {
            val route = active[id] ?: return emptyMap()
            if (route != running.route(id) || route.imported || route.keyless || route.loc.provider != "mullvad" ||
                pending.viaProblem(route) != null) return emptyMap()
            val link = links[id] as? WgLink ?: return emptyMap()
            if (link.hopEntry != null || !link.offers("shadowsocks") || !Addr.usable(link)) return emptyMap()
            route.loc.pinned?.let { pin ->
                if (pin.host != link.server.host && pin.ip != link.server.ip) return emptyMap()
                if (pinLink == null && link.ssCandidates.isNotEmpty()) pinLink = link
            }
            group[id] = link
        }
        val source = pinLink ?: return emptyMap()
        val current = source.ss ?: return emptyMap()
        val peer = source.peer.copy(ss = null)
        if (group.values.any { it.server != source.server || it.ss != current || it.peer.copy(ss = null) != peer }) return emptyMap()
        val next = source.ssCandidates.firstOrNull { hop ->
            hop != current && hop !in tried && hop.valid() && hop.method == current.method && hop.password == current.password &&
                group.values.all { it.ssCandidates.isEmpty() || hop in it.ssCandidates }
        } ?: return emptyMap()
        return group.mapValues { (_, link) -> link.copy(ss = next, ssRetryPending = true) }
    }

    // Include the city for restored PIA pins too.
    fun cacheKey(r: Route) = "${r.loc.provider}|${r.loc.copy(pinned = null)}|${r.loc.pinned?.let(::pinId).orEmpty()}" +
        when {
            r.loc.provider == "pia" && r.loc.pinned != null -> "|${r.loc.pinned.city}"
            // Use a confirmed tunnel for this group while the list is unavailable.
            app.unbraid.data.Nord.needsGroupCheck(r.loc) -> "|group"
            else -> ""
        }

    /** Automatic tries WireGuard again on each network. Keep the last TCP profile through that attempt. */
    private fun transportKey(r: Route, tcp: Boolean) =
        if (r.loc.protocol != AUTO_PROTOCOL) cacheKey(r) else cacheKey(r) + (if (tcp) "|tcp" else "|wg")

    private fun serverId(s: Server) = s.ip.ifEmpty { s.host }

    /** A pin restored without its address is its name too: AirVPN gives every server of a country one host name. */
    private fun pinId(s: Server) = if (s.ip.isEmpty()) "${s.host}|${s.name}" else s.ip

    internal fun sharedHost(provider: String) = provider in setOf("airvpn", "proton", "proton-free")

    /** A pinned server as its provider finds it again: by host name, and on AirVPN, whose servers share one per country, by name too. */
    fun pinKey(provider: String, s: Server) = "$provider|${s.host}" + if (sharedHost(provider)) "|${s.name}" else ""

    /** A pinned server no longer offered, for its protocol: Nord's lists differ by protocol, so one list without it rules out only routes on it. */
    fun goneKey(l: app.unbraid.data.Location) = l.pinned?.let {
        val mode = when {
            l.provider == "nord" -> app.unbraid.data.Nord.tech(l) + "|" + (l.group ?: "legacy_standard")
            l.isProton && l.group == app.unbraid.data.PROTON_DIRECT -> app.unbraid.data.PROTON_DIRECT
            else -> l.protocol.orEmpty()
        }
        pinKey(l.provider, it) + "|" + mode
    }

    /** The route's saved tunnel for its transport. The plain record is the newest. */
    private fun saved(r: Route, last: Map<String, Link>) = listOf(cacheKey(r), transportKey(r, AutoProtocol.of(r) == "openvpn_tcp"))
        .firstNotNullOfOrNull { k -> last[k]?.takeIf { ofPin(r, it) && AutoProtocol.matches(r, it) } }

    /** The latest details of a pinned server, whichever transport read them. */
    private fun latest(r: Route, last: Map<String, Link>) = last[cacheKey(r)]?.takeIf { ofPin(r, it) }?.server

    private fun ofPin(r: Route, l: Link) = r.loc.pinned == null || pinKey(r.loc.provider, l.server) == pinKey(r.loc.provider, r.loc.pinned)

    private fun junkPackets(s: Setup, r: Route) = s.servers.any { it.id == r.own && it.junkPackets && it.plainWireGuard && it.wg == r.wg }

    /** Whether own route [r] of [now] reaches its main server as it did in [before]: a new name or colour, or its checks, doesn't count. */
    private fun sameMain(before: Setup, now: Setup, r: Route): Boolean {
        fun main(s: Setup, r: Route) = Health.checkedAs(r).run { listOf(own, via, viaNative, wg, ovpn, ss, relay, junkPackets(s, r)) }
        return before.route(r.id)?.let { main(before, it) } == main(now, r)
    }

    private fun ownLink(setup: Setup, r: Route, spare: String? = null): Link = Compiler.linkProblem(setup, r.relay, r.ss)?.let { throw AuthException("${r.name}: $it") } ?: when {
        r.wg != null -> {
            val junk = junkPackets(setup, r)
            val peer = if (junk) r.wg.copy(junk = app.unbraid.data.JUNK_COUNT) else r.wg
            WgLink(Server(peer.label, peer.endpoint.substringBeforeLast(':'), "", peer.publicKey, 0, spare = spare), peer)
        }
        r.ovpn != null -> OvpnLink(Server(r.name, r.name, "", "", 0, spare = spare), r.ovpn)
        r.relay != null -> RelayLink(Server(r.relay.kind, r.relay.server, r.relay.server, "", 0, spare = spare), r.relay)
        r.ss != null -> {
            Manual.ssModeProblem(r.ss)?.let { throw AuthException(it) }
            SsLink(Server(r.name, r.ss.server, r.ss.server, "", 0, spare = spare), r.ss)
        }
        else -> throw Fail("Choose a server for this route")
    }

    /** Whether [r], on its spare in [s], leaves every other route its WireGuard tunnel ([Compiler.clashes]). */
    internal fun fitsSpare(s: Setup, r: Route) = r.wg == null || r.id !in Compiler.clashes(s,
        ported(s, s.activeRoutes.filter { it.wg != null && !it.keyless }.associate {
            it.id to ownLink(s, it, spare = if (it.id == r.id) r.own else null)
        }, emptyMap()))

    /** Saved order from the main on connect, or from the server after [failed] on a retry. */
    internal fun ownCandidates(setup: Setup, r: Route, failed: String? = null, skip: Set<String> = emptySet(),
                               live: Map<String, Link> = emptyMap(), step: Map<String, Int> = emptyMap()): Sequence<Link> {
        val main = r.own ?: return emptySequence()
        if (r.spare == null || r.keyless || !r.checksInternet) return emptySequence()
        val ids = listOf(main) + r.spares
        val i = failed?.let(ids::indexOf) ?: -1
        val order = if (i < 0) ids else ids.drop(i + 1) + ids.take(i)
        return order.asSequence().filterNot { it in skip }.mapNotNull { id ->
            if (id != main) setup.spareRoute(r, id)?.let { ownLink(setup, it, id) }
            else if (r.ovpn?.let(Manual::ovpnProblem) != null) null
            else try { ownLink(setup, r) } catch (_: AuthException) { null }
        }.filter { candidate ->
            // The saved setup doesn't know a provider's current peer or port. Don't let a clash hide later spares.
            candidate !is WgLink || live.isEmpty() || Compiler.clashes(setup, ported(setup, live + (r.id to candidate), step)).isEmpty()
        }
    }

    internal fun retryOwn(setup: Setup, id: String, link: Link, tried: Boolean = false, skip: Set<String> = emptySet(),
                          live: Map<String, Link> = emptyMap(), step: Map<String, Int> = emptyMap()): Link? {
        val r = setup.route(id) ?: return null
        if (tried && link.server.spare == null) return null
        return ownCandidates(setup, r, link.server.spare ?: r.own, skip, live, step).firstOrNull()
    }

    /**
     * Imported configs as they are; provider routes keep the current server if the route's location didn't change, else
     * get their last one while it is still among the best (one-key providers, [again]), else the best now, falling back
     * to the last good one if the API is down. An unpinned route that lands on a server another route already uses is moved to a different server of
     * its location. A pinned route is never moved: it shares that server's tunnel (see [Compiler]) or fails. A route that
     * fails (signed out, refused, unreachable) is [Result.blocked]: the others still run.
     */
    fun pick(
        setup: Setup, keep: Map<String, Link>, applied: Setup?, appliedAccounts: Map<String, String>,
        accounts: Map<String, String>, last: Map<String, Link>, avoid: Set<String> = emptySet(),
        refused: Map<String, Exception> = emptyMap(), offline: Boolean = false, step: Map<String, Int> = emptyMap(),
        providers: (String) -> Provider?,
    ): Result = pick(setup, keep, applied, appliedAccounts, accounts, last, avoid, refused, null, offline, step, providers)

    fun pick(
        setup: Setup,
        keep: Map<String, Link>,
        applied: Setup?,
        appliedAccounts: Map<String, String>,
        accounts: Map<String, String>,
        last: Map<String, Link>,
        /** Servers ("provider|ip") to stay away from: ones that just stopped answering. */
        avoid: Set<String> = emptySet(),
        /** Routes whose provider refused the account it still has: blocked as they are, never given a cached tunnel. */
        refused: Map<String, Exception> = emptyMap(),
        offeredNetbirdExits: Set<String>?,
        /** No provider calls: a route without a tunnel it can keep is blocked, for a policy to install before them. */
        offline: Boolean = false,
        /** Automatic's port steps the tunnels will be installed with ([ported]). */
        step: Map<String, Int> = emptyMap(),
        providers: (String) -> Provider?,
    ): Result {
        @Suppress("NAME_SHADOWING") val setup = setup.routingSetup() // what it says about a route may be logged: never a typed name
        val used = avoid.toMutableSet()
        // The provider's own multi-hop runs on as it was built while its route still goes by it to an unchanged entry.
        fun sameHop(r: Route, l: Link) = (l as? WgLink)?.hopEntry == null ||
            r.viaNative && applied?.route(r.id)?.let { it.viaNative && it.via == r.via } == true && applied?.route(r.via)?.loc == setup.route(r.via)?.loc
        val out = linkedMapOf<String, Link>()
        val blocked = linkedMapOf<String, Exception>()
        val otherNodes = Compiler.otherNodes(setup)
        for (r in setup.activeRoutes) {
            refused[r.id]?.let { blocked[r.id] = it; continue }
            // Also a route given a server still waiting for its config, however it got there.
            if (r.keyless || setup.servers.any { it.id == r.own && it.keyless }) { blocked[r.id] = KeyLeftOut(r.relay?.kind ?: r.name); continue }
            if (!r.imported && r.loc.provider == Ivpn.id && providers(Ivpn.id) === Ivpn) {
                accounts[Ivpn.id]?.let(Ivpn::renewalBlock)?.let { blocked[r.id] = it; continue }
            }
            // A Via that can't be used stops the route before its provider is asked anything (PIA's set-up would reach the exit).
            (Compiler.socksRouteProblem(setup, r) ?: setup.viaProblem(r))?.let { blocked[r.id] = Fail(it); continue }
            // Never retried, as only an edit changes it, and a running one is stopped at once.
            otherNodes[r.id]?.let { blocked[r.id] = AuthException("${if (r.tsExit != null) "Tailscale" else "NetBird"} uses one exit node at a time, now the one of ${it.name}. Choose the same node for ${r.name}"); continue }
            val link = try { when {
                r.socks5 != null -> Socks5Link(Server(r.name, "", "", "", 0))
                r.tsExit != null -> TsLink(Server(r.name, r.tsExit, "", "", 0))
                // Signed out of NetBird: the route waits for it, as one of a provider signed out of.
                r.nbExit != null -> when {
                    !setup.home.netbirdReady -> throw AuthException("Sign in to NetBird in Settings for ${r.name}")
                    offeredNetbirdExits?.contains(r.nbExit) == false -> throw NetbirdExitGone()
                    else -> NbLink(Server(r.name, r.nbExit, "", "", 0))
                }
                r.imported -> {
                    // On its spare already, with nothing about the main changed: stays there, on the spare as saved now.
                    val spare = keep[r.id]?.server?.spare?.takeIf { it in r.spares && applied?.let { sameMain(it, setup, r) } == true }
                    setup.spareRoute(r, spare)?.let { ownLink(setup, it, spare) } ?: ownLink(setup, r)
                }
                else -> {
                    val provider = providers(r.loc.provider)
                    val before = appliedAccounts[r.loc.provider]
                    val now = accounts[r.loc.provider]
                    val sameProtonAccount = provider is app.unbraid.data.ProtonVpn && before != null && now != null &&
                        provider.sameWireGuardAccount(before, now)
                    val previous = keep[r.id]
                    previous?.takeIf {
                        applied?.route(r.id)?.let { a -> !a.imported && a.loc == r.loc } == true && (before == now || sameProtonAccount) &&
                            trusted(it, r, accounts, providers) && Addr.usable(it) && AutoProtocol.matches(r, it) && disguised(setup, r, it) && sameHop(r, it)
                    } ?: if (offline) throw when {
                        now == null -> AuthException("Sign in to ${provider?.name ?: r.loc.provider} for ${r.name}")
                        previous != null && (!suits(previous, r, providers) || sameProtonAccount && !trusted(previous, r, accounts, providers)) -> Unsuited()
                        else -> Waiting()
                    } else fresh(r, accounts, last, used, providers).let { l ->
                        // A pinned server comes without its V2Ray hop while the provider's list can't be read: its last
                        // disguised tunnel stands in, as a cached one does for a route that isn't pinned.
                        if (r.loc.pinned == null || disguised(setup, r, l)) l
                        else saved(r, last)?.takeIf { c -> disguised(setup, r, c) && trusted(c, r, accounts, providers) && (c as? WgLink)?.hopEntry == null } ?: l
                    }.also {
                        if (!Addr.usable(it)) throw Addr.refused(it.server.name)
                        if (!disguised(setup, r, it)) throw Fail("${r.name}: ${it.server.name} can't be reached through " +
                            (if (setup.disguise(r.loc.provider) == "shadowsocks") "Shadowsocks" else "V2Ray") +
                            " right now. Pick another server, or turn Disguise off on the ${providers(r.loc.provider)?.name} page")
                    }
                }
            }.also { l ->
                // A provider can also be using an older cached profile. It can fetch another one.
                if (l is OvpnLink) Manual.ovpnProblem(l.profile)?.let { throw if (r.imported) AuthException(it) else Fail(it) }
            } } catch (e: Exception) { blocked[r.id] = e; continue }
            if (!r.imported) used += "${r.loc.provider}|${serverId(link.server)}"
            out[r.id] = link
        }
        // A server no longer offered is gone for every route pinned to it, not only the one that asked.
        val gone = blocked.entries.filter { it.value is app.unbraid.data.NoLongerOffered }.mapNotNull { (id, e) -> setup.route(id)?.loc?.let(::goneKey)?.let { it to e } }.toMap().toMutableMap()
        setup.activeRoutes.filter { !it.imported && it.id in out }.forEach { r -> goneKey(r.loc)?.let { gone[it] }?.let { blocked[r.id] = it; out.remove(r.id) } }
        // A provider that refused its account refuses it for every route: none of them keeps a tunnel on it.
        val refusedBy = blocked.entries.filter { it.value is AuthException }.mapNotNull { (id, e) -> setup.route(id)?.takeIf { !it.imported }?.let { it.loc.provider to e } }.toMap()
        setup.activeRoutes.filter { !it.imported && it.id in out }.forEach { r -> refusedBy[r.loc.provider]?.let { blocked[r.id] = it; out.remove(r.id) } }
        // A list read for a later route can rule out an earlier one's server: every unpinned route is checked against the last.
        setup.activeRoutes.filter { !it.imported && it.loc.pinned == null && out[it.id]?.let { l -> suits(l, it, providers) } == false }
            .forEach { r -> out.remove(r.id); blocked[r.id] = unsuited(providers(r.loc.provider)?.name ?: r.loc.provider, r) }
        // The provider's own multi-hop: the exit's tunnel goes to its forwarding port at the entry's server. The entry needs
        // no tunnel of its own: its server is asked for when no app uses it. Anything missing blocks the route.
        val bases = HashMap<String, Link>() // the exits as picked, for the fallback cache: a multi-hop is never kept there
        fun entryGone(r: Route, e: Route, x: Exception) = EntryGone("${r.name}: its entry ${e.name} is on a server that's no longer offered. Choose another for ${e.name}", x)
        setup.activeRoutes.filter { it.viaNative && it.id in out }.forEach { r ->
            try {
                val e = setup.route(r.via!!)!!
                val l = out[r.id] as? WgLink ?: throw Fail("${r.name}: multi-hop works for WireGuard routes only")
                val port = l.hopPort ?: throw Fail("${r.name}: ${l.server.name} doesn't say how to reach it by multi-hop right now. Try again later, or use two tunnels")
                // Found gone once, it stays gone: also while the list can't be read and the saved pin would stand in.
                // Also when an app's own use of the entry found it gone just now.
                (refused[e.id]?.takeIf { it is app.unbraid.data.NoLongerOffered } ?: goneKey(e.loc)?.let { gone[it] })?.let { throw entryGone(r, e, it) }
                // Running as it was built ([sameHop]): built again only if the entry's own tunnel is on another server now.
                if (l.hopEntry != null && (out[e.id] as? WgLink)?.server?.ip.let { it == null || it == l.hopEntry }) return@forEach
                // Asked for only online: an offline pass blocks the route until then, never leaves it straight.
                val entry = (out[e.id] as? WgLink)?.server ?: if (offline) throw Waiting() else try {
                    providers(e.loc.provider)!!.connect(e.loc, accounts[e.loc.provider]!!).server
                } catch (x: app.unbraid.data.NoLongerOffered) { goneKey(e.loc)?.let { gone[it] = x }; throw entryGone(r, e, x) }
                if (entry.ip == l.server.ip) throw Fail("${r.name} and its entry are on the same server")
                val countries = listOf(entry.country.ifEmpty { e.loc.countryCode.orEmpty() }, l.server.country.ifEmpty { r.loc.countryCode.orEmpty() })
                if (countries.any { it.isEmpty() } || countries[0].equals(countries[1], true)) throw Fail("${r.name} and its entry must be in two different countries. Pick servers in two countries")
                bases[r.id] = l
                out[r.id] = l.copy(peer = l.peer.copy(endpoint = "${entry.ip}:$port"), hopEntry = entry.ip)
            } catch (x: Exception) { if (x is AuthException) throw x; out.remove(r.id); blocked[r.id] = x }
        }
        // An entry found gone just now is gone for every route on its server, also those settled before it was asked for.
        setup.activeRoutes.filter { !it.imported && it.id in out }.forEach { r ->
            val entry = setup.route(r.via)?.takeIf { r.viaNative }
            val why = goneKey(r.loc)?.let { gone[it] } ?: entry?.let { e -> goneKey(e.loc)?.let { gone[it] }?.let { entryGone(r, e, it) } }
            if (why != null) { out.remove(r.id); blocked[r.id] = why }
        }
        shareRunningShadowsocks(setup, keep, out)
        // A tunnel that would clash with another one's identity is blocked, never started beside it. Checked on the ports
        // and entries it will be installed with, as [Compiler.shared] checks them: two tunnels can meet only there. Each
        // one blocked can change the provider's port list, so until none is left.
        while (true) {
            val links = ported(setup, out, step)
            val clashes = Compiler.clashes(setup, links)
            if (clashes.isEmpty()) break
            // Only now do we know the provider's peer. Try spares last: a new clash sends the spare's route
            // back to its main, even when the clash would block the other route.
            val spares = links.filterValues { it is WgLink && it.server.spare != null }
            if (spares.isNotEmpty()) {
                val kept = (links - spares.keys).toMutableMap()
                val before = Compiler.clashes(setup, kept)
                for ((id, link) in spares) {
                    kept[id] = link
                    if (Compiler.clashes(setup, kept).none { it !in before }) continue
                    kept.remove(id)
                    try {
                        val main = ownLink(setup, setup.route(id)!!)
                        if (main is OvpnLink) Manual.ovpnProblem(main.profile)?.let { throw AuthException(it) }
                        out[id] = main
                    } catch (e: Exception) { out.remove(id); blocked[id] = e }
                }
                if (kept.size != links.size) continue
            }
            clashes.forEach { id -> out.remove(id); blocked[id] = Fail(Compiler.CLASH) }
        }
        // Via, once every entry is settled: a route whose entry can't be used or isn't connected is blocked, never sent
        // straight to its server instead; only a WireGuard tunnel can go through another.
        setup.activeRoutes.filter { it.via != null && it.id in out }.forEach { r ->
            val why = setup.viaProblem(r) ?: "Via works for WireGuard routes only".takeIf { out[r.id] !is WgLink }
                // Not tried together yet: blocked rather than sent without the disguise or the Via.
                ?: listOfNotNull(r, setup.route(r.via!!)).firstOrNull { setup.disguise(it.loc.provider) != null }
                    ?.let { "${r.name}: Disguise doesn't work with Via yet. Turn Disguise off on the ${providers(it.loc.provider)?.name} page, or remove the Via" }
                ?: setup.route(r.via!!)?.takeIf { !r.viaNative && it.id !in out }?.let { "${r.name} waits for ${it.name}, the route it goes through" }
            if (why != null) { out.remove(r.id); blocked[r.id] = Fail(why) }
        }
        val made = setup.activeRoutes.filter { !it.imported }.mapNotNull { r ->
            (bases[r.id]?.takeIf { r.id in out } ?: out[r.id])?.takeUnless { it is WgLink && (it.ssRetryPending || it.hopEntry != null) }?.let { r to it }
        }
        fun own(r: Route, l: Link) = transportKey(r, l is OvpnLink) to l
        // Each transport's last tunnel, and under the plain key the one with the server's latest details, as 3.9.0 reads it.
        // A tunnel kept or used again from these records brings no news of the server.
        val remember = made.mapNotNull { (r, _) -> last[cacheKey(r)]?.let { own(r, it) } } + made.map { (r, l) -> own(r, l) } +
            made.mapNotNull { (r, l) -> (cacheKey(r) to l).takeIf { cacheKey(r) !in last || l !== keep[r.id] && last.values.none { it === l } } }
        return Result(out, remember.toMap(), blocked)
    }

    internal class NetbirdExitGone : Fail("The NetBird exit is no longer offered. Choose another exit.")

    /** Compatible routes use the held hop first, or share a fresh candidate chosen after a recent failure. */
    private fun shareRunningShadowsocks(setup: Setup, keep: Map<String, Link>, out: MutableMap<String, Link>) {
        if (setup.disguise("mullvad") != "shadowsocks") return
        val routes = setup.activeRoutes.filter { !it.imported && it.loc.provider == "mullvad" && it.via == null }
        val running = routes.mapNotNull { route ->
            (out[route.id] as? WgLink)?.takeIf { it == keep[route.id] && it.ss != null }
        }
        val replacement = routes.mapNotNull { route ->
            (out[route.id] as? WgLink)?.takeIf { it != keep[route.id] && it.ssRetryPending }
        }
        for (route in routes) {
            val link = out[route.id] as? WgLink ?: continue
            if (link == keep[route.id] || link.ssCandidates.isEmpty()) continue
            val shared = (running.asSequence() + replacement.asSequence()).firstOrNull { old ->
                old.server == link.server && old.peer == link.peer && old.ss in link.ssCandidates
            } ?: continue
            out[route.id] = link.copy(ss = shared.ss, ssRetryPending = shared.ssRetryPending)
        }
    }

    /**
     * [links] with each provider WireGuard tunnel on the entry address, port and MTU its provider page asks for: a fixed port,
     * or with Automatic the [step]-th of the server's ports: a step per server ([serverKey]), so routes on one server move
     * on together when they stop answering, and the provider's other servers keep their ports.
     * A port the server takes on one entry only ([WgLink.portEntry]) goes to that entry; a tunnel without it skips the port.
     * Imported configs keep their own MTU, at most [app.unbraid.data.MTU_MIN].
     */
    fun ported(setup: Setup, links: Map<String, Link>, step: Map<String, Int>): Map<String, Link> {
        val all = portedAll(setup, links, step)
        return all.mapValues { (id, l) ->
            if (l !is WgLink) return@mapValues l
            val via = setup.route(id)?.takeUnless { it.viaNative }?.via ?: return@mapValues l
            // The exit's packet and WireGuard's outer headers must fit inside the entry tunnel.
            val mtu = (all[via] as? WgLink)?.peer?.let { it.mtu - it.transportPadding } ?: app.unbraid.data.MTU_MIN
            l.copy(peer = l.peer.copy(mtu = minOf(l.peer.mtu, mtu - 80)))
        }
    }

    private fun portedAll(setup: Setup, links: Map<String, Link>, step: Map<String, Int>): Map<String, Link> {
        // The provider's multi-hop has its own forwarding port at the entry: no port or entry setting moves it.
        val hops = links.filterValues { it is WgLink && it.hopEntry != null }
        if (hops.isNotEmpty()) return portedAll(setup, links - hops.keys, step) + hops.mapValues { (id, l) ->
            val p = setup.route(id)?.loc?.provider
            (l as WgLink).copy(peer = l.peer.copy(mtu = app.unbraid.data.mtu(p?.let { setup.opt(it, app.unbraid.data.MTU_OPT) }), junk = p?.let { junk(setup, it) } ?: 0))
        }
        val provider = { id: String -> setup.route(id)?.takeIf { !it.imported }?.loc?.provider }
        // One list per provider, every tunnel's ports in route order, so a tunnel saved without one (offline) still takes the
        // same port as its provider's others, and no route's order hides a port another tunnel knows.
        val lists = links.entries.groupBy({ provider(it.key) }, { (it.value as? WgLink)?.ports.orEmpty() }).mapValues { (_, l) -> l.flatten().distinct() }
        val only = links.entries.groupBy({ provider(it.key) }, { (it.value as? WgLink)?.portEntry.orEmpty() }).mapValues { (_, l) -> l.fold(emptyMap<Int, Int>()) { a, m -> m + a } }
        return links.mapValues { (id, l) ->
            if (l !is WgLink) l
            else portedOne(setup, provider(id), l, lists, only, setup.route(id)?.let { stepOf(step, it, l, alone(setup, links, id)) } ?: 0)
        }
    }

    private fun portedOne(setup: Setup, p: String?, l: WgLink, lists: Map<String?, List<Int>>, only: Map<String?, Map<Int, Int>>, step: Int): Link {
        if (p == null) return l.copy(peer = l.peer.copy(mtu = minOf(l.peer.mtu, app.unbraid.data.MTU_MIN)))
        // Disguised: the tunnel goes inside V2Ray or a Shadowsocks hop; the port setting doesn't apply.
        val mode = setup.disguise(p)
        if (mode == "shadowsocks" && l.offers(mode)) return l.copy(peer = l.peer.copy(ss = l.ss, mtu = app.unbraid.data.MTU_MIN))
        l.disguise?.takeIf { mode == "v2ray" }?.let { d ->
            return l.copy(peer = l.peer.copy(endpoint = "${l.peer.endpoint.substringBeforeLast(':')}:${d.wgPort}", vmess = d.vmess, mtu = app.unbraid.data.MTU_MIN))
        }
        // Proton's imported config fixes the endpoint port too, including after a settings restore.
        if (p == "proton" || p == "proton-free") return l.copy(peer = l.peer.copy(mtu = app.unbraid.data.mtu(setup.opt(p, app.unbraid.data.MTU_OPT)), junk = junk(setup, p)))
        val picked = setup.opt(p, app.unbraid.data.PORT_OPT)?.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: lists[p]?.takeIf { it.isNotEmpty() }?.let { it[step % it.size] }
        val one = only[p].orEmpty()
        val needs = picked?.let { one[it] }
        // A one-entry port on a tunnel that doesn't know that entry would go nowhere: it takes the first port that works at any entry.
        val fits = needs == null || l.entries.getOrNull(needs - 1) != null
        val port = picked?.takeIf { fits } ?: lists[p].orEmpty().firstOrNull { it !in one } ?: l.peer.endpoint.substringAfterLast(':')
        val entry = needs?.takeIf { fits }
        val host = (entry ?: setup.opt(p, app.unbraid.data.ENTRY_OPT)?.toIntOrNull())?.let { l.entries.getOrNull(it - 1) } ?: l.peer.endpoint.substringBeforeLast(':')
        return l.copy(peer = l.peer.copy(endpoint = "$host:$port", mtu = app.unbraid.data.mtu(setup.opt(p, app.unbraid.data.MTU_OPT)), junk = junk(setup, p)))
    }

    /**
     * True if an app that went Direct under [old] goes to one of [routes] under [new] (explicitly or by default). Any change
     * to the websites or to the DNS rules (yours or the tailnet's) counts: one added, moved or removed (a Direct one too), or one whose rule
     * starts or stops applying (the local network, the tailnet or a rule of yours answering its name), can leave traffic
     * Direct that [new] sends to them. [oldSuffix] is the tailnet domain the installed config was compiled with,
     * [newSuffix] the one the new config gets. So does an app or website newly on Block, also a website whose own rule
     * under a blocked one is gone: what refuses it is installed at once, not after the routes that wait.
     * So does adding or removing a home subnet through Tailscale. And any change to the rules that are on, their order and
     * what their lists hold included: one on Block refuses with no route in use too.
     * And the browser let out for a NetBird sign-in, and the end of that. And the local network or a ping, no longer let through.
     */
    @OptIn(app.unbraid.data.SavedSites::class)
    fun leavesDirect(old: Setup?, new: Setup, routes: Set<String>, oldSuffix: String? = null, newSuffix: String? = null): Boolean = old != null && (old.home.nbSignIn != new.home.nbSignIn || DnsRules.all(old, oldSuffix) != DnsRules.all(new, newSuffix) ||
        old.home.nbSuffixAllowed != new.home.nbSuffixAllowed || old.home.tsSuffixAllowed != new.home.tsSuffixAllowed ||
        old.home !== new.home && Compiler.homeSubnets(old).toSet() != Compiler.homeSubnets(new).toSet() ||
        old.prefs.lan && !new.prefs.lan || !old.prefs.blockLan && new.prefs.blockLan || old.prefs.directPing && !new.prefs.directPing ||
        new.apps.any { (pkg, to) -> to == BLOCK && old.apps[pkg] != BLOCK } || new.sites.any { (site, to) -> to == BLOCK && old.sites[site] != BLOCK } || // newly blocked: not a moment longer on what it had
        // So is one let through under a blocked site, once its own rule is gone: the nearest rule above it decides.
        old.sites.any { (site, to) -> to != BLOCK && site !in new.sites && generateSequence(site) { it.substringAfter('.', "").ifEmpty { null } }.firstNotNullOfOrNull(new.sites::get) == BLOCK } ||
        old.listRoutes != new.listRoutes ||
        // A home rule applies even with no route in use. Only the checks below need a route.
        routes.isNotEmpty() && (
            new.defaultRoute in routes && old.defaultRoute == DIRECT ||
            (old.apps.keys + new.apps.keys).any { new.routeOf(it) in routes && old.routeOf(it) == DIRECT } ||
            old.sites != new.sites || Sites.applied(old, reported = oldSuffix) != Sites.applied(new, reported = newSuffix)
        ))

    /** Whether [new] requires a disguise [old] did not for some provider route: the change applies at once, not after the
     *  watcher's debounce, so a plain tunnel never keeps running for that wait. */
    fun tightensDisguise(old: Setup?, new: Setup): Boolean = old != null && new.activeRoutes.any { r ->
        !r.imported && new.disguise(r.loc.provider) != null && old.disguise(r.loc.provider) == null
    }

    /** True if [new] sends the default or an app to route [id] where [old] sent it elsewhere (explicitly or by default). */
    fun movedOnto(old: Setup, new: Setup, id: String): Boolean = (new.defaultRoute == id && old.defaultRoute != id) ||
        (old.apps.keys + new.apps.keys).any { new.routeOf(it) == id && old.routeOf(it) != id }

    /** Whether [new] moves the default or an app onto route [id], whose provider now requires a disguise: it is blocked
     *  before the provider is asked, never left on its old route meanwhile. */
    fun movedOntoDisguised(old: Setup, new: Setup, id: String): Boolean =
        new.route(id)?.let { !it.imported && new.disguise(it.loc.provider) != null && movedOnto(old, new, id) } == true

    /** The junk packets [p]'s page asks for before each handshake ([app.unbraid.data.JUNK_OPT]). */
    private fun junk(setup: Setup, p: String) = if (setup.opt(p, app.unbraid.data.JUNK_OPT) == "on") app.unbraid.data.JUNK_COUNT else 0

    /** With Disguise on for its provider, a WireGuard tunnel must come with that disguise: never a plain one instead. */
    private fun disguised(setup: Setup, r: Route, l: Link): Boolean {
        val mode = setup.disguise(r.loc.provider) ?: return true
        return l !is WgLink || l.offers(mode)
    }

    /**
     * The routes of [saved] whose tunnel in [links] runs plain WireGuard although [saved] requires a disguise for its
     * provider now, plus every Via exit whose entry is among them (it would go through that plain tunnel). [links] is
     * whatever input is about to be kept, restored or replayed, and [ran] the setup it was compiled with
     * (Compiler.Input.setup): a link that offers the disguise ([WgLink.offers]) still ran plain if [ran] had Disguise
     * off, as an IVPN link always keeps its V2Ray data. [saved] is the setup that decides the disguise now. A route
     * without a WireGuard tunnel, or whose provider page has Disguise off, complies.
     */
    fun plainRoutes(saved: Setup, ran: Setup?, links: Map<String, Link>): Set<String> {
        val routes = saved.activeRoutes
        val broken = routes.filterTo(HashSet()) { r ->
            !r.imported && saved.disguise(r.loc.provider)?.let { mode ->
                (links[r.id] as? WgLink)?.let { !it.offers(mode) || ran?.disguise(r.loc.provider) != mode } == true
            } == true
        }.mapTo(HashSet()) { it.id }
        return withViaExits(routes, broken)
    }

    /**
     * Routes on a spare that the saved setup no longer gives them, and exits through any of those routes. Also routes no
     * longer in use or gone: a failed change can bring back what ran, and never on a server that was removed.
     */
    fun withdrawnSpares(saved: Setup, links: Map<String, Link>): Set<String> {
        val broken = links.entries.mapNotNullTo(HashSet()) { (id, link) ->
            val spare = link.server.spare ?: return@mapNotNullTo null
            val r = saved.route(id)
            id.takeIf { if (r == null) saved.servers.none { it.id == spare } else r.own != spare && (spare !in r.spares || saved.spareRoute(r, spare) == null) }
        }
        return withViaExits(saved.routes, broken)
    }

    private fun withViaExits(routes: List<Route>, ids: Set<String>): Set<String> =
        if (ids.isEmpty()) ids else ids + routes.mapNotNull { r -> r.id.takeIf { r.via in ids } }

    /** A kept or cached tunnel is reused only if its provider still vouches for its server key ([Provider.trusts]). */
    private fun trusted(l: Link, r: Route, accounts: Map<String, String>, providers: (String) -> Provider?): Boolean {
        val p = providers(r.loc.provider) ?: return true
        // A page setting can rule out the server of an unpinned route: it is picked again, or blocked, never kept.
        if (!suits(l, r, providers)) return false
        val acc = accounts[p.id] ?: return p !is app.unbraid.data.ProtonVpn
        if (p === Nord && r.loc.group == Nord.DEDICATED_IP && !Nord.matchesDedicated(r.loc, l.server)) return false
        if (p is app.unbraid.data.ProtonVpn) return p.trustsRoute(l, acc, r.loc)
        return p.trusts(l, acc)
    }

    /** Whether every provider route's [links] still suits its provider's settings as its latest list says. */
    fun stillSuits(setup: Setup, links: Map<String, Link>, providers: (String) -> Provider?) =
        setup.activeRoutes.all { r -> r.imported || links[r.id]?.let { suits(it, r, providers) } != false }

    /** A pinned server always suits; an unpinned route's must suit its provider's page settings ([Provider.suits]). */
    private fun suits(l: Link, r: Route, providers: (String) -> Provider?) = r.loc.pinned != null || providers(r.loc.provider)?.suits(l.server) != false

    /** The first of [links] for unpinned route [r] whose server suits [p]'s settings as its last list confirmed; none is refused. */
    private fun suited(p: Provider, r: Route, vararg links: Link?) = links.filterNotNull().firstOrNull { p.suits(it.server) } ?: throw unsuited(p.name, r)

    private fun unsuited(provider: String, r: Route) = Fail("No $provider server for ${r.name} suits your settings right now")

    private fun fresh(r: Route, accounts: Map<String, String>, last: Map<String, Link>, used: Set<String>, providers: (String) -> Provider?): Link {
        val p = providers(r.loc.provider) ?: error("Unknown provider ${r.loc.provider}")
        val acc = accounts[p.id] ?: throw AuthException("Sign in to ${p.name} for ${r.name}")
        val pinned = r.loc.pinned
        // A pinned server starts from its last refreshed copy, so going offline never brings back older details.
        val loc = (pinned?.takeUnless { p is app.unbraid.data.ProtonVpn }?.let { latest(r, last)?.let { r.loc.copy(pinned = it) } } ?: r.loc)
            .let { it.copy(protocol = AutoProtocol.of(r)) }
        val l = try {
            again(p, r, acc, last, used) ?: if (p === Mullvad && pinned == null) {
                val prefix = "${p.id}|"
                val avoidIps = used.filter { it.startsWith(prefix) }.mapTo(HashSet()) { it.removePrefix(prefix) }
                Mullvad.connect(loc, acc, avoidIps)
            } else p.connect(loc, acc)
        } catch (e: Exception) {
            if (e is AuthException || e is app.unbraid.data.NoLongerOffered || e is app.unbraid.data.Unsupported || e is Addr.Refused) throw e
            val cached = saved(r, last)?.takeIf { trusted(it, r, accounts, providers) && (it as? WgLink)?.hopEntry == null }
            // A cached tunnel at an address that can't be used is no fallback: the user is told to pick the server again.
            if (cached != null && !Addr.usable(cached)) throw Addr.refused(cached.server.name)
            cached ?: throw when {
                pinned == null || p is app.unbraid.data.ProtonVpn -> e
                e is Fail && app.unbraid.data.Nord.needsGroupCheck(loc) -> e
                else -> Fail("${r.name}: ${pinned.name} is unreachable")
            }
        }
        if (pinned != null) return l
        if ("${p.id}|${serverId(l.server)}" !in used) return suited(p, r, l)
        val other = runCatching {
            p.servers(loc, acc, 10).firstOrNull { "${p.id}|${serverId(it)}" !in used }?.let { p.connect(loc.copy(pinned = it), acc) }
        }.onFailure { if (it is AuthException) throw it }.getOrNull()
        // Another server, else the one already found (shared with the route that has it), whichever still suits.
        return suited(p, r, other, l)
    }

    /**
     * An unpinned route's last WireGuard server once more, while the provider still lists it among its ten best and it isn't
     * avoided: NordVPN gives an account one key ([Provider.oneKey]), and moving it can leave the tunnel dead for minutes.
     * Null picks as usual. On a Nord timeout that would ask the same endpoint again before using the cached tunnel.
     */
    private fun again(p: Provider, r: Route, acc: String, last: Map<String, Link>, used: Set<String>): Link? {
        if (!p.oneKey || r.loc.pinned != null) return null
        val cached = last[cacheKey(r)] as? WgLink ?: return null
        val id = serverId(cached.server)
        if ("${p.id}|$id" in used) return null
        val offered = try { p.servers(r.loc, acc, 10) } catch (e: Exception) {
            if (e is AuthException) throw e
            if ((e is java.net.SocketTimeoutException || e is java.net.UnknownHostException) &&
                p.id == "nord" && (r.loc.group == null || r.loc.group == "legacy_standard") && app.unbraid.data.Nord.tech(r.loc) == "wireguard_udp" &&
                cached.hopEntry == null && Addr.usable(cached) && p.suits(cached.server) && p.trusts(cached, acc)) throw e
            return null
        }
        return try {
            offered.firstOrNull { serverId(it) == id }?.let { p.connect(r.loc.copy(pinned = it), acc) }
        } catch (e: Exception) {
            if (e is AuthException) throw e
            null
        }
    }
}
