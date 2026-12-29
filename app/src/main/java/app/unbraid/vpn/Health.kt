package app.unbraid.vpn

import app.unbraid.data.disguise
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.STUNTestHandler
import io.nekohasekai.libbox.STUNTestProgress
import io.nekohasekai.libbox.STUNTestResult
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.firstOrNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Whether a tunnel still carries traffic: a STUN binding round trip (a ~100-byte UDP query) through it to either of
 * two servers, or HTTPS. A WireGuard tunnel whose server stopped answering (a key now used by another device on that
 * server, a server taken down) otherwise stays up but silent, and its apps just time out.
 */
object Health {
    fun eligible(route: app.unbraid.data.Route) = !route.imported || route.checksInternet
    fun movable(route: app.unbraid.data.Route) = !route.imported && route.loc.pinned == null && route.loc.group != app.unbraid.data.Nord.DEDICATED_IP
    fun answering(marked: Set<String>, eligible: Set<String>, passed: Set<String>, dead: Set<String>): Set<String> =
        (marked intersect eligible) - passed + (dead intersect eligible)

    /**
     * Routes whose latest check answered, through engine start [engine] (each runs its own servers) on network [net]
     * ([AutoSwitch.Net.id]), each as it was checked ([checkedAs]). Any other engine or network makes them unknown again,
     * whoever starts it; so does a route saved since with another server, kind or check setting. [failed] holds the
     * routes whose latest check failed instead, the same way.
     */
    data class Passed(
        val engine: Int,
        val net: Long,
        val routes: Map<String, app.unbraid.data.Route>,
        val failed: Map<String, app.unbraid.data.Route> = emptyMap(),
    )

    /** What of route [r] its check is about: everything but its colour and the label of its own server. */
    fun checkedAs(r: app.unbraid.data.Route) = r.copy(
        hue = 0, wg = r.wg?.copy(name = ""), ovpn = r.ovpn?.copy(name = ""), ss = r.ss?.copy(name = ""),
        relay = r.relay?.copy(name = ""), socks5 = r.socks5?.copy(name = ""),
    )

    /** Route [r], as saved now, is the one [p] holds an answer for. */
    fun answered(p: Passed, r: app.unbraid.data.Route) = eligible(r) && p.routes[r.id] == checkedAs(r)

    /** Route [r], as saved now, is the one [p] holds a failure for. */
    fun failed(p: Passed, r: app.unbraid.data.Route) = eligible(r) && p.failed[r.id] == checkedAs(r)

    /**
     * [old] after a round of checks on [engine] and [net]: [checked] is each tunnel checked (tag) with its routes, [route]
     * each route as the engine ran it. A tunnel not in [down] answered; one in it failed. [down] null: every check failed
     * and so did the phone's own network, so nothing checked is known to work, though no server is blamed. No network
     * (null, or Android's handle 0, which names none): nothing can be known.
     */
    fun round(old: Passed?, engine: Int, net: Long?, checked: Map<String, List<String>>, down: Set<String>?, route: (String) -> app.unbraid.data.Route?): Passed? {
        if (net == null || net == 0L) return null
        val (ok, bad) = checked.entries.partition { down != null && it.key !in down }
        // Each route this round checked: whatever [old] said of it is about an earlier check, so it goes.
        val touched = checked.values.flatten().toSet()
        val kept = old?.takeIf { it.engine == engine && it.net == net }
        // This round's routes as the engine ran them; one saved away since cannot be named any more.
        fun asChecked(entries: List<Map.Entry<String, List<String>>>) =
            entries.flatMap { it.value }.mapNotNull { id -> route(id)?.let { r -> id to checkedAs(r) } }.toMap()
        return Passed(
            engine, net,
            routes = kept?.routes.orEmpty() - touched + asChecked(ok),
            failed = kept?.failed.orEmpty() - touched + asChecked(bad),
        )
    }

    private val SERVERS = listOf("stun.l.google.com:19302", "stun.cloudflare.com:3478")
    private val SITES = listOf("www.google.com", "www.cloudflare.com")

    /** One check's whole budget; a slower answer counts as none. */
    const val BUDGET = 8_000L
    /** A failing tunnel is checked again this soon, twice, before waiting for [RECOVER]. */
    const val QUICK = 10_000L
    /** The least time a main server gets before trying its spare on a validated network. */
    private const val SPARE_AFTER = 30_000L
    /** How long a failing tunnel gets to come back on its own server (WireGuard re-handshakes, OpenVPN restarts). */
    const val RECOVER = 60_000L
    /** After a dead tunnel was handled, how long before the same route is handled again. */
    const val COOLDOWN = 120_000L
    /** No checks this long after a new network, an engine start or a wake from sleep: tunnels are still settling. */
    const val GRACE = 30_000L
    /** The phone's awake time falling this far behind real time means it slept (Doze, screen off) in between. */
    const val SLEPT = 6_000L

    /** After a sleep, results older than this no longer count (ms): the phone may have slept all night. */
    const val KEPT = 3_600_000L

    /**
     * Some networks and providers block STUN, so HTTPS is tried too, from 3 s on, and a second site 2 s after the first,
     * for an exit where one of them is blocked; the first answer wins and stops the others. Never takes much longer than
     * [BUDGET]. A tunnel that carries TCP only (a Shadowsocks plugin) gets HTTPS alone: the engine would send STUN
     * straight to its server, past the plugin.
     */
    suspend fun reachable(tag: String) = reachable(tag !in UnbraidVpn.tcpOnly, { binding(it, tag) }) { https(tag, it) }

    internal suspend fun reachable(udp: Boolean, stun: suspend (String) -> Boolean, https: suspend (String) -> Boolean) =
        respondingSite(udp, stun, https) != null

    internal suspend fun respondingSite(udp: Boolean, stun: suspend (String) -> Boolean, https: suspend (String) -> Boolean) = withTimeoutOrNull(BUDGET) {
        channelFlow<String> {
            // A quick answer saves a second DNS lookup and STUN session on every healthy tunnel.
            if (udp) SERVERS.forEachIndexed { i, server -> launch {
                if (i > 0) delay(250)
                if (stun(server)) send(server)
            } }
            SITES.forEachIndexed { i, site -> launch { delay((if (udp) 3_000L else 0) + i * 2_000L); if (https(site)) send(site) } }
        }.firstOrNull()
    }

    /** A TLS handshake with [site] through [tag], over the app's own way into that exit ([Probe]). */
    private suspend fun https(tag: String, site: String) = runCatching { Probe.cancellable { raw -> Probe.open(tag, site, timeoutMs = 5_000, raw = raw).close(); true } }.getOrDefault(false)

    /**
     * Tunnels a round's failures may be blamed on: none when every checked tunnel failed and neither site answered
     * over the phone's own network ([direct]), since then it is likely that network that is down.
     */
    suspend fun blame(down: Set<String>, checked: Set<String>, direct: suspend () -> Boolean): Set<String>? =
        if (down.isNotEmpty() && down == checked && !direct()) null else down

    /** Provider reachability only settles the subset whose provider was reached. Leave the other tunnels unjudged. */
    internal suspend fun blameWithProvider(
        down: Set<String>, checked: Set<String>, providerTags: Set<String>,
        direct: suspend () -> Boolean, provider: suspend () -> Boolean,
    ): Pair<Set<String>, Set<String>?> {
        blame(down, checked, direct)?.let { return checked to it }
        val scoped = down intersect providerTags
        return if (scoped.isNotEmpty() && provider()) scoped to scoped else checked to null
    }

    /** An inconclusive quick round can ask one other working exit. Only a fresh answer counts, and only the
     * original checks can lead to a move. */
    internal suspend fun blameWithWitness(
        checked: Set<String>, eligible: List<String>, groups: Map<String?, List<String>>,
        passed: Passed, saved: app.unbraid.data.Setup, probe: suspend (String) -> Boolean,
    ): Set<String>? {
        val answering = saved.activeRoutes.filter { answered(passed, it) }.mapTo(HashSet()) { it.id }
        val witness = eligible.firstOrNull { tag -> tag !in checked && groups[tag].orEmpty().any { it in answering } } ?: return null
        return checked.takeIf { probe(witness) }
    }

    /** Tags whose failed probes the Mullvad API can help judge. */
    internal fun mullvadWitnessTags(
        setup: app.unbraid.data.Setup,
        groups: Map<String?, List<String>>,
        links: Map<String, app.unbraid.data.Link>,
    ): Set<String> {
        if (setup.disguise(app.unbraid.data.Mullvad.id) != "shadowsocks") return emptySet()
        return groups.filter { (tag, ids) ->
            tag != null && ids.isNotEmpty() && ids.all { id ->
                setup.route(id)?.let { !it.imported && it.loc.provider == app.unbraid.data.Mullvad.id } == true &&
                    (links[id] as? app.unbraid.data.WgLink)?.let { it.offers("shadowsocks") && it.hopEntry == null } == true
            }
        }.keys.filterNotNull().toSet()
    }

    /** Tags with a pinned Mullvad Shadowsocks route and more than one hop to try. */
    internal fun mullvadPinnedTags(
        setup: app.unbraid.data.Setup,
        groups: Map<String?, List<String>>,
        links: Map<String, app.unbraid.data.Link>,
    ): Set<String> {
        if (setup.disguise(app.unbraid.data.Mullvad.id) != "shadowsocks") return emptySet()
        return groups.filterValues { ids ->
            ids.any { id ->
                setup.route(id)?.let { !it.imported && it.loc.provider == app.unbraid.data.Mullvad.id && it.loc.pinned != null } == true &&
                    (links[id] as? app.unbraid.data.WgLink)?.ssCandidates.orEmpty().size > 1
            }
        }.keys.filterNotNull().toSet()
    }

    /** Failed and scheduled pairs for a live tunnel on the current underlying network. */
    internal class ShadowsocksAttempts {
        private var network: Long? = null
        private val triedHops = HashMap<app.unbraid.data.WgPeer, Set<app.unbraid.data.SsHop>>()

        fun round(handle: Long, active: Collection<app.unbraid.data.Link>) {
            if (handle != network) {
                network = handle
                triedHops.clear()
            } else if (triedHops.isNotEmpty()) {
                triedHops.keys.retainAll(active.filterIsInstance<app.unbraid.data.WgLink>().mapTo(HashSet(), ::peer))
            }
        }

        fun tried(link: app.unbraid.data.WgLink) = triedHops[peer(link)].orEmpty()

        fun attempt(link: app.unbraid.data.WgLink, next: app.unbraid.data.SsHop) {
            val current = link.ss ?: return
            triedHops[peer(link)] = tried(link) + current + next
        }

        fun settled(link: app.unbraid.data.WgLink) { triedHops.remove(peer(link)) }

        private fun peer(link: app.unbraid.data.WgLink) = link.peer.copy(ss = null)
    }

    /**
     * A tunnel's latest checks, oldest first ([true] = answered), as kept for [dropping]: the last six.
     */
    fun record(history: List<Boolean>, ok: Boolean) = (history + ok).takeLast(6)

    /**
     * A tunnel that keeps dropping: three or more of its last six checks failed and it hasn't answered three in a row
     * since. One that stays down is moved to another server instead; this catches the ones that come and go, like two
     * tunnels taking turns on an account with one connection.
     */
    fun dropping(history: List<Boolean>) = history.count { !it } >= 3 && !(history.size >= 3 && history.takeLast(3).all { it })

    /** A tunnel's run of failed checks (elapsed-realtime ms). [validated] means Android confirmed the network at each failure. */
    data class Streak(val fails: Int = 0, val since: Long = 0, val last: Long = 0, val validated: Boolean = false)

    fun next(s: Streak, ok: Boolean, now: Long, validated: Boolean = false) = when {
        ok -> Streak()
        s.fails == 0 -> Streak(1, now, now, validated)
        else -> Streak(s.fails + 1, s.since, now, s.validated && validated)
    }

    /**
     * When a failing tunnel is checked again on its own: twice [QUICK] apart, then once [RECOVER] after its first
     * failure, never before [hold]. Null = only with the regular rounds.
     */
    fun due(s: Streak, hold: Long = 0) = when {
        s.fails == 0 -> null
        s.fails < 3 -> maxOf(s.last + QUICK, hold)
        else -> maxOf(s.since + RECOVER, hold)
    }

    /** Dead: four failures over at least [RECOVER], so it had its chance to come back on the same server. */
    fun dead(s: Streak, now: Long, hold: Long = 0) = s.fails >= 4 && now - s.since >= RECOVER && now >= hold

    /** After a dead tunnel was moved and its new server doesn't work either, the waits before the next move: 2, 5, 15, 30 min. */
    val BACKOFF = listOf(COOLDOWN, 5 * 60_000L, 15 * 60_000L, 30 * 60_000L)

    /** A tag can survive a provider or protocol edit. Automatic's own switch to TCP keeps the saved choice. */
    internal fun changedProviderOrProtocol(setup: app.unbraid.data.Setup, groups: Map<String?, List<String>>, previous: MutableMap<String, Pair<String, String?>>): Set<String> =
        groups.mapNotNullTo(HashSet()) { (tag, ids) ->
            if (tag == null) return@mapNotNullTo null
            val loc = ids.firstNotNullOfOrNull { setup.route(it)?.takeUnless { r -> r.imported }?.loc }
            val choice = loc?.provider.orEmpty() to loc?.protocol
            val old = previous.put(tag, choice)
            tag.takeIf { old != null && old != choice }
        }

    /** A route's dead tunnels handled in a row on this network, and when it may be handled again (elapsed-realtime ms). */
    data class Moves(val count: Int = 0, val hold: Long = 0)

    /** Routes may split and rejoin one tunnel. Only the probes belong to its tag. */
    internal class OwnTrials {
        /** [back]: the last move was to the main again, as the spare failed too. */
        private class Trial(val route: app.unbraid.data.Route, val back: Boolean, val hold: Long, val skipped: Set<String>,
                            var entry: String?, var answers: List<Boolean> = emptyList())
        private val tried = HashMap<String, Trial>()
        private var on: Long? = null
        private var previous: app.unbraid.data.Setup? = null
        private var oneAtATime = false
        private var step = emptyMap<String, Int>()

        fun round(s: app.unbraid.data.Setup, network: Long, links: Map<String, app.unbraid.data.Link> = emptyMap(),
                  step: Map<String, Int> = emptyMap()) {
            this.step = step
            if (on != network) { tried.clear(); oneAtATime = false; on = network }
            if (tried.isNotEmpty()) {
                val active = s.activeRoutes.associateBy { it.id }
                tried.entries.removeIf { (id, t) ->
                    val via = t.route.via
                    fun spares(x: app.unbraid.data.Setup?) = t.route.spares.mapNotNull { id -> x?.servers?.firstOrNull { it.id == id } }.map {
                        it.copy(wg = it.wg?.copy(name = ""), ovpn = it.ovpn?.copy(name = ""), ss = it.ss?.copy(name = ""), relay = it.relay?.copy(name = ""))
                    }
                    fun junk(x: app.unbraid.data.Setup?) = x?.servers?.firstOrNull { it.id == t.route.own }?.junkPackets
                    val entry = entryServer(s, t.route, links)
                    val changedEntry = entry != null && t.entry != null && entry != t.entry
                    // No link for the entry says nothing about which server it will come back on.
                    if (t.entry == null) t.entry = entry
                    active[id]?.let(::checkedAs) != t.route || changedEntry || previous !== s &&
                        (spares(previous) != spares(s) || junk(previous) != junk(s) || via != null && previous?.route(via)?.let(::checkedAs) != s.route(via)?.let(::checkedAs))
                }
            }
            previous = s
        }

        private fun entryServer(s: app.unbraid.data.Setup?, r: app.unbraid.data.Route, links: Map<String, app.unbraid.data.Link>): String? {
            val via = r.via?.takeUnless { r.viaNative } ?: return null
            val link = links[via] ?: return null
            val entry = s?.route(via) ?: return null
            return when {
                link is app.unbraid.data.WgLink -> "wg|${link.peer.endpoint}|${link.peer.publicKey}"
                entry.imported -> "own|${link.server.spare ?: entry.own ?: entry.id}"
                else -> LinkPicker.serverKey(entry, link)
            }
        }

        fun checked(id: String, ok: Boolean) {
            val t = tried[id] ?: return
            t.answers = record(t.answers, ok)
            if (settled(t.answers)) tried.remove(id)
        }

        private fun waitingForEntry(s: app.unbraid.data.Setup, id: String, failing: Set<String>) =
            s.route(id)?.let { r -> !r.viaNative && r.via in failing } == true

        private fun failingRoutes(byTag: Map<String?, List<String>>, streaks: Map<String, Streak>) =
            streaks.filterValues { it.fails > 0 }.keys.flatMapTo(HashSet()) { byTag[it].orEmpty() }

        fun replacements(s: app.unbraid.data.Setup, dead: List<String>, links: Map<String, app.unbraid.data.Link>, now: Long,
                         failing: Set<String> = dead.toSet()) =
            dead.asSequence().mapNotNull { id ->
                val t = tried[id]
                if (t != null && now < t.hold || waitingForEntry(s, id, failing)) return@mapNotNull null
                LinkPicker.retryOwn(s, id, links.getValue(id), t?.back == true, skipped(id), links, step)?.let { id to it }
            }.take(if (oneAtATime) 1 else Int.MAX_VALUE).toMap()

        /** Each failure already had an answer elsewhere. On a validated network the two quick checks can be
         * enough, but only if every route sharing the tunnel's warning and cooldown moves to a spare. */
        fun earlySpares(s: app.unbraid.data.Setup, ids: List<String>, links: Map<String, app.unbraid.data.Link>,
                        streak: Streak, hold: Long, failing: Set<String> = emptySet()): Map<String, app.unbraid.data.Link> {
            if (!streak.validated || streak.fails < 3 || streak.last - streak.since < SPARE_AFTER || streak.last < hold) return emptyMap()
            val next = replacements(s, ids, links, streak.last, failing)
            return if (ids.all { next[it]?.server?.spare != null }) next else emptyMap()
        }

        /** The same for all failing tunnels, by tag. A move restarts every tunnel and every count of failures,
         * so nothing moves early while another failing one is still being judged on its own server. */
        fun earlySpares(s: app.unbraid.data.Setup, byTag: Map<String?, List<String>>, links: Map<String, app.unbraid.data.Link>,
                        streaks: Map<String, Streak>, holds: Map<String, Long>, now: Long,
                        failing: Set<String> = failingRoutes(byTag, streaks)): Map<String, Map<String, app.unbraid.data.Link>> {
            val judged = streaks.filter { (tag, streak) ->
                val ids = byTag[tag].orEmpty()
                (holds[tag] ?: 0L).let { now >= it && !dead(streak, now, it) } &&
                    (ids.isEmpty() || ids.any { !waitingForEntry(s, it, failing) })
            }
            val next = judged.mapValues { (tag, streak) -> earlySpares(s, byTag[tag].orEmpty(), links, streak, holds[tag] ?: 0, failing) }
            if (next.values.any { it.isEmpty() }) return emptyMap()
            return if (oneAtATime) next.entries.take(1).associate { it.toPair() } else next
        }

        fun moves(s: app.unbraid.data.Setup, byTag: Map<String?, List<String>>, links: Map<String, app.unbraid.data.Link>,
                  streaks: Map<String, Streak>, holds: Map<String, Long>, confirmed: Set<String>, now: Long,
                  tags: Map<String, String>): Pair<Set<String>, Map<String, app.unbraid.data.Link>> {
            // An entry with checks off may share a failing tunnel with a route that is checked.
            val failing = tags.filterValues { (streaks[it]?.fails ?: 0) > 0 }.keys
            val next = replacements(s, confirmed.flatMap { byTag[it].orEmpty() }, links, now, failing)
            val early = if (oneAtATime && next.isNotEmpty()) emptyMap() else earlySpares(s, byTag, links, streaks, holds, now, failing)
            return early.keys to early.values.fold(next) { all, more -> all + more }
        }

        fun skipped(id: String) = tried[id]?.skipped.orEmpty()

        fun installed(r: app.unbraid.data.Route, l: app.unbraid.data.Link, now: Long, links: Map<String, app.unbraid.data.Link> = emptyMap(),
                      failedSpare: String? = null) {
            // Ranking can visit spares out of order. Don't bounce between two failures before recovery.
            val back = l.server.spare == null
            val skip = skipped(r.id) + listOfNotNull(failedSpare, r.own.takeIf { back })
            tried[r.id] = Trial(checkedAs(r), back && !r.fastestFirst, now + COOLDOWN, skip, entryServer(previous, r, links))
        }

        fun failed(s: app.unbraid.data.Setup, attempted: Map<String, app.unbraid.data.Link>, links: Map<String, app.unbraid.data.Link>) {
            // If several moved, the start cannot tell us which one broke it. Try them separately from now on.
            if (attempted.size > 1) oneAtATime = true
            else attempted.keys.singleOrNull()?.let(s::route)?.let { r ->
                val failed = attempted.getValue(r.id).server.spare ?: r.own ?: return
                tried[r.id] = Trial(checkedAs(r), false, 0, tried[r.id]?.skipped.orEmpty() + failed, entryServer(s, r, links))
            }
        }
    }

    /**
     * A dead tunnel handled at [now]. Each move waits the next of [BACKOFF] before another; the move after the last wait
     * is judged as soon as it is dead again; dead after that too, it is never moved again on this network ([doesntWork]),
     * but still handled every [COOLDOWN] while dead, which only checks whether its provider removed this phone.
     */
    fun moved(m: Moves, now: Long): Moves {
        val count = m.count + 1
        return Moves(count, when { count <= BACKOFF.size -> now + BACKOFF[count - 1]; count == BACKOFF.size + 1 -> now; else -> now + COOLDOWN })
    }

    /**
     * A dead tunnel handled at [now]: its run of moves and when it may be handled again. Only one the app [acts] on (moves
     * it, or tries another port: each restarts every tunnel) spends the move budget; any other (imported, pinned on a set
     * port) is judged again after [COOLDOWN], so its warning keeps coming back while it fails.
     */
    fun handle(m: Moves?, now: Long, acts: Boolean): Pair<Moves?, Long> =
        if (acts) moved(m ?: Moves(), now).let { it to it.hold } else m to now + COOLDOWN

    /** Moved after every wait and still dead: it doesn't work on this network, so it stays where it is. */
    fun doesntWork(m: Moves) = m.count > BACKOFF.size + 1

    /**
     * Where Android's own resolver goes at [at], with this move counted, or null to leave it on [now]: once that one is
     * [dead], the first of [routes] ([Compiler.phoneDnsRoutes]) that [answered]. Each move restarts every tunnel, so [m],
     * the moves before it, waits and gives up like a dead tunnel's.
     */
    fun dnsMove(routes: List<String>, now: String?, dead: Boolean, answered: Set<String>, m: Moves?, at: Long): Pair<String, Moves>? =
        if (!dead || m != null && (at < m.hold || doesntWork(m))) null
        else routes.firstOrNull { it != now && it in answered }?.let { it to moved(m ?: Moves(), at) }

    /** Answered its last three regular checks. */
    fun settled(history: List<Boolean>) = history.size >= 3 && history.takeLast(3).all { it }

    /** A route out of moves can still recover. Show the warning again only after another confirmed failure. */
    internal fun stalled(marked: Boolean, dead: Boolean, history: List<Boolean>) = dead || marked && !settled(history)

    /**
     * Whether [history] ends a route's run of moves [m]. One it gave up on ([doesntWork]) stays given up until the network
     * changes or the user reconnects, however well it answers meanwhile: otherwise short recoveries would restart the moves.
     */
    fun ends(m: Moves?, history: List<Boolean>) = settled(history) && m?.let(::doesntWork) != true

    /** HTTPS over [network] itself, past every tunnel. A cached answer says nothing about the network now. */
    suspend fun direct(network: android.net.Network?) = withContext(Dispatchers.IO) {
        direct { url ->
            (network!!.openConnection(java.net.URL(url)) as java.net.HttpURLConnection).run {
                connectTimeout = 10_000; readTimeout = 10_000
                useCaches = false
                try { responseCode in 200..399 } finally { disconnect() }
            }
        }
    }

    /** Where Google is blocked, another site can still show that the phone is online. */
    internal fun direct(check: (String) -> Boolean) = listOf("https://www.google.com/generate_204", "https://www.cloudflare.com/robots.txt")
        .any { url -> runCatching { check(url) }.getOrDefault(false) }

    /**
     * STUN checks open now. One already past its TCP-only test must not reach a tunnel that a reload turns TCP-only (a
     * Shadowsocks plugin): the engine would send it straight to the server, past the plugin. So starting one and marking
     * tunnels TCP-only exclude each other, and the marking closes every check already open through those tunnels.
     *
     * Closing a check here doesn't wait for the engine to drop it: one the engine took but hadn't started yet could still
     * start on the new engine, through the plugin route's tunnel. The engine reports a check first only once it holds the
     * running engine and the tunnel, and a reload closes those. So the marking first waits, up to [wait] ms in all, until
     * every check it closes has been heard from (any report, or its end); a check still silent then is closed anyway.
     */
    internal class StunGate(private val wait: Long = 2_000) {
        private class Check(val tag: String, val heard: CountDownLatch, val close: () -> Unit)
        private val open = HashMap<Any, Check>()

        /**
         * Starts a check through [tag] with [start], unless [refused] (TCP only now); [heard] is counted down by the
         * check's first report or end; [close] ends it early.
         */
        @Synchronized fun <S : Any> start(tag: String, refused: (String) -> Boolean, heard: CountDownLatch, start: () -> S?, close: (S) -> Unit): S? =
            if (refused(tag)) null else start()?.also { s -> open[s] = Check(tag, heard) { close(s) } }

        @Synchronized fun done(session: Any) { open.remove(session) }

        /** Runs [mark] (tunnels [tags] are TCP-only from now) and closes the checks open through any of them. */
        @Synchronized fun udpless(tags: Set<String>, mark: () -> Unit) {
            mark()
            val through = open.filterValues { it.tag in tags }
            val until = System.nanoTime() + wait * 1_000_000
            through.values.forEach { c -> runCatching { c.heard.await((until - System.nanoTime()).coerceAtLeast(0), TimeUnit.NANOSECONDS) } }
            through.forEach { (s, c) -> open.remove(s); runCatching { c.close() } }
        }
    }
    internal val stun = StunGate()

    private suspend fun binding(stun: String, tag: String): Boolean {
        // The STUN server's name is looked up through the tunnel's own DNS server, never the phone's network (an engine
        // patch reads "<dns server>|<host:port>"); a tunnel whose DNS server isn't known relies on HTTPS.
        val server = UnbraidVpn.tunnelDns[tag]?.let { "$it|$stun" } ?: return false
        val answer = CompletableDeferred<Boolean>()
        val heard = CountDownLatch(1)
        // Callbacks only hand the answer over: closing the session from inside one would wait for itself.
        val handler = object : STUNTestHandler {
            override fun onProgress(p: STUNTestProgress) { heard.countDown(); if (p.externalAddr.isNotEmpty()) answer.complete(true) } // the NAT-type phases after it aren't needed
            override fun onResult(r: STUNTestResult) { heard.countDown(); answer.complete(true) }
            override fun onError(message: String?) { heard.countDown(); answer.complete(false) }
        }
        // Opened and closed in one context, so a cancelled check can't lose a session it already has.
        return withContext(Dispatchers.IO) {
            // A standalone client holds a Go context until Disconnect: it goes with the session, wherever that closes.
            val client = Libbox.newStandaloneCommandClient()
            val session = runCatching {
                this@Health.stun.start(tag, { it in UnbraidVpn.tcpOnly }, heard, { client.startSTUNTest(server, tag, handler) }) {
                    answer.complete(false); try { it.close() } finally { runCatching { client.disconnect() } }
                }
            }.getOrNull()
            if (session == null) { runCatching { client.disconnect() }; return@withContext false }
            try { withTimeoutOrNull(BUDGET) { answer.await() } ?: false }
            finally { withContext(NonCancellable) { this@Health.stun.done(session); runCatching { session.close() }; runCatching { client.disconnect() } } }
        }
    }
}
