package app.unbraid.vpn

import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.Link
import app.unbraid.data.Setup

/**
 * When the running engine moves to the next block of fake IPs ([Compiler.FAKE_RANGES]). The engine never hands an
 * address to a second name while its block stays (an app still holding it would have its connections routed as the
 * other name), so a block running low is replaced by the next, at most once per [SPACING]: a flood of lookups can then
 * only make lookups of new names fail until the next move is due, never move anyone's traffic, and a block comes back
 * only after the seven others. The engine also counts a table it had trouble with as used up (0 left).
 */
object FakePool {
    enum class Step { Nothing, Rotate, Wait, Exhausted }

    /** Addresses one block hands out: all but the network address, the engine's starting point and the broadcast address. */
    val CAPACITY = (1 shl (32 - Compiler.FAKE_RANGES[0].substringAfter('/').toInt())) - 3
    const val SPACING = 600_000L
    /** How often the engine is asked how many are left. */
    const val EVERY = 15_000L

    /**
     * [remaining]: what the engine can still hand out, negative while it runs none. [since]: milliseconds since the
     * block last changed (a start or a move), null if unknown; a negative one (the clock moved back) counts as unknown,
     * so the move can't wait forever.
     */
    fun step(remaining: Int, since: Long?): Step = when {
        remaining < 0 || 4L * remaining >= CAPACITY -> Step.Nothing // a quarter or more left
        since != null && since in 0L until SPACING -> if (remaining == 0) Step.Exhausted else Step.Wait
        else -> Step.Rotate
    }

    /**
     * Milliseconds to the next check after [step] at [since]: [EVERY], or less when a low block waits for the spacing,
     * so the move comes as soon as it is due.
     */
    fun nextCheck(step: Step, since: Long?) =
        if ((step == Step.Wait || step == Step.Exhausted) && since != null && since >= 0) (SPACING - since).coerceIn(1, EVERY) else EVERY

    /**
     * One check: [step] and [nextCheck] on what is left ([remaining]) and the time since the block changed ([since]),
     * read after the count: a slow count (it can wait behind a database write) never adds a wait past the deadline.
     */
    inline fun poll(remaining: () -> Int, since: () -> Long?): Pair<Step, Long> {
        val left = remaining()
        val s = since()
        val step = step(left, s)
        return step to nextCheck(step, s)
    }

    /**
     * A reload keeps the open table's block only while its file is there ([bytes] > 0; a missing file has 0): one that
     * went missing or empty under a running engine would start an empty table on addresses apps still hold.
     */
    fun keeps(open: Boolean, bytes: Long) = open && bytes > 0

    /**
     * The block a start on [block] takes: the next one if Android's Private DNS had no way out on it ([left]) and now has
     * one ([barred] false). There its server has an address Android gave up on, and tries again only after a pause of a
     * minute that doubles up to an hour; a new address it tries at once.
     */
    fun renewed(block: Int, left: Int?, barred: Boolean) = Compiler.nextBlock(block, block != left || barred)

    /**
     * The block a failed reload brings the last good config back on: the newest one spent ([spent]), not the one that
     * config [ran] on. After a move whose start failed they differ, and going back would start the old block afresh
     * while apps still hold its addresses: the reuse this pool exists to prevent.
     */
    fun restoreBlock(ran: Int, spent: Int?) = spent ?: ran

    /** A route id may already have a different listener and login after a refused edit. Only the exact published bridge survives. */
    fun retainedBridges(published: Map<String, Compiler.SocksBridge>, available: Map<String, Compiler.SocksBridge>) =
        available.filter { (id, bridge) -> published[id] == bridge }

    /**
     * What a restore or a move runs: what last ran ([last]) as it was compiled, on [block] (a move) or else
     * [restoreBlock], with a new probe pair, the sign-in way around the exit only ever narrowed, and the apps kept inside
     * for another app of their user id: those that ran plus [kin], asked of the setup that runs (one installed since must not
     * be left outside, and a lookup that fails or finds fewer never lets one that was kept inside out).
     * After a failed change ([move] false) what may have changed since is read again as [Compiler.Input] reads it now:
     * tailnet and NetBird DNS authority as saved ([tsSuffixAllowed], [nbSuffixAllowed]), the tailnet's DNS suffix and Android's Block setting. A move
     * and its retry keep what runs: a change the engine refused before the old one was given up stays refused.
     * Both read this phone's Taildrop switch and whether the tailnet may reach it as saved now ([taildrop], [inbound]):
     * what ran never turns either back on.
     * Either way never as a NetBird account signed out of or replaced since ([nbAccount], the saved one): NetBird is
     * left out and its routes wait, as they would on a reload. [nbNets]: the networks that account reports now.
     * [nbSignIn]: the sign-in page open now and its browser; one closed since is no way around the exit any more.
     */
    fun restoreInput(last: Compiler.Input, block: Int?, spent: Int?, probe: Pair<Int, String>, tsSuffixAllowed: String?, tsSuffix: String?,
                     lockdown: Boolean, tsLoginPending: Boolean, move: Boolean, verify: (Setup) -> Setup = { it }, socksBridges: Map<String, Compiler.SocksBridge> = emptyMap(),
                     taildrop: app.unbraid.data.TaildropSnapshot = app.unbraid.data.TaildropSnapshot(false, 0), inbound: Compiler.Inbound? = null,
                     nbAccount: String? = last.setup.home.nbAccount, nbNets: Compiler.NbNets = last.nbNets, nbSuffixAllowed: String? = last.setup.home.nbSuffixAllowed,
                     nbSignIn: Pair<String?, String?> = last.setup.home.nbSignIn, kin: (Setup) -> Set<String>): Compiler.Input {
        val checked = verify(last.setup)
        val sameNb = nbAccount == last.setup.home.nbAccount
        val nbGone = if (sameNb) emptySet() else last.setup.routes.filter { it.nbExit != null }.mapTo(HashSet()) { it.id }
        val home = (if (move) checked.home else checked.home.copy(tsSuffixAllowed = tsSuffixAllowed, nbSuffixAllowed = nbSuffixAllowed))
            .let { if (sameNb) it.copy(nbFilter = Compiler.nbFilter(last)) else it.withoutNetbird() }.let { if (it.nbSignIn == nbSignIn) it else it.copy(nbSignInHost = null, nbSignInApp = null) }
        val setup = checked.copy(home = home)
        val blockNetwork = if (move) last.lockdown || lockdown && last.socksBridges.isNotEmpty() else lockdown
        return Compiler.Input(setup, last.links - nbGone, last.selfPackage, blockNetwork, last.tsDir, last.cacheFile, if (move) last.tsSuffix else tsSuffix, probe,
            block ?: restoreBlock(last.fakeBlock, spent), last.blocked + nbGone, last.tsLoginPending && tsLoginPending, last.blockedKin + runCatching { kin(setup) }.getOrDefault(emptySet()), socksBridges = retainedBridges(last.socksBridges, socksBridges),
            tsName = last.tsName, taildrop = taildrop, inbound = inbound, // the name the restored engine ran with: the tailnet never sees it flip
            nbNets = if (sameNb) nbNets else Compiler.NbNets(), dnsRoute = last.dnsRoute, listDir = last.listDir)
    }

    /**
     * [input] with every route [LinkPicker.plainRoutes] finds given no tunnel (blocked): a failed change that kept or
     * restored it must never run plain once [saved] requires a disguise. [saved] is the currently saved setup
     * ([app.unbraid.data.Store.setup]), the authority for what disguise is required now; the input's own setup, what its
     * links were compiled with, may be older and have had Disguise off. Nor may it run on a spare server taken away
     * from its route since ([LinkPicker.withdrawnSpares]).
     */
    fun blockedPlain(input: Compiler.Input, saved: Setup): Compiler.Input =
        blockRoutes(input, LinkPicker.plainRoutes(saved, input.setup, input.links) + LinkPicker.withdrawnSpares(saved, input.links))

    /** Drop list-based Proton links after opt-out. [links] holds the selections before the engine applies MTU and other options. */
    fun blockedProton(input: Compiler.Input, links: Map<String, Link>, before: Map<String, String>, now: Map<String, String>): Compiler.Input =
        blockRoutes(input, revokedProtonRoutes(input.setup, links, before, now) intersect input.links.keys)

    internal fun revokedProtonRoutes(setup: Setup, links: Map<String, Link>, before: Map<String, String>, now: Map<String, String>): Set<String> {
        val revoked = listOf(app.unbraid.data.Proton, app.unbraid.data.ProtonFree).filter { p ->
            before[p.id]?.let(p::usesCatalogue) == true && now[p.id]?.let(p::usesCatalogue) != true
        }.associateBy { it.id }
        // A provider can supply a Via entry even when no app is assigned to that entry on its own.
        val exits = setup.routes.filter { r ->
            if (r.imported) return@filter false
            val p = if (r.loc.group == app.unbraid.data.PROTON_DIRECT) {
                app.unbraid.data.Providers.get(r.loc.provider) as? app.unbraid.data.ProtonVpn
            } else revoked[r.loc.provider]
            if (p == null) return@filter false
            val account = now[p.id]
            val link = links[r.id]
            account == null || link == null || !p.trustsRoute(link, account, r.loc)
        }.mapTo(HashSet()) { it.id }
        val dependents = setup.activeRoutes.filter { it.via in exits }.map { it.id }
        return exits + dependents
    }

    internal fun blockRoutes(input: Compiler.Input, drop: Set<String>): Compiler.Input {
        if (drop.isEmpty()) return input
        return Compiler.Input(input.setup, input.links - drop, input.selfPackage, input.lockdown, input.tsDir, input.cacheFile,
            input.tsSuffix, input.probe, input.fakeBlock, input.blocked + drop, input.tsLoginPending, input.blockedKin, input.socksBridges, tsName = input.tsName, taildrop = input.taildrop, taildropMinFree = input.taildropMinFree, inbound = input.inbound, nbNets = input.nbNets, dnsRoute = input.dnsRoute, listDir = input.listDir)
    }

    /**
     * [input] answering the names of [saved]'s own DNS rules, its NetBird network's and its tailnet's ([DnsRules.all]; [saved] as for
     * [blockedPlain]) only as saved: a rule that ran exactly so (same names, server and tunnel, the same home WireGuard
     * peer, Tailscale setup or default route, placeable then and now) keeps running, a new, changed or no longer placeable
     * one has its names refused, a removed one is gone. Refused is a copy of the rule on no tunnel (a NetBird record as one that is off), which
     * [DnsRules.placeable] never places, so the compiler refuses its names at the lookup and at the connection. The
     * networks' rules are then held as rules of the input's own, the switches off, so a later copy can't change them. It lives
     * in this input only, never saved, and stays through every later restore and move: such a copy never ran as saved.
     * Nothing to change (a setup without rules too): [input] itself.
     */
    fun ruled(input: Compiler.Input, saved: Setup): Compiler.Input {
        val rules = rules(input, saved)
        // A copy or switch of the tailnet's that differs is held too, though it gives the same rules now: it may not later.
        val held = (!input.setup.prefs.tailnetDns || input.setup.home.tsDns == saved.home.tsDns && saved.prefs.tailnetDns) &&
            (!input.setup.prefs.netbirdDns || input.setup.home.nbDns == saved.home.nbDns && saved.prefs.netbirdDns)
        if (held && rules == running(input)) return input
        return Compiler.Input(input.setup.copy(prefs = input.setup.prefs.copy(dnsRules = rules, tailnetDns = false, netbirdDns = false)), input.links, input.selfPackage, input.lockdown, input.tsDir,
            input.cacheFile, input.tsSuffix, input.probe, input.fakeBlock, input.blocked, input.tsLoginPending, input.blockedKin, input.socksBridges, tsName = input.tsName, taildrop = input.taildrop, taildropMinFree = input.taildropMinFree, inbound = input.inbound, nbNets = input.nbNets, dnsRoute = input.dnsRoute, listDir = input.listDir)
    }

    /** Whether [input] runs rules other than [ruled] would, a removed one too: a failed change then restarts on [ruled], once. */
    fun unruled(input: Compiler.Input, saved: Setup) = rules(input, saved) != running(input)

    /** The rules [input] runs, read with the routes its config has no tunnel for, as the compiler reads them. */
    private fun running(input: Compiler.Input) = DnsRules.all(input.setup, input.tsSuffix, Compiler.refused(input))

    private fun rules(input: Compiler.Input, saved: Setup): List<DnsRule> {
        val ran = input.setup
        val running = running(input)
        return DnsRules.all(saved, input.tsSuffix, Compiler.refused(input)).map { r ->
            if (r in running && sameTunnel(r.via, ran, saved) && DnsRules.placeable(r, ran) && DnsRules.placeable(r, saved)) r else r.copy(via = if (DnsRules.record(r)) DnsRules.VIA_NB_OFF else "")
        }
    }

    /**
     * Whether tunnel [via] is the one it was: the same home WireGuard peer, the same default route as set (its server,
     * provider or Tailscale exit, not only its id), the same NetBird sign-in, or Tailscale on the same control server.
     */
    private fun sameTunnel(via: String, s: Setup, t: Setup) = when (via) {
        "wg" -> s.home.wg == t.home.wg
        "nb" -> s.home.netbird == t.home.netbird && s.home.nbAccount == t.home.nbAccount
        DnsRules.VIA_EXIT -> s.route(s.defaultRoute).let { it != null && it == t.route(t.defaultRoute) }
        else -> s.home.tailscale == t.home.tailscale && s.home.tsControlUrl == t.home.tsControlUrl
    }

    /**
     * How a [restart] ended: [Ran]; [Kept], nothing given up (the engine runs as before); [Failed], none runs. Once the
     * old engine is gone (`gone`), every failure is [Failed].
     */
    enum class Outcome { Ran, Kept, Failed, Superseded }

    /**
     * Every start on [block], before the engine can hand out any of it: unless it is [spent] already, the old table in
     * [dir] is deleted, so a new block starts from no file (an old one would carry a missing or bad table into it), and
     * only then is the block noted down as spent ([note]). A block number is saved as spent only when a start on it is
     * about to happen with no table file present: a failed delete saves nothing, so a block that never ran is not
     * skipped by the next start, also after the app dies. A failed save leaves the running engine on its old block with
     * its table deleted, which the next reload takes as a new block ([keeps]). Throws if either fails; true if the
     * block is new.
     */
    fun spend(block: Int, spent: Int?, dir: java.io.File, note: (Int) -> Unit) = (block != spent).also { if (it) { LookupTable.clear(dir); note(block) } }

    /**
     * One engine restart, in the only safe order. [prepare] builds what to run (input and its config) from the newest
     * block [spent]; the block is then spent ([spend]). A failure up to here gives nothing up: [Outcome.Kept], or
     * [Outcome.Failed] when the old engine had already been given up before this call ([gone]). [commit] then gives the
     * old engine up (from here nothing goes back to the old block) and [start] runs the new one.
     */
    inline fun restart(gone: Boolean, spent: Int?, dir: java.io.File, prepare: (spent: Int?) -> Pair<Compiler.Input, String>, noinline note: (Int) -> Unit,
                       commit: (Compiler.Input) -> Unit, current: () -> Boolean = { true }, start: (Compiler.Input, String) -> Unit): Outcome {
        val stale = if (gone) Outcome.Superseded else Outcome.Kept
        if (!current()) return stale
        val (input, json) = try { prepare(spent) } catch (e: Exception) {
            return if (!current()) stale else if (gone) Outcome.Failed else Outcome.Kept
        }
        if (!current()) return stale
        try { spend(input.fakeBlock, spent, dir, note) } catch (e: Exception) {
            return if (!current()) stale else if (gone) Outcome.Failed else Outcome.Kept
        }
        // A new block's table has been cleared and its number saved. It can no longer be treated as an untouched move.
        if (!current()) return if (input.fakeBlock != spent) Outcome.Superseded else stale
        val ran = try {
            commit(input)
            if (!current()) return Outcome.Superseded
            start(input, json)
            true
        } catch (e: Exception) { false }
        return if (!current()) Outcome.Superseded else if (ran) Outcome.Ran else Outcome.Failed
    }

    /** A refused edit can keep or recover the last working policy only within the same accepted restore. */
    inline fun afterFailure(restarting: Boolean, current: () -> Boolean, recover: () -> Outcome): Outcome {
        if (!current()) return Outcome.Superseded
        val result = if (restarting) recover() else Outcome.Kept
        return if (current()) result else Outcome.Superseded
    }

    /** Whether a start that failed keeps apps offline rather than ending: an engine was [lost], or a restore came since its setup was read ([from]; -1: not read). */
    fun waits(lost: Boolean, from: Long, restores: Long) = lost || from >= 0 && from != restores

    /** How long apps wait offline before try number [n] (0: the first) to connect again after the engine was lost, unless something changes. */
    fun lostWait(n: Int): Long = longArrayOf(5_000, 15_000, 30_000, 60_000, 120_000, 300_000).let { it.getOrElse(n) { _ -> 600_000 } }

    /**
     * A move to the next block: [attempt] (`gone` false) and, if its start failed after the old engine was given up,
     * once more with what ran (`gone` true), whose every failure ends the connection.
     */
    inline fun move(attempt: (gone: Boolean) -> Outcome) = attempt(false).let { if (it == Outcome.Failed) attempt(true) else it }
}
