package app.unbraid.vpn

import android.content.Context
import android.net.ConnectivityManager
import app.unbraid.Unbraid
import app.unbraid.data.Limits
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Providers
import app.unbraid.data.Setup
import app.unbraid.data.WIFI
import app.unbraid.vpn.VpnState.Phase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Switches to the profile set for the kind of network the phone is on ([Setup.onNet]), the way a quick-settings tile
 * does. Only while connected, and never while the app is on screen: what an open page edits doesn't change under it.
 */
object AutoSwitch {
    /** How long a network must last before a switch, so a handover or a short drop passes without one. */
    const val SETTLE_MS = 5_000L

    // ---- rules by Wi-Fi name ----

    /**
     * What a rule key for one Wi-Fi network starts with, before its name ([rules]): so a named rule never meets a kind of
     * network's key ([WIFI], [MOBILE]), whatever the network is called.
     */
    const val WIFI_NAME = "wifi:"

    /**
     * The rules [s] follows, by key: each kind of network's ([Setup.onNet]), and while [Setup.perWifi] is on, each named
     * Wi-Fi's profile under [WIFI_NAME] and its name ([Setup.onWifi]). With the switch off it is exactly [Setup.onNet],
     * names kept for later.
     */
    fun rules(s: Setup): Map<String, String> =
        if (!s.perWifi) s.onNet else s.onNet + s.onWifi.mapKeys { (name, _) -> WIFI_NAME + name }

    /**
     * The key of the rule that applies on the network now: the named one for Wi-Fi [name] when it is [secure] and [rules]
     * holds it, otherwise [kind]'s own. An open Wi-Fi takes the any-Wi-Fi rule even when a named rule has its name (a
     * copied name must not pick that profile), and so does one whose name couldn't be read ([name] null).
     */
    fun ruleKey(kind: String?, name: String?, secure: Boolean, rules: Map<String, String>): String? =
        (WIFI_NAME + name).takeIf { kind == WIFI && name != null && secure && it in rules } ?: kind

    /** Whether rule key [key] is one Wi-Fi network's own ([WIFI_NAME]), not a kind of network's. */
    fun named(key: String?) = key?.startsWith(WIFI_NAME) == true

    /** The kind of network a rule key is for: [WIFI] for a named Wi-Fi's key, any other key as it is. */
    fun raw(key: String?): String? = if (named(key)) WIFI else key

    /**
     * The monitor's network [n] (its kind as Android reports it) as the model sees it: its kind replaced by the key of the
     * rule that applies there ([ruleKey]), with [wifi]'s name and security only when [wifi] is this very network. With
     * the switch off or no name read, the key is [n]'s own kind, so the model runs exactly as by kind of network.
     */
    fun keyed(n: Net?, wifi: WifiTrust.Seen?, rules: Map<String, String>): Net? = n?.let {
        val w = wifi?.takeIf { w -> w.network == it.id }
        Net(ruleKey(it.kind, w?.name, w?.secure == true, rules), it.id)
    }

    /**
     * What the monitor's network [k] (already [keyed]) is to the model at [s]: the same network under another rule key,
     * where either key is a named Wi-Fi's, is a [Event.Rekeyed] (that rule is decided afresh, or a pick holds by its
     * rules); anything else is [Event.Seen] as always. Without named keys it is always [Event.Seen].
     */
    fun route(s: State, k: Net?): Event {
        val here = s.here
        return if (s.watched && k != null && here != null && k.id == here.id && k.kind != here.kind && (named(k.kind) || named(here.kind))) Event.Rekeyed(k)
        else Event.Seen(k)
    }

    /**
     * [id] is Android's handle for this connection. Joining another network, or rejoining the same one, gives a new [id].
     * [kind] is [app.unbraid.data.WIFI] or [app.unbraid.data.MOBILE] for a matching transport, otherwise null.
     */
    data class Net(val kind: String?, val id: Long)

    /**
     * The network under the VPN; null with none (lost), or while nothing watches it. Follows [Run], always with Android's
     * kind of network ([WIFI], [app.unbraid.data.MOBILE] or null), never a rule key: readers ask it whether this is Wi-Fi.
     */
    val net = MutableStateFlow<Net?>(null)

    /** The whole model as last stepped: tells "nothing watches the network" ([State.watched] false) from "no network". */
    val model = MutableStateFlow(State())

    /**
     * A switch by network that didn't happen: to [profile], set for [kind] of network, decided on network [net], and
     * [why]. Kept for the Routes page, as a notice may be off or replaced.
     */
    data class NotSwitched(val profile: String, val kind: String, val net: Long, val why: String, val left: Int = 0) {
        /**
         * Still true of setup [s] with the switch by network at [m]: the rule for its kind of network still names this
         * profile, which exists and isn't in use, and the phone hasn't left that network ([State.left] still as when it
         * was decided: a network seen lost, or left and joined again, has been left, however fast). Only while nothing
         * watches the network (the VPN off) is it not known whether the phone left. A profile
         * renamed or deleted, then another made under the old name, fails the rule check, so the card never acts on that
         * other one. [kind] is the rule key it was decided under ([rules]): on the same network under another key where
         * either is a named Wi-Fi's (its name read or lost since, the switch by name turned, or its kind not known again
         * yet), the decision it was about is gone, so it goes.
         */
        fun holds(s: Setup, m: State) = rules(s)[kind] == profile && s.profile != profile && s.profiles.any { it.name == profile } && m.left == left && (!m.watched || m.here?.id == net) && (!m.watched || m.here?.kind == kind || !(named(m.here?.kind) || named(kind)))

        /**
         * The card as it stands for setup [s] and [accounts]: null once it no longer [holds], or once the switch is possible
         * after all (a profile deleted, a connection freed: the decision is then made afresh as usual); with its words
         * updated when another reason stands now.
         */
        fun current(s: Setup, m: State, accounts: Map<String, String>, lockdown: Boolean = false): NotSwitched? {
            if (!holds(s, m)) return null
            val now = decide(s, profile, lockdown, over(accounts)).blocked ?: return null
            return if (now == why) this else copy(why = now)
        }

        /** The card holds but the switch is possible after all: nothing stops it, so it is to be decided afresh ([Event.Unblocked]). */
        fun freed(s: Setup, m: State, accounts: Map<String, String>, lockdown: Boolean = false) = holds(s, m) && decide(s, profile, lockdown, over(accounts)).blocked == null
    }

    val notSwitched = MutableStateFlow<NotSwitched?>(null)

    /** Whether a switch from [old] to [new] takes a provider over its connection limit, with [accounts] the keys held per provider. */
    private fun over(accounts: Map<String, String>): (Setup, Setup) -> Boolean = { old, new ->
        Limits.over(old, new, { Limits.others(it, accounts[it]) }) { p -> accounts[p]?.let { a -> Providers.get(p)?.limit(a) } } != null
    }

    /** For a pick made while nothing watches the network (the VPN off): the phone's own network then. */
    @Volatile private var cm: ConnectivityManager? = null

    /*
     * The model, all in one place (the table of states and events is in the tests' terms in NetSequencesTest):
     * - The network now (kind and id) is [State.here], set only by the network monitor, in the step that moves the
     *   monitor (and with it the engine and the health checks) to it ([Event.Seen]), or at once when Android says it is
     *   lost ([Event.Lost]; the engine alone waits a moment for it to come back). [net] is published from it.
     * - A connected network without a recognised kind is a state of its own: picks made on it hold, and no rule applies to it.
     * - A network's "kind" here is the key of the rule that applies on it ([rules], [ruleKey]): a named Wi-Fi's own key
     *   when the switch by name is on and its name has a rule, else its kind of network. The same visit under another key
     *   is [Event.Rekeyed]. With the switch off every key is a kind of network, so nothing here differs from switching by kind.
     * - Every input is an [Event], applied one at a time by [step] ([Run] holds the lock).
     * - A decision is made only once a network lasted [SETTLE_MS] ([Event.Settled]) and is [State.pending] until saved.
     *   It is void as soon as the phone leaves that network (even to come back to it), a pick or the VPN going off comes,
     *   or its profile is renamed: saving it ([Event.Commit]) checks at the moment of writing that it is still the pending
     *   one, its rule still names the profile and the app is not on screen. A decision not saved is decided again at the
     *   next settle, never used up; only a save, a pick or a network without a rule is [State.acted] on.
     */

    /** What the switch by network knows. Kept in memory only: after a restart the rules apply again. */
    data class State(
        /** The monitor runs (the VPN is on), so [here] is known. */
        val watched: Boolean = false,
        val here: Net? = null,
        /**
         * The network last acted on (a save, a pick, or nothing to do) and the rules then. A hand pick holds because it
         * sets this too: only another network, or a new rule for this one's kind, differs from it.
         */
        val acted: Pair<Long, Map<String, String>>? = null,
        /** The decision waiting for its save; none once saved, void or replaced. */
        val pending: Decision? = null,
        /** Numbers the decisions, so one made again for the same network and profile is another decision. */
        val made: Int = 0,
        /** Numbers the visits to networks: each time the phone joins one (the same handle again too) it is a new stay. */
        val stay: Int = 0,
        /** Counts the departures seen: a network lost, or another one moved to, while the monitor ran. */
        val left: Int = 0,
        /** The decision last noted as done but not carried out for lack of room or connections: [acted] is only that. */
        val blocked: Decision? = null,
        /**
         * The rules of a pick made with the VPN off while the phone's own network couldn't be told (another VPN on top of
         * it): it holds on the first network seen, which becomes [acted] then.
         */
        val held: Map<String, String>? = null,
        /**
         * [acted] comes from a hand pick (one made here, or a [held] one bound to this network), not from a save or a
         * network without a rule. Read only by [Event.Rekeyed]: a pick holds by its own rules there.
         */
        val hand: Boolean = false,
        /**
         * The rule key [acted] was taken under when it was not a pick (a save, or nothing to do). Kept with [acted] while
         * the monitor stops, so a visit back under another key, where either is a named Wi-Fi's, is decided afresh.
         */
        val actedKey: String? = null,
    )

    sealed interface Event {
        /** The monitor's network now; null = none. */
        data class Seen(val net: Net?) : Event
        /** Android lost network [id]: the phone has left it, whether or not it comes back. */
        data class Lost(val id: Long) : Event
        /** The monitor stopped (the VPN off): no departure is seen until it runs again. */
        data object Unwatched : Event
        /**
         * A profile picked by hand under [rules]; [own] is the phone's own network read from Android, for a pick made while
         * unwatched, and [unknown] says there is one but it couldn't be told.
         */
        data class Picked(val rules: Map<String, String>, val own: Net? = null, val unknown: Boolean = false) : Event
        data class Renamed(val old: String, val new: String) : Event
        /** The rule for [kind] of network was set, changed or removed by the user: what was acted on for that kind is forgotten. */
        data class RuleEdited(val kind: String) : Event
        /** Profile [name] was deleted: nothing decided or acted on for it carries over to another made under that name. */
        data class Deleted(val name: String) : Event
        /**
         * The whole setup was replaced (a restore): nothing decided or picked for the old one carries over, and the stay
         * starts again, so the restored rules are decided once the network lasted, even rules equal to the old ones.
         */
        data object Replaced : Event
        /** [net], in its visit number [stay], lasted long enough, with the VPN on and the app not on screen. */
        data class Settled(val net: Net, val rules: Map<String, String>, val stay: Int) : Event
        /** About to save [d] (or, with nothing to switch, to note it done) under [rules], with the app on screen or not ([shown]). */
        data class Commit(val d: Decision, val rules: Map<String, String>, val shown: Boolean, val blocked: Boolean = false) : Event
        /** The switch to [profile] on network [net], noted done because it was blocked, is possible now: decided afresh, as after any settle. */
        data class Unblocked(val net: Long, val profile: String) : Event
        /**
         * The network now, [net], is under another rule key on the same visit: its Wi-Fi name read or lost, or a rule or the
         * switch by name changed which rule applies. A pick holds by its own rules; anything else is decided afresh.
         */
        data class Rekeyed(val net: Net) : Event
    }

    /** Switch to [profile] on network [net], of [kind]; [n] tells it from a decision made again for the same ones. */
    data class Decision(val net: Long, val profile: String, val n: Int, val left: Int = 0, val kind: String? = null)

    /** The state after an event, a decision to carry out, and for [Event.Commit] whether to save it. */
    data class Out(val state: State, val decision: Decision? = null, val save: Boolean = false)

    private fun Map<String, String>.renamed(old: String, new: String) = mapValues { (_, v) -> if (v == old) new else v }

    /** One input to the model. Pure: the same state and event always give the same answer. */
    fun step(s: State, e: Event): Out = when (e) {
        is Event.Seen -> {
            // Android's handle 0 names no network. The same network again (its kind reported, a repeat) is no move.
            val n = e.net?.takeIf { it.id != 0L }
            if (s.watched && n != null && n.id == s.here?.id) Out(s.copy(here = n))
            else {
                val kept = s.acted?.takeIf { it.first == n?.id }
                val bound = if (kept == null && n != null) s.held?.let { n.id to it } else null
                Out(State(true, n, kept ?: bound, blocked = s.blocked?.takeIf { it.net == n?.id }, made = s.made, stay = s.stay + 1, left = s.left + if (s.watched && s.here != null) 1 else 0, held = s.held.takeIf { n == null }, hand = if (kept != null) s.hand else bound != null, actedKey = s.actedKey.takeIf { kept != null }))
            }
        }
        is Event.Lost -> Out(if (s.watched && s.here?.id == e.id) State(true, made = s.made, stay = s.stay, left = s.left + 1, held = s.held) else s)
        Event.Unwatched -> Out(s.copy(watched = false, here = null, pending = null))
        is Event.Picked -> {
            // Picked with no network known, it is for none: the next network's rule applies.
            val at = (if (s.watched) s.here else e.own)?.takeIf { it.id != 0L }
            Out(s.copy(acted = at?.let { it.id to e.rules.toMap() }, pending = null, blocked = null, held = e.rules.toMap().takeIf { at == null && e.unknown }, hand = at != null, actedKey = null))
        }
        // What was acted on follows a rename, so it is no change; a decision not saved yet is made again under the new name.
        // A blocked decision stays unless it is about the renamed profile: freeing room elsewhere still lets it go ahead.
        is Event.Renamed -> Out(s.copy(acted = s.acted?.let { (n, r) -> n to r.renamed(e.old, e.new) }, held = s.held?.renamed(e.old, e.new), pending = s.pending?.takeIf { it.profile != e.old }, blocked = s.blocked?.takeIf { it.profile != e.old }))
        // Whatever it is now, the rule as it stands is decided afresh once the app leaves the screen; other kinds' picks
        // stay, and so does a blocked decision for another kind.
        is Event.RuleEdited -> Out(s.copy(acted = s.acted?.let { (n, r) -> n to (r - e.kind) }, held = s.held?.minus(e.kind), blocked = s.blocked?.takeIf { it.kind != e.kind }))
        is Event.Deleted -> Out(s.copy(acted = s.acted?.let { (n, r) -> n to r.filterValues { it != e.name } }, held = s.held?.filterValues { it != e.name }, pending = s.pending?.takeIf { it.profile != e.name }, blocked = s.blocked?.takeIf { it.profile != e.name }))
        Event.Replaced -> Out(s.copy(acted = null, pending = null, blocked = null, held = null, stay = s.stay + 1, hand = false, actedKey = null))
        is Event.Settled -> {
            val here = s.here
            val kind = here?.kind
            val rule = kind?.let { e.rules[it] }
            when {
                // Settled on a network already left (or left and joined again since), or with no recognised kind.
                !s.watched || here != e.net || e.stay != s.stay || kind == null -> Out(s)
                // Acted on already, or a pick holds: only a new rule for this network applies over it. Something done by
                // itself under another key (before the monitor stopped, with a name since read or lost) is not this rule's.
                s.acted?.let { it.first == here.id && it.second[kind] == rule && (s.hand || s.actedKey == kind || !(named(s.actedKey) || named(kind))) } == true -> Out(s)
                s.pending?.let { it.net == here.id && it.profile == rule } == true -> Out(s) // being saved
                rule == null -> Out(s.copy(acted = here.id to e.rules.toMap(), blocked = null, hand = false, actedKey = kind))
                else -> Decision(here.id, rule, s.made + 1, s.left, kind).let { Out(s.copy(pending = it, made = it.n, blocked = null), it) }
            }
        }
        is Event.Commit -> {
            // Still pending means still the VPN on and the same stay on its network: leaving it or stopping voids it.
            val ok = s.pending == e.d && s.here?.kind?.let { e.rules[it] } == e.d.profile && !e.shown
            // Not saved: the decision is dropped and the next settle decides again.
            Out(if (ok) s.copy(acted = e.d.net to e.rules.toMap(), pending = null, blocked = e.d.takeIf { e.blocked }, hand = false, actedKey = s.here?.kind) else if (s.pending == e.d) s.copy(pending = null) else s, save = ok)
        }
        // Only the blocked decision itself is forgotten (a pick, a rule edit or a restore since has cleared it): the stay
        // starts again, so the collector arms a fresh settle.
        is Event.Unblocked -> Out(if (s.blocked?.let { it.net == e.net && it.profile == e.profile } == true && s.acted?.first == e.net) s.copy(acted = null, blocked = null, stay = s.stay + 1, hand = false, actedKey = null) else s)
        // Only on the network now, under another key. A decision waiting for its save was for the old key: it is void, and
        // so are the timers for it (a new stay). A hand pick holds by the rules it was made under, as on any settle;
        // anything else acted on was for the old key, so it is forgotten and the new key's rule decided once it lasted.
        // The phone hasn't left, so departures stay as they are.
        is Event.Rekeyed -> {
            val here = s.here
            if (!s.watched || here == null || here.id != e.net.id || here.kind == e.net.kind) Out(s)
            else if (s.hand) Out(s.copy(here = e.net, pending = null, stay = s.stay + 1))
            else Out(s.copy(here = e.net, acted = null, pending = null, blocked = null, stay = s.stay + 1, actedKey = null))
        }
    }

    /** [step] applied one event at a time; [publish] gets the state after each. */
    /**
     * [latest] gives the Wi-Fi name reader's reading now: when set, a settle and a save first take the network now again
     * under the rule key that applies with it and their rules, in the same step, so neither acts on a key the name has
     * left since. Without it (the switch by kind alone), they are only stepped.
     */
    class Run(private val publish: (State) -> Unit = {}, private val latest: (() -> WifiTrust.Seen?)? = null) {
        var state = State()
            private set

        @Synchronized fun on(e: Event): Out = step(state, e).also { state = it.state; publish(it.state) }

        fun seen(n: Net?) = on(Event.Seen(n))
        fun lost(id: Long) = on(Event.Lost(id))
        fun unwatched() = on(Event.Unwatched)
        fun pick(rules: Map<String, String>, own: Net? = null, unknown: Boolean = false) = on(Event.Picked(rules, own, unknown))
        fun renamed(old: String, new: String) = on(Event.Renamed(old, new))
        fun deleted(name: String) = on(Event.Deleted(name))
        fun ruleEdited(kind: String) = on(Event.RuleEdited(kind))
        fun replaced() = on(Event.Replaced)
        /** [stay] is the visit the timer started in; by default the one now. */
        fun settle(n: Net, rules: Map<String, String>, stay: Int = state.stay) = synchronized(this) { rekey(rules); on(Event.Settled(n, rules, stay)).decision }
        fun commit(d: Decision, rules: Map<String, String>, shown: Boolean, blocked: Boolean = false) = synchronized(this) { rekey(rules); on(Event.Commit(d, rules, shown, blocked)).save }
        /** The network now under the key that applies with the latest Wi-Fi reading and [rules], if [latest] is set. */
        fun rekey(rules: Map<String, String>) { val l = latest ?: return; synchronized(this) { rekeyed(state, l(), rules)?.let(::on) } }
        fun unblocked(net: Long, profile: String) = on(Event.Unblocked(net, profile))
    }

    /** The network [net] publishes for state [s]: the one now, with its kind of network, never a named Wi-Fi's rule key. */
    fun published(s: State): Net? = s.here?.let { Net(raw(it.kind), it.id) }

    /**
     * The network now at [s] under the rule key that applies to it with Wi-Fi [wifi] and [rules] now, when that key is
     * another one; null when nothing watches the network, there is none, or the key is the same.
     */
    fun rekeyed(s: State, wifi: WifiTrust.Seen?, rules: Map<String, String>): Event.Rekeyed? {
        val here = s.here?.takeIf { s.watched } ?: return null
        val k = keyed(Net(raw(here.kind), here.id), wifi, rules) ?: return null
        return if (k.kind != here.kind) Event.Rekeyed(k) else null
    }

    private val run = Run({ model.value = it; net.value = published(it) }, { UnbraidVpn.wifiNow.value })

    /** The Wi-Fi name now and the rules now. Read under [run]'s lock, so no name or rule change slips in between. */
    private fun wifiNow() = UnbraidVpn.wifiNow.value
    private fun rulesNow() = rules(Unbraid.store.setup.value)

    /** The network monitor's network now (null = none), from the step that moves the monitor to it. */
    fun seen(n: Net?) = synchronized(run) { run.on(route(run.state, keyed(n, wifiNow(), rulesNow()))) }

    /**
     * The network now taken again under the rule key that applies to it now: after its Wi-Fi name was read or lost, a
     * named rule was set, changed or removed, or the switch by name was turned. Nothing when the key is the same.
     */
    fun rekey() = run.rekey(rulesNow())

    /** The switch to [profile] on network [net] that was blocked is possible now: it is decided afresh, as after any settle. */
    fun unblocked(net: Long, profile: String) = run.unblocked(net, profile)

    /** Android lost network [id] (its handle). */
    fun lost(id: Long) = run.lost(id)

    /** The network monitor stopped. */
    fun unwatched() = run.unwatched()
    /**
     * The one place a profile picked by hand is noted, the one in use too: it holds on the network the phone is on now.
     * The profile tabs, Use, the switch question, the Not switched card and the tiles all end here.
     */
    fun pickedByHand() {
        notSwitched.value = null
        val own = if (run.state.watched) null else cm?.let(::underlying)
        run.pick(rules(Unbraid.store.setup.value), own?.net, own?.unknown == true)
    }

    /** Profile [old] was renamed [new]. */
    fun renamed(old: String, new: String) = run.renamed(old, new)

    /** Profile [name] was deleted. */
    fun deleted(name: String) = run.deleted(name)

    /** The user set, changed or removed the rule for [kind] of network. */
    fun ruleEdited(kind: String) = run.ruleEdited(kind)

    /** The user set, changed or removed the profile for the Wi-Fi called [name]: that rule is decided afresh. */
    fun wifiRuleEdited(name: String) { run.ruleEdited(WIFI_NAME + name); rekey() }

    /** The switch by Wi-Fi name was turned on or off with [names] holding a profile: each of those rules is decided afresh. */
    fun perWifiTurned(names: Collection<String>) { names.forEach { run.ruleEdited(WIFI_NAME + it) }; rekey() }

    /** The setup was replaced by a restore: the Not switched card is about the old one. */
    fun replaced() { notSwitched.value = null; run.replaced() }

    /** What to do: switch [to] a profile, or say why not ([blocked]); neither = nothing. */
    class Step(val to: String? = null, val blocked: String? = null)

    /**
     * Switching setup [s] to profile [name] (null = none named); [over] says whether the switch takes a provider over its
     * connection limit (the app would ask first, which nothing here can).
     */
    fun decide(s: Setup, name: String?, lockdown: Boolean = false, over: (Setup, Setup) -> Boolean): Step {
        if (name == null || name == s.profile) return Step()
        // A profile without a default route yet can't be used; the Profiles page says so on its row.
        if (s.profiles.none { it.name == name && it.ready }) return Step()
        val next = s.use(name, PREVIOUS)
        return when {
            next.profile != name -> Step(blocked = "Not switched to $name: there is no room to keep your current setup as a profile. Delete a profile, or choose a profile yourself.")
            s.blocksProxyDefault(next, lockdown) -> Step(blocked = "Not switched to $name: its default route uses a proxy server, which can't work with Block connections without VPN.")
            over(s, next) -> Step(blocked = "Not switched to $name: it needs more connections than a provider allows. Choose it yourself to decide what to do.")
            else -> Step(to = name)
        }
    }

    fun watch(scope: CoroutineScope, ctx: Context) = scope.launch {
        cm = ctx.getSystemService(ConnectivityManager::class.java)
        val store = Unbraid.store
        // The card for a switch that didn't happen goes once it no longer holds, and doesn't come back.
        // The network now is taken again under the rule that applies once its Wi-Fi name or the rules change.
        launch { combine(UnbraidVpn.wifiNow, store.setup.map { rules(it) }.distinctUntilChanged()) { _, _ -> }.collect { rekey() } }
        launch {
            val lockdown = UnbraidVpn.state.map { it.lockdown }.distinctUntilChanged()
            combine(notSwitched, store.setup, store.accounts, model, lockdown) { ns, s, acc, m, block ->
                ns?.let { Triple(it, it.current(s, m, acc, block), it.freed(s, m, acc, block)) }
            }.collect { c ->
                if (c != null && c.first != c.second && notSwitched.compareAndSet(c.first, c.second) && c.third) unblocked(c.first.net, c.first.profile)
            }
        }
        combine(UnbraidVpn.state.map { it.phase == Phase.On }.distinctUntilChanged(), model.map { m -> m.here?.let { it to m.stay } }.distinctUntilChanged(), Unbraid.foreground, store.setup.map { rules(it) }.distinctUntilChanged()) { on, n, shown, rules ->
            n.takeIf { on && !shown && rules.isNotEmpty() && n?.first?.kind.let { k -> k != null && (k in rules || rules.keys.any { !named(it) }) } }
        }.collectLatest { visit ->
            visit ?: return@collectLatest
            val (n, stay) = visit
            delay(SETTLE_MS)
            // Settings that won't open are not changed, and nothing is decided on them.
            if (store.unreadable.value) return@collectLatest
            val s = store.setup.value
            val d = run.settle(n, rules(s), stay) ?: return@collectLatest
            val acc = store.accounts.value
            val step = decide(s, d.profile, UnbraidVpn.state.value.lockdown, over(acc))
            val to = step.to
            // Nothing to switch (already in use, or blocked): noted as done, and said only if it still holds.
            if (to == null) {
                if (run.commit(d, rules(s), Unbraid.foreground.value, step.blocked != null)) step.blocked?.let { notSwitched.value = NotSwitched(d.profile, n.kind!!, n.id, it, d.left); UnbraidVpn.problem(ctx, it) }
                return@collectLatest
            }
            // Saved off the main thread and never cut short: once the setup in use changed, the switch is followed (and
            // put back if the engine refuses it), whether or not the file could be written. Checked again inside the
            // store's own update, so a network change, a pick, a rule edit or the app coming on screen meanwhile wins.
            withContext(NonCancellable + Dispatchers.IO) {
                var why: String? = null
                store.update { now ->
                    val next = now.use(to, PREVIOUS)
                    val lockdown = UnbraidVpn.state.value.lockdown
                    if (next.profile == to && !now.blocksProxyDefault(next, lockdown)) { if (run.commit(d, rules(now), Unbraid.foreground.value)) next else now }
                    else {
                        // Room or Block may have changed since the decision. A pending switch would never settle again.
                        if (run.commit(d, rules(now), Unbraid.foreground.value, blocked = true)) why = decide(now, to, lockdown, over(store.accounts.value)).blocked
                        now
                    }
                }
                // Said as a switch that didn't happen is, and the card offers it again once room is freed.
                why?.let { notSwitched.value = NotSwitched(to, n.kind!!, n.id, it, d.left); UnbraidVpn.problem(ctx, it) }
                if (store.setup.value.profile == to) { notSwitched.value = null; Profiles.started(to) }
            }
            if (store.setup.value.profile != to) return@collectLatest
            // Refused by the engine: what it still runs is back in use ([Profiles.watch]); here it is only said.
            Profiles.switching.first { it != to }
            Profiles.refused.value?.takeIf { it.to == to }?.let { UnbraidVpn.problem(ctx, "Couldn't switch to $to. ${it.kept ?: "Your setup"} is still in use.") }
        }
    }
}
