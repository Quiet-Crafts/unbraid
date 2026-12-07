package app.unbraid

import app.unbraid.data.Location
import app.unbraid.data.MAX_PROFILES
import app.unbraid.data.MOBILE
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.VERSION
import app.unbraid.data.WIFI
import app.unbraid.vpn.AutoSwitch
import app.unbraid.vpn.AutoSwitch.Event
import app.unbraid.vpn.AutoSwitch.Net
import app.unbraid.vpn.WifiTrust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * Profiles by Wi-Fi name in the switch by network: the model's "kind" is the key of the rule that applies, a named Wi-Fi's
 * own key ("wifi:<name>") when the switch by name is on, its name has a rule and the network is secured. The same visit
 * under another key is [Event.Rekeyed]. These run the model the way [AutoSwitch.watch] and the network monitor feed it.
 */
class WifiSwitchTest {
    /** Home in use; any Wi-Fi takes Home, mobile data Trip, the Wi-Fi called Office takes Work. */
    private val base = Setup(
        routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"))),
        defaultRoute = "nl", profiles = listOf(Profile("Home", "nl"), Profile("Trip", "us"), Profile("Work", "us")), profile = "Home",
        onNet = mapOf(WIFI to "Home", MOBILE to "Trip"), onWifi = mapOf("Office" to "Work"), perWifi = true, version = VERSION,
    )

    /** The glue as [AutoSwitch.seen], [AutoSwitch.rekey] and [AutoSwitch.watch] run it, with the Wi-Fi name reader's reading [wifi]. */
    private class Phone(var setup: Setup) {
        var wifi: WifiTrust.Seen? = null
        val run = AutoSwitch.Run(latest = { wifi })
        val events = mutableListOf<Event>()
        val rules get() = AutoSwitch.rules(setup)

        fun on(e: Event) = run.on(e).also { events += e }
        /** The monitor's network, as Android reports its kind. */
        fun seen(raw: Net?) = on(AutoSwitch.route(run.state, AutoSwitch.keyed(raw, wifi, rules)))
        fun rekey() { AutoSwitch.rekeyed(run.state, wifi, rules)?.let(::on) }
        /** The name reader publishes [name] for network [id] (null = nothing read). */
        fun name(id: Long, name: String?, secure: Boolean = true) { wifi = name?.let { WifiTrust.Seen(id, it, secure) }; rekey() }
        fun pick(profile: String) { setup = setup.copy(profile = profile); on(Event.Picked(rules)) }
        fun editWifi(name: String, profile: String?) {
            setup = setup.copy(onWifi = if (profile == null) setup.onWifi - name else setup.onWifi + (name to profile))
            on(Event.RuleEdited(AutoSwitch.WIFI_NAME + name)); rekey()
        }
        fun perWifi(on: Boolean) {
            setup = setup.copy(perWifi = on)
            setup.onWifi.keys.forEach { on(Event.RuleEdited(AutoSwitch.WIFI_NAME + it)) }; rekey()
        }
        fun delete(profile: String) { setup = setup.forget(profile); on(Event.Deleted(profile)); rekey() }

        /** The network lasted: settled, decided and saved as [AutoSwitch.watch] does. The profile switched to, if any. */
        fun settle(): String? {
            val here = run.state.here ?: return null
            if (here.kind == null) return null
            val d = run.settle(here, rules) ?: return null
            val step = AutoSwitch.decide(setup, d.profile) { _, _ -> false }
            val to = step.to
            if (to == null) { run.commit(d, rules, false, step.blocked != null); return null }
            val next = setup.use(to, PREVIOUS)
            if (run.commit(d, rules, false)) setup = next
            return to.takeIf { setup.profile == it }
        }
    }

    private val office = AutoSwitch.WIFI_NAME + "Office"

    /** Joined before its name was read: the any-Wi-Fi rule first, then the name's own once it is read on that visit. */
    @Test fun lateNameAfterFallbackSwitches() {
        Phone(base.copy(profile = "Trip")).run {
            seen(Net(WIFI, 5))
            assertEquals("Home", settle())
            name(5, "Office")
            assertEquals(Event.Rekeyed(Net(office, 5)), events.last())
            assertEquals("Work", settle())
            assertNull(settle()) // done: not again on the same visit
        }
        // The name already published when the monitor reports the same network again (its capabilities): re-keyed too.
        Phone(base.copy(profile = "Trip")).run {
            seen(Net(WIFI, 5))
            assertEquals("Home", settle())
            wifi = WifiTrust.Seen(5, "Office", true)
            seen(Net(WIFI, 5))
            assertEquals(Event.Rekeyed(Net(office, 5)), events.last())
            assertEquals("Work", settle())
        }
    }

    /** A pick made before the name came holds when the name arrives: its rules already named Work for Office. */
    @Test fun lateNameAfterPickHolds() {
        Phone(base).run {
            seen(Net(WIFI, 5))
            assertNull(settle()) // Home already
            pick("Trip")
            assertTrue(run.state.hand)
            name(5, "Office")
            assertEquals(office, run.state.here?.kind)
            assertNull(settle())
            assertEquals("Trip", setup.profile)
        }
    }

    /** A name read for a network the phone has left changes nothing on the one it is on. */
    @Test fun oldHandleReadingIgnored() {
        Phone(base).run {
            seen(Net(WIFI, 5))
            assertNull(settle())
            seen(Net(WIFI, 6))
            assertNull(settle())
            val before = run.state
            name(5, "Office")
            assertEquals(before, run.state)
            assertEquals(before, AutoSwitch.step(before, Event.Rekeyed(Net(office, 5))).state)
            assertEquals(Net(WIFI, 6), run.state.here)
            assertNull(settle())
            assertEquals("Home", setup.profile)
        }
    }

    /** An open Wi-Fi with a ruled name takes the any-Wi-Fi rule: a copied name doesn't pick that profile. */
    @Test fun openNamesakeTakesFallback() {
        Phone(base.copy(profile = "Trip")).run {
            name(5, "Office", secure = false)
            seen(Net(WIFI, 5))
            assertEquals(WIFI, run.state.here?.kind)
            name(5, "Office", secure = false)
            assertFalse(events.any { it is Event.Rekeyed })
            assertEquals("Home", settle())
        }
    }

    /** A rule set or changed for the name the phone is on applies over a pick made there. */
    @Test fun editingTheApplicableRuleReleasesThePick() {
        // Changed while on that named Wi-Fi.
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            pick("Trip")
            assertNull(settle())
            editWifi("Office", "Home")
            assertEquals("Home", settle())
        }
        // Set for the first time while on it: the key moves from any Wi-Fi to the name's own.
        Phone(base.copy(onWifi = emptyMap())).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            pick("Trip")
            assertNull(settle())
            editWifi("Office", "Work")
            assertEquals(office, run.state.here?.kind)
            assertEquals("Work", settle())
        }
    }

    /** A rule for another name leaves a pick here alone. */
    @Test fun unrelatedEditKeepsThePick() {
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            pick("Trip")
            editWifi("Cafe", "Home")
            assertNull(settle())
            editWifi("Cafe", null)
            assertNull(settle())
            assertEquals("Trip", setup.profile)
        }
    }

    /** The switch by name turned off on a named Wi-Fi: the any-Wi-Fi rule applies. */
    @Test fun switchOffOnNamedWifiTakesFallback() {
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            perWifi(false)
            assertEquals(Net(WIFI, 5), run.state.here)
            assertEquals("Home", settle())
            perWifi(true) // and back on: the name's rule again
            assertEquals("Work", settle())
        }
    }

    /** The named profile deleted (its name rule goes with it): the any-Wi-Fi rule applies, not "already done". */
    @Test fun deletingTheNamedProfileFallsBack() {
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            delete("Work")
            assertEquals(WIFI, run.state.here?.kind)
            assertEquals("Home", settle())
        }
        // Renamed instead: the rule follows the name, nothing changes.
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            setup = setup.rename("Work", "Desk"); on(Event.Renamed("Work", "Desk")); rekey()
            assertEquals(office, run.state.here?.kind)
            assertNull(settle())
            assertEquals("Desk", setup.profile)
        }
    }

    /** The VPN off and on again on the same named Wi-Fi: the key and what was done there are kept. */
    @Test fun restartedMonitorKeepsTheKey() {
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            on(Event.Unwatched)
            assertNull(rekeyedNow()) // nothing watched: nothing re-keyed
            seen(Net(WIFI, 5))
            assertTrue(events.last() is Event.Seen)
            assertEquals(Net(office, 5), run.state.here)
            assertNull(settle())
            assertEquals("Work", setup.profile)
        }
    }

    private fun Phone.rekeyedNow() = AutoSwitch.rekeyed(run.state, wifi, rules)

    /** [AutoSwitch.net] carries Android's kind of network, never a rule key (other readers ask it whether this is Wi-Fi). */
    @Test fun netStaysRawKind() {
        Phone(base).run {
            seen(Net(WIFI, 5))
            val before = AutoSwitch.published(run.state)
            name(5, "Office")
            assertEquals(Net(office, 5), run.state.here)
            assertEquals(Net(WIFI, 5), AutoSwitch.published(run.state))
            assertEquals(before, AutoSwitch.published(run.state))
            seen(Net(MOBILE, 6))
            assertEquals(Net(MOBILE, 6), AutoSwitch.published(run.state))
            seen(null)
            assertNull(AutoSwitch.published(run.state))
        }
        // A Wi-Fi called like a kind of network is still Wi-Fi.
        assertEquals(WIFI, AutoSwitch.raw(AutoSwitch.WIFI_NAME + MOBILE))
        assertEquals(MOBILE, AutoSwitch.raw(MOBILE))
        assertNull(AutoSwitch.raw(null))
        assertEquals(Net(WIFI, 5), AutoSwitch.published(AutoSwitch.State(true, Net(AutoSwitch.WIFI_NAME + MOBILE, 5))))
    }

    /** A switch that didn't happen on a named Wi-Fi: its words never hold the name, and it goes once another rule applies. */
    @Test fun cardTextNeverHoldsAName() {
        val name = "Zebra-5G-Attic"
        val loose = base.copy(profile = null, defaultRoute = "us", apps = mapOf("org.a" to "nl"), onWifi = mapOf(name to "Work"))
        val full = loose.copy(profiles = loose.profiles + (1..MAX_PROFILES - 3).map { Profile("P$it", "nl") })
        Phone(full).run {
            this.name(5, name); seen(Net(WIFI, 5))
            val here = run.state.here!!
            val d = run.settle(here, rules)!!
            assertEquals("Work", d.profile)
            val why = AutoSwitch.decide(setup, d.profile) { _, _ -> false }.blocked!!
            assertTrue(run.commit(d, rules, false, blocked = true))
            val ns = AutoSwitch.NotSwitched(d.profile, here.kind!!, here.id, why, d.left)
            assertFalse(ns.why.contains(name))
            assertTrue(ns.holds(setup, run.state))
            assertFalse(ns.current(setup, run.state, emptyMap())!!.why.contains(name))
            assertFalse(AutoSwitch.decide(setup, "Work") { _, _ -> true }.blocked!!.contains(name))
            // The name lost on that visit: the any-Wi-Fi rule is decided now, so the card goes.
            this.name(5, null)
            assertEquals(WIFI, run.state.here?.kind)
            assertFalse(ns.holds(setup, run.state))
            assertNull(ns.current(setup, run.state, emptyMap()))
        }
        // A card for any Wi-Fi goes once the name's own rule applies on that visit.
        val ns = AutoSwitch.NotSwitched("Home", WIFI, 5, "blocked")
        assertTrue(ns.holds(base.copy(profile = "Trip"), AutoSwitch.State(true, Net(WIFI, 5))))
        assertFalse(ns.holds(base.copy(profile = "Trip"), AutoSwitch.State(true, Net(office, 5))))
        assertTrue(ns.holds(base.copy(profile = "Trip"), AutoSwitch.State(true, Net(null, 5)))) // kind not reported again yet
    }

    // ---- review round 1 ----

    /** A pick on a named Wi-Fi, a new rule for it decided, then the name lost before the save: the pick stays. */
    @Test fun aPickSurvivesANameLostBeforeTheSave() {
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            pick("Trip")
            editWifi("Office", "Home")
            val d = run.settle(run.state.here!!, rules)!!
            assertEquals("Home", d.profile)
            name(5, null) // the plain Wi-Fi rule also names Home
            assertEquals(WIFI, run.state.here?.kind)
            assertFalse(run.commit(d, rules, false))
            assertNull(settle()) // the pick's rules named Home for any Wi-Fi: it holds
            assertEquals("Trip", setup.profile)
        }
    }

    /** The VPN off and on again on the same connection with its name unreadable now: the plain Wi-Fi rule is decided. */
    @Test fun aRestartOnTheSameConnectionReconsidersTheKey() {
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            on(Event.Unwatched)
            wifi = null
            seen(Net(null, 5)); seen(Net(WIFI, 5))
            assertEquals(WIFI, run.state.here?.kind)
            assertEquals("Home", settle())
            assertNull(settle())
        }
        // A pick survives the restart as before.
        Phone(base).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            assertEquals("Work", settle())
            pick("Trip")
            on(Event.Unwatched)
            wifi = null
            seen(Net(WIFI, 5))
            assertNull(settle())
            assertEquals("Trip", setup.profile)
        }
    }

    /** A blocked named switch, then the same connection reported without a kind: the card goes with its decision. */
    @Test fun aCardDiesWithItsDecision() {
        val loose = base.copy(profile = null, defaultRoute = "us", apps = mapOf("org.a" to "nl"))
        val full = loose.copy(profiles = loose.profiles + (1..MAX_PROFILES - 3).map { Profile("P$it", "nl") })
        Phone(full).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            val here = run.state.here!!
            val d = run.settle(here, rules)!!
            val why = AutoSwitch.decide(setup, d.profile) { _, _ -> false }.blocked!!
            assertTrue(run.commit(d, rules, false, blocked = true))
            val ns = AutoSwitch.NotSwitched(d.profile, here.kind!!, here.id, why, d.left)
            assertTrue(ns.holds(setup, run.state))
            seen(Net(null, 5))
            assertNull(run.state.blocked)
            assertFalse(ns.holds(setup, run.state))
            assertNull(ns.current(setup, run.state, emptyMap()))
            assertFalse(ns.freed(setup.forget("P1"), run.state, emptyMap()))
            // Nothing watches (the VPN off): still shown, as for any card.
            assertTrue(ns.holds(setup, AutoSwitch.State()))
        }
    }

    /** The save takes the Wi-Fi reading at the moment it is written, before the name reader's change reached the model. */
    @Test fun aSaveUsesTheLatestReading() {
        // Office decided, then its name lost before the save.
        Phone(base.copy(profile = "Trip")).run {
            name(5, "Office"); seen(Net(WIFI, 5))
            val d = run.settle(run.state.here!!, rules)!!
            assertEquals("Work", d.profile)
            wifi = null // published, not yet re-keyed
            assertFalse(run.commit(d, rules, false))
            assertEquals(WIFI, run.state.here?.kind)
            assertEquals("Home", settle())
        }
        // Plain Wi-Fi decided, then the name known before the save.
        Phone(base.copy(profile = "Trip")).run {
            seen(Net(WIFI, 5))
            val d = run.settle(run.state.here!!, rules)!!
            assertEquals("Home", d.profile)
            wifi = WifiTrust.Seen(5, "Office", true)
            assertFalse(run.commit(d, rules, false))
            assertEquals(office, run.state.here?.kind)
            assertEquals("Work", settle())
        }
        // The same at the settle: the timer of the old key decides nothing.
        Phone(base.copy(profile = "Trip")).run {
            seen(Net(WIFI, 5))
            val n = run.state.here!!
            wifi = WifiTrust.Seen(5, "Office", true)
            assertNull(run.settle(n, rules, run.state.stay))
            assertEquals("Work", settle())
        }
    }

    // ---- with the switch off it is the switch by kind ----

    /** What one input does in both worlds. */
    private sealed interface Act {
        data class See(val net: Net?) : Act
        data class Lose(val id: Long) : Act
        data object Unwatch : Act
        data class Pick(val profile: String) : Act
        data class Edit(val kind: String, val profile: String?) : Act
        data class EditName(val name: String, val profile: String?) : Act
        data class Rename(val old: String, val new: String) : Act
        data class Delete(val name: String) : Act
        data object Replace : Act
        data class Settle(val stale: Boolean = false) : Act
        data class Commit(val shown: Boolean, val blocked: Boolean = false) : Act
        data object Unblock : Act
        /** The name reader reads [name] for network [id]: only the Wi-Fi-name world hears it. */
        data class Name(val id: Long, val name: String?, val secure: Boolean = true) : Act
    }

    /**
     * Runs [acts] against the model fed by kind only (HEAD: [Event.Seen] with Android's kind, rules = onNet) and against
     * the Wi-Fi-name glue with the switch off but names readable and named rules saved. Returns the decisions and saves of
     * the first, after checking the second matched it step by step and never re-keyed.
     */
    private fun both(start: Setup, acts: List<Act>): List<Any?> {
        var head = start
        val headRun = AutoSwitch.Run()
        val glue = Phone(start.copy(perWifi = false, onWifi = mapOf("Office" to "Work", "Home" to "Trip")))
        var decision: AutoSwitch.Decision? = null
        var lastBlocked: AutoSwitch.Decision? = null
        val out = mutableListOf<Any?>()
        for (a in acts) {
            assertEquals(head.onNet, glue.rules)
            val r: Pair<Any?, Any?> = when (a) {
                is Act.See -> headRun.seen(a.net).decision to glue.seen(a.net).decision
                is Act.Lose -> headRun.lost(a.id).decision to glue.on(Event.Lost(a.id)).decision
                Act.Unwatch -> headRun.unwatched().decision to glue.on(Event.Unwatched).decision
                is Act.Pick -> { head = head.copy(profile = a.profile); headRun.pick(head.onNet); glue.pick(a.profile); null to null }
                is Act.Edit -> {
                    head = head.copy(onNet = if (a.profile == null) head.onNet - a.kind else head.onNet + (a.kind to a.profile))
                    glue.setup = glue.setup.copy(onNet = head.onNet)
                    headRun.ruleEdited(a.kind); glue.on(Event.RuleEdited(a.kind)); glue.rekey(); null to null
                }
                is Act.EditName -> { glue.editWifi(a.name, a.profile); null to null }
                is Act.Rename -> {
                    head = head.rename(a.old, a.new); glue.setup = glue.setup.rename(a.old, a.new)
                    headRun.renamed(a.old, a.new); glue.on(Event.Renamed(a.old, a.new)); glue.rekey(); null to null
                }
                is Act.Delete -> { head = head.forget(a.name); headRun.deleted(a.name); glue.delete(a.name); null to null }
                Act.Replace -> { headRun.replaced(); glue.on(Event.Replaced); glue.rekey(); null to null }
                is Act.Settle -> {
                    val h = headRun.state.here
                    if (h == null) null to null else {
                        val stay = headRun.state.stay - if (a.stale) 1 else 0
                        val hd = headRun.settle(h, head.onNet, stay)
                        val gd = glue.run.settle(glue.run.state.here!!, glue.rules, stay)
                        if (hd != null) decision = hd
                        hd to gd
                    }
                }
                is Act.Commit -> decision?.let { d ->
                    if (a.blocked) lastBlocked = d
                    headRun.commit(d, head.onNet, a.shown, a.blocked) to glue.run.commit(d, glue.rules, a.shown, a.blocked)
                } ?: (null to null)
                Act.Unblock -> lastBlocked?.let { headRun.unblocked(it.net, it.profile); glue.on(Event.Unblocked(it.net, it.profile)) }.let { null to null }
                is Act.Name -> { glue.name(a.id, a.name, a.secure); null to null }
            }
            assertEquals("$a", r.first, r.second)
            assertEquals("$a", headRun.state.copy(hand = false), glue.run.state.copy(hand = false))
            assertEquals(AutoSwitch.published(headRun.state), AutoSwitch.published(glue.run.state))
            out += r.first
        }
        assertFalse(glue.events.any { it is Event.Rekeyed })
        return out
    }

    /**
     * A long scripted day with the switch off, names readable and named rules saved: every step, decision and save is
     * the switch by kind's, and nothing is ever re-keyed. Same-handle kind changes, picks, edits, commits, losses,
     * restarts, a restore and a blocked switch freed again are all in it.
     */
    @Test fun offIsHeadByConstruction() {
        val w5 = Net(WIFI, 5); val m6 = Net(MOBILE, 6); val w7 = Net(WIFI, 7)
        val acts = listOf(
            Act.See(Net(null, 5)), Act.Name(5, "Office"), Act.See(w5), Act.Name(5, "Office"), Act.Settle(), Act.Commit(false),
            Act.Settle(), Act.Pick("Trip"), Act.Settle(), Act.EditName("Office", "Home"), Act.Settle(),
            Act.Edit(WIFI, "Work"), Act.Settle(), Act.Commit(true), Act.Settle(), Act.Commit(false),
            Act.See(Net(null, 5)), Act.See(w5), Act.Settle(), Act.Name(5, null),
            Act.See(m6), Act.Settle(stale = true), Act.Settle(), Act.Commit(false, blocked = true), Act.Unblock, Act.Settle(), Act.Commit(false),
            Act.Lose(6), Act.Settle(), Act.See(w7), Act.Name(7, "Home"), Act.Settle(), Act.Rename("Work", "Desk"), Act.Settle(), Act.Commit(false),
            Act.Unwatch, Act.Pick("Home"), Act.See(w7), Act.Settle(), Act.Replace, Act.Settle(), Act.Commit(false),
            Act.Delete("Trip"), Act.See(m6), Act.Settle(), Act.Edit(MOBILE, "Home"), Act.Settle(), Act.Commit(false),
            Act.See(w5), Act.Name(5, "Office", secure = false), Act.Settle(), Act.Commit(false),
        )
        val out = both(base, acts)
        // The switch by kind's own outcomes, as decided for this day.
        val decided = out.filterIsInstance<AutoSwitch.Decision>().map { it.profile }
        // Home on joining; the pick of Trip holds; the Wi-Fi rule edited to Work applies over it (not saved while the app is
        // on screen, so decided again); mobile data takes Trip, blocked, freed and decided again; Work renamed Desk while
        // pending is decided again under the new name; a pick with the VPN off is for no network; a restore decides
        // again; mobile without a rule takes nothing until one is set; an open Wi-Fi takes the any-Wi-Fi rule.
        assertEquals(listOf("Home", "Work", "Work", "Trip", "Trip", "Work", "Desk", "Desk", "Desk", "Home", "Desk"), decided)
        assertEquals(listOf(true, false, true, true, true, true, true, true, true), out.filterIsInstance<Boolean>())
    }

    /** The same over many random days. */
    @Test fun offIsHeadOnRandomDays() {
        val profiles = listOf("Home", "Trip", "Work")
        repeat(40) { seed ->
            val r = Random(seed)
            fun net() = when (r.nextInt(4)) { 0 -> null; 1 -> Net(null, r.nextLong(1, 4)); 2 -> Net(MOBILE, r.nextLong(1, 4)); else -> Net(WIFI, r.nextLong(1, 4)) }
            val acts = List(300) {
                when (r.nextInt(13)) {
                    0, 1 -> Act.See(net())
                    2 -> Act.Lose(r.nextLong(1, 4))
                    3 -> Act.Unwatch
                    4 -> Act.Pick(profiles.random(r))
                    5 -> Act.Edit(if (r.nextBoolean()) WIFI else MOBILE, profiles.random(r).takeIf { r.nextInt(4) > 0 })
                    6 -> Act.EditName(listOf("Office", "Home", "Cafe").random(r), profiles.random(r).takeIf { r.nextBoolean() })
                    7 -> Act.Replace
                    8, 9 -> Act.Settle(stale = r.nextInt(5) == 0)
                    10 -> Act.Commit(r.nextInt(4) == 0, r.nextInt(4) == 0)
                    11 -> Act.Unblock
                    else -> Act.Name(r.nextLong(1, 4), listOf("Office", "Home", null).random(r), r.nextBoolean())
                }
            }
            both(base, acts)
        }
    }

    /** With names on, the same glue sends [Event.Rekeyed] only on the same visit, and keys stay per network. */
    @Test fun rekeyedOnlyOnTheSameVisit() {
        val s = AutoSwitch.State(true, Net(WIFI, 5))
        assertNotNull(AutoSwitch.rekeyed(s, WifiTrust.Seen(5, "Office", true), AutoSwitch.rules(base)))
        assertNull(AutoSwitch.rekeyed(s, WifiTrust.Seen(6, "Office", true), AutoSwitch.rules(base)))
        assertNull(AutoSwitch.rekeyed(s.copy(watched = false), WifiTrust.Seen(5, "Office", true), AutoSwitch.rules(base)))
        assertNull(AutoSwitch.rekeyed(s, WifiTrust.Seen(5, "Office", true), AutoSwitch.rules(base.copy(perWifi = false))))
        assertEquals(Event.Seen(Net(office, 6)), AutoSwitch.route(s, Net(office, 6)))
        assertEquals(Event.Rekeyed(Net(office, 5)), AutoSwitch.route(s, Net(office, 5)))
        assertEquals(Event.Seen(Net(MOBILE, 5)), AutoSwitch.route(s, Net(MOBILE, 5)))
    }
}
