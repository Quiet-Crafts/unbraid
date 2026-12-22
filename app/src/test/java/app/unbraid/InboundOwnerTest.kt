package app.unbraid

import app.unbraid.data.*
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.InboundOwner
import org.junit.Assert.assertEquals
import org.junit.Test

class InboundOwnerTest {
    private val mine = AppIdentity("a1".repeat(32), emptySet())
    private val other = AppIdentity("c3".repeat(32), emptySet())
    private fun setup(apps: Map<String, String> = emptyMap(), default: String = "nl", routes: List<String> = listOf("nl", "us", "down"), prefs: Prefs = Prefs()) =
        Setup(routes = routes.map { Route(it, Location("nord", 1, "NL", it)) }, defaultRoute = default, apps = apps, appSigners = apps.mapValues { mine.current },
            home = Home(tailscale = true), prefs = prefs)
    private fun running(s: Setup, blocked: Set<String> = setOf("down"), lockdown: Boolean = false) = Compiler.Input(s, emptyMap(), "app.unbraid", lockdown, "", "", blocked = blocked)
    private fun ask(run: Compiler.Input?, saved: Setup? = run?.setup, vararg names: String = arrayOf("com.a"), uid: Int = 10123, self: Int = 10001, identity: (Setup, String) -> AppIdentity? = { _, _ -> mine }) =
        InboundOwner.of("100.64.0.5", run, { saved }, self, { uid }, { names.toList() }, identity)
    private fun check(expected: Int, s: Setup, vararg names: String = arrayOf("com.a"), uid: Int = 10123, blocked: Set<String> = setOf("down"), lockdown: Boolean = false) =
        assertEquals("${s.apps} ${s.defaultRoute} ${names.toList()} $uid", if (expected == OK) uid else expected, ask(running(s, blocked, lockdown), s, *names, uid = uid))

    private companion object { const val OK = 1; const val NO = InboundOwner.REFUSED }

    @Test fun anAppOnAWorkingRouteMayBeReached() {
        check(OK, setup()) // follows the default
        check(OK, setup(mapOf("com.a" to "us")))
        check(OK, setup(mapOf("com.b" to BLOCK, "com.c" to DIRECT, "com.d" to "down"))) // other apps' choices are theirs
        check(OK, setup(), "android", "com.system", uid = 1000)
        check(OK, setup(), "com.shell", uid = 2000)
        check(OK, setup(default = DIRECT)) // only follows Direct: inside the tunnel
        check(OK, setup(mapOf("com.a" to "us"), default = DIRECT))
    }

    @Test fun everyOtherAppIsRefused() {
        check(NO, setup(mapOf("com.a" to BLOCK)))
        check(NO, setup(mapOf("com.a" to DIRECT)))
        check(NO, setup(mapOf("com.a" to DIRECT)), lockdown = true)
        check(NO, setup(mapOf("com.a" to DIRECT), prefs = Prefs(filter = Filter("quad9", directApps = true))))
        check(NO, setup(mapOf("com.a" to DIRECT), default = DIRECT)) // chosen, not followed
        check(NO, setup(mapOf("com.a" to "down"))) // no tunnel now
        check(NO, setup(), blocked = setOf("nl")) // nor its default
        check(NO, setup(mapOf("com.a" to "gone"))) // a route the setup no longer has
        check(NO, setup(default = BLOCK))
        check(NO, setup(), "app.unbraid")
        check(NO, setup(), uid = 0)
        assertEquals(NO, ask(running(setup()), setup(), *emptyArray(), uid = 1021)) // Android names no app
        // One refused name of a user id refuses them all, wherever it stands.
        for (bad in listOf("com.a" to BLOCK, "com.a" to DIRECT, "com.a" to "down")) for (names in listOf(arrayOf("com.a", "com.b"), arrayOf("com.b", "com.a")))
            check(NO, setup(mapOf(bad, "com.b" to "us")), *names)
        check(NO, setup(), "com.b", "app.unbraid")
    }

    @Test fun aProxyAppIsRefused() {
        val proxy = Route("socks", socks5 = Socks5Profile("Proxy", "127.0.0.1", 1080, "com.proxy", mine.current))
        val s = setup(mapOf("com.proxy" to DIRECT)).let { it.copy(routes = it.routes + proxy, apps = it.apps + ("com.a" to "socks"), appSigners = it.appSigners + ("com.a" to mine.current)) }
        check(NO, s, "com.proxy")
        check(NO, s, "com.proxy", "com.b")
        check(NO, s) // its route has no working proxy here
    }

    @Test fun aChangedSignatureIsRefused() {
        val s = setup(mapOf("com.a" to "us"))
        for (id in listOf(other, null)) assertEquals(NO, ask(running(s), s) { _, _ -> id })
        // Asked per setup: one signer accepted by what runs, not by what is saved.
        assertEquals(NO, ask(running(s), s.copy(profile = "saved")) { of, _ -> if (of.profile == "saved") other else mine })
        assertEquals(10123, ask(running(setup()), setup()) { _, _ -> error("no choice, no signature to check") })
    }

    @Test fun whatRunsAndWhatIsSavedMustBothAllow() {
        val open = setup(mapOf("com.a" to "us"))
        for (shut in listOf(setup(mapOf("com.a" to BLOCK)), setup(mapOf("com.a" to DIRECT)), setup(mapOf("com.a" to "down")), setup(default = BLOCK), setup(default = "down"))) {
            assertEquals("${shut.apps}", NO, ask(running(open), shut))
            assertEquals("${shut.apps}", NO, ask(running(shut), open))
        }
        // A route saved since, which the engine doesn't run yet.
        assertEquals(NO, ask(running(open), setup(mapOf("com.a" to "new"), routes = listOf("nl", "us", "new"))))
        assertEquals(NO, ask(running(open), setup(default = "new", routes = listOf("nl", "us", "new"))))
        assertEquals(10123, ask(running(open), setup(default = "us")))
        // One it knows, but no app used when it started.
        assertEquals(NO, ask(running(setup()), open)); assertEquals(NO, ask(running(setup()), setup(default = "us")))
    }

    @Test fun nobodyRefusedAndFailedAreToldApart() {
        val run = running(setup())
        assertEquals(InboundOwner.NOBODY, ask(run, uid = -1))
        assertEquals(InboundOwner.REFUSED, ask(run, saved = null)) // the settings can't be read
        assertEquals(InboundOwner.FAILED, ask(null, saved = setup()))
        val chosen = setup(mapOf("com.a" to "us")); val runs = running(chosen)
        fun failing(step: Int) = InboundOwner.of("100.64.0.5", runs, { check(step != 0); chosen }, 10001, { check(step != 1); 10123 }, { check(step != 2); listOf("com.a") }) { _, _ -> check(step != 3); mine }
        for (step in 0..3) assertEquals("$step", InboundOwner.FAILED, failing(step))
        assertEquals(10123, failing(4))
        assertEquals(InboundOwner.FAILED, ask(runs) { _, _ -> throw StackOverflowError() })
    }

    /** Refused without asking Android, which may name an app that listens on every address, and whatever that app's route is. */
    @Test fun connectionsUseIpv4Only() {
        fun at(local: String, s: Setup) = InboundOwner.of(local, running(s), { if (':' in local) error("asked") else s }, 10001, { if (':' in local) error("asked") else 10123 }, { listOf("com.a") }) { _, _ -> mine }
        for (s in listOf(setup(), setup(mapOf("com.a" to "us")), setup(default = DIRECT))) {
            for (local in listOf("fd7a:115c:a1e0::5", "::", "::ffff:100.64.0.5")) assertEquals(local, InboundOwner.REFUSED, at(local, s))
            assertEquals(10123, at("100.64.0.5", s))
        }
        for (s in listOf(setup(mapOf("com.a" to BLOCK)), setup(mapOf("com.a" to DIRECT)), setup(mapOf("com.a" to "down")))) for (local in listOf("fd7a:115c:a1e0::5", "100.64.0.5"))
            assertEquals("$local ${s.apps}", InboundOwner.REFUSED, at(local, s))
        assertEquals(InboundOwner.FAILED, InboundOwner.of("fd7a:115c:a1e0::5", null, { setup() }, 10001, { 10123 }, { listOf("com.a") }) { _, _ -> mine }) // nothing runs
    }

    @Test fun appsOfAnotherAndroidUserAreNotJudged() {
        for (uid in listOf(1010123, 1001000)) assertEquals(NO, ask(running(setup()), uid = uid))
        assertEquals(NO, ask(running(setup()), self = 1010001))
        assertEquals(1010123, ask(running(setup()), uid = 1010123, self = 1010001)) // unbraid in that profile itself
    }
}
