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
        InboundOwner.of(TCP, "100.64.0.5", "100.64.0.9", run, { saved }, self, { uid }, { names.toList() }, identity)
    private fun check(expected: Int, s: Setup, vararg names: String = arrayOf("com.a"), uid: Int = 10123, blocked: Set<String> = setOf("down"), lockdown: Boolean = false) =
        assertEquals("${s.apps} ${s.defaultRoute} ${names.toList()} $uid", if (expected == OK) uid else expected, ask(running(s, blocked, lockdown), s, *names, uid = uid))

    private companion object { const val OK = 1; const val TCP = 6; const val UDP = 17; const val NO = InboundOwner.REFUSED }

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

    @Test fun theAppOfASavedProxyIsRefusedWhateverItsRoute() {
        val proxy = Socks5Profile("Proxy", "127.0.0.1", 1080, "com.proxy", mine.current)
        for (add in listOf<(Setup) -> Setup>({ it.copy(routes = it.routes + Route("socks", socks5 = proxy)) }, { it.copy(servers = listOf(OwnServer("own", socks5 = proxy))) })) {
            for (s in listOf(setup(), setup(default = DIRECT), setup(mapOf("com.proxy" to "us")), setup(mapOf("com.b" to "us")))) {
                check(OK, s, "com.proxy") // without the proxy it is an app like any other
                check(NO, add(s), "com.proxy"); check(NO, add(s), "com.proxy", "com.b"); check(NO, add(s), "com.b", "com.proxy")
                assertEquals(NO, ask(running(s), add(s), "com.proxy")); assertEquals(NO, ask(running(add(s)), s, "com.proxy")) // only saved, only running
                for (id in listOf(other, null)) assertEquals(NO, ask(running(add(s)), add(s), "com.proxy") { _, _ -> id })
            }
            check(OK, add(setup())); check(OK, add(setup(mapOf("com.a" to "us")))) // other apps are judged as before
        }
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
        fun failing(step: Int) = InboundOwner.of(TCP, "100.64.0.5", "100.64.0.9", runs, { check(step != 0); chosen }, 10001, { check(step != 1); 10123 }, { check(step != 2); listOf("com.a") }) { _, _ -> check(step != 3); mine }
        for (step in 0..3) assertEquals("$step", InboundOwner.FAILED, failing(step))
        assertEquals(10123, failing(4))
        assertEquals(InboundOwner.FAILED, ask(runs) { _, _ -> throw StackOverflowError() })
    }

    /** Refused without asking Android, which may name an app that listens on every address, and whatever that app's route is. */
    @Test fun connectionsUseIpv4Only() {
        fun at(local: String, s: Setup) = InboundOwner.of(TCP, local, "100.64.0.9", running(s), { if (':' in local) error("asked") else s }, 10001, { if (':' in local) error("asked") else 10123 }, { listOf("com.a") }) { _, _ -> mine }
        for (s in listOf(setup(), setup(mapOf("com.a" to "us")), setup(default = DIRECT))) {
            for (local in listOf("fd7a:115c:a1e0::5", "::", "::ffff:100.64.0.5")) assertEquals(local, InboundOwner.REFUSED, at(local, s))
            assertEquals(10123, at("100.64.0.5", s))
        }
        for (s in listOf(setup(mapOf("com.a" to BLOCK)), setup(mapOf("com.a" to DIRECT)), setup(mapOf("com.a" to "down")))) for (local in listOf("fd7a:115c:a1e0::5", "100.64.0.5"))
            assertEquals("$local ${s.apps}", InboundOwner.REFUSED, at(local, s))
        assertEquals(InboundOwner.FAILED, InboundOwner.of(TCP, "fd7a:115c:a1e0::5", "fd7a:115c:a1e0::9", null, { setup() }, 10001, { 10123 }, { listOf("com.a") }) { _, _ -> mine }) // nothing runs
    }

    /** Home WireGuard networks may lie in the tailnet's range: UDP from an address in them is refused without asking Android. */
    @Test fun udpFromAnAddressOfAHomeNetworkIsRefused() {
        fun wg(vararg nets: String, address: String = "10.7.0.2/32") = setup().let { it.copy(home = it.home.copy(wg = WgPeer("home", "k", listOf(address), "p", endpoint = "home.example.net:51820", allowedIps = nets.toList()))) }
        fun from(peer: String, s: Setup, proto: Int = UDP, saved: Setup = s) = InboundOwner.of(proto, "100.64.0.5", peer, running(s), { saved }, 10001, { 10123 }, { listOf("com.a") }) { _, _ -> mine }
        val shared = wg("192.168.1.0/24", "100.64.8.0/24")
        for (peer in listOf("100.64.8.0", "100.64.8.7", "100.64.8.255")) {
            assertEquals(peer, NO, InboundOwner.of(UDP, "100.64.0.5", peer, running(shared), { error("asked") }, 10001, { error("asked") }, { error("asked") }) { _, _ -> error("asked") })
            assertEquals(peer, 10123, from(peer, shared, TCP))
        }
        for (peer in listOf("100.64.7.255", "100.64.9.0", "100.64.0.9")) for (proto in listOf(UDP, TCP)) assertEquals(peer, 10123, from(peer, shared, proto))
        val all = wg("100.64.0.0/10"); assertEquals(NO, from("100.101.1.2", all)); assertEquals(10123, from("100.101.1.2", all, TCP))
        val own = wg("0.0.0.0/0", address = "100.70.0.2/24") // without private networks, the tunnel's own
        assertEquals(NO, from("100.70.0.9", own)); assertEquals(10123, from("100.101.1.2", own)); assertEquals(10123, from("100.70.0.9", own, TCP))
        for (s in listOf(setup(), wg("192.168.1.0/24"), shared.copy(home = shared.home.copy(subnets = listOf("100.64.8.0/24"), wg = null)))) assertEquals(10123, from("100.64.8.7", s))
        assertEquals(NO, from("100.64.8.7", shared, saved = setup())); assertEquals(10123, from("100.64.8.7", setup(), saved = shared)) // the rules that run
    }

    /** NetBird's own network lies in the tailnet's range too, and its rule comes first. */
    @Test fun udpFromAnAddressOfTheNetbirdNetworkIsRefused() {
        fun from(peer: String, proto: Int = UDP, homeAccess: Boolean = true): Int {
            val s = setup().let { it.copy(home = it.home.copy(netbird = homeAccess, nbManagementUrl = "https://nb.example.net", nbPrivateKey = "k")) }
            val run = Compiler.Input(s, emptyMap(), "app.unbraid", false, "", "", nbNets = Compiler.NbNets("100.101.0.0/16"))
            return InboundOwner.of(proto, "100.64.0.5", peer, run, { s }, 10001, { 10123 }, { listOf("com.a") }) { _, _ -> mine }
        }
        assertEquals(NO, from("100.101.1.2")); assertEquals(10123, from("100.101.1.2", TCP))
        assertEquals(10123, from("100.88.0.4"))
        assertEquals(10123, from("100.101.1.2", homeAccess = false)) // no rule for its networks then
    }

    @Test fun appsOfAnotherAndroidUserAreNotJudged() {
        for (uid in listOf(1010123, 1001000)) assertEquals(NO, ask(running(setup()), uid = uid))
        assertEquals(NO, ask(running(setup()), self = 1010001))
        assertEquals(1010123, ask(running(setup()), uid = 1010123, self = 1010001)) // unbraid in that profile itself
    }
}
