package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.Backup
import app.unbraid.data.Backup.Reason
import app.unbraid.data.InstallState
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.Filter
import app.unbraid.data.Home
import app.unbraid.data.Location
import app.unbraid.data.MAX_PROFILES
import app.unbraid.data.Manual
import app.unbraid.data.OwnServer
import app.unbraid.data.PREVIOUS
import app.unbraid.data.Prefs
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.RuleList
import app.unbraid.data.Subscription
import app.unbraid.data.Scrypt
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.TailnetDns
import app.unbraid.data.TsDnsRoute
import app.unbraid.data.TsDnsServer
import app.unbraid.data.VERSION
import app.unbraid.data.WAIT_MS
import app.unbraid.data.WgConf
import app.unbraid.data.WgPeer
import app.unbraid.data.newSetup
import app.unbraid.data.Providers
import app.unbraid.data.refilled
import app.unbraid.data.restoredFrom
import app.unbraid.vpn.LinkPicker
import app.unbraid.ui.BACKUP_HOLDS
import app.unbraid.ui.BACKUP_LEAVES
import app.unbraid.ui.RestoreGate
import app.unbraid.ui.keepKnown
import app.unbraid.ui.keysSwitch
import app.unbraid.ui.editedServer
import app.unbraid.ui.withoutServer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.security.SecureRandom
import javax.crypto.KeyGenerator

class BackupTest {
    @get:Rule val tmp = TemporaryFolder()
    private val storeKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private fun store() = Store(tmp.newFolder()) { storeKey }
    private val key = "A".repeat(42) + "E="
    private val wgText = "[Interface]\nPrivateKey = $key\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n[Peer]\nPublicKey = ${"B".repeat(42)}E=\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 15\n"
    private val wg = WgConf.parse(wgText, "Home box")
    private val ovpn = Manual.parseOvpn("client\ndev tun\nremote 203.0.113.2 1194\nremote-cert-tls server\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n", "Office", "user-secret", "pass-secret")
    private val ss = Manual.parseSs("ss://chacha20-ietf-poly1305:p%40ss%2Bw%20rd@[2001:db8::1]:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com", "Outline é")

    /** A setup using every part a backup carries. */
    private fun full() = Setup(
        routes = listOf(
            Route("nl", Location("nord", 153, "NL", "Netherlands")),
            Route("w1", wg = wg, own = "s1"), Route("o1", ovpn = ovpn, own = "s2"), Route("x1", ss = ss, own = "s3"),
            Route("m1", Location("mullvad", countryCode = "SE", country = "Sweden")),
        ),
        defaultRoute = "nl", apps = mapOf("org.example.a" to "w1", "org.example.b" to DIRECT, "org.example.c" to "m1"),
        servers = listOf(OwnServer("s1", wg = wg), OwnServer("s2", ovpn = ovpn), OwnServer("s3", ss = ss)),
        home = Home(tailscale = true, tsAuthKey = "tskey-auth-SECRET", tsControlUrl = "https://hs.example", subnets = listOf("192.168.77.0/24"), wg = wg.copy(name = "LAN", allowedIps = listOf("192.168.1.0/24"))),
        prefs = Prefs(stats = true, lan = false, filter = Filter("adguard", routes = true)),
        opts = mapOf("nord" to mapOf("protect" to "off")),
        profiles = listOf(Profile("Work", "o1", mapOf("org.example.a" to "x1")), Profile("Home", "nl", mapOf("org.example.c" to "m1"))),
        profile = "Home", version = VERSION,
    )

    private fun fast(plain: ByteArray, pass: String = "correct horse") = Backup.seal(plain, pass, logN = 10, r = 8, p = 1)
    private fun reason(f: () -> Unit) = try { f(); fail("accepted"); null } catch (e: Backup.Failed) { e.reason }
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test fun scryptMatchesRfc7914() {
        assertArrayEquals(hex("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"),
            Scrypt.derive("password".toByteArray(), "NaCl".toByteArray(), 1024, 8, 16, 64))
        assertArrayEquals(hex("7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"),
            Scrypt.derive("pleaseletmein".toByteArray(), "SodiumChloride".toByteArray(), 16384, 8, 1, 64))
    }

    @Test fun roundTripWithTheDefaultSettings() {
        val s = full()
        val t = System.nanoTime()
        val file = Backup.seal(Backup.export(s, "2.9.1", 1_700_000_000_000), "correct horse battery staple")
        val back = Backup.read(Backup.open(file, "correct horse battery staple"))
        println("seal + open at the default settings: ${(System.nanoTime() - t) / 1_000_000} ms")
        assertEquals("2.9.1", back.app)
        assertEquals(Backup.contents(s), back.setup)
        // A different passphrase spelling of the same text (decomposed accent) opens it too.
        val nfd = Backup.seal("x".toByteArray(), "café", logN = 10, r = 8, p = 1)
        assertArrayEquals("x".toByteArray(), Backup.open(nfd, "café"))
    }

    /** Rules for whole endings come back as saved. One for a single label needs the format older builds refuse to read. */
    @OptIn(app.unbraid.data.SavedSites::class)
    @Test fun wholeEndingWebsiteRulesAreKept() {
        val shared = full().copy(sites = mapOf("other.co.uk" to BLOCK, "example.co.uk" to BLOCK))
        assertEquals(shared.sites, Backup.read(Backup.export(shared, "3.0.0", 0)).setup.sites)
        assertTrue(shared.stamped.version < 18)
        val single = shared.copy(sites = mapOf("com" to BLOCK))
        assertEquals(18, single.stamped.version)
        assertEquals(single.sites, Backup.read(Backup.export(single, "3.9.5", 0)).setup.sites)
        val profile = full().let { it.copy(profiles = it.profiles.map { p -> p.copy(sites = mapOf("de" to BLOCK)) }) }
        assertEquals(18, profile.stamped.version)
        val old = kotlinx.serialization.json.Json { encodeDefaults = true }.encodeToString(Backup.Contents.serializer(), Backup.Contents(setup = single.copy(version = 17)))
        assertTrue(runCatching { Backup.read(old.toByteArray()) }.exceptionOrNull() is Backup.Failed)
    }

    @OptIn(app.unbraid.data.SavedSites::class)
    @Test fun olderBackupsWithSharedWebsiteEndingsStillLoad() {
        val sites = mapOf("co.uk" to BLOCK)
        val older = Setup(defaultRoute = DIRECT, sites = sites, version = 3)
        val bytes = kotlinx.serialization.json.Json { encodeDefaults = true }.encodeToString(
            Backup.Contents.serializer(), Backup.Contents(setup = older)).toByteArray()
        assertEquals(sites, Backup.read(bytes).setup.sites)
    }

    @Test fun keylessBackupStripsLegacyAddressesFromListNames() {
        val addr = "https://example.invalid/private?test=1"
        val original = Setup(lists = listOf(RuleList("l1", "News $addr", "a", url = addr), RuleList("l2", "News", "b")))
        val names = Backup.contents(original, keys = false).lists.map { it.name }
        assertTrue(names == listOf("My list", "News"))
        assertEquals(original.lists, Backup.contents(original).lists)
    }

    @Test fun keepingCurrentSetupKeepsDownloadOnlyRoutes() {
        val listRoute = Route("nl", Location("nord", countryCode = "NL", country = "Netherlands"))
        val panelRoute = Route("de", Location("nord", countryCode = "DE", country = "Germany"))
        val unused = Route("us", Location("nord", countryCode = "US", country = "United States"))
        val original = Setup(routes = listOf(listRoute, panelRoute, unused), profiles = listOf(Profile("Home", DIRECT)), defaultRoute = DIRECT,
            lists = listOf(RuleList("l1", "News", "a".repeat(64), url = "https://example.invalid/list", via = listRoute.id)),
            subscriptions = listOf(Subscription("s1", "Panel", "https://example.invalid/panel", via = panelRoute.id, auto = true)))
        val restored = original.restoredFrom(Setup(defaultRoute = DIRECT), "Old", 0)!!
        val listVia = restored.lists.single().via
        assertTrue(listVia != listRoute.id) // The backup already uses this route ID for another route.
        assertEquals(listRoute.loc, restored.route(listVia)?.loc)
        assertEquals(panelRoute, restored.route(restored.subscriptions.single().via))
        assertTrue(restored.subscriptions.single().auto)
        assertNull(restored.route(unused.id))
    }

    @Test fun restoreWritesOffMainAndCompletesOnMainEvenIfTheScreenCloses() {
        val source = java.io.File("src/main/java/app/unbraid/ui/Backup.kt").readText()
        val commit = source.substringAfter("fun commit(").substringBefore("\n    /**")
        assertTrue(commit.contains("withContext(NonCancellable)"))
        assertTrue(Regex("withContext\\(Dispatchers.IO\\)\\s*\\{[^\\n]*store.restore").containsMatchIn(commit))
        assertTrue(commit.indexOf("ui.restored(here)") > commit.indexOf("store.restore"))
    }

    @Test fun restoreChecksThePreviewAgainBeforeCommittingAndReleasesBusy() {
        val source = java.io.File("src/main/java/app/unbraid/ui/Backup.kt").readText()
        val apply = source.substringAfter("    fun apply() {").substringBefore("fun commit(")
        assertTrue(apply.contains("Unbraid.store.setup.value !== here) return@launch"))
        assertTrue(apply.contains("finally { busy = false }"))
    }

    @Test fun eachSaveIsDifferent() {
        val plain = "same".toByteArray()
        assertFalse(fast(plain).contentEquals(fast(plain)))
    }

    @Test fun wrongPassphraseIsToldApart() {
        val f = fast("x".toByteArray())
        assertEquals(Reason.Passphrase, reason { Backup.open(f, "correct horsE") })
        assertEquals(Reason.Passphrase, reason { Backup.open(f, "") })
    }

    @Test fun everyKindOfDamageIsCaught() {
        val f = fast(Backup.export(full(), "2.9.1", 0))
        for (i in f.indices) {
            val d = f.copyOf().also { it[i] = (it[i].toInt() xor 0x01).toByte() }
            val r = reason { Backup.open(d, "correct horse") }
            // The magic itself: not a backup; the version byte made larger: newer; everything else: damaged.
            val want = when { i < 15 -> Reason.NotBackup; i == 15 -> Reason.Damaged.takeIf { d[15].toInt() < 1 } ?: Reason.Newer; else -> Reason.Damaged }
            assertEquals("byte $i", want, r)
        }
        // Damage that also fixes the checksum: the cipher's own check still catches it, and the header is bound to it.
        for (i in listOf(30, f.size - 40, 90)) {
            val d = f.copyOf().also { it[i] = (it[i].toInt() xor 0x40).toByte() }
            refreshSum(d)
            assertTrue("byte $i", reason { Backup.open(d, "correct horse") } in setOf(Reason.Damaged, Reason.Passphrase))
        }
        for (n in listOf(0, 5, 15, 16, 40, 100, f.size - 33, f.size - 1)) {
            val r = reason { Backup.open(f.copyOf(n), "correct horse") }
            assertTrue("cut at $n: $r", r == Reason.Damaged || (n < 15 && r == Reason.NotBackup))
        }
        assertEquals(Reason.Damaged, reason { Backup.open(f + 0, "correct horse") })
        assertEquals(Reason.NotBackup, reason { Backup.open("[Interface]\nPrivateKey = x".toByteArray(), "p") })
    }

    private fun refreshSum(d: ByteArray) =
        java.security.MessageDigest.getInstance("SHA-256").apply { update(d, 0, d.size - 32) }.digest().copyInto(d, d.size - 32)

    @Test fun aNewerFormatIsRefusedPlainly() {
        val f = fast("x".toByteArray()).also { it[15] = 2; refreshSum(it) }
        assertEquals(Reason.Newer, Backup.precheck(f))
        assertEquals(Reason.Newer, reason { Backup.open(f, "correct horse") })
        assertEquals("This backup was made by a newer unbraid. Update unbraid, then restore it.", Reason.Newer.text)
        // A newer setup inside a file this version reads: refused as newer too, before anything is checked.
        val newer = Backup.export(full(), "3.0", 0).toString(Charsets.UTF_8).replace("\"version\":${full().stamped.version}", "\"version\":${VERSION + 1}").toByteArray()
        assertEquals(Reason.Newer, reason { Backup.read(newer) })
        val newerFormat = Backup.export(full(), "3.0", 0).toString(Charsets.UTF_8).replaceFirst("\"format\":1", "\"format\":3").toByteArray()
        assertEquals(Reason.Newer, reason { Backup.read(newerFormat) })
    }

    @Test fun hostileFilesAreBoundedInMemoryAndTime() {
        val f = fast("x".toByteArray())
        // Settings asking for gigabytes or hours are refused before any key is derived.
        for ((at, v) in listOf(17 to 30, 17 to 21, 18 to 255, 19 to 255, 16 to 2, 17 to 0)) {
            val d = f.copyOf().also { it[at] = v.toByte(); refreshSum(it) }
            val t = System.nanoTime()
            assertEquals("byte $at = $v", Reason.Damaged, reason { Backup.open(d, "correct horse") })
            assertTrue((System.nanoTime() - t) < 500_000_000)
        }
        assertFalse(Backup.allowed(20, 16, 4))
        assertTrue(Backup.allowed(Backup.LOG_N, Backup.R, Backup.P))
        assertEquals(Reason.TooLarge, Backup.precheck(ByteArray(Backup.MAX + 1)))
        // Contents that aren't a setup, or a huge one, are refused without a crash.
        for (junk in listOf("", "{", "[]", "{\"setup\":5}", "{\"setup\":{\"routes\":[{}]}}", "\u0000".repeat(1000), "{\"setup\":{\"routes\":" + "[".repeat(5000))) {
            assertEquals(junk.take(20), Reason.Invalid, reason { Backup.read(junk.toByteArray()) })
        }
        val many = full().copy(routes = (1..600).map { Route("r$it", Location("nord")) })
        assertEquals(Reason.Invalid, reason { Backup.read(Backup.export(many, "", 0)) })
    }

    @Test fun noSignInOrTailscaleSecretGetsIn() {
        val plain = Backup.export(full(), "2.9.1", 0).toString(Charsets.UTF_8)
        for (secret in listOf("tskey-auth-SECRET", "hs.example", "192.168.77.0/24", "\"tailscale\":true", "\"stats\":true")) assertFalse(secret, secret in plain)
        // Own servers are what the file is for, so their keys and passwords are in it (encrypted).
        for (own in listOf(key, "user-secret", "pass-secret")) assertTrue(own, own in plain)
        // Sign-ins don't live in the setup at all: no field of it may look like one.
        assertTrue("\"tsAuthKey\":null" in plain)
        val keys = Regex("\"([A-Za-z]+)\":").findAll(plain).map { it.groupValues[1].lowercase() }.toSet() - "tsauthkey"
        assertTrue(keys.toString(), keys.none { k -> listOf("token", "account", "authkey", "session", "cookie", "blob").any { it in k } })
    }

    @Test fun androidSystemKeepsItsAppRulesSignerAndFilterChoiceWithOrWithoutKeys() {
        val work = Profile("Work", "nl").assigned("android", DIRECT, "a".repeat(64))
        val s = Setup(apps = mapOf("android" to BLOCK), profiles = listOf(work),
            prefs = Prefs(filter = Filter("adguard", apps = mapOf("android" to true))))
        for (keys in listOf(true, false)) {
            assertEquals(Backup.contents(s, keys), Backup.read(Backup.export(s, "", 0, keys)).setup)
        }
        for (pkg in listOf("Android", "androidx", "system")) {
            assertEquals(Reason.Invalid, reason { Backup.valid(s.copy(apps = mapOf(pkg to BLOCK))) })
        }
    }

    @Test fun validationReusesTheImportChecks() {
        val ok = Backup.read(Backup.export(full(), "", 0)).setup
        assertEquals(Backup.contents(full()), ok)
        fun refused(s: Setup) = try { Backup.valid(s); fail("accepted"); "" } catch (e: Backup.Failed) { assertEquals(Reason.Invalid, e.reason); e.message.orEmpty() }
        val f = full()
        refused(f.copy(servers = f.servers.map { if (it.id == "s1") it.copy(wg = wg.copy(privateKey = "short")) else it })).let {
            assertTrue(it, "own server Home box" in it); assertFalse(it, "short" in it)
        }
        refused(f.copy(routes = f.routes.map { if (it.id == "x1") it.copy(ss = ss.copy(method = "none")) else it }))
        refused(f.copy(routes = f.routes.map { if (it.id == "o1") it.copy(ovpn = ovpn.copy(config = "dev tun\n")) else it }))
        refused(f.copy(defaultRoute = "gone"))
        refused(f.copy(apps = f.apps + ("org.example.d" to "gone")))
        refused(f.copy(apps = f.apps + ("not a package" to DIRECT)))
        refused(f.copy(routes = f.routes + Route("nl", Location("nord"))))
        refused(f.copy(routes = f.routes + Route("zz", Location("nobody"))))
        refused(f.copy(routes = f.routes + Route("zz", wg = wg, ss = ss)))
        refused(f.copy(profiles = f.profiles + Profile("work", "nl")))
        refused(f.copy(profiles = (1..MAX_PROFILES + 1).map { Profile("P$it", "nl") }, profile = null))
        refused(f.copy(profile = "Gone"))
        refused(f.copy(profiles = f.profiles + Profile("Bad", "gone")))
        refused(f.copy(prefs = f.prefs.copy(filter = Filter("no-such-filter"))))
        refused(f.copy(home = f.home.copy(wg = wg.copy(endpoint = "nowhere"))))
        // A route still naming an own server that is gone keeps its config, no longer tied to it.
        assertNull(Backup.valid(f.copy(servers = f.servers.filter { it.id != "s1" })).route("w1")!!.own)
    }

    @Test fun olderSetupsAreMigrated() {
        val old = Backup.export(full(), "", 0).toString(Charsets.UTF_8).replace("\"version\":${full().stamped.version}", "\"version\":0").toByteArray()
        assertTrue("\"version\":0" in String(old))
        assertEquals(VERSION, Backup.read(old).setup.version)
    }

    @Test fun yourWifiCallingNamesTravelInABackup() {
        val names = listOf("wifi.carrier.example", "calls.example.org")
        val f = full().let { it.copy(prefs = it.prefs.copy(callingNames = names)) }
        assertEquals(names, Backup.read(Backup.export(f, "", 0)).setup.prefs.callingNames)
        assertEquals("a name alone never makes older versions refuse the file", full().stamped.version, f.stamped.version)
        // A file from before the setting reads as none; a damaged list is refused.
        val older = Backup.export(full(), "", 0).toString(Charsets.UTF_8).replace("\"callingNames\":[]", "\"unknown\":[]")
        assertEquals(emptyList<String>(), Backup.read(older.toByteArray()).setup.prefs.callingNames)
        for (bad in listOf(listOf("203.0.113.7"), listOf("a.example.org", "a.example.org"), listOf("not a name"))) assertEquals("$bad", Reason.Invalid, reason { Backup.valid(full().copy(prefs = full().prefs.copy(callingNames = bad))) })
    }

    @Test fun yourLocalNameRulesTravelInABackup() {
        val rules = listOf(DnsRule("lan", "192.168.77.1", "wg"), DnsRule("corp.example", "100.64.0.5", "ts"))
        val f = full().let { it.copy(prefs = it.prefs.copy(dnsRules = rules)) }
        val b = Backup.read(Backup.export(f, "", 0)).setup
        assertEquals(rules, b.prefs.dnsRules)
        // Restored over a setup without rules, the backup's rules are the ones used.
        assertEquals(rules, Setup(version = VERSION).restoredFrom(b, null, 1000)!!.prefs.dnsRules)
    }

    @Test fun thePingSettingTravelsInABackup() {
        val f = full().let { it.copy(prefs = it.prefs.copy(directPing = true)) }
        val saved = Backup.export(f, "", 0)
        val b = Backup.read(saved).setup
        assertTrue(b.prefs.directPing)
        // Restored over a setup with the setting off, the backup's choice is the one used.
        assertTrue(Setup(version = VERSION).restoredFrom(b, null, 1000)!!.prefs.directPing)
        // A backup saved before the setting exists means off.
        val text = String(saved)
        assertTrue(text.contains("\"directPing\":true"))
        val older = text.replace(",\"directPing\":true", "")
        assertTrue(Backup.read(older.toByteArray()).setup.prefs.directPing.not())
    }

    private fun tailnet(name: String) =TailnetDns("https://mine.example", "example.com", "u", listOf(TsDnsRoute(name, listOf(TsDnsServer("100.64.0.2", true, false)))))

    @Test fun restoreReplacesButKeepsThisPhonesTailscaleAndConsent() {
        val here = Setup(routes = listOf(Route("de", Location("nord", 81, "DE", "Germany"))), defaultRoute = "de",
            home = Home(tailscale = true, tsAuthKey = "here-key", tsControlUrl = "https://mine.example", tsDns = tailnet("corp.example")), prefs = Prefs(stats = false), version = VERSION)
        val b = Backup.read(Backup.export(full(), "", 0)).setup
        val r = here.restoredFrom(b, null, 1000)!!
        // The tailnet's DNS rules are this phone's, like its sign-in: a restore keeps them, even over a setup that carries other ones.
        assertEquals(tailnet("corp.example"), r.home.tsDns)
        assertEquals(tailnet("corp.example"), here.restoredFrom(b.copy(home = b.home.copy(tsDns = tailnet("other.example"))), null, 1000)!!.home.tsDns)
        assertEquals(b.routes, r.routes); assertEquals(b.apps, r.apps); assertEquals(b.profiles, r.profiles); assertEquals(b.servers, r.servers)
        assertEquals(here.home.copy(wg = b.home.wg), r.home)
        assertFalse(r.prefs.stats)
        assertFalse(r.pristine)
        assertEquals(setOf("org.example.a", "org.example.b", "org.example.c"), r.waiting)
        assertEquals(1000 + WAIT_MS, r.waitingUntil)
    }

    /** This phone's own pause on trusted Wi-Fi, which no backup carries and no other home peer inherits. */
    private fun trusted(s: Setup) = s.copy(home = s.home.copy(pauseOnWifi = true, trustedWifi = listOf("Home Wi-Fi")))

    @Test fun trustedWifiStaysOutOfABackup() {
        listOf(true, false).forEach { keys ->
            val file = Backup.export(trusted(full()), "", 0, keys)
            val text = String(file)
            assertFalse(text, text.contains("Home Wi-Fi"))
            val b = Backup.read(file).setup
            assertFalse(b.home.pauseOnWifi)
            assertEquals(emptyList<String>(), b.home.trustedWifi)
        }
    }

    /** A store holding this phone's own home peer [peer] and the pause on, as the user set it up. */
    private fun trustedStore(peer: WgPeer): Store {
        val s = store()
        assertTrue(s.update { it.copy(home = it.home.copy(wg = peer)) })
        assertTrue(s.update { trusted(it) })
        return s
    }

    @Test fun aRestoredHomeTunnelAloneIsASetupEvenAfterRelaunch() {
        val home = Home(tailscale = true, wg = wg.copy(name = "LAN", allowedIps = listOf("192.168.1.0/24")))
        val source = Setup(routes = emptyList(), defaultRoute = DIRECT, home = home)
        for (keys in listOf(true, false)) {
            val dir = tmp.newFolder()
            val s = Store(dir) { storeKey }
            val b = Backup.read(Backup.export(source, "", 0, keys))
            val expected = s.setup.value
            assertTrue(s.restore(expected, expected.restoredFrom(b.setup, null, 0, b.keys)!!) { assertTrue(it) })
            assertFalse(s.setup.value.home.tailscale)
            assertEquals(keys, s.setup.value.home.wg != null)
            assertEquals(keys, s.hasSetup)
            assertEquals(keys, Store(dir) { storeKey }.hasSetup)
        }
    }

    @Test fun restoredStandaloneRoutesShareOneSavedServerImmediately() {
        val source = Setup(routes = listOf(Route("one", wg = wg), Route("two", wg = wg)), defaultRoute = "one")
        for (keys in listOf(true, false)) {
            val dir = tmp.newFolder()
            val s = Store(dir) { storeKey }
            val b = Backup.read(Backup.export(source, "", 0, keys))
            if (keys) assertTrue(b.setup.servers.isEmpty())
            val expected = s.setup.value
            assertTrue(s.restore(expected, expected.restoredFrom(b.setup, null, 0, b.keys)!!) { assertTrue(it) })
            val restored = s.setup.value
            val server = restored.servers.single()
            assertEquals(!keys, server.keyless)
            if (keys) assertEquals(wg, server.wg)
            assertEquals(listOf(server.id, server.id), restored.routes.map { it.own })
            assertTrue(restored.routes.all { it.keyless == !keys })
            assertEquals(restored.servers, Store(dir) { storeKey }.setup.value.servers)
        }
    }

    @Test fun restoringAnotherHomePeerClearsTrustedWifi() {
        val s = trustedStore(wg.copy(name = "LAN", allowedIps = listOf("192.168.1.0/24")))
        val other = trusted(full()).let { x -> x.copy(home = x.home.copy(wg = x.home.wg!!.copy(publicKey = "C".repeat(42) + "E="))) }
        val b = Backup.read(Backup.export(other, "", 0)).setup
        val expected = s.setup.value
        assertTrue(s.restore(expected, expected.restoredFrom(b, null, 0)!!) { assertTrue(it) })
        val home = s.setup.value.home
        assertEquals("C".repeat(42) + "E=", home.wg!!.publicKey)
        assertFalse(home.pauseOnWifi)
        assertEquals(emptyList<String>(), home.trustedWifi)
    }

    /** The restore preview's own candidate carries the cleared trust, not only the setup the store then accepts. */
    @Test fun restorePreviewOfAnotherHomePeerHasNoTrustedWifi() {
        val mine = wg.copy(name = "LAN", allowedIps = listOf("192.168.1.0/24"))
        val here = trusted(full()).let { x -> x.copy(home = x.home.copy(wg = mine)) }
        val other = trusted(full()).let { x -> x.copy(home = x.home.copy(wg = x.home.wg!!.copy(publicKey = "C".repeat(42) + "E="))) }
        val b = Backup.read(Backup.export(other, "", 0)).setup
        val candidate = here.restoredFrom(b, null, 0)!!
        assertEquals("C".repeat(42) + "E=", candidate.home.wg!!.publicKey)
        assertFalse(candidate.home.pauseOnWifi)
        assertEquals(emptyList<String>(), candidate.home.trustedWifi)
    }

    /** Without keys the backup's peer is left out, so this phone's own stays: and with it the trust set for it. */
    @Test fun restoringWithoutKeysKeepsThisPhonesPeerAndTrustedWifi() {
        val mine = wg.copy(name = "LAN", allowedIps = listOf("192.168.1.0/24"))
        val s = trustedStore(mine)
        val other = trusted(full()).let { x -> x.copy(home = x.home.copy(wg = x.home.wg!!.copy(publicKey = "C".repeat(42) + "E="))) }
        val b = Backup.read(Backup.export(other, "", 0)).setup
        val expected = s.setup.value
        assertTrue(s.restore(expected, expected.restoredFrom(b, null, 0, keys = false)!!) { assertTrue(it) })
        val home = s.setup.value.home
        assertEquals(mine, home.wg)
        assertTrue(home.pauseOnWifi)
        assertEquals(listOf("Home Wi-Fi"), home.trustedWifi)
    }

    @Test fun restoringTheSameHomePeerKeepsTrustedWifi() {
        val mine = wg.copy(name = "LAN", allowedIps = listOf("192.168.1.0/24"))
        val s = trustedStore(mine)
        // The backup's home peer is this phone's own, only at another endpoint.
        val other = trusted(full()).let { x -> x.copy(home = x.home.copy(wg = mine.copy(endpoint = "203.0.113.9:51820"))) }
        val b = Backup.read(Backup.export(other, "", 0)).setup
        val expected = s.setup.value
        assertTrue(s.restore(expected, expected.restoredFrom(b, null, 0)!!) { assertTrue(it) })
        val home = s.setup.value.home
        assertEquals("203.0.113.9:51820", home.wg!!.endpoint)
        assertTrue(home.pauseOnWifi)
        assertEquals(listOf("Home Wi-Fi"), home.trustedWifi)
    }

    @Test fun restoreCanKeepTheSetupInUseAsAProfile() {
        val mine = Route("w1", wg = wg.copy(name = "Mine"), own = "s1") // same names as the backup's, other content
        val here = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), mine, Route("only", Location("nord", 228, "US", "United States"))),
            defaultRoute = "w1", apps = mapOf("org.example.z" to "only", "org.example.y" to "gone"), sites = mapOf("lost.example" to "gone"),
            servers = listOf(OwnServer("s1", wg = wg.copy(name = "Mine"))), version = VERSION)
        val b = Backup.read(Backup.export(full(), "", 0)).setup
        val r = here.restoredFrom(b, PREVIOUS, 0)!!
        Backup.valid(r)
        val kept = r.profiles.single { it.name == PREVIOUS }
        // The route the backup also names "w1" got a new name; "nl" is the same route in both and is shared.
        val moved = r.route(kept.defaultRoute)!!
        assertTrue(moved.id != "w1"); assertEquals("Mine", moved.name)
        assertEquals("Home box", r.route("w1")!!.name)
        assertEquals(r.servers.single { it.id == moved.own }.wg, mine.wg)
        // A choice whose route is gone was blocked here; it stays blocked, not moved to the kept default.
        assertEquals(mapOf("org.example.z" to "only", "org.example.y" to BLOCK), kept.apps)
        assertEquals(mapOf("lost.example" to BLOCK), kept.sites)
        assertEquals(b.routes.size + 2, r.routes.size)
        assertEquals("Home", r.profile)
        // A backup's own "Previous" stays; this one gets a number.
        val b2 = b.copy(profiles = b.profiles + Profile(PREVIOUS, "nl"))
        assertEquals("$PREVIOUS 2", here.restoredFrom(b2, PREVIOUS, 0)!!.profiles.last().name)
        // No room: nothing is restored by this call.
        assertNull(here.restoredFrom(b.copy(profiles = (1..MAX_PROFILES).map { Profile("P$it", "nl") }, profile = null), PREVIOUS, 0))
        // A backup without profiles: its routes stay listed once the kept one makes the first profile.
        val noProfiles = b.copy(profiles = emptyList(), profile = null)
        val r3 = here.restoredFrom(noProfiles, PREVIOUS, 0)!!
        assertTrue(r3.hiddenRoutes(null).intersect(b.routes.map { it.id }.toSet()).isEmpty())
        // A new install has nothing to keep.
        assertEquals(newSetup().restoredFrom(b, null, 0), newSetup().restoredFrom(b, PREVIOUS, 0))
    }

    /** A kept Via route keeps its own entry, also one no app uses and whose id the backup has for another route. */
    @Test fun keepingASetupKeepsEachViaEntry() {
        val entry = Route("w1", wg = wg.copy(name = "Entry"), own = "s1") // the backup's "w1" is another route
        val exit = Route("ex", wg = wg.copy(name = "Exit"), own = "s9", via = "w1")
        val lost = Route("lx", wg = wg.copy(name = "Lost"), own = "s8", via = "gone")
        val here = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), entry, exit, lost), defaultRoute = "nl",
            apps = mapOf("org.example.z" to "ex", "org.example.y" to "lx"), profiles = listOf(Profile("Mine", "nl")), profile = "Mine",
            servers = listOf(OwnServer("s1", wg = entry.wg), OwnServer("s9", wg = exit.wg), OwnServer("s8", wg = lost.wg)), version = VERSION)
        val b = Backup.read(Backup.export(full(), "", 0)).setup
        val r = here.restoredFrom(b, PREVIOUS, 0)!!
        Backup.valid(r)
        val kept = r.profiles.single { it.name == PREVIOUS }
        val x = r.route(kept.apps["org.example.z"])!!
        assertEquals("Exit", x.name)
        assertEquals("Entry", r.route(x.via)!!.name)
        assertEquals("Home box", r.route("w1")!!.name)
        assertNull(r.viaProblem(x))
        // An entry already gone here stays gone: the route stays blocked, never through one of the backup's.
        val l = r.route(kept.apps["org.example.y"])!!
        assertNull(r.route(l.via)); assertNotNull(r.viaProblem(l))
        // Nor does one gone from the backup come back as a route kept here under its id.
        val broken = Setup(routes = listOf(exit.copy(via = "nl")), defaultRoute = "ex", servers = listOf(OwnServer("s9", wg = exit.wg)), version = VERSION)
        val m = here.restoredFrom(broken, PREVIOUS, 0)!!
        assertNull(m.route("nl")); assertNotNull(m.viaProblem(m.route("ex")!!))
        assertEquals("nord", m.route(m.profiles.single { it.name == PREVIOUS }.defaultRoute)!!.loc.provider)
    }

    @Test fun keepingASetupWithoutProfilesKeepsEveryRouteItShows() {
        val spare = Route("spare", wg = wg.copy(name = "Spare"), own = "sp")
        val here = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), spare), defaultRoute = "nl",
            servers = listOf(OwnServer("sp", wg = wg.copy(name = "Spare"))), version = VERSION)
        val b = Backup.read(Backup.export(full(), "", 0)).setup
        val r = here.restoredFrom(b, PREVIOUS, 0)!!
        Backup.valid(r)
        val kept = r.profiles.single { it.name == PREVIOUS }
        assertTrue(kept.added.toString(), "spare" in kept.added)
        assertEquals("Spare", r.route("spare")!!.name)
        assertTrue(r.servers.any { it.id == "sp" })
    }

    /** Keeping the setup in use keeps every own server here, its keys too, also one no route uses yet. */
    @Test fun keepingASetupKeepsAnOwnServerNoRouteUses() {
        val spare = OwnServer("sp", wg = wg.copy(name = "Spare"))
        // Its id is taken in the backup by another server: it stays under a new one.
        val clash = OwnServer("s1", ss = ss.copy(name = "Clash"))
        val here = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl", servers = listOf(spare, clash), version = VERSION)
        val b = Backup.read(Backup.export(full(), "", 0)).setup
        val r = here.restoredFrom(b, PREVIOUS, 0)!!
        Backup.valid(r)
        assertEquals(spare, r.servers.single { it.id == "sp" })
        assertEquals(b.servers.single { it.id == "s1" }, r.servers.single { it.id == "s1" })
        assertEquals(1, r.servers.count { it.copy(id = "s1") == clash })
        // Without keeping, the backup's servers replace them, as the sheet says.
        assertEquals(b.servers, here.restoredFrom(b, null, 0)!!.servers)
        // Never more own servers than a setup may hold: then the setup here can't be kept, as with no room for its profile.
        val many = b.copy(routes = b.routes.filter { !it.imported }, servers = (1..Backup.MAX_EACH).map { OwnServer("m$it", wg = wg.copy(name = "M$it")) })
        assertNull(here.restoredFrom(many, PREVIOUS, 0))
        assertEquals(Backup.MAX_EACH, here.restoredFrom(many.copy(servers = many.servers.drop(2)), PREVIOUS, 0)!!.servers.size)
        // Counted as a backup without keys holds it: an imported route with no own server gets one there.
        val loose = many.copy(servers = many.servers.drop(2), routes = many.routes + Route("loose", wg = wg.copy(name = "Loose")))
        assertNull(here.restoredFrom(loose, PREVIOUS, 0))
    }

    @Test fun aSetupTooLargeToRestoreIsNeverSaved() {
        assertEquals(Reason.TooBig, reason { Backup.seal(ByteArray(Backup.MAX), "p", logN = 10, r = 8, p = 1) })
    }

    @Test fun everySavedProfileMustBeAbleToRun() {
        val f = full()
        val two = f.copy(routes = f.routes + Route("t1", nbExit = "exit-1") + Route("t2", nbExit = "exit-2"),
            profiles = f.profiles + Profile("Odd", "t1", mapOf("org.example.a" to "t2")))
        // Routes on two nodes of one network run: the second one is blocked. Both networks alike.
        Backup.valid(two)
        Backup.valid(two.copy(routes = f.routes + Route("t1", tsExit = "100.64.0.1") + Route("t2", tsExit = "100.64.0.2")))
    }

    @Test fun olderReadersMustRefuseLocalGrantsWhileTheirInstallWindowIsPending() {
        val pkg = "org.example.pending"
        val pending = Setup(defaultRoute = DIRECT, apps = mapOf(pkg to DIRECT), waiting = setOf(pkg), waitingUntil = 100)
        assertTrue(pending.stamped.version > 5)
        assertEquals(5, Backup.contents(pending).stamped.version)
    }

    @Test fun theGlobalInstallDeadlineUsesTheOriginalInstallTime() {
        val pkg = "org.example.restored"
        val restored = Setup(defaultRoute = DIRECT, apps = mapOf(pkg to DIRECT), waiting = setOf(pkg), waitingUntil = 100)
        assertEquals(DIRECT, keepKnown(restored, setOf(pkg), 200, installedAt = { 99 }).apps[pkg])
        for (first in listOf(100L, 101L)) {
            val settled = keepKnown(restored, setOf(pkg), 200, installedAt = { first })
            assertFalse("expired app still has an explicit grant", pkg in settled.apps)
            assertEquals(DIRECT, settled.routeOf(pkg))
        }
    }

    @Test fun restoredAppsWaitToBeInstalled() {
        val s = full().copy(waiting = setOf("org.example.a", "org.example.c"), waitingUntil = 5000)
        val known = setOf("org.example.b")
        val k = keepKnown(s, known, now = 1000)
        assertEquals(s.apps, k.apps)
        assertEquals(s.waiting, k.waiting)
        // Installed now: it no longer waits, and a later uninstall drops it as usual.
        val k2 = keepKnown(k, known + "org.example.a", now = 2000)
        assertEquals(setOf("org.example.c"), k2.waiting)
        assertFalse("org.example.a" in keepKnown(k2, known, now = 3000).apps)
        // Past the wait, unknown apps go.
        val k3 = keepKnown(s, known, now = 6000)
        assertEquals(setOf("org.example.b"), k3.apps.keys); assertTrue(k3.waiting.isEmpty()); assertEquals(0, k3.waitingUntil)
    }

    /** The profile a restore keeps the setup in use as is a valid name, and never the one a switch by network saves over. */
    @Test fun theKeptSetupHasANameOfItsOwn() {
        assertNotNull(Setup().profileName(app.unbraid.data.BEFORE_RESTORE))
        assertFalse(app.unbraid.data.BEFORE_RESTORE.equals(PREVIOUS, ignoreCase = true))
    }

    /** An app a restore left waiting to be installed keeps its choice, Block too, in the setup a second restore keeps. */
    @Test fun aWaitingAppKeepsItsChoiceInTheKeptSetup() {
        val pkg = "org.example.later"
        val first = newSetup().restoredFrom(Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = DIRECT,
            apps = mapOf(pkg to BLOCK), version = VERSION), null, 1000)!!
        assertEquals(setOf(pkg), first.waiting)
        // Another backup, without that app, restored over it with the setup in use kept.
        val second = first.restoredFrom(Backup.read(Backup.export(full(), "", 0)).setup, PREVIOUS, 2000)!!
        val k = keepKnown(second, emptySet(), now = 3000)
        assertEquals(BLOCK, k.profiles.single { it.name == PREVIOUS }.apps[pkg])
        assertEquals(BLOCK, k.use(PREVIOUS).routeOf(pkg))
        // Past its own wait it goes, as any app Android doesn't know, while the backup's apps wait on.
        val late = keepKnown(second, emptySet(), now = 1000 + WAIT_MS)
        assertFalse(pkg in late.profiles.single { it.name == PREVIOUS }.apps)
        assertEquals(setOf("org.example.a", "org.example.b", "org.example.c"), late.waiting)
        // Kept again by a third restore, from Previous in use, it still has its first deadline.
        assertEquals(mapOf(pkg to mapOf(BLOCK to 1000 + WAIT_MS)), k.use(PREVIOUS).restoredFrom(Backup.read(Backup.export(full(), "", 0)).setup, PREVIOUS, 4000)!!.waitingEach)
        // One the new backup has too, with another choice: each choice keeps its own deadline, the kept one's never longer.
        val nl = Route("nl", Location("nord", 153, "NL", "Netherlands"))
        val old = newSetup().restoredFrom(Setup(routes = listOf(nl), defaultRoute = "nl", apps = mapOf(pkg to DIRECT), version = VERSION), null, 1000)!!
        val both = old.restoredFrom(Setup(routes = listOf(nl), defaultRoute = "nl", apps = mapOf(pkg to BLOCK), version = VERSION), PREVIOUS, 2000)!!
        val day30 = keepKnown(both, emptySet(), now = 1000 + WAIT_MS)
        assertEquals(BLOCK, day30.apps[pkg])
        assertFalse(pkg in day30.profiles.single { it.name == PREVIOUS }.apps)
        assertFalse(pkg in keepKnown(both, emptySet(), now = 2000 + WAIT_MS).apps)
        // Found installed only past the kept choice's deadline: that one goes, the backup's stays. Installed in time, both do.
        val installed = keepKnown(both, setOf(pkg), now = 1000 + WAIT_MS, installedAt = { 1000 + WAIT_MS })
        assertEquals(BLOCK, installed.apps[pkg])
        assertFalse(pkg in installed.profiles.single { it.name == PREVIOUS }.apps)
        assertTrue(installed.waiting.isEmpty())
        assertEquals(DIRECT, keepKnown(both, setOf(pkg), now = 3000).profiles.single { it.name == PREVIOUS }.apps[pkg])
        // Installed in time but seen only later: Android's install time counts, not the time of the look.
        assertEquals(DIRECT, keepKnown(both, setOf(pkg), now = 9000 + WAIT_MS, installedAt = { 3000 }).profiles.single { it.name == PREVIOUS }.apps[pkg])
        assertFalse(pkg in keepKnown(both, setOf(pkg), now = 9000 + WAIT_MS, installedAt = { 1500 + WAIT_MS }).profiles.single { it.name == PREVIOUS }.apps)
        // A later restore keeps the choice of one installed in time, though nothing looked at the installed apps since.
        val late2 = first.restoredFrom(Backup.read(Backup.export(full(), "", 0)).setup, PREVIOUS, 9000 + WAIT_MS, installedAt = { 1500 })!!
        assertEquals(BLOCK, late2.profiles.single { it.name == PREVIOUS }.apps[pkg])
        assertFalse(pkg in late2.waitingEach)
        assertFalse(pkg in first.restoredFrom(Backup.read(Backup.export(full(), "", 0)).setup, PREVIOUS, 9000 + WAIT_MS)!!.profiles.single { it.name == PREVIOUS }.apps)
        // The older fields cover the kept choice too, so a version before per-app deadlines keeps it as long.
        assertTrue(pkg in both.waiting)
        assertTrue(both.waitingUntil >= 1000 + WAIT_MS)
        // A wait that is over is not carried, nor its choice kept: the backup's wait for the app doesn't bring it back.
        assertFalse(pkg in first.restoredFrom(Backup.read(Backup.export(full(), "", 0)).setup, PREVIOUS, 1000 + WAIT_MS)!!.waiting)
        val over = old.restoredFrom(Setup(routes = listOf(nl), defaultRoute = "nl", apps = mapOf(pkg to BLOCK), version = VERSION), PREVIOUS, 1000 + WAIT_MS)!!
        assertFalse(pkg in over.profiles.single { it.name == PREVIOUS }.apps)
    }

    /** The confirm sheet works a restore out as of now, as Restore does: a choice whose wait is over isn't counted there either. */
    @Test fun theConfirmSheetCountsWaitsAsOfNow() {
        val pkg = "org.example.later"
        // Route "us" only an app whose wait ended long ago uses: kept, it would be one route too many.
        val here = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("us", Location("nord", 228, "US", "United States"))),
            defaultRoute = "nl", apps = mapOf(pkg to "us"), profiles = listOf(Profile("Trip", "nl")), waiting = setOf(pkg), waitingUntil = 1, version = VERSION)
        val big = Setup(routes = (1 until Backup.MAX_EACH).map { Route("b$it", Location("nord", 153, "NL", "Netherlands")) }, defaultRoute = "b1", version = VERSION)
        assertNull(here.restoredFrom(big, PREVIOUS, 0))
        val ask = RestoreGate.Ask(here, Backup.Contents(setup = big), true)
        assertTrue(RestoreGate.check(ask, installed = { InstallState.Absent }).keepable)
        assertFalse(RestoreGate.check(ask, installed = { InstallState.Unknown }).keepable)
    }

    @Test fun strengthIsAHintOnly() {
        assertEquals(0, Backup.strength("abc123").first)
        assertEquals(2, Backup.strength("correct horse battery staple").first)
        assertNotNull(Backup.strength("").second)
    }

    @Test fun aServerNameCutAfterASpaceStillBacksUp() {
        val name = "North Office Gateway for Video Meetings"
        assertEquals(name, Manual.cleanName("$name A", 40))
        val old = "$name "
        val w = wg.copy(name = old); val o = ovpn.copy(name = old); val x = ss.copy(name = old)
        val here = Setup(servers = listOf(OwnServer("a", wg = w), OwnServer("b", ovpn = o), OwnServer("c", ss = x)),
            routes = listOf(Route("w", wg = w, own = "a"), Route("o", ovpn = o, own = "b"), Route("x", ss = x, own = "c")), defaultRoute = DIRECT)
        for (keys in listOf(true, false)) {
            val saved = Backup.read(Backup.export(here, "3.9.0", 0, keys)).setup
            assertEquals(listOf(name, name, name), saved.servers.map { it.name })
            assertEquals(listOf(name, name, name), saved.routes.map { it.name })
        }
        // Without keys, the same phone can still fill in OpenVPN and Shadowsocks, even when keeping the old profile.
        val phone = here.copy(apps = mapOf("org.example.a" to "o", "org.example.b" to "x"))
        val file = Backup.read(Backup.export(phone, "3.9.0", 0, keys = false))
        for (keep in listOf(null, PREVIOUS)) {
            val back = phone.restoredFrom(file.setup, keep, 0, file.keys)!!
            Backup.valid(back)
            assertEquals(o.copy(name = name), back.route("o")!!.ovpn)
            assertEquals(x.copy(name = name), back.route("x")!!.ss)
            assertEquals(2, back.servers.count { it.ovpn != null || it.ss != null })
            assertTrue(back.route("w")!!.keyless)
        }
        val moved = phone.copy(servers = phone.servers.map { if (it.id == "c") it.copy(ss = x.copy(port = 8389)) else it })
        assertTrue(moved.restoredFrom(file.setup, null, 0, file.keys)!!.route("x")!!.keyless)
    }

    @Test fun spareFollowsItsServerThroughRestoreAndRemoval() {
        val main = Route("r", wg = wg, own = "a", spare = "b")
        val phone = Setup(routes = listOf(main), defaultRoute = "r", servers = listOf(OwnServer("a", wg = wg), OwnServer("b", ovpn = ovpn)))
        val full = Backup.export(phone, "", 0)
        val json = store().explicit
        val stored = json.encodeToString(Setup.serializer(), phone.stamped)
        for (text in listOf(stored, String(full))) {
            assertFalse("moreSpares" in text)
            assertFalse("fastest" in text)
        }
        assertEquals(16, phone.stamped.version)
        assertEquals(phone.stamped, json.decodeFromString(Setup.serializer(), stored).migrated().stamped)
        assertEquals(main, Backup.read(full).setup.routes.single())
        assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"version\":16", "\"version\":15").toByteArray()) })
        for (bad in listOf("a", "missing")) assertEquals(Reason.Invalid, reason { Backup.valid(phone.copy(routes = listOf(main.copy(spare = bad)))) })

        val saved = Backup.read(Backup.export(phone, "", 0, keys = false))
        val waiting = newSetup().restoredFrom(saved.setup, null, 0, saved.keys)!!
        assertTrue(waiting.servers.all { it.keyless })
        assertEquals("b", waiting.routes.single().spare)
        assertEquals(16, waiting.stamped.version)
        val spare = waiting.refilled("b", phone.servers.last())!!
        assertFalse(spare.servers.single { it.id == "b" }.keyless)
        assertTrue(spare.routes.single().keyless)
        val ready = spare.refilled("a", phone.servers.first())!!
        assertEquals(main, ready.routes.single())
        val pick = LinkPicker.pick(waiting, emptyMap(), null, emptyMap(), emptyMap(), emptyMap()) { null }
        assertTrue(pick.links.isEmpty() && pick.blocked["r"] is LinkPicker.KeyLeftOut)

        val other = Setup(servers = listOf(OwnServer("b", ss = ss)))
        val kept = phone.restoredFrom(other, "Old", 0)!!.viewAs("Old")
        val id = kept.route(kept.defaultRoute)!!.spare!!
        assertTrue(id != "b")
        assertEquals(ovpn, kept.servers.single { it.id == id }.ovpn)
        val removed = phone.withoutServer("b")
        assertEquals(main.copy(spare = null), removed.route(removed.defaultRoute))
        assertEquals(2, Backup.contents(removed).stamped.version)
        assertFalse(String(Backup.export(removed, "", 0)).contains("\"spare\""))
    }

    @Test fun theSpareOrderAndStartingChoiceNeedFormat20AndFollowTheKeptServers() {
        val main = Route("r", wg = wg, own = "a", spare = "b")
        val phone = Setup(routes = listOf(main), defaultRoute = "r",
            servers = listOf(OwnServer("a", wg = wg), OwnServer("b", ovpn = ovpn), OwnServer("c", ss = ss)))
        val pair = main.withSpares(listOf("b", "c"))
        for (r in listOf(pair, main.copy(fastest = true))) {
            val s = phone.copy(routes = listOf(r))
            assertEquals(20, s.stamped.version)
            for (keys in listOf(true, false)) {
                val full = Backup.export(s, "", 0, keys = keys)
                val saved = Backup.read(full).setup.routes.single()
                assertEquals(r.spares, saved.spares)
                assertEquals(r.fastest, saved.fastest)
                assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"version\":20", "\"version\":19").toByteArray()) })
            }
        }
        for (bad in listOf(pair.copy(spare = null), main.copy(spare = null, fastest = true),
            main.copy(moreSpares = listOf("b")), main.copy(moreSpares = listOf("missing")), main.copy(moreSpares = listOf("a"))))
            assertEquals(Reason.Invalid, reason { Backup.valid(phone.copy(routes = listOf(bad))) })
        val many = (1..9).map { OwnServer("s$it", ss = ss) }
        fun group(n: Int) = phone.copy(servers = phone.servers + many, routes = listOf(main.withSpares(many.take(n).map { it.id })))
        Backup.valid(group(8))
        assertEquals(Reason.Invalid, reason { Backup.valid(group(9)) })

        val saved = phone.copy(routes = listOf(pair.copy(fastest = true)))
        val other = Setup(servers = listOf(OwnServer("c", ovpn = ovpn)))
        val kept = saved.restoredFrom(other, "Old", 0)!!.viewAs("Old")
        val ids = kept.route(kept.defaultRoute)!!.spares
        assertEquals("b", ids.first())
        assertTrue(ids.last() != "c")
        assertEquals(ss, kept.servers.single { it.id == ids.last() }.ss)
        assertEquals(main.copy(fastest = true), saved.withoutServer("c").routes.single())
        val removed = saved.withoutServer("b")
        assertEquals(main.copy(spare = "c", fastest = true), removed.routes.single())
        assertEquals(main.copy(spare = null), removed.withoutServer("c").routes.single())
    }

    @Test fun serverLinksStayBlockedUntilRefilledEvenOnTheSamePhone() {
        val id = "12345678-1234-4234-8234-1234567890ab"
        val link = "vless://$id@secret.example:443?security=tls&type=ws&path=/private#hidden-"
        val p = Manual.parseRelay(link + id.uppercase().replace("-", ""))
        assertEquals(p, Manual.parseRelay(link + id.uppercase()))
        assertEquals("VLESS", p.name)
        val sv = OwnServer("s", relay = p)
        assertFalse(sv.sameAs(sv.copy(relay = p.copy(credential = id.replace('1', '2')))))
        val phone = newSetup().copy(servers = listOf(sv)).imported("a", Route("a", relay = p, own = "s"), alone = true)
        assertEquals("a", phone.defaultRoute)
        assertEquals("s", phone.routes.single().own)
        assertEquals(14, phone.stamped.version)
        assertEquals(14, Setup(servers = listOf(sv)).stamped.version)
        val full = Backup.export(phone, "3.9.0", 0)
        assertEquals(p, Backup.read(full).setup.route("a")!!.relay)
        assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"version\":14", "\"version\":13").toByteArray()) })
        assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"security\":\"tls\"", "\"security\":\"none\"").toByteArray()) })
        val bytes = Backup.export(phone, "3.9.0", 0, keys = false)
        for (part in listOf(id, "secret.example", "/private", "hidden")) assertFalse(String(bytes).contains(part))
        assertFalse(String(bytes).contains(id.replace("-", ""), ignoreCase = true))
        assertEquals("VLESS", Backup.read(bytes).setup.servers.single().name)
        val back = phone.restoredFrom(Backup.read(bytes).setup, null, 0, keys = false)!!
        assertTrue(back.servers.single().keyless)
        assertTrue(back.route("a")!!.keyless)
        val picked = LinkPicker.pick(back, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertTrue(picked.blocked["a"] is LinkPicker.KeyLeftOut)
        assertTrue(picked.links.isEmpty())
        assertNull(back.refilled("s", OwnServer("s", ss = ss)))
        val refilled = back.refilled("s", sv)!!
        assertEquals(phone.routes, refilled.routes)
        assertEquals(phone.servers, refilled.servers)
    }

    @Test fun aLinkEditUpdatesAllItsCopiesAndKeepsItsRoutes() {
        val p = Manual.parseRelay("trojan://demo@server.example:443")
        val a = Route("a", own = "s", relay = p, spare = "b")
        val b = Route("b", own = "b", relay = p.copy(server = "other.example"), spare = "s")
        val s = Setup(servers = listOf(OwnServer("s", relay = p), OwnServer("b", relay = b.relay)),
            routes = listOf(a, a.copy(id = "c"), b), defaultRoute = "a")
        val edited = p.withFingerprint("firefox").copy(split = "record_fragment")
        val changed = s.editedServer("s", "Home", null, edited)
        val saved = edited.copy(name = "Home")
        assertEquals(s.routes.map { if (it.own == "s") it.copy(relay = saved) else it }, changed.routes)
        assertEquals(saved, changed.spareRoute(b)!!.relay)
        assertEquals(20, changed.stamped.version)
        val full = Backup.export(changed, "", 0)
        assertEquals(changed.routes, Backup.read(full).setup.routes)
        assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"version\":20", "\"version\":19").toByteArray()) })
        val renamed = changed.editedServer("s", "Away", null, null)
        assertEquals(saved.copy(name = "Away"), renamed.route("a")!!.relay)
    }

    @Test fun hysteria2AndAnyTlsNeedFormat17EvenWithoutKeysOrOnlyAsASpare() {
        val main = Manual.parseRelay("trojan://demo@home.test:443")
        val route = Route("r", own = "s", relay = main, spare = "b")
        for (link in listOf("hy2://private-auth@private.test:443,5000-6000?obfs=salamander&obfs-password=private-cover", "anytls://private-auth@private.test")) {
            val p = Manual.parseRelay("$link#Work")
            val other = OwnServer("b", relay = p)
            val s = Setup(servers = listOf(OwnServer("s", relay = main), other), routes = listOf(route), defaultRoute = "r")
            assertEquals(17, s.stamped.version)
            assertEquals(17, Setup(routes = listOf(Route("r", relay = p))).stamped.version)
            assertEquals(16, s.copy(servers = listOf(s.servers.first(), other.copy(relay = main))).stamped.version)
            assertEquals(p, s.spareRoute(route)!!.relay)
            val full = Backup.export(s, "", 0)
            assertEquals(p, Backup.read(full).setup.spareRoute(route)!!.relay)
            assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"version\":17", "\"version\":16").toByteArray()) })
            val bytes = Backup.export(s, "", 0, keys = false)
            assertFalse("private-" in String(bytes) || "private.test" in String(bytes) || "5000-6000" in String(bytes))
            val waiting = Backup.read(bytes).setup
            assertEquals(p.withoutSecrets(), waiting.servers.single { it.id == "b" }.relay)
            assertEquals(17, waiting.stamped.version)
            assertNull(waiting.spareRoute(route))
            assertNull(waiting.refilled("b", other.copy(relay = main)))
            assertEquals(p, waiting.refilled("b", other)!!.spareRoute(route)!!.relay)
        }
    }

    @Test fun multiplexOnAShadowsocksEntryKeepsViaAndTravelsInAFullBackup() {
        val p = Manual.parseSs("ss://aes-128-gcm:demo@server.example:443#Entry")
        val entry = Route("e", own = "s", ss = p)
        val exit = Route("r", own = "w", wg = wg.copy(endpoint = "192.0.2.1:51820"), via = "e")
        val s = Setup(servers = listOf(OwnServer("s", ss = p), OwnServer("w", wg = exit.wg)), routes = listOf(entry, exit), defaultRoute = "r")
        val on = p.copy(mux = "smux")
        val next = s.editedServer("s", "Entry", null, null, on)
        assertEquals(20, next.stamped.version)
        assertEquals(exit, next.route("r"))
        assertNull(next.viaProblem(exit))
        assertEquals(on, next.route("e")!!.ss)
        assertEquals(next.routes, Backup.read(Backup.export(next, "", 0)).setup.routes)
        assertNull(Backup.read(Backup.export(next, "", 0, keys = false)).setup.route("e")!!.ss!!.mux)
    }

    @Test fun keylessShadowTlsStillNeedsThePair() {
        val inner = Manual.parseSs("ss://aes-128-gcm:inner-pass@server.example:443#Home")
        val p = inner.copy(name = "outer-pass", plugin = "shadow-tls", shadow = app.unbraid.data.ShadowTls("cover.example", "outer-pass", "firefox"))
        val sv = OwnServer("s", ss = p)
        val s = Setup(servers = listOf(sv), routes = listOf(Route("r", own = "s", ss = p)), defaultRoute = "r")
        assertEquals(p, Backup.read(Backup.export(s, "", 0)).setup.route("r")!!.ss)
        val bytes = Backup.export(s, "", 0, keys = false)
        for (secret in listOf("inner-pass", "outer-pass", "cover.example")) assertFalse(secret in String(bytes))
        val waiting = Backup.read(bytes).setup
        assertEquals(20, waiting.stamped.version)
        assertEquals("shadow-tls", waiting.route("r")!!.ss!!.plugin)
        assertNull(waiting.refilled("s", OwnServer("s", ss = inner)))
        assertEquals(p, waiting.refilled("s", sv)!!.route("r")!!.ss)
    }

    @Test fun tuicNeedsFormat20WithOrWithoutKeys() {
        val id = "12345678-1234-4234-8234-1234567890ab"
        val p = Manual.parseRelay("tuic://$id:private-pass@private.example:443?alpn=h3#Work")
        val sv = OwnServer("s", relay = p)
        val s = Setup(servers = listOf(sv), routes = listOf(Route("r", own = "s", relay = p)), defaultRoute = "r")
        assertEquals(20, Setup(servers = listOf(sv)).stamped.version)
        assertEquals(20, Setup(routes = s.routes).stamped.version)
        assertEquals(p, Backup.read(Backup.export(s, "", 0)).setup.route("r")!!.relay)
        val bytes = Backup.export(s, "", 0, keys = false)
        assertFalse(id in String(bytes) || "private-pass" in String(bytes) || "private.example" in String(bytes))
        val waiting = Backup.read(bytes).setup
        assertEquals(20, waiting.stamped.version)
        assertEquals(p.withoutSecrets(), waiting.route("r")!!.relay)
        assertEquals(p, waiting.refilled("s", sv)!!.route("r")!!.relay)
        assertEquals(Reason.Invalid, reason { Backup.read(String(bytes).replace("\"version\":20", "\"version\":19").toByteArray()) })
    }

    @Test fun trojanBackupsKeepPasswordsOnlyWithKeys() {
        val p = Manual.parseRelay("trojan://private-pass@secret.example:443?type=grpc&serviceName=private-service#Home-PRIVATE-pass")
        assertEquals("Trojan", p.name)
        val s = Setup(servers = listOf(OwnServer("s", relay = p)), routes = listOf(Route("a", relay = p, own = "s")), defaultRoute = "a")
        assertEquals(p, Backup.read(Backup.export(s, "3.9.0", 0)).setup.servers.single().relay)
        val without = Backup.export(s, "3.9.0", 0, keys = false)
        assertFalse(String(without).contains("private-"))
        val waiting = Backup.read(without).setup
        assertTrue(waiting.route("a")!!.keyless)
        assertNull(waiting.refilled("s", OwnServer("s", relay = p.copy(protocol = "vless"))))
    }

    @Test fun vmessBackupUsesTheDisplayName() {
        val id = "12345678-1234-4234-8234-1234567890ab"
        fun link(label: String): String {
            val json = """{"ps":"US-$label","add":"relay.example","port":"443","id":"$id","net":"ws","path":"/hidden","tls":"tls"}"""
            return "vmess://" + java.util.Base64.getEncoder().encodeToString(json.toByteArray())
        }
        val compact = link(id.uppercase().replace("-", ""))
        val p = Manual.parseRelay(compact)
        assertEquals(p, Manual.parseRelay(link(id.uppercase())))
        assertEquals("VMess", p.name)
        val s = Setup(servers = listOf(OwnServer("s", relay = p)), routes = listOf(Route("a", relay = p, own = "s")), defaultRoute = "a")
        for (keys in listOf(true, false)) {
            val bytes = Backup.export(s, "3.9.0", 0, keys)
            assertFalse(String(bytes).contains(compact))
            if (!keys) assertFalse(String(bytes).replace("-", "").contains(id.replace("-", ""), ignoreCase = true))
            val back = Backup.read(bytes).setup
            assertEquals(if (keys) p else p.withoutSecrets(), back.route("a")!!.relay)
            assertEquals(!keys, back.servers.single().keyless)
        }
    }

    /** A link pasted into the name field shows as its protocol and stays out of a backup without keys, also while the server waits for its config. */
    @Test fun aLinkAsAServerNameIsNotSavedWithoutKeys() {
        val link = "trojan://demo-pass@server.test:443"
        val p = Manual.parseRelay(link).copy(name = link)
        for (relay in listOf(p, p.withoutSecrets().copy(name = link))) {
            val waits = relay != p
            val s = Setup(servers = listOf(OwnServer("s", relay = relay, keyless = waits)), routes = listOf(Route("a", relay = relay, own = "s", keyless = waits)), defaultRoute = "a")
            for (keys in listOf(true, false)) {
                val bytes = Backup.export(s, "3.9.0", 0, keys)
                if (!keys) assertFalse("demo-pass" in String(bytes))
                val back = Backup.read(bytes).setup
                assertEquals("Trojan", back.servers.single().name)
                assertEquals("Trojan", back.route("a")!!.name)
            }
        }
    }

    @Test fun aPastedLinkIsNoNameForAnyServer() {
        val proxy = app.unbraid.data.Socks5Profile("Local Proxy", "127.0.0.1", 1080, "org.example.proxy", "a".repeat(64), "Local", "mockpass")
        fun servers(name: String) = listOf(OwnServer("w", wg = wg.copy(name = name)), OwnServer("a", wg = wg.copy(name = name, amnezia = mapOf("S1" to "15"))),
            OwnServer("o", ovpn = ovpn.copy(name = name)), OwnServer("p", socks5 = proxy.copy(name = name)))
        for (link in listOf("trojan://demo@server.test:443", "ss://YWVzOmRlbW8@server.test:443", "Home vpn://AAAAdemo", "VLESS://demo@server.test")) for (server in servers(link)) {
            assertEquals(server.kind, server.name)
            val saved = Backup.contents(Setup(servers = listOf(server)), keys = false).servers.single()
            assertFalse(link, "demo" in saved.toString() || "demo" in listOfNotNull(saved.wg?.name, saved.ovpn?.name, saved.socks5?.name).single())
        }
    }

    @Test fun junkPacketsStayWhenTheSameFileComesBackUnderALink() {
        val s = Setup(servers = listOf(OwnServer("s", wg = wg, junkPackets = true)))
        assertTrue(s.importedServer("copy", OwnServer("", wg = wg.copy(name = "vpn://demo"))).junkPackets)
        assertFalse(s.importedServer("other", OwnServer("", wg = wg.copy(name = "vpn://demo", mtu = 1300))).junkPackets)
    }

    @Test fun ordinaryNamesAndWebAddressesStayForEveryServer() {
        val proxy = app.unbraid.data.Socks5Profile("Local Proxy", "127.0.0.1", 1080, "org.example.proxy", "a".repeat(64), "Local", "mockpass")
        for (name in listOf("Home", "Work: office / 2", "Home // cabin", "vpn.example.org:51820", "https://vpn.example.org", "HTTP://192.0.2.1/", "ss"))
            for (server in listOf(OwnServer("w", wg = wg.copy(name = name)), OwnServer("o", ovpn = ovpn.copy(name = name)), OwnServer("p", socks5 = proxy.copy(name = name))))
                assertEquals(name, server.name)
    }

    @Test fun realityShortIdStaysOutOfBackupsWithoutKeys() {
        val id = "12345678-1234-4234-8234-1234567890ab"
        val pbk = "a".repeat(42) + "A"
        val sid = "1a2b3c4d"
        val name = "Office" + sid.uppercase()
        val parsed = Manual.parseRelay("vless://$id@server.test:443?security=reality&sni=server.test&pbk=$pbk&sid=$sid#$name")
        assertEquals("VLESS", parsed.name)
        for (relay in listOf(parsed, parsed.copy(name = name))) {
            val setup = Setup(servers = listOf(OwnServer("s", relay = relay)),
                routes = listOf(Route("r", relay = relay, own = "s")), defaultRoute = "r")
            val bytes = Backup.export(setup, "3.9.3", 0, keys = false)
            assertFalse(bytes.decodeToString().contains(sid, ignoreCase = true))
            val read = Backup.read(bytes).setup
            assertEquals("VLESS", read.servers.single().name)
            assertEquals("VLESS", read.routes.single().name)
        }
    }

    @Test fun openVpnPasswordInAnOldNameStaysOutOfBackupsWithoutKeys() {
        val profile = ovpn.copy(name = "Office" + ovpn.password.uppercase())
        val setup = Setup(servers = listOf(OwnServer("s", ovpn = profile)),
            routes = listOf(Route("r", ovpn = profile, own = "s")), defaultRoute = "r")
        val picked = LinkPicker.pick(setup, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertEquals("OpenVPN", picked.links.getValue("r").server.name)
        val bytes = Backup.export(setup, "3.9.3", 0, keys = false)
        assertFalse(bytes.decodeToString().contains(ovpn.password, ignoreCase = true))
        val read = Backup.read(bytes).setup
        assertEquals("OpenVPN", read.servers.single().name)
        assertEquals("OpenVPN", read.routes.single().name)
        val restored = setup.restoredFrom(read, null, 0, keys = false)!!
        assertTrue(restored.servers.single().keyless)
        assertTrue(restored.routes.single().keyless)
    }

    @Test fun onlyANameThatHoldsACredentialIsReplacedWhenShownOrSavedWithoutKeys() {
        val preshared = "C".repeat(42) + "E="
        val header = "D".repeat(42) + "E="
        val relay = Manual.parseRelay("trojan://mockpass@server.test:443#Office")
        val proxy = app.unbraid.data.Socks5Profile("Local Proxy", "127.0.0.1", 1080, "org.example.proxy", "a".repeat(64), "Local", "mockpass")
        val awg = wg.copy(amnezia = mapOf("HeaderProtectionKey" to header))
        val normal = listOf(OwnServer("w", wg = wg), OwnServer("a", wg = awg), OwnServer("o", ovpn = ovpn),
            OwnServer("s", ss = ss), OwnServer("r", relay = relay), OwnServer("p", socks5 = proxy))
        val unsafe = listOf(OwnServer("w", wg = wg.copy(name = key)), OwnServer("k", wg = wg.copy(name = preshared, presharedKey = preshared)),
            OwnServer("a", wg = awg.copy(name = header)), OwnServer("o", ovpn = ovpn.copy(name = ovpn.password)),
            OwnServer("s", ss = ss.copy(name = ss.password)), OwnServer("r", relay = relay.copy(name = relay.credential)),
            OwnServer("p", socks5 = proxy.copy(name = proxy.password)))
        fun storedName(server: OwnServer) = listOfNotNull(server.wg?.name, server.ovpn?.name, server.ss?.name, server.relay?.name, server.socks5?.name).single()
        val setup = Setup()
        for (server in normal) {
            assertEquals(storedName(server), server.name)
            val saved = Backup.contents(setup.copy(servers = listOf(server)), keys = false).servers.single()
            assertEquals(storedName(server), storedName(saved))
        }
        for (server in unsafe) {
            assertEquals(server.kind, server.name)
            val saved = Backup.contents(setup.copy(servers = listOf(server)), keys = false).servers.single()
            assertEquals(server.kind, storedName(saved))
        }
        // The name field cut a pasted key short.
        assertEquals("WireGuard", OwnServer("w", wg = wg.copy(name = key.take(40))).name)
        assertEquals("WireGuard", OwnServer("w", wg = wg.copy(name = "Work " + key.take(35))).name)
        val inline = "client\n<auth-user-pass>\nsomeone\nmockpass\n</auth-user-pass>"
        assertEquals("OpenVPN", OwnServer("o", ovpn = app.unbraid.data.OvpnProfile("My mockpass", inline)).name)
        assertEquals("For someone", OwnServer("o", ovpn = app.unbraid.data.OvpnProfile("For someone", inline)).name)
        // Two servers shown as "OpenVPN" stay two servers.
        val other = OwnServer("p", ovpn = ovpn.copy(name = "Other " + ovpn.password))
        assertFalse(OwnServer("o", ovpn = ovpn.copy(name = ovpn.password)).sameAs(other))
    }

    @Test fun formatThirteenBackupWithoutKeysRoundTripsByteForByte() {
        val setup = full().let { it.copy(version = 13, routes = it.routes + Route("nb", nbExit = "node", nbName = "Office mesh")) }
        val bytes = Backup.export(setup, "3.9.3", 0, keys = false)
        assertTrue("\"version\":13" in bytes.decodeToString())
        assertArrayEquals(bytes, Backup.export(Backup.read(bytes).setup, "3.9.3", 0, keys = false))
    }

    @Test fun shadowsocksUsesTheSameLabelOnTheServerAndRoute() {
        val old = ss.copy(name = "Oness://aes-256-gcm:pw@b.example:443#Two", plugin = "v2ray-plugin", pluginOpts = "tls;path=/one")
        val s = Setup(servers = listOf(OwnServer("s", ss = old)), routes = listOf(Route("r", own = "s", ss = old)), defaultRoute = "r")
        assertEquals("Shadowsocks", s.servers.single().name)
        assertEquals("Shadowsocks", s.routes.single().name)
        val picked = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap()) { null }
        assertEquals("Shadowsocks", picked.links.getValue("r").server.name)
        val saved = Backup.read(Backup.export(s, "3.9", 0, keys = false)).setup
        assertEquals("Shadowsocks", saved.servers.single().ss!!.name)
        assertEquals("Shadowsocks", saved.routes.single().ss!!.name)
        val first = old.copy(password = "", pluginOpts = null)
        val earlier = saved.copy(servers = listOf(saved.servers.single().copy(ss = first)), routes = listOf(saved.routes.single().copy(ss = first)))
        for (name in listOf("Shadowsocks", "Twoss://example")) {
            val second = old.copy(name = name, password = "other", pluginOpts = "tls;path=/two")
            val phone = saved.refilled("s", OwnServer("", ss = second))!!
            for (file in listOf(saved, earlier)) {
                val restored = phone.restoredFrom(file, null, 0, keys = false)!!
                assertTrue(restored.servers.single().keyless)
                assertTrue(restored.routes.single().keyless)
            }
        }
    }

    @Test fun shadowsocksAndWireguardRoundTrip() {
        assertEquals(ss, Manual.parseSs(Manual.ssLink(ss), ss.name))
        assertEquals(wg, WgConf.parse(WgConf.text(wg), wg.name))
        val r = SecureRandom()
        repeat(200) {
            val pw = String(CharArray(r.nextInt(30) + 1) { (r.nextInt(0x2FF) + 0x21).toChar() })
            val p = ss.copy(password = pw, pluginOpts = "obfs=tls;obfs-host=$it.example")
            assertEquals(pw, p, Manual.parseSs(Manual.ssLink(p), p.name))
        }
    }

    @Test fun amneziaSettingsStayWithTheKeys() {
        val headerKey = "D".repeat(42) + "E="
        val fields = "I1 = <b 0xcafefeed>\nH1 = 12345678-22222222\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 19\nHeaderProtectionKey = $headerKey"
        val peer = WgConf.parse(wgText.replace("[Peer]", "$fields\n[Peer]").replace(" = 15", " = 25-35"), wg.name)
        val server = OwnServer("s", wg = peer)
        val route = Route("r", wg = peer, own = "s")
        val phone = Setup(routes = listOf(route), defaultRoute = "r", servers = listOf(server), version = VERSION)
        assertEquals("AmneziaWG", server.kind)
        assertEquals("AmneziaWG", route.source)
        assertEquals(15, phone.copy(servers = emptyList()).stamped.version)
        assertEquals(15, Setup(servers = listOf(server)).stamped.version)
        assertEquals(15, Setup(home = Home(wg = peer)).stamped.version)
        val full = Backup.export(phone, "", 0)
        val read = Backup.read(full).setup
        assertEquals(peer, read.servers.single().wg)
        assertEquals(peer, read.routes.single().wg)
        assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"version\":15", "\"version\":14").toByteArray()) })
        assertEquals(Reason.Invalid, reason { Backup.read(String(full).replace("\"keys\":true", "\"keys\":false").toByteArray()) })
        val template = Backup.export(phone, "", 0, keys = false)
        assertFalse(String(template).contains(headerKey))
        assertFalse(String(template).contains("cafefeed"))
        assertFalse(String(template).contains("12345678-22222222"))
        val waiting = phone.restoredFrom(Backup.read(template).setup, null, 0, keys = false)!!
        assertTrue(waiting.servers.single().keyless && waiting.routes.single().keyless)
        assertEquals(15, Setup(routes = waiting.routes).stamped.version)
        assertEquals(15, Setup(servers = waiting.servers).stamped.version)
        assertEquals(15, Setup(home = Home(wg = waiting.servers.single().wg)).stamped.version)
        val dir = tmp.newFolder()
        assertTrue(Store(dir) { storeKey }.update { waiting })
        val reopened = Store(dir) { storeKey }.setup.value
        for (s in listOf(waiting, reopened, Backup.read(Backup.export(reopened, "", 0, keys = false)).setup,
            Backup.read(Backup.export(reopened, "", 0, keys = true)).setup)) {
            assertEquals("AmneziaWG", s.servers.single().kind)
            assertEquals("AmneziaWG", s.routes.single().source)
            assertTrue(s.servers.single().wg!!.amnezia.isEmpty())
            assertTrue(s.routes.single().wg!!.amnezia.isEmpty())
            assertEquals(15, s.stamped.version)
        }
        val older = String(template).replace("\"version\":15", "\"version\":14")
        assertEquals(Reason.Invalid, reason { Backup.read(older.toByteArray()) })
        val legacy = Backup.read(older.replace(",\"amnezia\":true", "").toByteArray()).setup
        assertEquals("WireGuard", legacy.servers.single().kind)
        assertTrue(legacy.routes.single().keyless)
        fun pick(s: Setup) = LinkPicker.pick(s, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
        assertTrue(pick(waiting).blocked["r"] is LinkPicker.KeyLeftOut)
        val ready = waiting.refilled("s", server)!!
        assertEquals(peer, ready.routes.single().wg)
        assertTrue("r" in pick(ready).links)
    }

    @Test fun wireGuardPeerAndItsContainersDoNotPrintKeys() {
        val preshared = "C".repeat(42) + "E="
        val header = "D".repeat(42) + "E="
        val hop = app.unbraid.data.SsHop("server.test", 443, "aes-256-gcm", "mock-hop-password")
        val vmess = app.unbraid.data.Vmess("server.test", 443, "mock-vmess-id")
        val peer = wg.copy(presharedKey = preshared, amnezia = mapOf("HeaderProtectionKey" to header), ss = hop, vmess = vmess)
        val route = Route("r", wg = peer, own = "s")
        val setup = Setup(routes = listOf(route), defaultRoute = "r", servers = listOf(OwnServer("s", wg = peer)), home = Home(wg = peer))
        assertEquals("WireGuard", wg.toString())
        assertEquals("AmneziaWG", peer.toString())
        for (printed in listOf(peer.toString(), route.toString(), setup.toString())) {
            for (secret in listOf(key, preshared, header, hop.password, vmess.uuid)) assertFalse(secret in printed)
        }
    }

    @Test fun sharedWireGuardTemplatesContainOnlyThePublicServerLabel() {
        val peer = wg.copy(address = listOf("10.123.0.4/32"), dns = listOf("10.123.0.1"), allowedIps = listOf("10.123.0.0/24"),
            mtu = 1392, keepalive = 17, junk = 9, presharedKey = key, vmess = app.unbraid.data.Vmess("private.invalid", 3456, "private-user"))
        val phone = Setup(routes = listOf(Route("r1", wg = peer, own = "s"), Route("r2", wg = peer, own = "s")),
            servers = listOf(OwnServer("s", wg = peer)), defaultRoute = DIRECT, profiles = listOf(Profile("Work", "r2")), version = VERSION)
        val first = Backup.export(phone, "3.2.2", 0, keys = false)
        val opened = Backup.read(first)
        val waiting = phone.restoredFrom(opened.setup, null, 0, opened.keys)!!
        for (bytes in listOf(first, Backup.export(waiting, "", 0, keys = false), Backup.export(waiting, "", 0, keys = true))) {
            val doc = kotlinx.serialization.json.Json.parseToJsonElement(String(bytes)) as kotlinx.serialization.json.JsonObject
            assertEquals("2", doc["format"].toString())
            val setup = doc["setup"] as kotlinx.serialization.json.JsonObject
            for (collection in listOf("servers", "routes")) for (item in setup[collection] as kotlinx.serialization.json.JsonArray) {
                val record = item as kotlinx.serialization.json.JsonObject
                val label = record["wgIdentity"] as kotlinx.serialization.json.JsonObject
                assertEquals(setOf("name", "endpoint", "publicKey"), label.keys)
                assertEquals(peer.endpoint, (label["endpoint"] as kotlinx.serialization.json.JsonPrimitive).content)
                assertEquals(peer.name, (label["name"] as kotlinx.serialization.json.JsonPrimitive).content)
                assertEquals(peer.publicKey, (label["publicKey"] as kotlinx.serialization.json.JsonPrimitive).content)
                assertEquals("null", record["wg"].toString())
            }
            for (hidden in listOf("10.123.", "private.invalid", "private-user", key)) assertFalse(String(bytes).contains(hidden))
        }
        assertTrue(waiting.servers.single().keyless && waiting.routes.all { it.keyless })
        assertEquals("r2", waiting.profiles.single().defaultRoute)
        val ready = waiting.refilled("s", OwnServer("", wg = wg))!!
        assertTrue(ready.routes.all { !it.keyless && it.wg == wg })
        assertEquals(wg, ready.servers.single().wg)
        assertEquals("r2", ready.profiles.single().defaultRoute)
    }

    @Test fun conflictingHistoricalWireGuardCopiesCannotBorrowLocalKeys() {
        val saved = wg.copy(privateKey = "", presharedKey = null)
        val incoming = Setup(routes = listOf(Route("r", wg = saved, own = "s", keyless = true),
            Route("q", wg = saved, own = "s", keyless = true)), servers = listOf(OwnServer("s", wg = saved, keyless = true)),
            defaultRoute = "r", profiles = listOf(Profile("Work", "q")), version = VERSION)
        val loose = Setup(routes = listOf(Route("r", wg = wg), Route("q", wg = wg)), defaultRoute = "r", version = VERSION)
        fun restored(here: Setup, file: Setup): Setup {
            val bytes = kotlinx.serialization.json.Json { encodeDefaults = true }.encodeToString(Backup.Contents.serializer(), Backup.Contents(format = 1, setup = file, keys = false)).toByteArray()
            return here.restoredFrom(Backup.read(bytes).setup, null, 0, keys = false)!!
        }
        assertFalse(restored(loose, incoming).servers.single().keyless)
        val shifted = incoming.copy(routes = incoming.routes.map { if (it.id == "q") it.copy(wg = saved.copy(dns = listOf("10.234.0.1"))) else it })
        val ambiguous = loose.copy(routes = loose.routes.map { if (it.id == "q") it.copy(wg = wg.copy(presharedKey = key)) else it })
        for (held in listOf(restored(loose, shifted), restored(ambiguous, incoming))) {
            assertTrue(held.servers.single().keyless)
            assertTrue(held.routes.all { it.keyless })
        }
        val local = loose.copy(servers = listOf(OwnServer("s", wg = wg)))
        assertTrue(restored(local, shifted).servers.single().keyless)
    }

    @Test fun missingLegacyWireGuardFieldsDoNotBecomeEvidenceForRefill() {
        val local = wg.copy(dns = emptyList(), keepalive = null, mtu = 1420)
        val here = Setup(routes = listOf(Route("r", wg = local, own = "s")), servers = listOf(OwnServer("s", wg = local)), defaultRoute = "r", version = VERSION)
        val file = legacyWgTemplate(here, local)
        val complete = kotlinx.serialization.json.Json { encodeDefaults = true }.encodeToString(Backup.Contents.serializer(), file)
        fun restored(text: String) = here.restoredFrom(Backup.read(text.toByteArray()).setup, null, 0, keys = false)!!
        assertFalse(restored(complete).servers.single().keyless)
        assertEquals(Reason.Invalid, reason { restored(complete.replaceFirst("\"format\":1", "\"format\":0")) })
        for (field in listOf("\"dns\":[]", "\"mtu\":1420", "\"keepalive\":null", "\"presharedKey\":null")) {
            val partial = complete.replace("$field,", "")
            assertFalse(complete == partial)
            assertTrue(restored(partial).servers.single().keyless)
            assertTrue(restored(partial).routes.single().keyless)
        }
    }

    @Test fun compactWireGuardKeepsThePreviousProfileSeparateAndRejectsConflictingLabels() {
        val here = Setup(routes = listOf(Route("r", wg = wg, own = "s")), servers = listOf(OwnServer("s", wg = wg)),
            defaultRoute = "r", version = VERSION)
        val compact = Backup.export(here, "", 0, false)
        val raw = String(compact)
        assertEquals(Reason.Invalid, reason { Backup.read(raw.replaceFirst("\"format\":2", "\"format\":1").toByteArray()) })
        assertEquals(Reason.Invalid, reason { Backup.read(raw.replaceFirst("\"keyless\":true", "\"keyless\":false").toByteArray()) })
        val read = Backup.read(compact)
        val kept = here.restoredFrom(read.setup, PREVIOUS, 0, read.keys)!!
        assertTrue(kept.route(kept.defaultRoute)!!.keyless)
        val prior = kept.route(kept.profiles.single().defaultRoute)!!
        assertFalse(prior.keyless)
        assertEquals(wg, prior.wg)
        assertFalse(kept.route(kept.defaultRoute)!!.own == prior.own)
        val stored = kotlinx.serialization.json.Json.encodeToString(Setup.serializer(), kept)
        val reopened = kotlinx.serialization.json.Json.decodeFromString(Setup.serializer(), stored)
        val mixed = Backup.read(Backup.export(reopened, "", 0, true))
        assertTrue(mixed.setup.route(mixed.setup.defaultRoute)!!.keyless)
        assertEquals(wg, mixed.setup.route(prior.id)!!.wg)
    }

    @Test fun withoutKeysNoSecretIsInTheFile() {
        val loose = full().let { it.copy(routes = it.routes + Route("w2", wg = wg.copy(name = "Loose"))) }
        val plain = Backup.export(loose, "", 0, keys = false)
        val text = plain.toString(Charsets.UTF_8)
        listOf(key, "user-secret", "pass-secret", "p@ss+w rd", "example.com", "BEGIN CERTIFICATE", "tskey-auth-SECRET").forEach { assertFalse(it, text.contains(it)) }
        val c = Backup.read(plain)
        assertFalse(c.keys)
        assertTrue(c.setup.servers.all { it.keyless })
        assertEquals(listOf("w1", "o1", "x1", "w2"), c.setup.routes.filter { it.keyless }.map { it.id })
        assertNull(c.setup.home.wg)
        // A route that had no own server gets one, to be given its config back through.
        assertTrue(c.setup.servers.single { it.id == c.setup.route("w2")!!.own }.keyless)
        // Their routes are blocked, never retried or run on the normal connection.
        val used = c.setup.copy(apps = c.setup.apps + mapOf("org.example.d" to "o1", "org.example.e" to "x1", "org.example.f" to "w2"))
        val p = LinkPicker.pick(used, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { Providers.get(it) }
        listOf("w1", "o1", "x1", "w2").forEach { assertTrue(it, p.blocked[it] is LinkPicker.KeyLeftOut) }
        // A route through a server still waiting for its config is blocked even if the route itself isn't marked.
        val unmarked = used.copy(routes = used.routes.map { if (it.id == "w1") it.copy(keyless = false) else it })
        assertTrue(LinkPicker.pick(unmarked, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { Providers.get(it) }.blocked["w1"] is LinkPicker.KeyLeftOut)
        assertTrue(Backup.hasSecrets(full())); assertFalse(Backup.hasSecrets(newSetup()))
        assertTrue(Backup.read(Backup.export(full(), "", 0)).keys)
    }

    @Test fun theKeysSwitchIsAlwaysShownAndSaysWhatItCanInclude() {
        // Provider routes only: nothing to include, so the switch is shown off and can't be turned on.
        val providersOnly = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands"))), defaultRoute = "nl", version = VERSION)
        val (none, noneText) = keysSwitch(Backup.hasSecrets(providersOnly), on = true)
        assertFalse(none); assertTrue(noneText, noneText.startsWith("You have no own servers"))
        // An own server: the switch works and keeps its on and off captions.
        val (some, offText) = keysSwitch(Backup.hasSecrets(full()), on = false)
        assertTrue(some); assertTrue(offText, offText.startsWith("Off:"))
        assertTrue(offText, "WireGuard and AmneziaWG configs and server links again, even on this phone" in offText)
        assertTrue(keysSwitch(true, on = true).second.contains("strong passphrase"))
        assertTrue(offText, "traffic on those routes is blocked" in offText)
        assertTrue("list addresses" in offText)
        assertTrue("list addresses" in noneText)
        assertTrue("lists and their rules" in BACKUP_HOLDS)
        // Provider sign-ins are never offered: the texts say so and never suggest they can be included.
        assertTrue(BACKUP_LEAVES.startsWith("Provider sign-ins are never saved"))
        assertFalse(BACKUP_HOLDS.contains("sign-in", ignoreCase = true))
    }

    @Test fun aServerSavedWithoutKeysWaitsForItsConfig() {
        val b = Backup.read(Backup.export(full(), "", 0, keys = false))
        val r = newSetup().restoredFrom(b.setup, null, 0, b.keys)!!
        Backup.valid(r)
        assertEquals(3, r.servers.count { it.keyless })
        val back = r.refilled("s1", OwnServer("", wg = wg.copy(name = "Renamed")))!!
        Backup.valid(back)
        assertEquals(wg.copy(name = "Renamed"), back.servers.single { it.id == "s1" }.wg)
        assertEquals(wg.copy(name = "Renamed"), back.route("w1")!!.wg)
        assertFalse(back.route("w1")!!.keyless)
        assertTrue(back.route("o1")!!.keyless)
        assertNull(back.refilled("s1", OwnServer("", wg = wg)))
        assertNull(back.refilled("gone", OwnServer("", wg = wg)))
    }

    @Test fun junkPacketsStayWithTheServerWithOrWithoutKeys() {
        val server = OwnServer("s", wg = wg, junkPackets = true)
        val phone = Setup(servers = listOf(server), routes = listOf(Route("r", wg = wg, own = "s")), defaultRoute = "r", version = VERSION)
        val dir = tmp.newFolder()
        assertTrue(Store(dir) { storeKey }.update { phone })
        val reopened = Store(dir) { storeKey }.setup.value
        for (keys in listOf(true, false)) {
            val bytes = Backup.export(reopened, "", 0, keys)
            val b = Backup.read(bytes)
            assertEquals(if (keys) 1 else 2, b.format)
            assertEquals(14, b.setup.stamped.version)
            assertEquals(Reason.Invalid, reason { Backup.read(String(bytes).replace("\"version\":14", "\"version\":13").toByteArray()) })
            val off = reopened.copy(servers = listOf(reopened.servers.single().copy(junkPackets = false)))
            assertEquals(2, Backup.read(Backup.export(off, "", 0, keys)).setup.stamped.version)
            val restored = newSetup().restoredFrom(b.setup, null, 0, b.keys)!!
            assertEquals(!keys, restored.servers.single().keyless)
            assertTrue(restored.servers.single().junkPackets)
            val ready = if (keys) restored else restored.refilled("s", OwnServer("", wg = wg.copy(name = "Renamed")))!!
            Backup.valid(ready)
            assertTrue(ready.servers.single().junkPackets)
            assertEquals(0, ready.route("r")!!.wg!!.junk)
            val picked = LinkPicker.pick(ready, emptyMap(), null, emptyMap(), emptyMap(), emptyMap(), offline = true) { null }
            assertEquals(5, (picked.links.getValue("r") as app.unbraid.data.WgLink).peer.junk)
            assertTrue(ready.importedServer("copy", OwnServer("", wg = WgConf.parse(wgText, "Copy"))).junkPackets)
            assertFalse(ready.importedServer("other", OwnServer("", wg = wg.copy(mtu = 1300))).junkPackets)
        }
        // An older file, saved with the switch off, still finds this phone's config.
        assertTrue(OwnServer("s", wg = wg.copy(privateKey = "", presharedKey = null), keyless = true).sameAs(server))
        assertFalse(OwnServer("", ovpn = ovpn).plainWireGuard)
        assertFalse(OwnServer("", ss = ss).plainWireGuard)
    }

    @Test fun historicalKeylessSettingsCanStillIdentifyAnExactLocalServer() {
        val here = full()
        val b = legacyWgTemplate(here, wg)
        val r = here.restoredFrom(b.setup, null, 0, b.keys)!!
        assertTrue(r.servers.none { it.keyless } && r.routes.none { it.keyless })
        assertEquals(here.servers, r.servers)
        assertEquals(here.route("w1"), r.route("w1"))
        assertEquals(here.home.wg, r.home.wg)
        Backup.valid(r)
        // A server that changed since is not taken for the same one.
        val moved = here.copy(servers = here.servers.map { if (it.id == "s1") it.copy(wg = wg.copy(endpoint = "203.0.113.9:51820")) else it })
        assertEquals(listOf("s1"), moved.restoredFrom(b.setup, null, 0, b.keys)!!.servers.filter { it.keyless }.map { it.id })
    }

    /** A Tailscale exit typed by its device's name is saved and restored as typed: it once kept the whole setup from being saved. */
    @Test fun anExitTypedByItsDevicesNameIsSaved() {
        for (name in listOf("nas", "Home-Mac_2", "nas.tail1234.ts.net")) {
            val s = Setup(routes = listOf(Route("nl", Location("nord", 153, "NL", "Netherlands")), Route("t", tsExit = name, tsName = name)),
                defaultRoute = "nl", apps = mapOf("org.a" to "t"), home = Home(tailscale = true))
            val c = Backup.read(Backup.export(s, "3.8.2", 0))
            assertEquals(name, c.setup.route("t")!!.tsExit)
            assertEquals("t", Setup().restoredFrom(c.setup, null, 0)!!.apps["org.a"])
        }
    }

    /** The profile in use is saved as it is now, not as it was when last switched to: its old default route may be gone. */
    @Test fun theProfileInUseIsSavedWithItsLatestChanges() {
        val nl = Route("nl", Location("nord", 153, "NL", "Netherlands")); val us = Route("us", Location("nord", 228, "US", "United States"))
        val s = Setup(routes = listOf(nl, us), defaultRoute = "nl", profiles = listOf(Profile("Work", "nl"), Profile("Home", "us")), profile = "Work")
        val edited = s.copy(routes = listOf(us), defaultRoute = "us", apps = mapOf("org.a" to "us"))
        val saved = Backup.valid(Backup.contents(edited)).profiles
        assertEquals(listOf("Work" to "us", "Home" to "us"), saved.map { it.name to it.defaultRoute })
        assertEquals(listOf(mapOf("org.a" to "us"), emptyMap()), saved.map { it.apps }) // the other profile stays as saved
    }

    @Test fun aFileSavedWithoutKeysMustHoldNone() {
        val s = Backup.read(Backup.export(full(), "", 0, keys = false)).setup
        assertEquals(Reason.Invalid, reason { Backup.valid(s.copy(servers = s.servers.map { if (it.id == "s1") it.copy(wg = it.wg!!.copy(privateKey = key)) else it })) })
        assertEquals(Reason.Invalid, reason { Backup.valid(s.copy(servers = s.servers.map { if (it.id == "s2") it.copy(ovpn = ovpn) else it })) })
        assertEquals(Reason.Invalid, reason { Backup.valid(s.copy(routes = s.routes.map { if (it.id == "w1") it.copy(keyless = false) else it })) })
        assertEquals(Reason.Invalid, reason { Backup.valid(s.copy(routes = s.routes.map { if (it.id == "nl") it.copy(keyless = true) else it })) })
    }
}

/** A format-one fixture built with the complete WireGuard fields earlier writers actually stored on both copies. */
internal fun legacyWgTemplate(s: Setup, peer: app.unbraid.data.WgPeer): Backup.Contents {
    val linked = Backup.contents(s, keys = false)
    val stripped = peer.copy(privateKey = "", presharedKey = null)
    val old = linked.copy(servers = linked.servers.map { if (it.wg != null) it.copy(wg = stripped) else it },
        routes = linked.routes.map { if (it.wg != null) it.copy(wg = stripped) else it })
    val bytes = kotlinx.serialization.json.Json { encodeDefaults = true }.encodeToString(Backup.Contents.serializer(),
        Backup.Contents(format = 1, app = "3.0.2", setup = old.stamped, keys = false)).toByteArray()
    return Backup.read(bytes)
}
