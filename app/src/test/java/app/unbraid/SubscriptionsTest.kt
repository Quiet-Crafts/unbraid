package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Http
import app.unbraid.data.Manual
import app.unbraid.data.PanelUsage
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Subscription
import app.unbraid.data.Subscriptions
import app.unbraid.data.WgPeer
import app.unbraid.data.restoredFrom
import app.unbraid.ui.ImportDraft
import app.unbraid.vpn.ListFetch
import app.unbraid.vpn.Redact
import java.net.URI
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class SubscriptionsTest {
    private val sub = Subscription("panel", "Panel", "https://panel.invalid/private-list?token=test", via = "nl", auto = true)
    private fun link(host: String, name: String = host) = "trojan://demo@$host.example:443#$name"
    private fun read(vararg links: String) = Subscriptions.ListRead(
        Manual.parseServers(links.joinToString("\n"), emptyList(), subscription = true), null, null, 12345L)
    private fun saved(vararg links: String) = Setup(subscriptions = listOf(sub), servers = read(*links).mapIndexed { i, line ->
        Subscriptions.member(line, sub.id).copy(id = "s$i")
    })
    private fun plan(s: Setup, vararg links: String) = Subscriptions.plan(s, s.subscriptions.single(), read(*links))

    @Test fun onlyAnAddressOffersToKeepAndUntickedLinksLeaveJustTheirDigest() {
        val d = ImportDraft()
        val lines = read(link("a"), link("b"))
        assertTrue(d.previewSubscription(sub.url!!))
        d.previewLinks(lines)
        assertTrue(d.keep)
        d.unticked = setOf(2)
        val prepare = d.prepareSelection(Setup())
        assertEquals("a", d.selectedLinks.single().name)
        d.keep = false
        val once = d.prepareSelection(Setup())()
        assertNull(once.second)
        assertNull(once.first.single().panel)
        d.clear()
        val (members, subscription) = prepare()
        val kept = checkNotNull(subscription)
        assertTrue(members.single().id.isNotBlank())
        assertEquals(Subscriptions.member(lines.first(), kept.id).copy(id = members.single().id), members.single())
        assertEquals(setOf(Subscriptions.digest(lines.last().server!!)), kept.ignored)
        assertEquals(sub.url, kept.url)
        d.previewLinks(lines)
        assertNull(d.prepareSelection(Setup())().second)
        val repeated = d.prepareSelection(Setup(servers = members))
        assertEquals("That server link is already saved", assertThrows(IllegalArgumentException::class.java) { repeated() }.message)
    }

    @Test fun panelNamesSurviveBothBackupModesAfterImportAndRefresh() {
        assertEquals("Trojan", saved(link("a", "de%E2%80%8Bmo")).servers.single().panel!!.name)
        val s = saved(link("a", "Pa%E2%80%8Bris"), link("b", "Paris"))
        val next = Subscriptions.apply(s, plan(s, link("a", "Ro%E2%80%8Bme"), link("b", "Paris")))
        for ((setup, label) in listOf(s to "Paris", next to "Rome")) for (keys in listOf(true, false)) {
            val servers = Backup.read(Backup.export(setup, "", 1, keys)).setup.servers
            assertEquals(listOf(label, "Paris 2"), servers.map { it.name })
            assertEquals(label, servers.first().panel!!.name)
            assertEquals(label, servers.first().panel!!.assigned)
        }
    }

    @Test fun generatedAndTruncatedNamesOnlyMatchByKey() {
        val prefix = "A".repeat(40)
        for ((a, b) in listOf(
            link("a", "") to link("b", ""),
            link("a", prefix + "1") to link("b", prefix + "2"),
            "ss://aes-128-gcm:demo@one.example:443" to "ss://aes-128-gcm:new@one.example:443",
        )) {
            val s = saved(a)
            val used = s.copy(routes = listOf(Route("r", own = "s0", relay = s.servers.single().relay, ss = s.servers.single().ss)))
            assertTrue(plan(used, a).changed.isEmpty())
            val next = plan(used, b)
            assertTrue(next.changed.isEmpty())
            assertEquals("s0", next.kept.single().id)
            assertNotEquals("s0", next.added.single().id)
        }
    }

    @Test fun restoreSharesOnlyWholeIdenticalSubscriptions() {
        val s = saved(link("a"), link("b"))
        val backup = Backup.read(Backup.export(s, "", 1, keys = true)).setup
        val same = s.restoredFrom(backup, "Old", 2)!!
        assertEquals(listOf(sub), same.subscriptions)
        assertEquals(s.servers, same.servers)
        val a = s.servers.first()
        val renamed = s.copy(servers = listOf(a.copy(relay = a.relay!!.copy(name = "Mine")), s.servers.last()))
        val merged = renamed.restoredFrom(backup, "Old", 2)!!
        val kept = merged.subscriptions.single { it.id != sub.id }
        assertEquals(listOf("Mine", "b"), merged.servers.filter { it.sub == kept.id }.map { it.name })
        assertEquals(s.servers, merged.servers.filter { it.sub == sub.id })
        val p = Subscriptions.plan(merged, sub, read(link("new", "a"), link("b")))
        assertEquals("s0", p.changed.single().id)
        assertTrue(p.removed.isEmpty() && p.kept.isEmpty())
    }

    @Test fun reorderAndPanelRenameRespectPersonalNames() {
        val s = saved(link("a", "One"), link("b", "Two"))
        val b = s.servers.last()
        val renamed = s.copy(servers = listOf(s.servers.first(), b.copy(relay = b.relay!!.copy(name = "Mine"))))
        val next = Subscriptions.apply(renamed, plan(renamed, link("b", "Paris"), link("a", "Oslo")))
        assertEquals(listOf("Oslo", "Mine"), next.servers.map { it.name })
        assertEquals(listOf("s0", "s1"), next.servers.map { it.id })
        assertEquals(12345L, next.subscriptions.single().refreshed)
        assertTrue(plan(next, link("a", "Oslo"), link("b", "Paris")).changed.isEmpty())
    }

    @Test fun twoLabelsTheSameAreNeverMatchedByTheirDisplayNumbers() {
        val a = link("a", "Paris")
        val b = link("b", "Paris")
        val s = saved(a, b)
        assertTrue(plan(s, b, a).changed.isEmpty())
        val p = plan(s, b, link("c", "Paris"))
        assertEquals(1, p.added.size)
        assertEquals("s0", p.removed.single().id)
        assertTrue(p.changed.isEmpty())
        assertEquals(listOf("Paris 2", "Paris"), Subscriptions.apply(s, p).servers.map { it.name })
        val other = Manual.parseServer(link("elsewhere", "Paris")).copy(id = "other")
        val retained = s.copy(servers = s.servers + other)
        assertEquals("Paris 3", plan(retained, b, link("c", "Paris")).added.single().name)
        val twoNew = plan(saved(a), link("c", "Paris"), link("d", "Paris"))
        assertEquals(2, twoNew.added.size)
        assertEquals(1, twoNew.removed.size)
    }

    @Test fun aPluginCannotBreakAnExitThroughTheRefreshedEntry() {
        val a = "ss://aes-128-gcm:demo@one.example:443"
        val s = saved("$a#Entry")
        val entry = Route("nl", own = "s0", ss = s.servers.single().ss)
        val peer = WgPeer("Work", "private", listOf("10.0.0.2/32"), "public", endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val exit = Route("x", wg = peer, via = entry.id)
        val setup = s.copy(routes = listOf(entry, exit))
        assertNull(setup.viaProblem(exit))
        assertEquals(1, plan(setup, a.replace("one", "two") + "#Entry").changed.size)
        val error = assertThrows(IllegalArgumentException::class.java) {
            plan(setup, "$a/?plugin=obfs-local%3Bobfs%3Dtls#Entry")
        }
        assertTrue("Work can't go through a Shadowsocks server with a plugin" in Redact.message(error, "Failed"))
    }

    @Test fun oneChangedKeyUpdatesEveryCopyAndKeepsSettingsAndSpare() {
        val before = saved(link("a", "One"), link("b"))
        val first = before.servers.first()
        val local = first.relay!!.withFingerprint("firefox").copy(name = "Mine", split = "fragment", mux = "smux")
        val s = before.copy(servers = listOf(first.copy(relay = local), before.servers.last()),
            routes = listOf(Route("r", relay = local, own = "s0", spare = "s1"), Route("x", relay = local, own = "s0", via = "r")))
        val p = plan(s, link("c", "One").replace("demo@", "changed@"), link("b"))
        assertEquals("s0", p.changed.single().id)
        val next = Subscriptions.apply(s, p)
        val expected = local.copy(server = "c.example", credential = "changed")
        assertEquals(expected, next.servers.first().relay)
        assertEquals(s.routes.map { it.copy(relay = expected) }, next.routes)
        assertThrows(IllegalArgumentException::class.java) { Subscriptions.apply(before, p) }
    }

    @Test fun uneditedAndKeylessMembersFollowPanelSettings() {
        fun config(mux: Boolean, fp: String) = """{"outbounds":[
            {"type":"trojan","tag":"One","server":"one.example","server_port":443,"password":"demo",
             "tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"$fp"}},"multiplex":{"enabled":$mux,"protocol":"smux"}},
            {"type":"shadowsocks","tag":"Two","server":"two.example","server_port":443,"method":"aes-128-gcm",
             "password":"demo","multiplex":{"enabled":$mux,"protocol":"smux"}}]}"""
        val off = config(false, "chrome")
        val on = config(true, "firefox")
        val start = saved(off)
        val next = Subscriptions.apply(start, plan(start, on))
        assertEquals(saved(on).servers, next.servers)
        assertTrue(plan(next, on).changed.isEmpty())
        assertEquals(start.servers, Subscriptions.apply(next, plan(next, off)).servers)
        val waiting = Backup.read(Backup.export(next, "", 1, keys = false)).setup
        assertEquals(next.servers, Subscriptions.apply(waiting, plan(waiting, on)).servers)
    }

    @Test fun aChangedTransportDropsOnlyIncompatibleLocalSettings() {
        val base = "vless://12345678-1234-4234-8234-123456789abc@one.example:443?"
        val s = saved(base + "security=tls#One")
        fun refreshed(fp: String, query: String): app.unbraid.data.RelayProfile {
            val a = s.servers.single()
            val local = a.relay!!.withFingerprint(fp).copy(split = "fragment", mux = "smux")
            return plan(s.copy(servers = listOf(a.copy(relay = local))), "$base$query#One").changed.single().relay!!
        }
        val vision = refreshed("firefox", "security=tls&flow=xtls-rprx-vision")
        assertEquals("firefox", vision.fingerprint)
        assertEquals("fragment", vision.split)
        assertNull(vision.mux)
        val reality = refreshed("firefox", "security=reality&pbk=${"A".repeat(43)}")
        assertEquals("firefox", reality.fingerprint)
        assertNull(reality.split)
        assertEquals("smux", reality.mux)
        val grpc = refreshed("android", "security=tls&type=grpc")
        assertEquals("chrome", grpc.fingerprint)
        assertEquals("fragment", grpc.split)
        assertEquals("smux", grpc.mux)
    }

    @Test fun ignoresUntickedAndKeepsBothMainAndSpareWhenGone() {
        val before = saved(link("a"), link("b"), link("c"))
        val ignored = Subscriptions.digest(Manual.parseServer(link("d")))
        val s = before.copy(routes = listOf(Route("r", relay = before.servers.first().relay, own = "s0", spare = "s1")),
            subscriptions = listOf(sub.copy(ignored = setOf(ignored))))
        val p = plan(s, link("d", "Renamed"), link("e"))
        assertEquals("e", p.added.single().name)
        assertEquals("c", p.removed.single().name)
        assertEquals(2, p.kept.size)
        val next = Subscriptions.apply(s, p)
        assertTrue(next.servers.take(2).all { it.panel?.gone == true })
        assertEquals(s.routes, next.routes)
        val back = Subscriptions.apply(next, plan(next, link("a"), link("e")))
        assertFalse(back.servers.first().panel!!.gone)
    }

    @Test fun unreadableRowsPreventAmbiguousLabelMatchesButKeepExactMatches() {
        val s = saved(link("a", "London"), link("b", "Paris"))
        for (unreadable in listOf("unknown://unsupported#London", "unknown://unsupported")) {
            val p = plan(s, unreadable, link("c", "London"), link("b", "Paris renamed"))
            assertEquals("s1", p.changed.single().id)
            assertEquals("London", p.added.single().panel!!.name)
            assertEquals(s.servers.first(), Subscriptions.apply(s, p).servers.first())
        }
    }

    @Test fun unsupportedRowsWithOtherLabelsStillAllowLabelMatches() {
        val s = saved(link("a", "London"))
        val p = plan(s, "unknown://unsupported#Paris", link("c", "London"))
        assertEquals("s0", p.changed.single().id)
        assertTrue(p.added.isEmpty())
    }

    @Test fun partialListCannotWithdrawAndGarbageCannotReplace() {
        val s = saved(link("a"), link("b"))
        val p = plan(s, "unknown://unsupported#Other", link("c", "a"), link("d"))
        assertTrue(p.partial)
        assertEquals(1, p.changed.size)
        assertEquals(1, p.added.size)
        assertEquals(3, Subscriptions.apply(s, p).servers.size)
        for (body in listOf("", "<html>error</html>", "unknown://unsupported", "<html>\n${link("a")}")) {
            assertThrows(IllegalArgumentException::class.java) { plan(s, body) }
        }
        val switched = plan(s, "anytls://example@a.example:443#a", link("b"))
        assertTrue(switched.changed.isEmpty())
        assertEquals(1, switched.added.size)
    }

    @Test fun aFailedAttemptAndAManualRefreshBothPostponeDailyRefresh() {
        val day = Subscriptions.DAY
        assertTrue(Subscriptions.due(sub, day * 2, day))
        assertFalse(Subscriptions.due(sub, day * 2 - 1, day))
        assertFalse(Subscriptions.due(sub.copy(refreshed = day + 1), day * 2, day))
        assertFalse(Subscriptions.due(sub.copy(auto = false), day * 2, 0))
        assertFalse(Subscriptions.due(sub.copy(url = null), day * 2, 0))
        assertFalse(Subscriptions.due(sub.copy(via = null), day * 2, 0))
        val s = saved(link("a")).tidy(setOf("nl"))
        assertNull(s.subscriptions.single().via)
        assertFalse(s.subscriptions.single().auto)
    }

    @Test fun onlyPlanHeadersBecomePlainText() {
        val encoded = Base64.getEncoder().encodeToString("Work".toByteArray())
        assertEquals("Work", Subscriptions.title("base64:$encoded"))
        assertEquals("Panel", Subscriptions.title(" Panel "))
        assertNull(Subscriptions.title("base64:!"))
        assertNull(Subscriptions.title("https://example.invalid/secret"))
        assertNull(Subscriptions.title("name\nCookie: demo"))
        assertNull(Subscriptions.usage("upload=-1;download=2"))
        assertNull(Subscriptions.usage("upload=${Long.MAX_VALUE};download=1"))
        assertNull(Subscriptions.usage("expire=tomorrow"))
        val usage = Subscriptions.usage("upload=1073741824; download=45097156608; total=107374182400; expire=0")
        assertEquals("43 of 100 GB used", usage!!.text())
        assertEquals(PanelUsage(null, null, 1800000000), Subscriptions.usage("expire=1800000000"))
        val response = ListFetch.Request(sub.url!!, null).read(("HTTP/1.1 200 OK\r\nProfile-Title: Work\r\n" +
            "Subscription-Userinfo: total=40\r\nLocation: https://example.invalid/\r\nContent-Length: 1\r\n\r\nx").byteInputStream())
        assertEquals("Work", response.title)
        assertEquals("total=40", response.userInfo)
    }

    @Test fun importKeepsPlanHeadersButNeverRequestsTheAddressInOne() = runBlocking {
        val original = Http.open
        var requests = 0
        try {
            Http.open = { url ->
                requests++
                object : FakeHttps(url, 200, link("a")) {
                    override fun getHeaderField(name: String?) = when (name) {
                        "profile-title" -> "Home"
                        "subscription-userinfo" -> "total=100"
                        "profile-web-page-url" -> "https://example.invalid"
                        else -> null
                    }
                }
            }
            val read = Manual.fetchSubscription(URI(sub.url!!), emptyList())
            assertEquals(1, requests)
            assertEquals("Home", read.title)
            assertEquals(100L, read.usage?.total)
        } finally { Http.open = original }
    }

    @Test fun theAddressNeedsKeysAndFormatTwenty() {
        val s = saved(link("a"))
        val full = Backup.export(s, "", 1)
        val restored = Backup.read(full).setup
        assertEquals(20, restored.version)
        assertEquals(sub, restored.subscriptions.single())
        assertEquals(sub.id, restored.servers.single().sub)
        assertFalse(s.toString().contains("private-list"))
        val notes = RestoreTraffic.check(Setup(), restored).joinToString { it.text }
        assertTrue("panel.invalid" in notes && "Daily refresh" in notes)
        assertFalse("private-list" in notes)
        val safe = Backup.export(s, "", 1, keys = false)
        assertFalse("private-list" in safe.decodeToString())
        val copy = Backup.read(safe).setup.subscriptions.single()
        assertNull(copy.url)
        assertFalse(copy.auto)
        assertEquals(sub.name, copy.name)
        assertThrows(Backup.Failed::class.java) { Backup.read(full.decodeToString().replace("\"version\":20", "\"version\":19").toByteArray()) }
        assertThrows(Backup.Failed::class.java) { Backup.read(full.decodeToString().replace("\"keys\":true", "\"keys\":false").toByteArray()) }
    }
}
