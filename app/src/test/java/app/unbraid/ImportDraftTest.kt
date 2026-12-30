package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.DIRECT
import app.unbraid.data.Http
import app.unbraid.data.ListRule
import app.unbraid.data.Manual
import app.unbraid.data.OvpnProfile
import app.unbraid.data.OwnServer
import app.unbraid.data.Profile
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.SsProfile
import app.unbraid.data.WgPeer
import app.unbraid.data.withoutSecrets
import app.unbraid.data.newSetup
import app.unbraid.ui.allowsLocalProxy
import app.unbraid.ui.allowsServerLink
import app.unbraid.ui.viaBlock
import app.unbraid.ui.AppInfo
import app.unbraid.ui.firstProxy
import app.unbraid.ui.ImportDraft
import app.unbraid.ui.decodeQr
import app.unbraid.ui.serverQr
import app.unbraid.ui.serversToImport
import app.unbraid.ui.unlessReplaced
import com.google.zxing.PlanarYUVLuminanceSource
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** An import whose parse is still running when its prompt is closed or replaced saves nothing and shows nothing. */
class ImportDraftTest {
    private fun run(between: (ImportDraft) -> Unit): Pair<ImportDraft, List<Result<String>>> {
        val d = ImportDraft().apply { previewWg(app.unbraid.data.WgIdentity("Office", "one.example:123", "public").waiting(), "pending") }
        val applied = mutableListOf<Result<String>>()
        val parsing = CompletableDeferred<Unit>()
        runBlocking {
            val job = launch { d.unlessReplaced({ parsing.await(); "parsed" }) { applied += it } }
            yield() // the parse is now waiting
            between(d)
            parsing.complete(Unit)
            job.join()
        }
        return d to applied
    }

    @Test fun closingThePreviewResetsTheDraft() {
        val d = ImportDraft()
        val link = "trojan://private-pass@server.example:443#private%20name"
        d.serverLink = link
        d.preview = Manual.parseRelay(link)
        d.name = d.preview!!.name
        d.clear()
        assertNull(d.serverLink)
        assertNull(d.preview)
        assertEquals("", d.name)
    }

    @Test fun previewingASubscriptionWaitsForATapBeforeAskingForTheList() = runBlocking {
        val original = Http.open
        var requests = 0
        val d = ImportDraft()
        val text = "https://panel.test:8443/private?key=private"
        val link = "trojan://test@one.test:443"
        Http.open = { url -> requests++; FakeHttps(url, 200, link) }
        try {
            d.serverLink = text
            assertTrue(d.previewSubscription(text))
            val address = checkNotNull(d.subscription)
            assertEquals("panel.test", address.host)
            assertEquals(0, requests)
            assertTrue(d.links.isEmpty())
            d.previewLinks(Manual.fetchSubscription(address, emptyList()))
            assertEquals(1, requests)
            assertEquals(listOf(Manual.parseServer(link)), d.selectedLinks)
            assertNull(d.subscription)
            d.clear()
            assertTrue(d.links.isEmpty())
            assertNull(d.serverLink)
            assertTrue(d.previewSubscription(text))
            d.clear()
            assertNull(d.subscription)
            assertEquals(1, requests)
        } finally { Http.open = original }
    }

    @Test fun anImportThatDropsTheSpareAsksOnceMore() {
        val d = ImportDraft()
        val server = Manual.parseServer("trojan://test@one.test:443#One")
        assertFalse(d.accepts(null, server, "Office will use One and lose its spare, Box."))
        assertEquals("Office will use One and lose its spare, Box.", d.warning)
        assertTrue(d.accepts(null, server, "Office will use One and lose its spare, Box."))
        assertTrue(d.accepts(null, server))
    }

    @Test fun oneShadowsocksLinkInABase64ListOpensItsOwnPrompt() {
        val link = "ss://YWVzLTI1Ni1nY206dGVzdA@one.test:8388#One"
        val list = java.util.Base64.getEncoder().encodeToString("$link\n".toByteArray())
        assertTrue(Manual.isSsLink(Manual.listText(list)))
        assertEquals("one.test", Manual.parseSs(Manual.listText(list).trim()).server)
        assertFalse(Manual.isSsLink(Manual.listText(java.util.Base64.getEncoder().encodeToString("$link\n$link".toByteArray()))))
    }

    /** Two links are a list whatever ends their lines: a lone carriage return counts for the list, so for the one-link check too. */
    @Test fun twoShadowsocksLinksAreAListWithAnyLineEnding() {
        val one = "ss://YWVzLTI1Ni1nY206dGVzdA@one.test:8388#One"
        val two = "ss://YWVzLTI1Ni1nY206dGVzdA@two.test:8388#Two"
        for (end in listOf("\n", "\r\n", "\r")) {
            assertFalse(Manual.isSsLink(Manual.listText("$one$end$two")))
            assertEquals(listOf("one.test", "two.test"), Manual.parseServers("$one$end$two", emptyList()).map { it.server?.ss?.server })
            assertTrue(Manual.isSsLink(Manual.listText("$one$end")))
        }
    }

    /** The fetch runs in the model's scope and only [ImportDraft.clear] stops it. */
    @Test fun aListIsFetchedOnceAndStopsWithItsPrompt() = runBlocking {
        val d = ImportDraft()
        val lines = Manual.parseServers("trojan://test@one.test:443\ntrojan://test@two.test:443", emptyList())
        val answer = kotlinx.coroutines.CompletableDeferred<List<Manual.ServerLine>>()
        var asked = 0
        d.getList(this) { asked++; answer.await() }
        val job = checkNotNull(d.fetching)
        d.getList(this) { asked++; lines }
        assertTrue(d.fetching === job)
        answer.complete(lines)
        job.join()
        assertEquals(1, asked)
        assertEquals(2, d.links.size)
        assertNull(d.fetching)
        // Closed while waiting: nothing arrives, and a new list can be asked for at once.
        d.clear()
        d.getList(this) { kotlinx.coroutines.awaitCancellation() }
        val stopped = checkNotNull(d.fetching)
        d.clear()
        d.getList(this) { throw IllegalArgumentException("why") }
        val next = checkNotNull(d.fetching)
        stopped.join(); next.join()
        assertTrue(stopped.isCancelled && d.links.isEmpty())
        assertEquals("why", d.error)
        assertNull(d.fetching)
    }

    @Test fun onlyNewServersStartTickedAndImportKeepsTheirOrder() {
        val saved = "trojan://test@saved.test:443"
        val setup = Setup(servers = listOf(Manual.parseServer(saved).copy(id = "s")))
        val links = listOf("one", "two", "three").map { "trojan://test@$it.test:443#$it" }
        val text = (listOf(saved, "bad") + links + links.first()).joinToString("\n")
        val d = ImportDraft()
        d.serverLink = text
        d.previewLinks(Manual.parseServers(text, setup.servers))
        assertEquals(listOf(false, false, true, true, true, false), d.links.map(d::ticked))
        d.unticked = setOf(3)
        val added = setup.serversToImport(d.selectedLinks)
        assertEquals(listOf("two", "three"), added.map { it.name })
        assertTrue(added.all { it.id.isNotBlank() && it.id != "s" })
        assertEquals(2, added.map { it.id }.distinct().size)
        d.unticked = setOf(3, 4, 5)
        assertTrue(d.selectedLinks.isEmpty())
        d.clear()
        assertNull(d.serverLink)
        assertTrue(d.links.isEmpty() && d.unticked.isEmpty())
    }

    @Test fun importRefusesARepeatedServerEvenUnderADifferentName() {
        val link = "trojan://test@server.test:443"
        val first = Manual.parseServer("$link#One")
        val again = Manual.parseServer("$link?insecure=0#Two")
        val saved = Setup(servers = listOf(first))
        val why = "That server link is already saved"
        assertEquals(why, runCatching { saved.serversToImport(listOf(again)) }.exceptionOrNull()?.message)
        assertEquals(why, runCatching { Setup().serversToImport(listOf(first, again)) }.exceptionOrNull()?.message)
    }

    @Test fun oneProblemRowStaysDisabledUnlessRefillingAServer() {
        val config = """{"outbounds":[{"type":"trojan","server":"one.example","server_port":443,
            "password":"demo","tls":{"enabled":true,"server_name":"fake_ip_for_sub_link"}}]}"""
        val d = ImportDraft()
        val note = Manual.parseServers(config, emptyList())
        assertTrue(note.single().server != null)
        assertNull(d.previewServers(note))
        assertEquals("Hiddify's note about your plan, not a server", d.links.single().problem)
        assertTrue(d.selectedLinks.isEmpty())
        d.clear()
        val plain = config.replace("fake_ip_for_sub_link", "one.example")
        val server = checkNotNull(d.previewServers(Manual.parseServers(plain, emptyList())))
        val duplicate = Manual.parseServers(plain, listOf(server))
        assertNull(d.previewServers(duplicate))
        assertEquals("Already saved", d.links.single().problem)
        d.clear()
        d.refill = "s"
        assertEquals(server, d.previewServers(duplicate))
        assertTrue(d.links.isEmpty())
    }

    @Test fun restoringShadowsocksAcceptsASingleServerFromAConfig() {
        val outbound = """{"type":"shadowsocks","server":"one.example","server_port":443,
            "method":"aes-256-gcm","password":"demo"}"""
        val one = Manual.parseServers("""{"outbounds":[$outbound]}""", emptyList())
        val draft = ImportDraft()
        assertNull(draft.previewServers(one))
        assertEquals(one, draft.links)
        draft.clear()
        draft.refill = "s"
        assertEquals(one.single().server, draft.previewServers(one))
        assertTrue(draft.links.isEmpty())
        val two = Manual.parseServers("""{"outbounds":[$outbound,${outbound.replace("one.example", "two.example")}]}""", emptyList())
        assertEquals("Use one link or config to restore this server.", runCatching { draft.previewServers(two) }.exceptionOrNull()?.message)
    }

    @Test fun restoringOneServerRefusesAList() {
        val d = ImportDraft()
        d.refill = "s"
        val lines = Manual.parseServers("trojan://test@one.test:443\ntrojan://test@two.test:443", emptyList())
        assertEquals("Use one link or config to restore this server.", runCatching { d.previewLinks(lines) }.exceptionOrNull()?.message)
        assertTrue(d.links.isEmpty())
        assertTrue(d.previewSubscription("https://panel.test/private"))
        assertEquals("Use one link or config to restore this server.", d.error)
        assertNull(d.subscription)
    }

    @Test fun wireGuardPreviewReplacesTheInputAndKeepsAFileOrRefillName() {
        val peer = WgPeer("", "client", emptyList(), "public", null, "one.example:123", emptyList())
        val d = ImportDraft()
        d.serverLink = "pending"
        d.previewWg(peer, "pending")
        assertNull(d.serverLink)
        assertEquals(peer, d.wg)
        assertEquals("pending", d.clip)
        assertEquals("one.example", d.name)
        d.clear()
        d.name = "Office"
        d.previewWg(peer, "pending")
        assertEquals("Office", d.name)
    }

    @Test fun dismissedPromptGetsNoResult() {
        val (d, applied) = run { it.clear() }
        assertTrue(applied.isEmpty())
        assertNull(d.wg)
        assertNull(d.clip)
    }

    @Test fun wireGuardRefillConfirmsChangesToEitherServerDetail() {
        val peer = WgPeer("Office", "client", emptyList(), "public-A", "shared", "one.example:123", emptyList())
        val saved = OwnServer("s", wg = peer).withoutSecrets()
        val draft = ImportDraft()
        assertTrue(draft.accepts(saved, OwnServer("", wg = peer.copy(name = "Renamed", privateKey = "other"))))
        assertNull(draft.warning)
        for (replacement in listOf(peer.copy(endpoint = "two.example:123"), peer.copy(publicKey = "public-B"),
                peer.copy(endpoint = "two.example:123", publicKey = "public-B"))) {
            val next = OwnServer("", wg = replacement)
            assertFalse(draft.accepts(saved, next))
            val notice = draft.warning!!
            assertTrue("Office" in notice && peer.endpoint in notice && replacement.endpoint in notice)
            if (peer.publicKey != replacement.publicKey) assertTrue(peer.publicKey in notice && replacement.publicKey in notice)
            assertFalse("client" in notice || "shared" in notice)
            assertTrue(draft.accepts(saved, next))
        }
        draft.clear()
        assertNull(draft.warning)
    }

    @Test fun wireGuardRefillNamesAmneziaAndConfirmsEitherProtocolChange() {
        val peer = WgPeer("Office", "client", emptyList(), "public-A", "shared", "one.example:123", emptyList())
        val plain = OwnServer("s", wg = peer)
        val awg = plain.copy(wg = peer.copy(amnezia = mapOf("Jc" to "0")))
        val saved = awg.withoutSecrets()
        val draft = ImportDraft()
        assertTrue(draft.accepts(saved, awg))
        assertFalse(draft.accepts(saved, awg.copy(wg = awg.wg!!.copy(publicKey = "public-B"))))
        assertTrue("AmneziaWG public key" in draft.warning!!)
        for ((old, next) in listOf(plain to awg, awg to plain)) {
            draft.clear()
            val waiting = old.withoutSecrets()
            assertFalse(draft.accepts(waiting, next))
            assertTrue("from ${old.kind} to ${next.kind}" in draft.warning!!)
            assertTrue(draft.accepts(waiting, next))
        }
        draft.clear()
        assertFalse(draft.accepts(saved, plain.copy(wg = peer.copy(publicKey = "public-B", endpoint = "two.example:123"))))
        val warning = draft.warning!!
        for (part in listOf("AmneziaWG", "WireGuard", "one.example", "two.example", "public-A", "public-B")) assertTrue(part in warning)
    }

    @Test fun shadowsocksRefillConfirmsTheAddressAndAnyCipherWarningTogether() {
        val ss = SsProfile("Office", "one.example", 123, "aes-256-gcm", "login")
        val saved = OwnServer("s", ss = ss).withoutSecrets()
        val draft = ImportDraft()
        assertTrue(draft.accepts(saved, OwnServer("", ss = ss)))
        val moved = OwnServer("", ss = ss.copy(port = 456, method = "aes-256-cfb"))
        assertFalse(draft.accepts(saved, moved))
        val notice = draft.warning!!
        assertTrue("one.example:123" in notice && "one.example:456" in notice)
        assertTrue("Weak security" in notice && "login" !in notice)
        assertTrue(draft.accepts(saved, moved))
        assertFalse(draft.accepts(saved, OwnServer("", ss = ss.copy(server = "two.example"))))
    }

    @Test fun openVpnRefillShowsTheSavedNameAndIncomingHosts() {
        val profile = OvpnProfile("Office", "remote one.example 443\nremote two.example\nremote three.example\nremote four.example\nremote five.example\nremote-cert-tls server", "user", "login")
        val saved = OwnServer("s", ovpn = profile).withoutSecrets()
        val next = OwnServer("", ovpn = profile.copy(name = "New"))
        val draft = ImportDraft()
        assertTrue(draft.accepts(null, next))
        assertFalse(draft.accepts(saved, next))
        val notice = draft.warning!!
        assertTrue("Office" in notice && "one.example" in notice && "five.example" in notice)
        assertFalse("user" in notice || "login" in notice)
        assertTrue(draft.accepts(saved, next))
    }

    @Test fun serverLinksAreOfferedAtNeitherEndOfVia() {
        val s = Setup(routes = listOf(Route("exit", via = "entry"), Route("entry"), Route("free")), defaultRoute = "free")
        for (target in listOf("", "default", "app:org.example.browser", "free")) assertTrue(s.allowsServerLink(target))
        assertFalse(s.allowsServerLink("entry"))
        assertFalse(s.allowsServerLink("exit"))
    }

    @Test fun aBlockedServerLinkNamesTheRoutesToChange() {
        fun route(id: String, name: String, via: String? = null) = Route(id, app.unbraid.data.Location(country = name), via = via)
        val s = Setup(routes = listOf(route("exit", "Oslo", "entry"), route("entry", "Paris"), route("free", "Rome")), defaultRoute = "free")
        assertEquals("Change Via on Oslo to use these", s.viaBlock("entry")!!.line)
        assertEquals("Oslo connects through Paris. To use these servers, change Via on Oslo.", s.viaBlock("entry")!!.full)
        assertEquals("Set Via to Straight to the server", s.viaBlock("exit")!!.line)
        assertEquals("Oslo connects through Paris. To use these servers, choose Straight to the server under Via.", s.viaBlock("exit")!!.full)
        val two = s.copy(routes = s.routes + route("other", "Bern", "entry"))
        assertEquals("Change Via on Oslo and Bern to use these", two.viaBlock("entry")!!.line)
        assertEquals("Oslo and Bern connect through Paris. To use these servers, change Via on each.", two.viaBlock("entry")!!.full)
        assertEquals(null, s.viaBlock("free"))
        assertTrue("removed" in s.copy(routes = s.routes.filter { it.id != "entry" }).viaBlock("exit")!!.full)
    }

    @Test fun importOffersLocalProxyForAppsAndTheDefaultButNeverWebsitesListsOrVia() {
        val route = Route("own")
        val other = Route("other")
        val s = Setup(routes = listOf(route, other), defaultRoute = other.id)
        for (target in listOf(null, "", "default", "app:org.example.browser", route.id, other.id)) assertTrue(s.allowsLocalProxy(target))
        for (target in listOf("gone")) assertFalse(s.allowsLocalProxy(target))
        assertFalse(s.allowsLocalProxy("app:org.example.proxy", "org.example.proxy"))
        assertTrue(s.copy(profiles = listOf(Profile("Travel", route.id))).allowsLocalProxy(route.id))
        assertFalse(s.copy(profiles = listOf(Profile("Travel", DIRECT, sites = mapOf("example.org" to route.id)))).allowsLocalProxy(route.id))
        val rule = ListRule("news", route.id)
        assertFalse(s.copy(rules = listOf(rule)).allowsLocalProxy(route.id))
        val travel = Profile("Travel", DIRECT, rules = listOf(rule.copy(on = false)))
        assertFalse(s.copy(profiles = listOf(travel)).allowsLocalProxy(route.id))
        assertTrue(s.copy(profiles = listOf(travel)).allowsLocalProxy(other.id))
        // The profile in use counts as it is now, not as it was last saved.
        assertTrue(s.copy(profile = "Travel", profiles = listOf(travel)).allowsLocalProxy(route.id))
        assertFalse(s.copy(routes = listOf(route.copy(via = other.id), other)).allowsLocalProxy(route.id))
        assertFalse(s.copy(routes = listOf(route, other.copy(via = route.id))).allowsLocalProxy(route.id))
    }

    @Test fun firstProxyIsOfferedOnlyFromTheSignedOutChooser() {
        val d = ImportDraft()
        val fresh = newSetup()
        for (target in listOf(null, "app:org.example.browser", "default", fresh.defaultRoute)) {
            d.proxyTarget = target
            assertFalse(d.firstProxy(fresh, signedIn = false, hasAccounts = false))
        }
        d.proxyTarget = ""
        assertTrue(d.firstProxy(fresh, signedIn = false, hasAccounts = false))
        assertFalse(d.firstProxy(fresh, signedIn = true, hasAccounts = false))
        assertFalse(d.firstProxy(fresh, signedIn = false, hasAccounts = true))
        d.proxyProfile = "Travel"
        assertFalse(d.firstProxy(fresh, false, false))
        d.proxyProfile = null
        d.proxyRefill = OwnServer("p")
        assertFalse(d.firstProxy(fresh, false, false))
    }

    @Test fun anotherProxyAppNeverGetsTheLoginTypedForTheFirst() {
        val pin = "aa".repeat(32)
        val first = app.unbraid.ui.AppInfo("org.example.proxy", "Proxy", false, 1, app.unbraid.data.AppIdentity(pin, emptySet()))
        val d = ImportDraft().apply { proxyChoice(first); user = "local"; pass = "private" }
        d.proxyChoice(first)
        assertEquals("private", d.pass)
        for (other in listOf(first.copy(pkg = "org.example.other"), first.copy(identity = app.unbraid.data.AppIdentity("bb".repeat(32), emptySet())))) {
            d.user = "local"; d.pass = "private"
            d.proxyChoice(other)
            assertEquals("", d.user + d.pass)
        }
    }

    @Test fun choosingTheSavedAppAgainKeepsItsLoginAndAnEditDropsACheck() {
        val pin = "aa".repeat(32)
        val saved = app.unbraid.data.Socks5Profile("Proxy", "127.0.0.1", 1080, "org.example.proxy", pin, "local", "private")
        val item = app.unbraid.ui.AppInfo(saved.packageName, "Proxy", false, 1, app.unbraid.data.AppIdentity(pin, emptySet()))
        val d = ImportDraft().apply { proxyRefill = app.unbraid.data.OwnServer("p", socks5 = saved); user = "local"; pass = "private" }
        d.proxyChoice(item)
        assertEquals("private", d.pass)
        val started = d.generation
        d.proxyChecking = true
        d.proxyEdited()
        assertFalse(d.proxyChecking)
        assertTrue(d.generation > started)
    }

    @Test fun pastingReplacesTheWholeLoginAndDropsAnEarlierPortCheck() {
        val app = AppInfo("org.example.proxy", "Harbor", false, 1, AppIdentity("aa".repeat(32), emptySet()))
        val link = " socks5://local:marker@127.0.0.1:1080/\n"
        val d = ImportDraft()
        assertFalse(d.pasteProxy(link))
        d.proxyChoice(app)
        d.proxyChecking = true
        val applied = runBlocking { d.unlessReplaced({ d.pasteProxy(link) }) { error("stale check") } }
        assertFalse(applied)
        assertFalse(d.proxyChecking)
        assertEquals(app, d.proxyApp)
        assertEquals(listOf("1080", "local", "marker"), listOf(d.port, d.user, d.pass))
        assertEquals("✓ Details filled for Harbor. Check the port and login.", d.proxyFeedback)
        d.resetProxyCheck()
        assertEquals(link, d.proxyClip)
        d.proxySilent = true
        for (invalid in listOf(null, "socks5://:marker@127.0.0.1:80")) {
            assertFalse(d.pasteProxy(invalid))
            assertFalse("marker" in d.proxyFeedback.orEmpty())
            assertEquals(listOf("1080", "local", "marker"), listOf(d.port, d.user, d.pass))
            assertTrue(d.proxySilent)
            assertEquals(link, d.proxyClip)
        }
        assertTrue(d.pasteProxy("socks5://127.0.0.1:9000"))
        assertFalse(d.proxySilent)
        assertEquals(listOf("9000", "", ""), listOf(d.port, d.user, d.pass))
        assertEquals("✓ Details filled for Harbor. No login in this link.", d.proxyFeedback)
        d.proxyEdited()
        assertNull(d.proxyClip)
        assertNull(d.proxyFeedback)
    }

    @Test fun changingAPastedPortLeavesASeparatelyCopiedPasswordAlone() {
        val app = AppInfo("org.example.proxy", "Harbor", false, 1, AppIdentity("aa".repeat(32), emptySet()))
        val d = ImportDraft().apply { proxyChoice(app) }
        val link = "socks5://local:marker@127.0.0.1:1080"
        assertTrue(d.pasteProxy(link))
        val copied = d.pass
        d.port = "1081"
        d.proxyEdited()
        d.resetProxyCheck()
        assertEquals(copied, d.pass)
        assertNull(d.proxyClip)
        assertNull(d.manualProxyPassword)
        assertTrue(d.pasteProxy(link))
        assertEquals(link, d.proxyClip)
        assertNull(d.manualProxyPassword)

        d.clear()
        d.proxyChoice(app)
        d.pass = copied
        d.proxyEdited()
        assertFalse(d.pasteProxy("invalid"))
        assertEquals(copied, d.manualProxyPassword)
    }

    @Test fun pastedLinkStaysOnlyWithTheSameAppAndSignerUntilDismissed() {
        val app = AppInfo("org.example.proxy", "Harbor", false, 1, AppIdentity("aa".repeat(32), emptySet()))
        val link = "socks5://local:marker@127.0.0.1:1080"
        for (other in listOf(null, app.copy(pkg = "org.example.other"), app.copy(identity = AppIdentity("bb".repeat(32), emptySet())))) {
            val d = ImportDraft().apply { proxyChoice(app); pasteProxy(link) }
            d.proxyChoice(app)
            assertEquals(link, d.proxyClip)
            if (other == null) d.clear() else d.proxyChoice(other)
            assertNull(d.proxyClip)
            assertEquals("", d.user + d.pass)
        }
    }

    @Test fun cancellingLocalProxyEntryDiscardsCredentialsAndSelection() {
        val d = ImportDraft().apply { socksOpen = true; port = "1080"; user = "local"; pass = "private"; siteList = "example.com" }
        d.clear()
        assertEquals("example.com", d.siteList) // its own sheet: opening a profile from a tile doesn't erase it
        assertFalse(d.socksOpen)
        assertNull(d.proxyApp)
        assertEquals("", d.port)
        assertEquals("", d.user)
        assertEquals("", d.pass)
    }

    @Test fun replacedPromptKeepsTheNewOne() {
        val (d, applied) = run { it.clear(); it.link = "" }
        assertTrue(applied.isEmpty())
        assertEquals("", d.link) // the new Shadowsocks prompt is not cleared by the old import
        assertNull(d.error)
    }

    @Test fun anOpenPromptGetsItsResultOrError() {
        val (_, applied) = run { it.name = "edited" }
        assertEquals("parsed", applied.single().getOrThrow())
        val d = ImportDraft()
        var failure: Throwable? = null
        val ran = runBlocking { d.unlessReplaced<String>({ throw IllegalArgumentException("bad") }) { failure = it.exceptionOrNull() } }
        assertTrue(ran)
        assertEquals("bad", failure?.message)
        assertFalse(runBlocking { d.unlessReplaced({ d.clear(); "late" }) { failure = null } })
    }
    @Test fun aNewCameraCaptureCannotChangeAnEarlierOpenPicture() {
        val cache = java.nio.file.Files.createTempDirectory("camera-scan").toFile()
        val context = object : android.content.ContextWrapper(null) { override fun getCacheDir() = cache }
        try {
            val first = app.unbraid.ui.qrPhoto(context)
            first.parentFile!!.mkdirs()
            first.writeBytes(byteArrayOf(42))
            first.inputStream().use { earlier ->
                val next = app.unbraid.ui.qrPhoto(context)
                next.writeBytes(byteArrayOf(99))
                assertEquals(42, earlier.read())
                org.junit.Assert.assertArrayEquals(byteArrayOf(99), next.readBytes())
                assertEquals(1, next.parentFile!!.listFiles()!!.size)
            }
        } finally { cache.deleteRecursively() }
    }

    private fun scan(server: OwnServer): String {
        val code = serverQr(server)
        val n = code.width
        for (i in 0 until n) for (j in 0..3) {
            assertFalse(code[i, j] || code[i, n - j - 1] || code[j, i] || code[n - j - 1, i])
        }
        val side = 4 * n
        val grey = ByteArray(side * side) { (if (code[it % side / 4, it / side / 4]) 0 else 255).toByte() }
        return checkNotNull(decodeQr(PlanarYUVLuminanceSource(grey, side, side, 0, 0, side, side, false)))
    }

    @Test fun aLongRealityLinkCanBeScannedWithItsNameAndSettings() {
        val host = ("a".repeat(60) + ".").repeat(4) + "node.test"
        val id = "12345678-1234-4234-8234-1234567890ab"
        val link = "vless://$id@$host:65535?encryption=none&security=reality&type=grpc&sni=$host&fp=firefox" +
            "&pbk=${"a".repeat(42)}A&sid=0123456789abcdef&authority=$host%3A65535&mode=gun&alpn=h2%2Chttp%2F1.1" +
            "&serviceName=${"a".repeat(128)}#${"東京".repeat(20)}"
        val server = Manual.parseServer(link)
        assertEquals(server, Manual.parseServers(scan(server), emptyList()).single().server)
    }

    @Test fun tuicQrKeepsThePasswordSeparateFromTheUuid() {
        val server = Manual.parseServer("tuic://12345678-1234-4234-8234-1234567890ab:p%3A%40%2B@server.example:8443?alpn=h3#Work")
        assertEquals(server, Manual.parseServer(scan(server)))
    }

    @Test fun aShadowsocksCodeKeepsThePluginAndPassword() {
        val ss = Manual.parseSs("ss://aes-128-gcm:p%40ss@server.test:443/?plugin=obfs-local%3Bobfs%3Dtls#Office")
        assertTrue(ss == Manual.parseSs(scan(OwnServer("s", ss = ss))))
    }

    @Test fun aLinkTooLongForOneQrCodeIsRefusedWithoutShowingIt() {
        val server = Manual.parseServer("trojan://private-pass@server.test:443?type=ws&path=/${"x".repeat(3500)}")
        val error = runCatching { serverQr(server) }.exceptionOrNull()
        assertEquals("This server link is too long for one QR code.", error?.message)
    }

    @Test fun qrSnapshotsUseOneBoundedCopyAndLeaveNoNamedContents() {
        val cache = java.nio.file.Files.createTempDirectory("qr-snapshot").toFile()
        try {
            val data = byteArrayOf(1, 2, 3, 4)
            val input = object : java.io.ByteArrayInputStream(data) { override fun available() = 0 }
            val second = app.unbraid.ui.qrSnapshot(cache, input, data.size) { copy ->
                assertTrue(cache.list().orEmpty().isEmpty())
                assertEquals(1, copy.read())
                data[0] = 42 // the source changes after the first pass
                copy.seek(0)
                copy.read()
            }
            assertEquals(1, second)
            val over = java.io.ByteArrayInputStream(ByteArray(64))
            assertNull(app.unbraid.ui.qrSnapshot(cache, over, 4) { error("oversized image reached the decoder") })
            assertEquals(59, over.available())
            val refused = runCatching { app.unbraid.ui.qrSnapshot(cache, data.inputStream(), 4) { error("decode failed") } }
            assertTrue(refused.isFailure)
            assertTrue(cache.list().orEmpty().isEmpty())
        } finally { cache.deleteRecursively() }
    }

    @Test fun qrPhotosAreSampledInBothOrientationsBeforeAllocatingPixels() {
        for ((width, height, factor) in listOf(Triple(2000, 2000, 1), Triple(4032, 3024, 4),
                Triple(3024, 4032, 4), Triple(4001, 20, 4), Triple(8000, 6000, 4), Triple(16320, 12240, 16))) {
            assertEquals(factor, app.unbraid.ui.qrSample(width, height))
        }
        assertNull(app.unbraid.ui.qrSample(-1, 1000))
        assertNull(app.unbraid.ui.qrSample(Int.MAX_VALUE, 1))
        assertNull(app.unbraid.ui.qrSample(16384, 16384))
        assertEquals(4_000_000, app.unbraid.ui.qrPixelCount(2000, 2000))
        assertNull(app.unbraid.ui.qrPixelCount(2001, 1))
        assertNull(app.unbraid.ui.qrPixelCount(0, 100))
        assertNull(app.unbraid.ui.qrPixelCount(65536, 65536))
    }
}
