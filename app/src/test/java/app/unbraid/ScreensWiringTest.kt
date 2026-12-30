package app.unbraid

import app.unbraid.data.takeGraphemes
import app.unbraid.ui.powerStep
import app.unbraid.vpn.VpnState.Phase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Wiring of screens that unit tests can't run: checked in the source. */
class ScreensWiringTest {
    private fun src(p: String) = java.io.File("src/main/java/app/unbraid/$p").readText()

    @Test fun onlySuccessfulPreparationLetsTheVpnStart() {
        val check = src("vpn/UnbraidVpn.kt").substringAfter("fun Context.vpnReady(").substringBefore("\n}")
        assertTrue("try { VpnService.prepare(this) } catch (_: IllegalStateException)" in check)
        assertTrue("blocked()\n        return false" in check)
        assertTrue("if (question == null) return true\n    ask(question)\n    return false" in check)
        for (page in listOf("MainActivity.kt", "ui/ConnectActivity.kt", "vpn/Tile.kt", "vpn/ProfileTile.kt")) {
            val text = src(page)
            assertFalse("VpnService.prepare(" in text)
            assertTrue("vpnReady(" in text && "vpnBlocked()" in text)
        }
    }

    @Test fun aMissingVpnPermissionScreenStopsBothConnectActions() {
        val main = src("MainActivity.kt")
        assertTrue("openSystemScreen(NO_VPN_SCREEN) { vpnConsent.launch(intent) }" in main && "if (ready) ui.connect()" in main)
        val tap = src("ui/ConnectActivity.kt")
        assertTrue("if (!openSystemScreen(NO_VPN_SCREEN) { consent.launch(intent) }) finish()" in tap)
        assertTrue("if (ready) { UnbraidVpn.start(this); finish() }" in tap)
    }

    @Test fun serverAndRouteNamesKeepWholeCharacters() {
        val office = "Office WireGuard – Amsterdam gateway 1 🏢"
        assertTrue(office.takeGraphemes(40) == office)
        for (number in listOf("01", "02")) {
            val name = "🇳🇱 Amsterdam · premium · Netherlands #$number"
            assertTrue(name.takeGraphemes(40) == name)
        }
    }

    @Test fun vpnNoteCoversHotspotDevices() {
        assertTrue(app.unbraid.ui.VPN_SCOPE.endsWith("Devices on your hotspot usually need their own VPN."))
    }

    @Test fun proxyEntriesExplainAndroidBlockingBeforeChoosingAnApp() {
        assertTrue("not with Android's blocking" in app.unbraid.ui.PROXY_LIMIT)
        assertTrue("Triple(\"Proxy server\", PROXY_ABOUT)" in src("ui/SettingsScreen.kt") && "Block connections without VPN" in src("ui/ProxyScreen.kt"))
    }

    /** The picker's note about servers opens Providers & servers, not the Settings hub. */
    @Test fun pickerOpensProvidersAndServers() {
        assertTrue(src("ui/PickerScreen.kt").contains("Secondary(\"Open Settings\", servers)"))
        assertTrue(src("MainActivity.kt").contains("servers = { pickerAfter = picker; picker = null; settingsProviders(); tab = Tab.Settings }"))
        assertTrue(src("ui/SettingsScreen.kt").contains("fun settingsProviders() { path = listOf(\"providers\") }"))
    }

    @Test fun aRestoredRouteSheetChecksItsProfileBeforeShowingActions() {
        val routes = src("ui/RoutesScreen.kt")
        assertTrue("sheet = shown.defaultRoute to appRoutes.profileName" in routes)
        assertTrue("sheet = id to appRoutes.profileName" in routes)
        val beforeSheet = routes.substringAfter("sheet?.let { (id, profile) ->").substringBefore("ModalBottomSheet(")
        assertTrue("profile != (draft ?: setup.profile)" in beforeSheet)
        assertTrue("sheet = null" in beforeSheet && "return@let" in beforeSheet)
    }

    @Test fun anUnavailableViaIsVisibleAndSpoken() {
        val routes = src("ui/RoutesScreen.kt")
        assertTrue("val broken = route?.let { setup.viaProblem(it) } != null" in routes)
        assertTrue("val text = if (broken && tag != \"?\") \"Via unavailable" in routes)
        assertTrue("PlaceLine(text, tag," in routes && "contentDescription = text + spoken" in routes)
    }

    @Test fun everyWayToReplaceAMainServerAsksAboutItsSpareFirst() {
        val picker = src("ui/PickerScreen.kt")
        for (change in listOf("ui.setLocation(target", "ui.addExit(target, ip", "ui.addExit(target, id", "ui.useServer(target, s)")) {
            assertEquals(change, 2, picker.split(change).size)
            assertTrue(change, "sparing(" in picker.substringBefore(change).takeLast(700))
        }
        val proxy = src("ui/ProxyScreen.kt")
        assertEquals(2, proxy.split("ui.submitProxy(").size)
        assertTrue("setup.spareLoss(draft.proxyTarget, draft.proxyProfile" in proxy)
        // Refused choices are refused before the question.
        assertTrue("ui.refusesServer(target, s)" in picker.substringBefore("sparing(s.name, s.id)").takeLast(200))
    }

    @Test fun theWebsiteUndoShowsAndWorksOnlyInItsOwnProfile() {
        val bar = src("ui/Websites.kt").substringAfter("fun AddSiteBar(").substringBefore("Notice(")
        assertTrue("it.into(profile)" in bar)
        val undo = src("ui/Ui.kt").substringAfter("fun undoSites(").substringBefore("fun ")
        assertTrue("batch.into(viewing.value ?: setup.value.profile)" in undo)
    }

    @Test fun restoringASetupClearsTheWebsiteUndoOffer() {
        val restored = src("ui/Ui.kt").substringAfter("fun restored(before: Setup)").substringBefore("\n    }")
        assertTrue("siteUndo.value = null" in restored)
    }

    @Test fun aNameBeingTypedIsNeverInSavedState() {
        val settings = src("ui/SettingsScreen.kt")
        assertEquals(2, Regex("var name by retain\\(s\\.id\\)").findAll(settings).count())
        assertTrue("var newName by retain {" in src("ui/RoutesScreen.kt"))
    }

    @Test fun everyTargetedImportAsksBeforeItDropsTheSpare() {
        val file = src("ui/Importer.kt")
        assertEquals(1, Regex("ui\\.importServers\\(").findAll(file).count())
        assertTrue("ui.importLoss(target, servers.first())" in file.substringBefore("ui.importServers("))
    }

    @Test fun anOpenAppRowShowsItsWholePackageNameAndRouteRowsShareTheRunningList() {
        assertTrue("Text(a.pkg, style = Type.small, color = Ink.dim, maxLines = if (expanded) Int.MAX_VALUE else 1" in src("ui/AppsScreen.kt"))
        assertEquals(1, Regex("onSpares\\(live\\)").findAll(src("ui/RoutesScreen.kt")).count())
    }

    @Test fun aSavedServersCheckHasItsOwnLineAndTheTickIsApart() {
        val row = src("ui/PickerScreen.kt").substringAfter("LazyListScope.saved(").substringBefore("LazyListScope.settingsNote")
        assertTrue("CheckLine(it)" in row && "selected = route?.own == s.id" in row)
        val probe = src("vpn/Probe.kt")
        for (text in listOf("Passed · ", "Last route check passed", "Last route check failed", "Not checked: needs Via")) assertTrue(text, text in probe)
        assertFalse("Works" in probe.substringAfter("class ServerCheck").substringBefore("fun answers"))
    }

    @Test fun aServerListIsFetchedInTheScreenModelAndSaysHowManyCanBeSaved() {
        val file = src("ui/Importer.kt")
        assertTrue("{ ui.getServerList(address) }" in file && "importDraft.getList(viewModelScope)" in src("ui/Ui.kt"))
        assertFalse("Manual.fetchSubscription" in file)
        assertTrue("fetching?.cancel(); fetching = null; ovpn = null" in file)
        assertTrue("can be saved" in file && "Nothing can be saved" in file && "Couldn't get the list" in file)
        assertTrue("val text = Manual.listText(link)" in file && "Manual.isSsLink(text)" in file)
        // Another link typed over it: what was copied isn't in what gets saved.
        assertTrue("draft.link = it; draft.clip = null" in file)
    }

    /** Android tells a socket's owner only to the running VPN: in setup the login can't be checked safely, so nothing may claim it was. */
    @Test fun proxySetupShortensItsNotesWithoutClaimingTheLoginWorks() {
        val page = src("ui/ProxyScreen.kt")
        assertTrue("This only checks if the port answers. Your login is used when you connect." in page)
        assertTrue("No UDP: some calls may fail" in page && "UDP is off. Some calls and video may fail." in page)
        assertFalse("login OK" in page)
    }

    @Test fun aServerLinkBlockedByViaCannotBeTapped() {
        val row = src("ui/PickerScreen.kt").substringAfter("LazyListScope.saved(").substringBefore("LazyListScope.settingsNote")
        val blocked = row.substringAfter("blocked(s)) return@itemsIndexed").substringBefore("            GroupRow(")
        assertTrue("Blocked by Via" in blocked && "disabled()" in blocked && "block.full" in blocked)
        assertFalse("onClick" in blocked)
        assertTrue("!setup.value.allowsServerLink(target)" in src("ui/Ui.kt"))
    }

    /** One dialog holds every question and form: with little height its buttons stand beside the field, whether the keyboard is open or not. */
    @Test fun aDialogsFieldKeepsItsRoomOnALowWindow() {
        val dialog = src("ui/Inputs.kt").substringAfter("internal fun FormDialog(", "").substringBefore("fun Caption(")
        assertTrue("val low = LocalConfiguration.current.run { screenHeightDp < 480 && screenWidthDp >= 600 }" in dialog && "WindowInsets" !in dialog)
        assertTrue(dialog.indexOf("body(Modifier.weight(1f))") in 0 until dialog.indexOf(" dismiss()\n"))
        assertTrue("if (secure) SecureFlagPolicy.SecureOn" in dialog && "AboveKeyboard()" in dialog)
        for (file in listOf("Inputs", "Profiles", "ProtonDirectDialog")) assertEquals(file, if (file == "Inputs") 1 else 0, Regex("(?m)(^| )AlertDialog\\(").findAll(src("ui/$file.kt")).count())
        assertTrue("secure = true)" in src("ui/ProtonDirectDialog.kt"))
    }

    /** Routes shows the whole reason a route is blocked, with the servers' own names. */
    @Test fun routesShowsTheWholeErrorWithTheServersName() {
        val routes = src("ui/RoutesScreen.kt")
        assertTrue(".fold(homeError(e, setup, vpn.blocked))" in routes && "subLines = if (shownError == null) 2 else if (scrollHeader) Int.MAX_VALUE else 8," in routes)
        assertTrue("maxLines = subLines" in src("ui/Components.kt"))
    }

    /** Where the proxy app's own traffic goes is read in full once, on its line: the buttons only say what they do. */
    @Test fun theProxyFormReadsWhereTheAppGoesOnce() {
        val form = src("ui/ProxyScreen.kt")
        assertTrue("\"Why it goes Direct\", full), Modifier.padding(start = 8.dp), spoken = full)" in form)
        assertFalse("contentDescription = " in form)
        assertTrue("semantics { contentDescription = spoken }" in src("ui/InfoNote.kt"))
    }

    /** The system's icons take the colour of the theme that is shown, also when Android sees no change and keeps the screen. */
    @Test fun theSystemIconsFollowTheThemeShown() {
        val theme = src("ui/Theme.kt").substringAfter("fun UnbraidTheme(").substringBefore("MaterialExpressiveTheme(")
        assertTrue("SideEffect" in theme && "isAppearanceLightStatusBars = !dark; isAppearanceLightNavigationBars = !dark" in theme)
        for (screen in listOf("MainActivity.kt", "ui/TaildropShareActivity.kt", "ui/PauseActivity.kt")) assertTrue(screen, "UnbraidTheme" in src(screen))
    }

    /** Every ⓘ opens the same sheet with one button, stays open over a rotation and is read by its title. */
    @Test fun everyInfoButtonOpensTheSameSheet() {
        val file = src("ui/InfoNote.kt")
        // Held around the whole app and never saved: a turn moves a page's title and rows, not the open sheet.
        assertTrue("var open by retain" in file && "rememberSaveable" !in file)
        assertTrue("InfoHost(content)" in src("ui/Theme.kt"))
        assertTrue("InfoSheet(Icons.info, info.page, info.title, \"Close\", close, close, later = null)" in file)
        assertEquals(1, Regex("InfoButtonSheet\\(it\\) ").findAll(file).count())
        assertTrue("IconTap(Icons.info, info.title, infoSheet(info)" in file)
    }

    /** NetBird says "Experimental" at the top of its page, whatever its state. */
    @Test fun netbirdIsMarkedExperimental() {
        val page = src("ui/SettingsScreen.kt").substringAfter("p == \"netbird\" -> Page(\"NetBird\", back)").substringBefore("p == \"nbdevices\"")
        assertTrue(page.lines()[1].trim().removePrefix("item { ").startsWith("ExperimentalMark(NB_INFO, Modifier.padding(start = 16.dp)) }"))
        assertTrue("Text(\"Experimental\"" in src("ui/InfoNote.kt"))
        assertTrue("\"Connects on first use\" to NB_LINK_INFO" in src("ui/SettingsScreen.kt"))
    }

    /** Beside a row that does something, the ⓘ is a button of its own: a tap there never moves the row's switch. */
    @Test fun anInfoTileIsApartFromItsRow() {
        assertTrue("    info?.let { InfoTile(it) }" in src("ui/Components.kt").lines())
        assertTrue("{ dialog = \"subnets\" }, info = SUBNETS_INFO)" in src("ui/SettingsScreen.kt"))
        assertTrue("let { (line, info) -> if (info == null) caption(line) else note(line, info) }" in src("ui/SettingsScreen.kt"))
    }

    /** VPN behaviour warns until Android itself says that blocking is on. */
    @Test fun appsCanBypassTheVpnUntilAndroidSaysOtherwise() {
        val page = src("ui/SettingsScreen.kt").substringAfter("p == \"behaviour\" -> ").substringBefore("p == \"dns\" -> ")
        assertTrue("val blocks = vpn.phase == Phase.On && vpn.lockdown" in page)
        assertTrue("note(if (blocks) \"Blocking is on\" else \"Apps can bypass the VPN\", BLOCKING_INFO, warn = !blocks)" in page)
        assertTrue("if (setup.usesProxy) \"Android blocking stops local proxy routes\" else \"Set in Android\"" in page)
        assertTrue("info = directPingInfo(prefs.directPing)" in page)
    }

    /** The warning about Android's Private DNS is one and the same on Routes, in Protection and in Local names. */
    @Test fun privateDnsIsWarnedAboutInThreePlaces() {
        for (file in listOf("RoutesScreen", "SettingsScreen", "LocalNames")) assertTrue(file, "PrivateDnsNote(" in src("ui/$file.kt"))
        val names = src("ui/LocalNames.kt")
        assertTrue("\"Private DNS bypasses routes' DNS and website rules. Set it to Automatic\"" in names)
        assertTrue("InfoNote(PRIVATE_DNS, privateDnsInfo(host), modifier.padding(start = 24.dp, end = Gutter), warn = true)" in names)
    }

    /** A browser that skips the website rules is warned about under the list, whatever is in it. */
    @Test fun theWebsitesListWarnsAboutSecureDns() {
        assertTrue("item(\"sites-note\") { InfoNote(sitesLine(outside), sitesInfo(outside), Modifier.padding(start = 24.dp, end = Gutter), warn = true) }" in src("ui/Websites.kt"))
    }

    /** Another exit node takes the apps on its route along for a speed test: said in full, as are the test's own effects. */
    @Test fun aSpeedTestSaysWhatItMoves() {
        val stats = src("ui/StatsScreen.kt")
        for (part in listOf("if (!done && !node) InfoNote(\"Real data, about 20 seconds\"", "Tailscale switches to \${ex?.name} for the test, then back.", "\"VPN restarts for the test\"",
            "Nothing runs until every route has a server or you decide.")) assertTrue(part, part in stats)
        assertTrue("EARLIER_INFO, Modifier.padding(start = 24.dp, end = Gutter), warn = true)" in src("ui/SignInScreen.kt"))
    }

    /** What location is asked for is said in full before either switch goes on; a copied name and a paused tunnel keep their triangle. */
    @Test fun theWifiPagesKeepTheirLocationNoteAndWarnAboutCopiedNames() {
        val (trusted, profiles) = listOf("TrustedWifi", "WifiProfiles").map { src("ui/$it.kt") }
        assertTrue("WarningLine(WifiIcons.location, TRUSTED_WIFI_LOCATION_NOTE)" in trusted && "WarningLine(WifiIcons.notifications, TRUSTED_WIFI_REMINDER_NOTE)" in trusted)
        assertTrue("WarningLine(WifiIcons.location, WIFI_PROFILES_LOCATION_NOTE)" in profiles && "WarningLine(WifiIcons.notifications, WIFI_PROFILES_REMINDER_NOTE)" in profiles)
        assertTrue("InfoNote(\"Copied names can bypass the tunnel\", COPIED_TRUST_INFO, warn = true)" in trusted)
        assertTrue("InfoNote(\"Copied names can switch profiles\", COPIED_PROFILE_INFO, warn = true)" in profiles)
        assertTrue("warn = card.kind == TrustedWifiKind.Paused)" in trusted)
    }

    @Test fun rotatingKeepsTheProtonQuestionButNotWhatWasTyped() {
        val dialog = src("ui/ProtonDirectDialog.kt")
        for (field in listOf("username", "password", "code")) assertTrue(dialog.contains("var $field by remember {"))
        assertTrue(dialog.contains("var pending by retain {"))
        assertTrue(dialog.contains("onRetire { pending?.let(ProtonDirectory::closeLater) }"))
    }

    /** A browser sign-in may bring another account: this phone's own choices go before it is asked for. */
    @Test fun aBrowserSignInTakesThisPhonesChoicesFirst() {
        val steps = src("ui/Ui.kt").substringAfter("fun forgetTsKey() {").substringBefore("\n    }")
        val at = listOf("store.revokeTaildrop()", "store.setInbound(false)", "tsTry.value = TsLogin.BROWSER").map(steps::indexOf)
        assertTrue("$at", at[0] >= 0 && at == at.sorted())
    }

    @Test fun blockTextsUseTheSavedSwitchAndCurrentLockdown() {
        val choice = "ui.inbound.collectAsStateWithLifecycle().value.choice"
        val apps = src("ui/AppsScreen.kt")
        val routes = src("ui/RoutesScreen.kt")
        assertTrue("blockNote(BLOCK_NOTE, $choice, setup.prefs, lockdown).takeIf { explicit == BLOCK }" in apps)
        assertTrue("blockNote(BLOCK_SHEET, $choice, setup.prefs, vpn.lockdown)" in routes)
    }

    /** The switch turns off at the tap; turning on only opens the question, and a greyed switch takes no tap. */
    @Test fun theIncomingSwitchAsksBeforeItTurnsOn() {
        val s = src("ui/SettingsScreen.kt")
        assertTrue(s.contains("Item(INBOUND_SWITCH, r.sub, { if (r.checked) ui.setInbound(false) else { dialog = \"inbound\" } }.takeIf { r.enabled }, checked = r.checked,"))
        assertTrue(s.split("ui.setInbound(").size == 3) // that tap, and the question's own button
    }

    /** The question is there only for a phone that can turn it on: a sign-out meanwhile takes it away, and closing it turns nothing on. */
    @Test fun theIncomingQuestionGoesWithTheSignIn() = assertTrue(src("ui/SettingsScreen.kt").contains(
        "\"inbound\" -> if (page == \"tailscale\" && home.tailscale && tsShown != null) InboundSheet({ dialog = null; ui.setInbound(true) }, { dialog = null }) else LaunchedEffect(Unit) { dialog = null }"))

    /** A second tap meant for the switch lands on the question's button: it counts only after a moment. */
    @Test fun aQuickSecondTapDoesNotAgreeToIncoming() {
        val sheet = src("ui/Inbound.kt").substringAfter("fun InboundSheet(").substringBefore("\n}")
        for (part in listOf("var ready by remember { mutableStateOf(false) }", "LaunchedEffect(Unit) { delay(600); ready = true }", "\"Turn on\", { if (ready) turnOn() }, dismiss)")) assertTrue(part, sheet.contains(part))
    }

    /** The address is there only while the engine says open. */
    @Test fun onlyAnOpenPhoneShowsItsAddress() {
        val s = src("ui/SettingsScreen.kt")
        for (part in listOf("val address = inboundOpen.takeIf { r.open }", "address?.let { Item(it, \"This phone's tailnet address", "item { ExperimentalMark(inboundInfo(address), ", "if (address != null) caption(INBOUND_ADDRESS)")) assertTrue(part, s.contains(part))
    }

    /** The page is told the saved choice, the engine's own word and a refused change, each in its place. */
    @Test fun theIncomingRowReadsTheChoiceAndTheEngine() {
        val s = src("ui/SettingsScreen.kt")
        for (part in listOf("inboundState(inboundSaved.choice, inboundFailed, vpn.phase, inboundOpen, inboundNoIpv4)", "inboundRow(home.tailscale, setup.tsExit != null, tsShown != null, inbound, vpn.refused == setup.hashCode())",
            "if (home.tailscale) inboundHub(tsStatus, inbound) else")) assertTrue(part, s.contains(part))
    }

    /** The switch goes straight to the store, on the tap's own thread, and the tap's number straight to where On is saved; what they do is tested in [StoreTest]. */
    @Test fun aTapOnTheIncomingSwitchGoesToTheStore() {
        assertTrue(src("ui/Ui.kt").contains("    fun setInbound(on: Boolean) { store.tapInbound(on, viewModelScope) }\n"))
        assertTrue(src("data/Store.kt").contains(" else inbound.turnOn(at) }\n"))
    }

    /** The help shows the line about who sees the address; its words are checked in [InboundScreenTest]. */
    @Test fun theIncomingHelpShowsTheLineAboutTheAddress() = assertTrue(src("ui/Inbound.kt").substringAfter("fun InboundHelp(").contains("SheetLine(Icons.eye, INBOUND_SEEN)"))

    /** The Apps tab keeps its search and filters across tabs. */
    @Test fun appsTabKeepsItsState() {
        assertTrue(src("MainActivity.kt").contains("appsState.SaveableStateProvider(Tab.Apps.name) { AppsScreen("))
    }

    @Test fun theRoutesHeaderStopsTickingWhenCoveredOrScrolledAway() {
        val routes = src("ui/RoutesScreen.kt")
        for (part in listOf(
            "uncovered = quiet && sheet == null && profileSheet == null && pickingWifi == null && renaming == null && !managing && !adding",
            "headerVisible = uncovered && (!scrollHeader || onTop)",
            "PowerButton(vpn, busy = switching != null, visible = headerVisible)",
            "connected.first == \"Connected\", headerVisible)",
            "ticking = visible && on && !switching && waiting == 0",
            "draining = visible && phase == Phase.Paused",
        )) assertTrue(part, part in routes)
        assertFalse("Lifecycle.State.STARTED" in routes.substringAfter("private fun Status(").substringBefore("private fun AddMenu("))
    }

    @Test fun thePowerButtonTurnsOnlyWhileConnectedWithAnimationsOn() {
        for (phase in Phase.entries) assertEquals(if (phase == Phase.On) 100L else 0L, powerStep(phase, 1f))
        assertEquals(0L, powerStep(Phase.On, 0f))
        assertEquals(50L, powerStep(Phase.On, 0.5f))
        assertEquals(100L, powerStep(Phase.On, 2f))
    }

    @Test fun onlyTheCachedCookieTurnsAndItsCallbackStopsOnPause() {
        val button = src("ui/RoutesScreen.kt").substringAfter("private fun PowerButton(").substringBefore("private fun AddMenu(")
        assertTrue("if (visible && step > 0)" in button)
        assertTrue("onPauseOrDispose { view.removeCallbacks(tick) }" in button)
        val layer = button.substringBefore(".background(fill, cookie)").substringAfterLast(".graphicsLayer {")
        assertTrue("compositingStrategy = CompositingStrategy.Offscreen" in layer)
        assertTrue("val period = 40_000f * durationScale" in layer && "rotationZ = turnMs % period * 360f / period" in layer)
    }

    @Test fun appRuleCountsWaitForDisclosureAndTheChipBelongsOnlyToApps() {
        val apps = src("ui/AppsScreen.kt")
        assertTrue("if (disclosed) routes.appRuleSummary(rules) else null" in apps)
        assertTrue("val forApps = shelf == Shelf.Apps\n" in apps)
        assertTrue("if (forApps && disclosed) FilterChip(\"\$APP_RULES (\${rules.size})\"" in apps)
        assertTrue("if (filter == APP_RULES) a.pkg in rules || a.pkg == open" in apps)
    }

    /** Tailscale's exit address isn't taken while a speed test has it leave by another node, nor counted as a try. */
    @Test fun exitCheckWaitsForATailscaleTest() {
        val ui = src("ui/Ui.kt")
        assertTrue(ui.contains("val switched = { app.unbraid.stats.SpeedTest.testing || store.tsTestFrom != null }"))
        assertTrue(ui.contains(".filterValues { !held || it != app.unbraid.vpn.Compiler.TS_TAG }"))
        // A held check is let through on its own, before the count is asked for: it spends no attempt.
        assertTrue(ui.contains("val admitted = held || withContext(Dispatchers.Main) {"))
        assertTrue(ui.contains("else -> { charged = true; tried = key to (if (tried.first == key) tried.second + 1 else 1); true }"))
        assertTrue(src("ui/RoutesScreen.kt").contains("LaunchedEffect(on, vpn.engine, net?.id, failedExits, activeIds, testing, ui.exitRecovery)"))
    }

    /** The background announcement waits for the terms and for notifications that can be seen. */
    @Test fun updateNotificationIsGated() {
        val v = src("vpn/UnbraidVpn.kt")
        assertTrue(v.contains("if (!app.unbraid.ui.Onboarding.termsOk) return"))
        assertTrue(v.contains("if (!nm.areNotificationsEnabled() || nm.getNotificationChannel(\"updates\")?.importance == NotificationManager.IMPORTANCE_NONE) return"))
    }

    /** Trusted Wi-Fi sits under Home WireGuard in Local & home access, re-checks once on resume, and reads published status. */
    @Test fun trustedWifiSettingsWiring() {
        val s = src("ui/SettingsScreen.kt")
        assertTrue(s.contains("val wifiStatus by UnbraidVpn.wifiStatus.collectAsStateWithLifecycle()"))
        assertTrue(s.contains("val net by app.unbraid.vpn.AutoSwitch.net.collectAsStateWithLifecycle()"))
        assertTrue(s.contains("LifecycleEventEffect(Lifecycle.Event.ON_RESUME)"))
        assertTrue(s.contains("if (ui.setup.value.home.pauseOnWifi) UnbraidVpn.refreshFlags(context)"))
        assertTrue(s.contains("Item(\"Pause on trusted Wi-Fi\", sub, { go(\"trustedwifi\") }"))
        assertTrue(s.contains("p == \"trustedwifi\" -> {"))
        assertTrue(s.contains("if (home.wg == null) { LaunchedEffect(Unit) { back() }; return@AnimatedContent }"))
        assertTrue(s.contains("TrustedWifiPage("))

        val t = src("ui/TrustedWifi.kt")
        assertTrue(t.contains("Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION"))
        assertTrue(t.contains("Settings.ACTION_APPLICATION_DETAILS_SETTINGS"))
        assertTrue(t.contains("Settings.ACTION_LOCATION_SOURCE_SETTINGS"))
        assertTrue(t.contains("LifecycleStartEffect(context, active, tick)"))
        assertTrue(t.contains("if (reader.active !== this) return"))
        assertTrue(t.contains("WifiTrust.secured("))
        assertTrue(t.contains("Icons.symbol("))
        assertFalse(t.contains("LifecycleEventEffect(Lifecycle.Event.ON_RESUME)"))

        val v = src("vpn/UnbraidVpn.kt")
        assertTrue(v.contains("val wifiStatus = MutableStateFlow(WifiStatus())"))
        assertTrue(v.contains("wifiStatus.value = WifiStatus()"))
        assertTrue(v.contains("val secure: Boolean = false"))
        assertTrue(v.contains("secure = seen?.secure == true"))
    }

    /** A long app name ends in dots: the figures of every row stay in one column on the right. */
    @Test fun aLongAppNameStaysOnOneLineInFlows() {
        val stats = src("ui/StatsScreen.kt")
        assertTrue("StatsRow(i, list.size, title, sub, lines = 1," in stats)
        assertTrue("maxLines = lines, overflow = TextOverflow.Ellipsis" in stats)
        assertTrue("return Row(frame, verticalAlignment = Alignment.CenterVertically) { named(Modifier.weight(1f)); trailing() }" in stats)
    }
}
