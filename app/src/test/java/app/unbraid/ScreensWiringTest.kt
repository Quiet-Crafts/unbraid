package app.unbraid

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Wiring of screens that unit tests can't run: checked in the source. */
class ScreensWiringTest {
    private fun src(p: String) = java.io.File("src/main/java/app/unbraid/$p").readText()

    /** The picker's note about servers opens Providers & servers, not the Settings hub. */
    @Test fun pickerOpensProvidersAndServers() {
        assertTrue(src("ui/PickerScreen.kt").contains("Secondary(\"Open Settings\", servers)"))
        assertTrue(src("MainActivity.kt").contains("servers = { pickerAfter = picker; picker = null; settingsProviders(); tab = Tab.Settings }"))
        assertTrue(src("ui/SettingsScreen.kt").contains("fun settingsProviders() { path = listOf(\"providers\") }"))
    }

    /** A browser sign-in may bring another account: this phone's own choices go before it is asked for. */
    @Test fun aBrowserSignInTakesThisPhonesChoicesFirst() {
        val steps = src("ui/Ui.kt").substringAfter("fun forgetTsKey() {").substringBefore("\n    }")
        val at = listOf("store.revokeTaildrop()", "store.setInbound(false)", "tsTry.value = TsLogin.BROWSER").map(steps::indexOf)
        assertTrue("$at", at[0] >= 0 && at == at.sorted())
    }

    /** What the app says of Block, on Apps, Routes and in the tour, goes by the saved choice and by nothing else. */
    @Test fun blockTextsFollowTheIncomingSwitch() {
        val choice = "ui.inbound.collectAsStateWithLifecycle().value.choice"
        assertTrue(src("ui/AppsScreen.kt").contains("blockNote(BLOCK_NOTE, $choice).takeIf { explicit == BLOCK }"))
        assertTrue(src("ui/RoutesScreen.kt").contains("SheetNote(blockNote(BLOCK_SHEET, $choice), sub = true)"))
        assertTrue(src("MainActivity.kt").contains("tour, disclosed, $choice, back ="))
        assertTrue(src("ui/Tour.kt").contains("tourBody(stop, appsShown, inbound),"))
    }

    /** The Apps tab keeps its search and filters across tabs. */
    @Test fun appsTabKeepsItsState() {
        assertTrue(src("MainActivity.kt").contains("appsState.SaveableStateProvider(Tab.Apps.name) { AppsScreen("))
    }

    /** Tailscale's exit address isn't taken while a speed test has it leave by another node, nor counted as a try. */
    @Test fun exitCheckWaitsForATailscaleTest() {
        val ui = src("ui/Ui.kt")
        assertTrue(ui.contains("val switched = { app.unbraid.stats.SpeedTest.testing || store.tsTestFrom != null }"))
        assertTrue(ui.contains(".filterValues { !held || it != app.unbraid.vpn.Compiler.TS_TAG }"))
        assertTrue(ui.contains("tags.filterValues { !late || it != app.unbraid.vpn.Compiler.TS_TAG }"))
        // A held check is let through on its own, before the count is asked for: it spends no attempt.
        assertTrue(ui.contains("val admitted = held || withContext(Dispatchers.Main) {"))
        assertTrue(ui.contains("else -> { tried = key to (if (tried.first == key) tried.second + 1 else 1); true }"))
        assertTrue(src("ui/RoutesScreen.kt").contains("LaunchedEffect(on, vpn.engine, net?.id, failedMullvad, activeIds, testing)"))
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
}
