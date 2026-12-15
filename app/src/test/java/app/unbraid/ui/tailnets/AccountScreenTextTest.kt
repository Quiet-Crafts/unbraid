package app.unbraid.ui.tailnets

import app.unbraid.data.TailnetClaims
import app.unbraid.data.TailnetIdentity
import app.unbraid.vpn.TsLogin
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AccountScreenTextTest {
    private fun ip(n: Int) = "100.70.0.$n"
    private fun added(n: Int) = DeviceUi(ip(n), "Device $n", true, Claim.Added)
    private val first = AccountUi("Work", AccountState.Connected, "Tailscale",
        TailnetIdentity("Tailscale", "first.example", "user@example.com"),
        listOf(added(1), added(2).copy(name = "Storage")), method = TsLogin.BROWSER)
    private val second = AccountUi("Home", AccountState.Connected, "Tailscale",
        TailnetIdentity("Tailscale", "second.example", "identifier"),
        listOf(added(3), added(4).copy(online = false, seenSecondsAgo = 10800),
            added(2).copy(address = "${ip(2)}/32", name = "Disk"), added(5).copy(thisPhone = true)),
        phoneName = "Phone", method = TsLogin.KEY)
    private val pair = AccountsUi(first, second, ownNames = 2, learnedNames = 3)
    private val single = AccountsUi(first)

    @Test fun oneAccountOffersTheFreeSlotWithoutChangingSingleSignOut() {
        val screen = single.accountsText()
        assertEquals("1 of 2", screen.capacity)
        assertEquals("Work", screen.rows.single().title)
        assertEquals(AccountAction.Open, screen.rows.single().action)
        assertEquals("Add a second account", screen.add?.title)
        assertTrue(screen.add!!.sub!!.contains("Exit nodes are off while two are on."))
        assertEquals(AccountAction.AddAccount, screen.add.action)
        assertNull(screen.blocked)
        assertNull(screen.reach)
        assertNull(screen.addresses)
    }

    @Test fun exitsReplaceAddWithAPreviewAndOpenRoutesOnly() {
        val route = ExitRoute("Chat, Mail", "Office", multipleApps = true)
        val blocked = single.copy(exits = listOf(route))
        val screen = blocked.accountsText()
        assertEquals(AccountAction.ShowExits, screen.add?.action)
        assertEquals("Move 1 route first", screen.blocked?.title)
        assertEquals("Chat, Mail go out through Office.", screen.blocked!!.paragraphs[1])
        assertEquals("Open Routes", screen.blocked.confirm)
        assertFalse(blocked.addText("Home", "", true, false).enabled)
        val more = blocked.copy(exits = listOf(route, ExitRoute("Default route", "Other"))).accountsText()
        assertEquals("Move 2 routes first", more.blocked?.title)
        assertTrue("Default route goes out through Other." in more.blocked!!.paragraphs)
    }

    @Test fun authKeyFirstRequiresLabelAndValidServerAndFreeSlot() {
        val form = single.addText("Home", "", true, false)
        assertEquals("Add account", form.title)
        assertEquals("Name on this phone", form.label)
        assertEquals("Auth key", form.key)
        assertEquals("Sign in", form.submit)
        assertTrue(form.enabled)
        assertNull(form.controlUrl)
        assertEquals("Tailscale", form.defaultServer)
        assertEquals("Sign in with your browser", form.browser.title)
        assertEquals(AccountAction.SignIn, form.browser.action)
        assertEquals(AccountAction.SignIn, single.addText("Home", "", false, false).browser.action)
        assertNull(single.addText(" ", "", false, false).browser.action)
        assertNull(single.addText("Home", "http://example.com", false, false).browser.action)
        assertNull(single.addText("Home", "", false, true).browser.action)
        assertNull(pair.addText("Third", "", false, false).browser.action)
        assertFalse(single.addText(" ", "", true, false).enabled)
        assertFalse(single.addText("Home", "", false, false).enabled)
        assertFalse(single.addText("Home", "", true, true).enabled)
        assertFalse(pair.addText("Third", "", true, false).enabled)
        assertFalse(single.addText("Home", "http://example.com", true, false).enabled)
        assertEquals("https://example.com", single.addText("Home", " https://example.com ", true, false).controlUrl)
    }

    @Test fun identityCheckUsesTheActualIdentifierAndOffersBothChoices() {
        val card = identityText(first, second)
        assertEquals("Is this the right account?", card.title)
        assertEquals(listOf("Your name", "Server", "Network", "Signed in as"), card.rows.map { it.title })
        assertEquals(listOf("Home", "Tailscale", "second.example", "identifier"), card.rows.map { it.sub })
        assertEquals("Use this account", card.confirm)
        assertEquals(IdentityAction.Use, card.primary)
        assertEquals("Try another account", card.dismiss)
        assertEquals(IdentityAction.TryAnother, card.secondary)
    }

    @Test fun duplicateNetworkIsRefusedEvenForADifferentUser() {
        val duplicate = second.copy(identity = second.identity!!.copy(network = "FIRST.EXAMPLE."))
        val card = identityText(first, duplicate)
        assertEquals("Already here as Work", card.title)
        assertEquals(AccountRow("Same as", "Work"), card.rows.last())
        assertEquals("Use another key", card.confirm)
        assertEquals(IdentityAction.AnotherKey, card.primary)
        assertEquals(IdentityAction.Cancel, card.secondary)
        assertFalse(pair.copy(second = duplicate.copy(state = AccountState.Review)).addressText().enabled)
    }

    @Test fun pendingCannotGrantAndDoesNotAdvertiseTwoActiveAccounts() {
        val id = second.identity!!
        for (missing in listOf(null, id.copy(server = " "), id.copy(network = ""), id.copy(user = "unknown"))) {
            val pending = second.copy(identity = missing, state = AccountState.Pending, canCancel = true)
            val card = identityText(first, pending)
            assertEquals(IdentityAction.Check, card.primary)
            assertEquals(IdentityAction.Remove, card.secondary)
            val screen = pair.copy(second = pending).accountsText()
            assertEquals("On · Devices paused", screen.reach?.sub)
            assertTrue(screen.rows.last().sub!!.contains("Setup not finished"))
            assertEquals("Devices paused · Tap to review", screen.addresses?.sub)
            assertEquals("Check again", screen.notices.last()?.button)
            assertEquals("Remove Home", screen.notices.last()?.remove)
            assertNull(screen.add)
            assertFalse(pair.copy(second = pending.copy(state = AccountState.Review)).addressText().enabled)
        }
    }

    @Test fun hubShowsOnlyUniqueCountsAndTheOriginalNames() {
        val screen = pair.accountsText()
        assertEquals("2 of 2", screen.capacity)
        assertEquals("On · Work and Home", screen.reach?.sub)
        assertEquals("identifier · Connected", screen.rows.last().sub)
        assertEquals("Work 1 · Home 2 · 1 in both: blocked", screen.addresses?.sub)
        assertEquals("Work's names only · 2 of yours", screen.names?.sub)
        assertEquals(AccountAction.Addresses, screen.addresses?.action)
        assertEquals(AccountAction.Names, screen.names?.action)
        assertNull(screen.add)
        assertEquals("Off", pair.copy(reach = false).accountsText().reach?.sub)
        for (state in listOf(AccountState.Ready, AccountState.SignedIn, AccountState.Approval)) {
            val status = pair.copy(second = second.copy(state = state)).accountsText()
            assertTrue(status.rows.last().sub!!.endsWith(state.text))
            assertNull(status.notices.last())
        }
        assertEquals("Waiting for your administrator to approve this phone", AccountState.Approval.text)
    }

    @Test fun firstAccountKeepsNamesAndHomeSubnetsWithoutExitControls() {
        val screen = pair.accountText(0)
        assertEquals("Signed in with your browser", screen.identity.last().title)
        assertEquals("2 of yours · 3 from Work", screen.settings.single { it.action == AccountAction.Names }.sub)
        assertEquals("Home subnets through Tailscale", screen.settings.single { it.action == AccountAction.Subnets }.title)
        assertEquals("Exit nodes are off while two accounts are on. Forget one account to use them again.", screen.exits)
        assertTrue(screen.limits.isEmpty())
        assertEquals("Sign out of Work", screen.actions.first().title)
        assertEquals(AccountAction.Forget, screen.actions.last().action)
    }

    @Test fun addedAccountListsLimitsAndDoesNotOfferUnsupportedActions() {
        val screen = pair.accountText(1)
        assertEquals("Signed in with an auth key", screen.identity.last().title)
        assertEquals("Tailscale · Connected", screen.identity.last().sub)
        assertEquals("This phone and 3 others · 2 online", screen.settings.first().sub)
        assertEquals("2 of Home's devices · 1 in both: blocked", screen.settings[1].sub)
        assertEquals(listOf(AccountAction.Devices, AccountAction.Addresses, AccountAction.PhoneName), screen.settings.map { it.action })
        assertEquals("Not in this test build yet", screen.limitsTitle)
        assertEquals(listOf("Subnets", "Device names", "Exit nodes", "Ping", "OpenVPN", "Split DNS"), screen.limits.map { it.substringBefore('.') })
        assertEquals(listOf(AccountAction.SignOut, AccountAction.Forget), screen.actions.map { it.action })
    }

    @Test fun devicesSeparateOnlineFromPermissionAndAllowCopyOnly() {
        val input = pair.copy(second = second.copy(devices = second.devices + added(6).copy(claim = Claim.New)))
        val screen = input.devicesText(1)
        assertEquals("This phone", screen.groups.first().title)
        val rows = screen.groups.last().rows
        assertEquals(listOf("Online · added", "Offline · seen 3 hours ago · added", "Online · in both accounts: blocked",
            "Online · new: blocked until you add it"), rows.map { it.sub.substringAfter(" · ") })
        assertTrue(rows.all { it.action == AddressAction.Copy })
        assertEquals("Disk", input.devicesText(1, ip(2)).groups.last().rows.single().title)
        assertTrue(screen.caption.contains("Tap a device to copy it."))
    }

    @Test fun combinedReviewPrefillsBothListsAndRechecksSelectionAfterRefresh() {
        val review = pair.copy(second = second.copy(state = AccountState.Review))
        val screen = review.addressText()
        assertEquals("Use these", screen.submit)
        assertEquals("Not now", screen.dismiss)
        assertTrue(screen.enabled)
        assertEquals(listOf("Work · 1 device", "Home · 2 devices", "In both accounts · blocked"), screen.groups.map { it.title })
        assertEquals(listOf("${ip(1)}/32"), screen.claims(0))
        assertEquals(listOf("${ip(3)}/32", "${ip(4)}/32"), screen.claims(1))
        assertTrue(screen.groups[1].rows.last().sub.endsWith("Offline · seen 3 hours ago"))
        assertNull(screen.groups.last().rows.single().action)
        assertTrue(screen.groups.last().rows.single().sub.startsWith("Storage in Work and Disk in Home."))
        val checked = screen.selected.dropLast(1).toSet()
        assertEquals(listOf("${ip(3)}/32"), review.addressText(checked).claims(1))
        assertFalse(review.addressText(emptySet()).enabled)
        val changed = first.copy(devices = first.devices + added(3) + added(7))
        val updated = review.copy(first = changed).addressText(checked)
        assertTrue(updated.claims(1).isEmpty())
        assertEquals(screen.claims(0), updated.claims(0))
    }

    @Test fun laterAddOnlyOffersFreshUnclaimedDevices() {
        val new = added(6).copy(claim = Claim.New)
        val fresh = pair.copy(second = second.copy(devices = second.devices + new))
        assertEquals("1 new device. It is blocked until you add it.", fresh.addressText().intro)
        val input = fresh.copy(first = first.copy(devices = first.devices + new.copy(address = ip(7))))
        val screen = input.addressText()
        assertNull(screen.submit)
        assertEquals("2 new devices. They are blocked until you add them.", screen.intro)
        assertEquals(listOf("New · 2", "In use · 3", "In both accounts · blocked"), screen.groups.map { it.title })
        assertTrue(screen.groups.first().rows.all { it.action == AddressAction.Add })
        assertTrue(screen.groups.drop(1).flatMap { it.rows }.all { it.action == null })
        assertTrue(input.accountsText().addresses!!.sub!!.endsWith("2 new, tap to add"))
        assertEquals("Add", screen.add)
    }

    @Test fun savedDisputesReservationsAndRejectedAddressesCannotBeTickedOrAdded() {
        val bad = listOf(added(6).copy(claim = Claim.Disputed), added(7).copy(claim = Claim.Reserved),
            added(8).copy(address = "invalid"), added(9).copy(reason = TailnetClaims.Reason.WireGuard),
            added(10).copy(address = "${ip(10)}/24"))
        for (state in listOf(AccountState.Review, AccountState.Connected)) {
            val screen = pair.copy(second = second.copy(devices = bad, state = state)).addressText()
            assertTrue(screen.claims(1).isEmpty())
            val refused = screen.groups.flatMap { it.rows }.filter { it.key.account != 0 }
            assertEquals(bad.size, refused.size)
            assertTrue(refused.all { it.action == null && !it.checked })
            assertTrue(refused.any { it.sub.contains("Used by WireGuard") })
            assertTrue(refused.any { it.sub.contains("Unconfirmed") })
        }
    }

    @Test fun expiryHasOneSignInActionAndAge() {
        val screen = pair.copy(second = second.copy(state = AccountState.Expired, lastConnectedSecondsAgo = 172800)).accountsText()
        assertEquals("On · Home blocked", screen.reach?.sub)
        assertEquals("identifier · Sign-in expired · last connected 2 days ago", screen.rows.last().sub)
        assertTrue(screen.addresses!!.sub!!.contains("Home 2 blocked"))
        assertEquals(AccountAction.SignIn, screen.notices.last()?.action)
        assertEquals("Sign in to Home", screen.notices.last()?.button)
        assertNull(screen.notices.last()?.remove)
    }

    @Test fun serverLossOffersRetryAndShowsTheAgeOfTheList() {
        val page = pair.copy(second = second.copy(state = AccountState.Unreachable, lastConnectedSecondsAgo = 720)).accountText(1)
        assertEquals("Tailscale · Server not reachable", page.identity.last().sub)
        assertEquals("Retry", page.notice?.button)
        assertEquals(AccountAction.Retry, page.notice?.action)
        assertTrue(page.notice!!.text.endsWith("Last reached 12 minutes ago."))
        assertEquals("As seen 12 minutes ago · 3 others", page.settings.first().sub)
        assertEquals("2 of Home's devices · blocked for now", page.settings.last().sub)
    }

    @Test fun signOutKeepsTheListEvenAfterRestart() {
        val dialog = signOutText("Home")
        assertEquals("Sign out of Home?", dialog.title)
        assertEquals("Sign out", dialog.confirm)
        assertTrue(dialog.paragraphs.any { it.endsWith("also after a restart.") })
        assertTrue("Its list of addresses is kept." in dialog.paragraphs)
    }

    @Test fun signedOutKeepsOnlyAddressesAndRefusesChangedIdentity() {
        val input = pair.copy(second = second.copy(state = AccountState.SignedOut))
        val page = input.accountText(1)
        assertTrue(input.accountsText().rows.last().sub!!.contains("Signed out · addresses kept"))
        assertEquals("Kept for when you are back", page.kept)
        assertEquals("2 of Home's devices · blocked", page.settings.single().sub)
        assertEquals(AccountAction.SignIn, page.notice?.action)
        assertEquals(AccountAction.Forget, page.actions.single().action)
        val saved = second.identity!!
        val incomplete = identityText(first, second.copy(identity = null), saved)
        assertEquals(IdentityAction.Check, incomplete.primary)
        assertEquals(IdentityAction.Cancel, incomplete.secondary)
        assertEquals(IdentityAction.Use, identityText(first, second, saved).primary)
        for (other in listOf(saved.copy(user = "different"), saved.copy(server = "Other"), saved.copy(network = "other.example"))) {
            assertEquals(IdentityAction.AnotherKey, identityText(first, second.copy(identity = other), saved).primary)
        }
    }

    @Test fun waitingForApprovalDoesNotOfferSignInOrConfirmation() {
        val waiting = second.copy(state = AccountState.Approval)
        val card = identityText(first, waiting)
        assertEquals("Waiting for your administrator to approve this phone", card.message)
        assertEquals(IdentityAction.Check, card.primary)
        assertEquals(IdentityAction.Cancel, card.secondary)
        val page = pair.copy(second = waiting).accountText(1)
        assertTrue(page.identity.last().sub!!.contains(card.message))
        assertNull(page.notice)
    }

    @Test fun pendingPausesBothAccounts() {
        val input = pair.copy(first = first.copy(devices = first.devices.map { it.copy(claim = Claim.New) }),
            second = second.copy(state = AccountState.Pending, identity = null))
        val screen = input.addressText()
        assertEquals("Blocked", screen.groups.first().title)
        assertTrue(screen.groups.none { it.title.startsWith("In use") })
        assertTrue(screen.groups.flatMap { it.rows }.none { it.action != null })
        assertEquals("Devices paused · Tap to review", input.accountsText().addresses?.sub)
    }

    @Test fun forgetPreviewsRoutesProfilesAndRelease() {
        val dialog = ForgetImpact(listOf("Default route", "Music"), listOf("Draft", "Wi-Fi profile")).forgetText("Home", "Work")
        assertEquals("Forget Home?", dialog.title)
        assertEquals("Forget Home", dialog.confirm)
        assertTrue(dialog.paragraphs[1].contains("2 routes reach Home's devices now: Default route and Music."))
        assertEquals("2 profiles use Home\nDraft\nWi-Fi profile", dialog.paragraphs[2])
        assertTrue(dialog.paragraphs[3].contains("a device in Work"))
        assertTrue(dialog.paragraphs.last().contains("exit nodes included"))
        val one = ForgetImpact(listOf("Music"), listOf("Draft")).forgetText("Home", null)
        assertTrue(one.paragraphs[1].startsWith("1 route reaches"))
        assertTrue(one.paragraphs[2].startsWith("1 profile uses"))
        assertFalse(one.paragraphs.any { it.contains("exit nodes") })
    }
}
