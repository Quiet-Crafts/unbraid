package app.unbraid

import app.unbraid.data.Home
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TailnetIdentity
import app.unbraid.data.TailnetState
import app.unbraid.data.Setup
import app.unbraid.ui.tailnets.browserProgress
import app.unbraid.ui.tailnets.LinkAction
import app.unbraid.ui.tailnets.action
import app.unbraid.ui.tailnets.openSecondLogin
import app.unbraid.vpn.BrowserLogin
import app.unbraid.vpn.BrowserLogin.Phase
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsAccountStatus
import app.unbraid.vpn.TsBinding
import app.unbraid.vpn.TsLogin
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.installed
import app.unbraid.vpn.publishStatus
import app.unbraid.vpn.withAccounts
import org.junit.Assert.*
import org.junit.Test

class BrowserLoginTest {
    private var now = 10L
    private val login = BrowserLogin { now }
    private val extra = TailnetAccount("b", "Second", "https://control.example")
    private val tag = "ts-b"
    private val first = TsAccountStatus(TsBinding(Compiler.TS_TAG, 1, 1, null, null, null),
        "NeedsLogin", "https://login.tailscale.com/first")
    private val binding = TsBinding(tag, 1, 1, null, null, emptySet(), extra.controlUrl)
    private val pending = TsAccountStatus(binding, "NeedsLogin", "https://control.example/second")
    private fun vpn(status: TsAccountStatus) = VpnState(phase = VpnState.Phase.On, engine = status.binding.engine)
        .withAccounts(mapOf(Compiler.TS_TAG to first, status.binding.tag to status))
    private fun begin(account: TailnetAccount = extra): BrowserLogin.Attempt {
        login.begin(account)
        return login.current()!!
    }

    @Test fun onlyInstalledServerAndSecondTagCanSupplyTheLink() {
        val attempt = begin()
        val home = Home(tailnets = listOf(extra))
        fun installed(server: String): VpnState {
            val config = """{"endpoints":[{"type":"tailscale","tag":"$tag","control_url":"$server"}]}"""
            val state = VpnState().installed(home, null, config) { 1L }
            return vpn(pending.copy(binding = state.tsAccounts.getValue(tag).binding))
        }
        assertNull(login.offer(attempt, extra, vpn(first)))
        assertNull(login.offer(attempt, extra, vpn(pending.copy(loginUrl = null))))
        assertNull(login.offer(attempt, extra, installed("https://other.example")))
        val live = installed(extra.controlUrl!!)
        assertNull(login.offer(attempt, extra.copy(controlUrl = null), live))
        assertNull(login.offer(attempt, extra, live.copy(phase = VpnState.Phase.Off)))
        assertEquals(first.loginUrl, live.tsLoginUrl)
        val offer = login.offer(attempt, extra, live)!!
        assertEquals(pending.loginUrl, login.take(attempt, extra, live, offer, false))
        assertNull(login.take(attempt, extra, live, offer, false))
        assertEquals(Phase.Browser, login.current()!!.phase)
        assertFalse("register" in browserProgress(login.current()!!.phase))
        assertSame(login.current(), begin())
    }

    @Test fun confirmationCannotOpenAReplacedLinkOrOutliveAnEngineOrAttempt() {
        val attempt = begin()
        val external = pending.copy(loginUrl = "https://other.example/confirm")
        val shown = login.offer(attempt, extra, vpn(external))!!
        assertEquals(TsLogin.Verdict.ASK, shown.link.verdict)
        assertNull(login.take(attempt, extra, vpn(external), shown, false))
        assertNull(login.take(attempt, extra, vpn(pending), shown, true))
        val replacement = external.copy(binding = TsBinding(tag, 2, 2, null, null, emptySet(), extra.controlUrl))
        assertNull(login.take(attempt, extra, vpn(replacement), shown, true))
        login.cancel(extra.id)
        assertNull(login.current())
        assertNull(login.take(attempt, extra, vpn(external), shown, true))
        val retry = extra.copy(id = "retry")
        val next = begin(retry)
        login.cancel(extra.id)
        login.observe(retry, pending.copy(backendState = "Running"))
        assertSame(next, login.current())
        assertNull(login.offer(next, retry, vpn(external)))
        assertNull(login.take(attempt, extra, vpn(external), shown, true))
    }

    @Test fun confirmedExternalDestinationOpensOnceAndMissingBrowserAllowsRetry() {
        val attempt = begin()
        val external = vpn(pending.copy(loginUrl = "https://other.example/confirm"))
        val shown = login.offer(attempt, extra, external)!!
        var calls = 0
        repeat(2) {
            login.open(attempt, extra, external, shown, true) {
                calls++
                throw IllegalStateException()
            }
        }
        assertEquals(1, calls)
        assertEquals(Phase.Failed, login.current()!!.phase)
        assertTrue("try again" in browserProgress(Phase.Failed))
    }

    @Test fun reviewedIdentifiedOrBlockedAccountNoLongerMatches() {
        val a = begin()
        assertTrue(a.matches(extra))
        assertFalse(a.matches(extra.copy(previouslyConfirmed = true)))
        assertFalse(a.matches(extra.copy(identity = TailnetIdentity(extra.controlUrl!!, "network", "user"))))
        assertFalse(a.matches(extra.copy(state = TailnetState.SignedOutBlocked)))
    }

    @Test fun missingLinkCannotHoldTheEndpointForever() {
        val waiting = vpn(pending.copy(loginUrl = null))
        assertTrue(begin().holdsEndpoint(extra, waiting))
        login.observe(extra, first)
        login.observe(extra, pending.copy(loginUrl = " "))
        now += 300_000
        assertEquals(Phase.TimedOut, login.current()!!.phase)
        assertFalse(login.current()!!.holdsEndpoint(extra, waiting))
    }

    @Test fun receivingOrReplacingALinkDoesNotExtendTheFiveMinutes() {
        begin()
        now += 120_000
        login.observe(extra, pending)
        now += 179_999
        login.observe(extra, pending.copy(loginUrl = "https://control.example/new"))
        val a = login.current()!!
        val shown = login.offer(a, extra, vpn(pending))!!
        now++
        assertNull(login.take(a, extra, vpn(pending), shown, true))
        assertEquals(Phase.TimedOut, login.current()!!.phase)
        assertTrue(browserProgress(Phase.TimedOut).startsWith("Still waiting"))
        login.cancel(extra.id)
        assertEquals(Phase.Waiting, begin().phase)
    }

    @Test fun lateApprovalStillHandsOffToIdentityReview() {
        begin()
        login.observe(extra, pending)
        login.observe(extra, pending.copy(backendState = "NeedsMachineAuth"))
        assertEquals(Phase.Approval, login.current()!!.phase)
        assertTrue("approve" in browserProgress(Phase.Approval))
        now += 300_000
        assertEquals(Phase.TimedOut, login.current()!!.phase)
        login.observe(extra, first.copy(backendState = "Running"))
        login.observe(extra.copy(controlUrl = null), pending.copy(backendState = "Running"))
        assertEquals(Phase.TimedOut, login.current()!!.phase)
        login.observe(extra, pending.copy(backendState = "Running"))
        assertEquals(Phase.Running, login.current()!!.phase)
    }

    @Test fun secondLoginUsesOnlyTheBrowserThatSupportsPrivateTabs() {
        val launches = mutableListOf<String>()
        openSecondLogin({ "browser" }, { it == "browser" }, { launches.add(it) }, { launches.add("default") })
        assertEquals(listOf("browser"), launches)
    }

    @Test fun secondLoginFallsBackWhenPrivateTabsAreUnavailable() {
        var defaults = 0
        openSecondLogin({ "browser" }, { false }, { fail() }, { defaults++ })
        openSecondLogin({ null }, { fail(); false }, { fail() }, { defaults++ })
        openSecondLogin({ "browser" }, { true }, { error("Browser disappeared") }, { defaults++ })
        assertEquals(3, defaults)
    }

    @Test fun waitingScreenExplainsHowToSwitchAccountsDuringBrowserLogin() {
        val hint = "If the login page shows the wrong account, choose to sign in with a different account."
        assertEquals(hint, browserProgress(Phase.Browser).lines().last())
        for (phase in Phase.entries - Phase.Browser) assertFalse(hint in browserProgress(phase))
    }

    @Test fun waitingScreenOpensOnceAndOnlyPromptsAgainOnTap() {
        val a = begin()
        val initial = login.offer(a, extra, vpn(pending))!!
        assertEquals(LinkAction.None, initial.action(active = false, tapped = false))
        assertEquals(LinkAction.Open, initial.action(active = true, tapped = false))
        val external = vpn(pending.copy(loginUrl = "https://other.example/confirm"))
        assertEquals(LinkAction.Ask, login.offer(a, extra, external).action(active = true, tapped = false))
        assertNotNull(login.take(a, extra, vpn(pending), initial, false))
        val waiting = login.current()!!
        val next = login.offer(waiting, extra, external, reopen = true)
        assertEquals(LinkAction.Reopen, next.action(active = true, tapped = false))
        assertEquals(LinkAction.Ask, next.action(active = true, tapped = true))
        assertEquals(LinkAction.None, next.action(active = false, tapped = true))
        val same = login.offer(waiting, extra, vpn(pending), reopen = true)
        assertEquals(LinkAction.Reopen, same.action(active = true, tapped = false))
        assertEquals(LinkAction.Open, same.action(active = true, tapped = true))
        login.observe(extra, pending.copy(backendState = "NeedsMachineAuth"))
        assertTrue("register" in browserProgress(login.current()!!.phase))
        assertNull(login.offer(login.current()!!, extra, external, reopen = true))
    }

    @Test fun explicitReopenUsesCurrentLinkAndRequiresFreshConfirmation() {
        val live = vpn(pending)
        begin()
        login.observe(extra, pending)
        val a = login.current()!!
        assertNotNull(login.take(a, extra, live, login.offer(a, extra, live)!!, false))
        val waiting = login.current()!!
        val replacement = pending.copy(binding = TsBinding(tag, 2, 2, null, null, emptySet(), extra.controlUrl),
            loginUrl = "https://other.example/new")
        val changed = vpn(replacement)
        assertNull(login.offer(waiting, extra, changed))
        val shown = login.offer(waiting, extra, changed, reopen = true)!!
        assertEquals(TsLogin.Verdict.ASK, shown.link.verdict)
        assertNull(login.take(waiting, extra, changed, shown, false))
        assertNull(login.take(waiting, extra, live, shown, true))
        assertNull(login.take(waiting, extra.copy(previouslyConfirmed = true), changed, shown, true))
        assertNull(login.take(waiting, extra.copy(controlUrl = null), changed, shown, true))
        assertNull(login.take(waiting, extra, changed.copy(phase = VpnState.Phase.Off), shown, true))
        assertNull(login.take(waiting, extra, changed.copy(engine = 3), shown, true))
        assertEquals(replacement.loginUrl, login.take(waiting, extra, changed, shown, true))
        assertNull(login.take(waiting, extra, changed, shown, true))
        val again = login.current()!!
        assertNull(login.offer(again, extra, changed))
        val last = login.offer(again, extra, changed, reopen = true)!!
        now += 300_000
        assertNull(login.take(again, extra, changed, last, true))
        assertNull(login.offer(login.current()!!, extra, changed, reopen = true))
        login.observe(extra, replacement.copy(backendState = "Running"))
        assertEquals(Phase.Running, login.current()!!.phase)
    }

    @Test fun onlyAcceptedSecondAccountReportsAdvanceTheSharedAttempt() {
        val shared = BrowserLogin.shared
        shared.begin(extra)
        try {
            val saved = Setup(home = Home(tailnets = listOf(extra)))
            val left = first.copy(binding = TsBinding(Compiler.TS_TAG, 1, 1, null, null, emptySet()))
            val state = VpnState(engine = 1).withAccounts(mapOf(Compiler.TS_TAG to left, tag to pending))
            fun publish(s: TsAccountStatus, writer: Long) = state.publishStatus(
                s.copy(sequence = 1, backendState = "Running"), writer, saved, null, null, null, null, false)
            assertNotNull(publish(left, 1))
            assertNull(publish(pending, 2))
            assertEquals(Phase.Waiting, shared.current()!!.phase)
            assertNotNull(publish(pending, 1))
            assertEquals(Phase.Running, shared.current()!!.phase)
        } finally { shared.cancel(extra.id) }
    }

    @Test fun unsafeLinkFailsAndDefaultServerOnlyOpensOnce() {
        val a = begin()
        val bad = vpn(pending.copy(loginUrl = "http://control.example"))
        assertNull(login.take(a, extra, bad, login.offer(a, extra, bad)!!, true))
        assertEquals(Phase.Failed, login.current()!!.phase)
        login.cancel(a.id)
        val official = extra.copy(controlUrl = null)
        val b = begin(official)
        val status = pending.copy(binding = TsBinding(tag, 2, 2, null, null, emptySet()),
            loginUrl = "https://login.tailscale.com/second")
        val live = vpn(status)
        val link = login.offer(b, official, live)!!
        assertEquals(status.loginUrl, login.take(b, official, live, link, false))
        assertEquals(Phase.Browser, login.current()!!.phase)
        assertNull(login.offer(login.current()!!, official, live))
        login.observe(official, status.copy(backendState = "Running"))
        now += 300_000
        assertEquals(Phase.Running, login.current()!!.phase)
    }
}
