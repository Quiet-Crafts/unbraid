package app.unbraid

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Android service cannot run on the JVM. Check its calls separately from the decisions in TsStatusTest. */
class TsConsentWiringTest {
    private val source = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        .replace(Regex("//[^\\n]*"), "").replace(Regex("\\s+"), "")

    private fun body(name: String) = source.substringAfter("fun$name(", "").substringBefore("privatefun")
        .substringBefore("privatesuspendfun").also { check(it.isNotBlank()) { "Missing $name" } }

    private fun guardedStart(name: String) {
        val text = body(name)
        val guard = "startWithGrants(input.setup,{store.setup.value.home}){"
        val start = "srv.startOrReloadService(json.forEngineStart(),OverrideOptions())"
        assertTrue("$name must check the current grants around the native start",
            text.contains(guard) && text.substringAfter(guard).substringBefore('}').contains(start))
    }

    @Test fun applyGuardsNativeStart() = guardedStart("apply")

    @Test fun restoreGuardsNativeStart() = guardedStart("restoreLastGood")

    @Test fun plannedRestartPassesItsStartModeThroughToTheFirstServerPick() {
        val restart = body("changeTailnet").substringAfter("start={start->", "").substringBefore("withContext(")
        assertTrue(restart.contains("lost=") && restart.contains("connect(start=start)"))
        val connect = body("connect").substringBefore("while(!destroyed")
        assertTrue(connect.contains("varagain=start.offline"))
        assertTrue(connect.contains("pickLinks(setup,emptyMap(),accounts,offline=again)"))
    }

    @Test fun browserLoginCanDeferOnlyReloadsThatNeedNoProviderCall() {
        val reload = body("reload")
        assertTrue(reload.contains("if(!ready.needsProvider||setup.defaultMissing){if(deferForLogin(setup,accounts,seen))return"))
        assertTrue(reload.indexOf("deferForLogin(") == reload.lastIndexOf("deferForLogin("))
        assertTrue(reload.contains("pickLinks(setup,keep?.takeIf{keepFrom==generation}?:links,accounts,avoid,offline=true)"))
        assertTrue(reload.contains("install(ask.srv,ask.setup,picked,ask.accounts,ask.seen,pinRetry)"))
    }

    @Test fun pendingStartsAndCollisionPublicationWaitForTheBlockingTunnel() {
        for (name in listOf("apply", "restoreLastGood")) {
            val guard = body(name).substringAfter("startWithGrants(", "").substringBefore("srv.startOrReloadService")
            assertTrue(guard.contains("if(input.setup.home.tailnets.isNotEmpty()&&!input.setup.home.reviewedPair())holdForTailnetChange()"))
        }
        val publish = body("publishStatus").substringBefore("state.publishTs(")
        assertTrue(publish.contains("effects.status.saveRefusals(store,::hold)"))
        assertTrue(publish.contains("funhold(){runCatching{holdForTailnetChange()}"))
        assertTrue(body("holdForTailnetChange").contains("block(requireReplacement=true)"))
        assertTrue(body("apply").contains("valfresh=blocks||"))
    }

    @Test fun failedInstallChecksRunningGrantsBeforeKeepingTraffic() {
        val failure = body("install").substringAfter("FakePool.afterFailure(", "")
        assertTrue(failure.contains("if(outcome.mustHoldTraffic(lastInput?.setup,store.setup.value.home))lose("))
    }

    @Test fun watcherSkipsDelayAndReloadsEvenAfterARejectedEdit() {
        val watch = body("connect").substringAfter(".debounce{(s,_)->", "")
        assertTrue(watch.substringBefore(".onEach").contains("if(tailnetRefusal(s)||"))
        assertTrue(watch.substringAfter(".onEach", "").contains("revoked||tailnetRefusal(s)||"))
        assertTrue(body("reload").contains("valstopNow=tailnetRefusal(setup)||"))
        assertTrue(source.contains("funtailnetRefusal(saved:Setup)=tailnetRefusal(lastInput?.setup,saved.home)"))
    }

    @Test fun refusalForcesRecoveryEvenBeforeTheEngineWasReplaced() {
        val condition = body("install").substringAfter("FakePool.afterFailure(", "").substringBefore(",{ranRestores")
        assertTrue(condition.contains("||tailnetRefusal(store.setup.value)||"))
    }

    @Test fun verifiedSetupCutsAgainstTheInstalledAndLatestSavedGrants() {
        assertTrue(body("verifiedSetup").contains("if(applying)returnapplyingSetup(lastInput?.setup,checked,saved,reviewedHome)"))
        assertTrue(body("verifiedSetup").contains("returnverifiedSetup(lastInput?.setup,checked,saved)"))
        assertTrue(body("restoreLastGood").contains("::verifiedSetup"))
    }

    @Test fun rotationAndRecoveryKeepTheTunnelWhileStoppingTheEngine() {
        val rotation = body("watchPool").substringAfter("FakePool.move", "")
        assertTrue(rotation.contains("outcome.mustHoldTraffic(lastInput?.setup,store.setup.value.home)->lose("))
        val loss = body("lose")
        assertTrue(loss.contains("if(destroyed||!block())"))
        assertTrue(loss.substringAfter("!block()", "").contains("stopEngine(keepTun=true)"))
        assertTrue(body("block").contains("ensureBlockingTunnel("))
        assertTrue(body("stopEngine").contains("if(!keepTun)synchronized(tunnelLock){runCatching{tun?.close()}"))
    }

    @Test fun nativeLogoutProvidesDisconnectForTheSameClient() {
        val logout = body("tailscaleLogout")
        assertTrue(logout.contains("valclient=runCatching{Libbox.newStandaloneCommandClient()}"))
        assertTrue(logout.contains("client.tailscaleLogout(tag)"))
        assertTrue(logout.contains("client::disconnect"))
    }
}
