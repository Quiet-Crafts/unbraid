package app.unbraid

import app.unbraid.vpn.AfterUpdate.End
import app.unbraid.vpn.AfterUpdate.Step
import app.unbraid.vpn.Comeback
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.w3c.dom.Element

class ComebackTest {
    @Test fun aCrashOnThisBootRestartsTheVpn() = assertEquals(Step.Start, Comeback.step(3, 3, End.Other))

    @Test fun aVpnAlreadyRunningNeedsNoRestart() = assertEquals(Step.None, Comeback.step(3, 3, End.Alive))

    @Test fun anUpdateIsLeftToTheUpdateReceiver() = assertEquals(Step.None, Comeback.step(3, 3, End.Updated))

    @Test fun aUserStopNeverRestartsTheVpn() = assertEquals(Step.None, Comeback.step(3, 3, End.UserStopped))

    @Test fun anUnclearExitOnlyOffersAReconnect() = assertEquals(Step.Tell, Comeback.step(3, 3, End.Unclear))

    @Test fun thereIsNoRecoveryWithoutAnOnNoteFromThisBoot() {
        for (end in End.entries) {
            assertEquals(Step.None, Comeback.step(-1, 3, end))
            assertEquals(Step.None, Comeback.step(2, 3, end))
            assertEquals(Step.None, Comeback.step(-1, -1, end))
        }
    }

    @Test fun aComebackNeverTakesTheVpnFromAnotherApp() {
        val code = File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        val start = code.substringAfter("fun startAfterDeath(").substringBefore("\n        }")
        assertFalse("a start that prepares takes it back", "SERVICE_INTERFACE" in start || "ACTION_RESUME" in start)
        val requested = code.lines().single { "val requested = intent" in it }
        assertFalse("EXTRA_COMEBACK" in requested)
    }

    @Test fun theRestartServiceIsPrivateAndPlain() {
        val android = "http://schemas.android.com/apk/res/android"
        val document = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(File("src/main/AndroidManifest.xml"))
        val services = document.getElementsByTagName("service")
        val comeback = (0 until services.length).map { services.item(it) as Element }
            .single { it.getAttributeNS(android, "name") == ".vpn.Comeback" }
        assertEquals("false", comeback.getAttributeNS(android, "exported"))
        assertFalse(comeback.hasAttributeNS(android, "foregroundServiceType"))
    }
}
