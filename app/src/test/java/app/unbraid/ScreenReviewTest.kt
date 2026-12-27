package app.unbraid

import app.unbraid.data.Home
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.ui.asServerName
import app.unbraid.ui.nbKeyWait
import app.unbraid.ui.removeText
import app.unbraid.vpn.compactStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenReviewTest {
    @Test fun aServerNameAlwaysFitsABackup() {
        val flags = "\uD83C\uDDF3\uD83C\uDDF1".repeat(40)
        assertEquals(32 * 4, flags.asServerName().length)
        assertEquals("Home VPS", "Home VPS".asServerName())
        assertEquals(40, "a".repeat(60).asServerName().length)
    }

    @Test fun removingAnEntrySaysWhatGoesThroughIt() {
        assertTrue(removeText(0, emptyList(), through = listOf("Japan")).startsWith("Japan goes through this route"))
        assertTrue(removeText(0, emptyList(), through = listOf("Japan", "Spain")).startsWith("Japan, Spain go through"))
        assertEquals("No app chose it.", removeText(0, emptyList()))
    }

    @Test fun aRefusedKeyIsNotSentToTheExitPicker() {
        val ready = Home(nbSetupKey = "k")
        val wait = nbKeyWait(Setup(home = ready))
        val refused = nbKeyWait(Setup(home = ready.copy(nbRefused = true)))
        assertTrue(wait == null || "exit route" in wait)
        assertTrue(refused == null || "exit route" !in refused)
        assertEquals(wait == null, refused == null)
    }

    @Test fun onlyALowStatusWidgetDropsItsBadge() {
        assertTrue(compactStatus(110))
        assertFalse(compactStatus(150))
        assertFalse(compactStatus(220))
    }
}

class NbReasonTest {
    @Test fun aRefusedKeyIsSaidInPlainWords() {
        assertEquals("the server refused this setup key", app.unbraid.vpn.NbSignIn.reason("rpc error: desc = couldn't add peer: setup key is invalid"))
        assertEquals("connection refused", app.unbraid.vpn.NbSignIn.reason("sign in: connection refused"))
    }
}
