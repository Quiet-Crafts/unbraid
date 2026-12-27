package app.unbraid

import app.unbraid.data.BLOCK
import app.unbraid.data.InstallState
import app.unbraid.data.Setup
import app.unbraid.ui.keepKnown
import app.unbraid.ui.refreshState
import org.junit.Assert.assertEquals
import org.junit.Test

/** An app list is read off the main thread: by the time it is written, an app it missed may be installed. */
class AppRefreshTest {
    private val absent = mapOf<String, InstallState>("app" to InstallState.Absent)
    private fun refresh(asked: Setup, now: Setup, nowSays: InstallState) =
        keepKnown(now, emptySet(), 1_000, observed = refreshState(asked, now, absent) { nowSays })

    private val chosen = Setup(apps = mapOf("app" to BLOCK))

    @Test fun anAppInstalledDuringTheReadKeepsItsChoice() {
        assertEquals(BLOCK, refresh(chosen, chosen, InstallState.Present(500)).apps["app"])
    }

    @Test fun aChoiceMadeDuringTheReadIsNotDropped() {
        assertEquals(BLOCK, refresh(Setup(), chosen, InstallState.Absent).apps["app"])
    }

    @Test fun anUninstalledAppStillLosesItsChoice() {
        assertEquals(null, refresh(chosen, chosen, InstallState.Absent).apps["app"])
    }

    @Test fun anArchivedAppKeepsItsChoice() {
        // Android reports an archived app as installed when asked by name.
        val archived = mapOf<String, InstallState>("app" to InstallState.Present(500))
        val kept = keepKnown(chosen, emptySet(), 1_000, observed = refreshState(chosen, chosen, archived) { InstallState.Absent })
        assertEquals(BLOCK, kept.apps["app"])
    }
}
