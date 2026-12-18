package app.unbraid

import app.unbraid.data.Mullvad
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class MullvadListHookTest {
    /** Clearing drops the hook only where it still is the caller's own: a newer service instance's stays. */
    @Test fun clearingDropsOnlyTheOwnersHook() {
        val mine: () -> Unit = {}
        val newer: () -> Unit = {}
        try {
            Mullvad.listChanged = mine
            Mullvad.clearListChanged(newer)
            assertSame(mine, Mullvad.listChanged)
            Mullvad.clearListChanged(mine)
            assertNull(Mullvad.listChanged)
        } finally { Mullvad.listChanged = null }
    }

    /** Clearing with no hook of one's own never touches another owner's. */
    @Test fun clearingWithNoHookLeavesAnotherOwnersHook() {
        val newer: () -> Unit = {}
        try {
            Mullvad.listChanged = newer
            Mullvad.clearListChanged(null)
            assertSame(newer, Mullvad.listChanged)
        } finally { Mullvad.listChanged = null }
    }
}
