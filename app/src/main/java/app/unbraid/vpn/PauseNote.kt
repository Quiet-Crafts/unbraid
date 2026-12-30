package app.unbraid.vpn

import android.content.Context
import android.os.SystemClock
import android.provider.Settings

/**
 * The end of a pause the user set, noted so a start of Android's own (after it killed the app, an Always-on start, or
 * Android ending the service under the pause) pauses on instead of reconnecting early. It never lengthens a pause: it
 * counts only on the same boot and until its own end, so a note that couldn't be cleared just runs out. One that
 * couldn't be written leaves the old way: such a start reconnects.
 */
object PauseNote {
    private const val FILE = "pause"
    private const val MAX = 24 * 3_600_000L

    /** Notes a pause ending at [wake] on the elapsed clock. */
    fun note(c: Context, wake: Long, flags: VpnState) {
        runCatching { prefs(c).edit().putLong("wake", wake).putInt("boot", boot(c)).putBoolean("on", true)
            .putBoolean("alwaysOn", flags.alwaysOn).putBoolean("lockdown", flags.lockdown)
            .also { AfterUpdate.markRun(c, it) }.commit() }
    }

    /** Active apps → Stop leaves the alarm scheduled. Only a confirmed stop of this pause's process cancels it. */
    internal fun stopped(c: Context) = AfterUpdate.end(c, prefs(c)) == AfterUpdate.End.UserStopped

    /** The settings Android last reported before a pause that outlived its service. */
    internal fun flags(c: Context, state: VpnState) = runCatching {
        val p = prefs(c)
        state.copy(alwaysOn = p.getBoolean("alwaysOn", state.alwaysOn), lockdown = p.getBoolean("lockdown", state.lockdown))
    }.getOrDefault(state)

    /** A new process is Off while a pause still stands: it begins with the settings noted then, which Android reports only once a tunnel is up. */
    internal fun begin(c: Context, state: VpnState) = if (state.phase == VpnState.Phase.Off && wake(c) != null) flags(c, state) else state

    fun clear(c: Context) {
        runCatching { prefs(c).edit().clear().commit() }
    }

    /** The noted pause's end on the elapsed clock, or null when there is none still ahead to keep. */
    fun pending(c: Context): Long? = wake(c)?.takeIf { (it - SystemClock.elapsedRealtime()) in 1..MAX }

    /**
     * Whether the note is exactly the end the resume set for it ([wake]) has come to: same boot, that same deadline, and
     * that deadline reached. A stale note (cleared by a Stop or a manual start, or replaced by a newer pause), one from
     * another boot, or one whose end is still ahead is not this resume's ([UnbraidVpn.handle]).
     */
    fun due(c: Context, wake: Long): Boolean = wake > 0 && this.wake(c) == wake && SystemClock.elapsedRealtime() >= wake

    /** Whether a note of this boot has reached its own end, whatever that end was: an alarm from before it carried one. */
    fun due(c: Context): Boolean = wake(c)?.let { SystemClock.elapsedRealtime() >= it } == true

    /** A due timer can resume only while Android still grants this app VPN access. */
    internal inline fun resumeDue(ownsVpn: Boolean, resume: () -> Unit, keepPaused: () -> Unit) {
        if (ownsVpn) resume() else keepPaused()
    }

    /** The noted pause's end on the elapsed clock of this boot, also one that has since passed, or null when none holds. */
    fun wake(c: Context): Long? = runCatching {
        val p = prefs(c)
        if (!p.getBoolean("on", false)) return null
        val b = boot(c)
        if (b < 0 || p.getInt("boot", -2) != b) return null
        p.getLong("wake", -1).takeIf { it > 0 }
    }.getOrNull()

    private fun prefs(c: Context) = c.getSharedPreferences(FILE, Context.MODE_PRIVATE)
    private fun boot(c: Context) = Settings.Global.getInt(c.contentResolver, Settings.Global.BOOT_COUNT, -1)
}
