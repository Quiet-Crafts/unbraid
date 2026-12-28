package app.unbraid.vpn

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.os.Process
import android.provider.Settings
import app.unbraid.APP
import app.unbraid.MainActivity
import app.unbraid.R
import androidx.core.content.edit

/**
 * When the app's process dies, its VPN goes with it. The service notes while it runs that it is on (since this boot),
 * and clears that when it sees a disconnect, pause, failure, or revoke. The update receiver and the restart service
 * use this note to decide whether to reconnect.
 *
 * Force stop ends the process without telling it, so the note also names the process that ran the VPN, and Android's
 * record of how that process ended decides: replaced by the update reconnects; stopped by the user (Force stop, the
 * task manager's Stop) never does. Where Android can't tell those apart (Android 13 records both as a user's request)
 * or has no record, nothing starts by itself: the notice offers the reconnect.
 *
 * A process id can come back in a later process of the app, so the note also holds a random id for the run, which the
 * process hands Android to keep with its exit record. Only a record carrying that run id counts; a record of another
 * process at the same id, or one of an update long ago, never starts the VPN.
 */
object AfterUpdate {
    private const val PREFS = "after_update"
    private const val ON_BOOT = "on_boot"
    private const val PID = "pid"
    private const val RUN = "run"
    private const val TOKEN = "token"
    private const val EXTRA = "after_update"
    const val OFF = "$APP is off after the update. Tap to reconnect."
    const val RESUME = "$APP couldn't resume by itself. Tap to reconnect."

    /**
     * The notice for a start that couldn't run or go foreground: the start after an update ([updated]), or a pause's timed
     * resume or the start after the process died ([timed]). Null for any other start, which the user made in the app or a
     * control that shows its own error.
     */
    fun refused(updated: Boolean, timed: Boolean) = when { updated -> OFF; timed -> RESUME; else -> null }

    enum class Step { None, Start, Tell }

    /** How the process that ran the VPN ended, as far as Android says. */
    enum class End { Alive, Updated, UserStopped, Unclear, Other }

    /** One of Android's exit records at the noted process id: the run id it carried, why and when (wall clock) it ended. */
    class Exit(val run: String?, val reason: Int, val at: Long)

    /** An update's record older than this is not the update being handled now. */
    const val FRESH = 15 * 60_000L

    /**
     * [marked]: the run noted as running the VPN; [mine]: this process's run; [exits]: Android's records at the noted
     * process id, of any process that had it. Before Android 14 an update and a Force stop share one reason.
     */
    fun end(marked: String?, mine: String, exits: List<Exit>, sdk: Int, now: Long): End {
        if (marked == null) return End.Unclear
        if (marked == mine) return End.Alive // already running again here (Always-on, or a start that won the race)
        val exit = exits.firstOrNull { it.run == marked } ?: return End.Unclear
        return end(exit.reason, sdk, fresh = now - exit.at in 0..FRESH)
    }

    private fun end(reason: Int, sdk: Int, fresh: Boolean) = when {
        reason == ApplicationExitInfo.REASON_PACKAGE_UPDATED -> if (fresh) End.Updated else End.Unclear
        reason == ApplicationExitInfo.REASON_USER_REQUESTED -> if (sdk >= 34) End.UserStopped else End.Unclear
        reason == ApplicationExitInfo.REASON_USER_STOPPED -> End.UserStopped
        else -> End.Other // a crash, or Android needed the memory: before an update, the VPN wasn't running
    }

    /** What to do once the app was replaced: [onBoot] is the boot the VPN was noted on in, or null when it wasn't on. */
    fun step(onBoot: Int?, boot: Int, end: End) = when {
        onBoot == null || onBoot != boot -> Step.None
        end == End.Updated -> Step.Start
        end == End.Unclear -> Step.Tell // never started by itself when the user may have stopped it
        else -> Step.None
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun boot(ctx: Context) = Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT, -1)

    /** This process's run id, handed to Android once for its exit record. */
    private val thisRun = java.util.UUID.randomUUID().toString()
    private val handed = java.util.concurrent.atomic.AtomicBoolean()

    /** A running VPN and a timed pause each record the process responsible for them. */
    internal fun markRun(ctx: Context, editor: SharedPreferences.Editor) {
        if (handed.compareAndSet(false, true))
            runCatching { ctx.getSystemService(ActivityManager::class.java).setProcessStateSummary(thisRun.toByteArray()) }
        editor.putInt(PID, Process.myPid()).putString(RUN, thisRun)
    }

    internal fun end(ctx: Context, p: SharedPreferences): End {
        val pid = p.getInt(PID, 0).takeIf { it > 0 } ?: return End.Unclear
        val marked = p.getString(RUN, null) ?: return End.Unclear
        val exits = if (marked == thisRun) emptyList() else runCatching { ctx.getSystemService(ActivityManager::class.java)
            .getHistoricalProcessExitReasons(ctx.packageName, pid, 0)
            .map { Exit(it.processStateSummary?.decodeToString(), it.reason, it.timestamp) } }.getOrNull().orEmpty()
        return end(marked, thisRun, exits, Build.VERSION.SDK_INT, System.currentTimeMillis())
    }

    internal fun comeback(ctx: Context) = prefs(ctx).let { p -> Comeback.step(p.getInt(ON_BOOT, -1), boot(ctx), end(ctx, p)) }

    /** The VPN runs. Written at once: the process can end any moment after. */
    fun on(ctx: Context) {
        runCatching { prefs(ctx).edit(commit = true) { putInt(ON_BOOT, boot(ctx)); markRun(ctx, this) } }
        runCatching { ctx.startService(Intent(ctx, Comeback::class.java)) }
    }

    /** The VPN stopped by a way the app sees (disconnect, pause, failure, revoke, service end). */
    fun off(ctx: Context) {
        runCatching { if (prefs(ctx).contains(ON_BOOT)) prefs(ctx).edit(commit = true) { remove(ON_BOOT); remove(PID); remove(RUN) } }
        runCatching { ctx.stopService(Intent(ctx, Comeback::class.java)) }
    }

    /** [text] ("unbraid is off after the update") with a tap that reconnects: only that notice's tap carries the token. */
    fun tell(ctx: Context, text: String = OFF) {
        val token = java.util.UUID.randomUUID().toString()
        runCatching { prefs(ctx).edit(commit = true) { putString(TOKEN, token) } }
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("alerts", "Problems", NotificationManager.IMPORTANCE_DEFAULT))
        val tap = PendingIntent.getActivity(ctx, 5, Intent(ctx, MainActivity::class.java).putExtra(EXTRA, token),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        nm.notify(2, Notification.Builder(ctx, "alerts").setSmallIcon(R.drawable.ic_tile).setContentTitle(APP)
            .setContentText(text).setContentIntent(tap).setAutoCancel(true).build())
    }

    // Both activities run in this process. Leave any outstanding notification's tap intact.
    private var widgetTap: String? = null
    internal fun widgetConnect(ctx: Context): Intent {
        val token = java.util.UUID.randomUUID().toString()
        widgetTap = token
        return Intent(ctx, MainActivity::class.java).putExtra(EXTRA, token)
    }

    /** MainActivity is open to every app. Only a token from our widget or notice asks it to connect, once. */
    fun claim(ctx: Context, intent: Intent?): Boolean {
        val sent = intent?.getStringExtra(EXTRA) ?: return false
        intent.removeExtra(EXTRA)
        if (sent == widgetTap) { widgetTap = null; return true }
        val p = prefs(ctx)
        if (sent != p.getString(TOKEN, null)) return false
        p.edit(commit = true) { remove(TOKEN) }
        return true
    }

    /**
     * The app was replaced. Not exported: only Android's own broadcast to this app reaches it. Android lets an app start
     * a foreground service from this broadcast; if the start is refused anyway, or consent is gone, the user is told.
     */
    class Receiver : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
            val p = prefs(ctx)
            val onBoot = p.getInt(ON_BOOT, Int.MIN_VALUE).takeIf { p.contains(ON_BOOT) }
            val end = end(ctx, p)
            if (end == End.Alive) return // the VPN already runs again in this process: its note stays
            off(ctx) // the start below notes it again once connected
            when (step(onBoot, boot(ctx), end)) {
                Step.None -> Unit
                Step.Tell -> tell(ctx)
                Step.Start -> runCatching { UnbraidVpn.startAfterUpdate(ctx) }.onFailure { tell(ctx) }
            }
        }
    }
}
