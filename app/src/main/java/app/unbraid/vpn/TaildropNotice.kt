package app.unbraid.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import app.unbraid.R

/**
 * The notification of a send. The private version may name the file and the device; the public one (the lock screen's)
 * never does, and neither does any log. Failures say one generic thing: why a peer refused is never shown.
 */
object TaildropNotice {
    const val CHANNEL = "taildrop-send"
    const val ID = 7
    const val CANCEL = "app.unbraid.TAILDROP_CANCEL"

    /** One notification's words and bar: [max] 0 = no bar, [indeterminate] when the size is unknown. */
    class Text(val title: String, val text: String, val max: Int = 0, val now: Int = 0, val indeterminate: Boolean = false)

    /** [str] resolves a string resource with its arguments (the resources in the app, a fake in a test). Returns private, public. */
    fun render(p: SendProgress, str: (Int, List<Any>) -> String): Pair<Text, Text> {
        val more = p.files - 1
        val s = p.state
        return when {
            s is SendState.Sending -> {
                val bar = if (s.size > 0) Triple(1000, (s.sent * 1000 / s.size).toInt().coerceIn(0, 1000), false) else Triple(0, 0, true)
                val files = if (p.files > 1) str(R.string.taildrop_file_of, listOf(s.file + 1, p.files)) else ""
                Text(if (more > 0) str(R.string.taildrop_sending_more, listOf(p.fileLabel, more, p.deviceLabel)) else str(R.string.taildrop_sending, listOf(p.fileLabel, p.deviceLabel)),
                    files, bar.first, bar.second, bar.third) to Text(str(R.string.taildrop_public_sending, emptyList()), "", bar.first, bar.second, bar.third)
            }
            s == SendState.Done -> Text(if (more > 0) str(R.string.taildrop_sent_more, listOf(p.fileLabel, more, p.deviceLabel)) else str(R.string.taildrop_sent, listOf(p.fileLabel, p.deviceLabel)), "") to
                Text(str(R.string.taildrop_public_sent, emptyList()), "")
            s == SendState.Cancelled -> Text(str(R.string.taildrop_cancelled, emptyList()), "") to Text(str(R.string.taildrop_cancelled, emptyList()), "")
            // Stopped after bytes went: what the engine already holds still goes out, so never "cancelled" (private or public).
            s == SendState.MayHaveArrived -> Text(str(R.string.taildrop_may_have_arrived, emptyList()), str(R.string.taildrop_may_have_arrived_hint, emptyList())) to
                Text(str(R.string.taildrop_public_stopped, emptyList()), "")
            else -> Text(str(R.string.taildrop_failed, emptyList()), str(R.string.taildrop_failed_hint, emptyList())) to Text(str(R.string.taildrop_failed, emptyList()), "")
        }
    }

    fun post(ctx: Context, p: SendProgress) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.taildrop_channel), NotificationManager.IMPORTANCE_LOW))
        val (priv, pub) = render(p) { id, args -> ctx.getString(id, *args.toTypedArray()) }
        fun builder(t: Text) = Notification.Builder(ctx, CHANNEL).setSmallIcon(R.drawable.ic_tile).setContentTitle(t.title).setContentText(t.text.ifEmpty { null })
            .also { if (t.max > 0 || t.indeterminate) it.setProgress(t.max, t.now, t.indeterminate) }
        val over = p.state.over
        val n = builder(priv).setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(builder(pub).setVisibility(Notification.VISIBILITY_PUBLIC).build())
            .setOngoing(!over).setOnlyAlertOnce(true).setCategory(Notification.CATEGORY_PROGRESS).setAutoCancel(over)
            .also { b ->
                if (over) b.setTimeoutAfter(20_000)
                else b.addAction(Notification.Action.Builder(null, ctx.getString(R.string.taildrop_cancel), cancelIntent(ctx, p.token)).build())
            }.build()
        nm.notify(ID, n)
    }

    /** An immutable, explicit intent to the non-exported receiver, tied to this job only: a later job's Cancel never matches it. */
    fun cancelIntent(ctx: Context, token: Long): PendingIntent = PendingIntent.getBroadcast(
        ctx, token.toInt(), Intent(CANCEL, Uri.parse("unbraid://taildrop/$token"), ctx, TaildropCancelReceiver::class.java).putExtra("token", token),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /**
     * Posting and clearing of one service, in one order: [close] waits for a post that is already running, and nothing is
     * shown after it, so no notice outlives the service (a post between its check and the system call cannot land after the clear).
     */
    class Gate(private val show: (SendProgress) -> Unit, private val hide: () -> Unit) {
        private val lock = Any()
        private var closed = false

        fun post(p: SendProgress) = synchronized(lock) { if (!closed) show(p) }
        fun close() = synchronized(lock) { closed = true; hide() }
    }

    fun clear(ctx: Context) = ctx.getSystemService(NotificationManager::class.java).cancel(ID)
}

/** The Cancel action of the send notification. An old or expired one is nothing, and nothing here starts the VPN. */
class TaildropCancelReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != TaildropNotice.CANCEL) return
        UnbraidVpn.taildropCancel(intent.getLongExtra("token", -1L))
    }
}
