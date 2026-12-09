package app.unbraid.data

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import app.unbraid.Unbraid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Network-constrained refresh work runs independently of the activity and the VPN. */
internal class ProtonRefresh : JobService() {
    private val scope = MainScope()
    private val running = mutableMapOf<Int, Job>()

    override fun onStartJob(params: JobParameters): Boolean {
        running[params.jobId] = scope.launch {
            val complete = withContext(Dispatchers.IO) { ProtonDirectory.refresh(Unbraid.store) }
            running.remove(params.jobId)
            jobFinished(params, !complete)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        running.remove(params.jobId)?.cancel()
        return true
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    /** A normal boot broadcast arrives after the user's credential-encrypted storage opens. */
    class Boot : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_BOOT_COMPLETED &&
                (Unbraid.store.unreadable.value || ProtonDirectory.hasSavedSession(Unbraid.store))) request(context)
        }
    }

    companion object {
        private const val PERIODIC = 220
        private const val SOON = 221

        fun schedule(context: Context, enabled: Boolean) {
            val scheduler = context.getSystemService(JobScheduler::class.java)
            if (!enabled) {
                scheduler.cancel(PERIODIC)
                return
            }
            if (scheduler.getPendingJob(PERIODIC) == null) {
                scheduler.schedule(job(context, PERIODIC).setPeriodic(ProtonDirectory.REFRESH_MS).setPersisted(true).build())
            }
        }

        fun request(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java)
            if (scheduler.getPendingJob(SOON) == null) scheduler.schedule(job(context, SOON).build())
        }

        private fun job(context: Context, id: Int) = JobInfo.Builder(id, ComponentName(context, ProtonRefresh::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
    }
}
