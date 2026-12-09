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

/** Android schedules periodic refreshes and backs off failed attempts independently of the activity. */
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

        /** Runs once off the main thread. The directory uses only sessions still attached to a saved account. */
        fun onStartup(store: Store, setRetry: (Boolean) -> Unit) {
            setRetry(!ProtonDirectory.refresh(store))
        }

        fun schedule(context: Context, enabled: Boolean) = update(context, PERIODIC, enabled)

        fun request(context: Context, needed: Boolean = true) = update(context, SOON, needed)

        // A VPN can leave Android's job network constraint unsatisfied even when the ordinary Proton request works.
        // Null means the job is missing. Keep an existing unconstrained job, including its retry backoff.
        fun needsScheduling(requiresNetwork: Boolean?) = requiresNetwork != false

        @Synchronized
        private fun update(context: Context, id: Int, enabled: Boolean) {
            val scheduler = context.getSystemService(JobScheduler::class.java)
            if (!enabled) {
                scheduler.cancel(id)
                return
            }
            val pending = scheduler.getPendingJob(id)
            if (!needsScheduling(pending?.let { it.requiredNetwork != null })) return
            val job = JobInfo.Builder(id, ComponentName(context, ProtonRefresh::class.java))
            if (id == PERIODIC) job.setPeriodic(ProtonDirectory.REFRESH_MS).setPersisted(true)
            scheduler.schedule(job.build())
        }
    }
}
