package org.xsecurity.scanner.securitylog

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/** Daily cleanup also runs when the user has not opened the app recently. */
class SecurityEventRetentionWorker(
    context: Context,
    parameters: WorkerParameters
) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val pruned = runCatching {
            SecurityEventLog.pruneExpired(applicationContext, System.currentTimeMillis())
        }.getOrDefault(false)
        if (pruned) Result.success() else Result.retry()
    }
}

object SecurityEventRetentionScheduler {
    private const val WORK_NAME = "xsecurity_security_event_retention"

    fun schedule(context: Context) {
        val request = PeriodicWorkRequestBuilder<SecurityEventRetentionWorker>(1, TimeUnit.DAYS)
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
            WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            request
        )
    }
}
