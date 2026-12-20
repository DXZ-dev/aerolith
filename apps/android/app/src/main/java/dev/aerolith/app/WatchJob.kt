package dev.aerolith.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * Every ~15 minutes (Android's minimum) asks the server three things with the read-only token:
 * is it answering, is there a device it has not told you about, and are devices waiting for approval.
 * Only real answers are turned into notifications; "unreachable" is reported only from Wi-Fi.
 */
class WatchJob : JobService() {
    @Volatile private var worker: Thread? = null

    override fun onStartJob(p: JobParameters): Boolean {
        worker = thread {
            try { check(Store(this)) } catch (_: Exception) { /* next run tries again */ }
            jobFinished(p, false)
        }
        return true
    }

    override fun onStopJob(p: JobParameters): Boolean { worker?.interrupt(); return true }

    private fun check(s: Store) {
        if (!s.notify || s.token.isEmpty() || !s.configured) return
        val health = try { Net.get(s, "/api/v1/health") } catch (_: Exception) { null }
        if (health == null || health.first != 200) {
            if (!onWifi(this)) return // away from home the LAN server is simply out of reach
            s.failures = s.failures + 1
            if (s.failures >= 2 && !s.downNotified) {
                s.downNotified = true
                post(1, getString(R.string.notif_down), getString(R.string.notif_down_body))
            }
            return
        }
        s.failures = 0
        if (s.downNotified) { s.downNotified = false; post(1, getString(R.string.notif_back), getString(R.string.notif_back_body)) }

        val dev = Net.get(s, "/api/v1/devices")
        if (dev.first == 401 || dev.first == 403) {
            if (!s.tokenRejected) { s.tokenRejected = true; post(4, getString(R.string.notif_token), getString(R.string.notif_token_body)) }
            return
        }
        s.tokenRejected = false
        if (dev.first == 200) {
            val list = JSONObject(dev.second).optJSONArray("devices")
            val now = HashMap<String, String>()
            for (i in 0 until (list?.length() ?: 0)) {
                val d = list!!.getJSONObject(i)
                val key = d.optString("mac").ifEmpty { d.optString("key") }
                if (key.isEmpty()) continue
                val name = d.optString("name").ifEmpty { d.optString("maker").ifEmpty { getString(R.string.unnamed_device) } }
                now[key] = name
            }
            val seen = s.seen
            if (seen != null) {
                val fresh = now.filterKeys { it !in seen }.values.toList()
                if (fresh.isNotEmpty()) {
                    val shown = fresh.take(3).joinToString(", ") + if (fresh.size > 3) " +${fresh.size - 3}" else ""
                    post(2, getString(R.string.notif_new_device), getString(R.string.notif_new_devices_body, shown))
                }
            }
            s.seen = (seen ?: emptySet()) + now.keys // first run only learns, so it never announces the whole network
        }

        val q = Net.get(s, "/api/v1/quarantine")
        if (q.first == 200) {
            val n = JSONObject(q.second).optJSONArray("devices")?.length() ?: 0
            if (n > 0 && n != s.lastWaiting) post(3, getString(R.string.notif_waiting), getString(R.string.notif_waiting_body, n))
            s.lastWaiting = n
        }
    }

    private fun post(id: Int, title: String, body: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.notif_channel), NotificationManager.IMPORTANCE_DEFAULT))
        val open = PendingIntent.getActivity(this, 0, Intent(this, WebActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        nm.notify(id, Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(title).setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setContentIntent(open).setAutoCancel(true).build())
    }

    companion object {
        private const val CHANNEL = "alerts"
        private const val JOB_ID = 4201

        fun schedule(ctx: Context) {
            val js = ctx.getSystemService(JobScheduler::class.java)
            if (js.getPendingJob(JOB_ID) != null) return
            js.schedule(
                JobInfo.Builder(JOB_ID, ComponentName(ctx, WatchJob::class.java))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(15 * 60 * 1000L)
                    .setPersisted(true)
                    .build()
            )
        }

        fun cancel(ctx: Context) = ctx.getSystemService(JobScheduler::class.java).cancel(JOB_ID)

        private fun onWifi(ctx: Context): Boolean {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        }
    }
}
