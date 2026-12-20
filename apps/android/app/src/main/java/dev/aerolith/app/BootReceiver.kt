package dev.aerolith.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Re-arms the background check after a reboot. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        if (i.action == Intent.ACTION_BOOT_COMPLETED && Store(ctx).let { it.notify && it.configured }) WatchJob.schedule(ctx)
    }
}
