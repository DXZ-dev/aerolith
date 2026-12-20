package dev.aerolith.app

import android.content.Context
import android.content.SharedPreferences

/** The one server this phone talks to, kept in private app storage. */
class Store(ctx: Context) {
    private val p: SharedPreferences = ctx.applicationContext.getSharedPreferences("aerolith", Context.MODE_PRIVATE)

    /** `host:port`, no scheme. */
    var address: String
        get() = p.getString("address", "") ?: ""
        set(v) = p.edit().putString("address", v).apply()

    /** SHA-256 of the certificate the user chose to trust; empty = use Android's own trust store. */
    var pin: String
        get() = p.getString("pin", "") ?: ""
        set(v) = p.edit().putString("pin", v).apply()

    var token: String
        get() = p.getString("token", "") ?: ""
        set(v) = p.edit().putString("token", v).apply()

    var notify: Boolean
        get() = p.getBoolean("notify", false)
        set(v) = p.edit().putBoolean("notify", v).apply()

    /** MACs / keys of devices already announced, so each one is announced once. */
    var seen: Set<String>?
        get() = p.getStringSet("seen", null)
        set(v) = p.edit().putStringSet("seen", v).apply()

    var failures: Int
        get() = p.getInt("failures", 0)
        set(v) = p.edit().putInt("failures", v).apply()

    var downNotified: Boolean
        get() = p.getBoolean("down", false)
        set(v) = p.edit().putBoolean("down", v).apply()

    var tokenRejected: Boolean
        get() = p.getBoolean("badtoken", false)
        set(v) = p.edit().putBoolean("badtoken", v).apply()

    var lastWaiting: Int
        get() = p.getInt("waiting", 0)
        set(v) = p.edit().putInt("waiting", v).apply()

    val configured: Boolean get() = address.isNotBlank()
    val baseUrl: String get() = "https://$address"

    /** Forget everything learned about the old server. */
    fun resetLearned() {
        p.edit().remove("seen").putInt("failures", 0).putBoolean("down", false).putInt("waiting", 0).putBoolean("badtoken", false).apply()
    }
}
