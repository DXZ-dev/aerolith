package dev.aerolith.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlin.concurrent.thread

/** First run and "Connection settings": pick the server, trust its certificate, optionally add a token. */
class SetupActivity : Activity() {
    private lateinit var store: Store
    private lateinit var address: EditText
    private lateinit var token: EditText
    private lateinit var notify: CheckBox
    private lateinit var status: TextView
    private lateinit var save: Button
    private lateinit var check: Button

    /** Pin chosen in this screen: null = not checked yet, "" = Android's own trust, else a fingerprint. */
    private var pending: String? = null
    private var checkedAddress = ""

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        store = Store(this)
        val dp = resources.displayMetrics.density
        fun px(n: Int) = (n * dp).toInt()

        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(px(22), px(28), px(22), px(28))
        }
        fun text(res: Int, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
            setText(res); textSize = size; setTextColor(color)
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setPadding(0, px(6), 0, px(6))
        }
        col.addView(text(R.string.setup_title, 24f, Color.WHITE, true))
        col.addView(text(R.string.setup_intro, 15f, getColor(R.color.muted)))

        address = EditText(this).apply {
            setHint(R.string.setup_address)
            setText(store.address)
            inputType = InputType.TYPE_TEXT_VARIATION_URI or InputType.TYPE_CLASS_TEXT
            setTextColor(Color.WHITE); setHintTextColor(getColor(R.color.muted))
            setSingleLine()
        }
        col.addView(address)

        token = EditText(this).apply {
            setHint(R.string.setup_token)
            setText(store.token)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setTextColor(Color.WHITE); setHintTextColor(getColor(R.color.muted))
            setSingleLine()
        }
        token.typeface = Typeface.DEFAULT
        col.addView(token)
        col.addView(text(R.string.setup_token_help, 13f, getColor(R.color.muted)))

        notify = CheckBox(this).apply {
            setText(R.string.setup_notify); isChecked = store.notify
            setTextColor(Color.WHITE)
        }
        col.addView(notify)

        status = TextView(this).apply { textSize = 14f; setTextColor(getColor(R.color.accent)); setPadding(0, px(12), 0, px(12)) }
        col.addView(status)

        check = Button(this).apply { setText(R.string.setup_connect); setOnClickListener { runCheck() } }
        save = Button(this).apply { setText(R.string.setup_save); isEnabled = store.configured; setOnClickListener { commit() } }
        col.addView(check)
        col.addView(save)
        (check.layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL

        if (store.configured) {
            pending = store.pin
            checkedAddress = store.address
        }
        setContentView(ScrollView(this).apply { addView(col); setBackgroundColor(getColor(R.color.ink)); isFillViewport = true })
    }

    private fun runCheck() {
        val addr = Net.parseAddress(address.text.toString())
        if (addr == null) { status.setText(R.string.setup_bad_address); return }
        status.setText(R.string.setup_checking)
        check.isEnabled = false
        thread {
            try {
                val p = Net.probe(addr)
                runOnUiThread {
                    check.isEnabled = true
                    if (p.version == null) { status.setText(R.string.setup_not_aerolith); return@runOnUiThread }
                    val found = getString(R.string.setup_found, p.version)
                    if (p.systemTrusted) {
                        accept(addr, "", found + "\n" + getString(R.string.setup_system_trust))
                    } else {
                        AlertDialog.Builder(this)
                            .setTitle(R.string.trust_title)
                            .setMessage(getString(R.string.trust_body, p.pin))
                            .setPositiveButton(R.string.trust_yes) { _, _ ->
                                accept(addr, p.pin!!, found + "\n" + getString(R.string.setup_trusted, p.pin.take(23) + "…"))
                            }
                            .setNegativeButton(R.string.trust_no, null)
                            .show()
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    check.isEnabled = true
                    status.text = getString(R.string.setup_unreachable, e.message ?: e.javaClass.simpleName)
                }
            }
        }
    }

    private fun accept(addr: String, pin: String, msg: String) {
        pending = pin
        checkedAddress = addr
        status.text = msg
        save.isEnabled = true
    }

    private fun commit() {
        val addr = Net.parseAddress(address.text.toString()) ?: run { status.setText(R.string.setup_bad_address); return }
        val pin = pending
        if (pin == null || addr != checkedAddress) { runCheck(); return }
        if (addr != store.address || pin != store.pin) store.resetLearned()
        store.address = addr
        store.pin = pin
        store.token = token.text.toString().trim()
        store.notify = notify.isChecked && store.token.isNotEmpty()
        if (store.notify && Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        if (store.notify) WatchJob.schedule(this) else WatchJob.cancel(this)
        startActivity(Intent(this, WebActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }
}
