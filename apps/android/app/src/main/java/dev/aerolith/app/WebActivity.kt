package dev.aerolith.app

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslError
import android.os.Bundle
import android.provider.MediaStore
import android.util.Base64
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.URLUtil
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.ProgressBar
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import kotlin.concurrent.thread

/** The full AEROLITH admin panel, in a WebView locked to the one server the user chose. */
class WebActivity : Activity() {
    private lateinit var store: Store
    private lateinit var web: WebView
    private lateinit var bar: ProgressBar
    private lateinit var banner: TextView

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        store = Store(this)
        if (!store.configured) { startActivity(Intent(this, SetupActivity::class.java)); finish(); return }
        if (store.notify) WatchJob.schedule(this)

        web = WebView(this)
        bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { max = 100; visibility = View.GONE }
        banner = TextView(this).apply {
            setTextColor(0xFFFFFFFF.toInt()); setBackgroundColor(0xFFB3261E.toInt()); setPadding(32, 20, 32, 20)
            visibility = View.GONE
        }
        val root = FrameLayout(this)
        root.addView(web, FrameLayout.LayoutParams(-1, -1))
        root.addView(bar, FrameLayout.LayoutParams(-1, 8))
        root.addView(banner, FrameLayout.LayoutParams(-1, -2))
        setContentView(root)

        with(web.settings) {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSupportZoom(false)
        }
        CookieManager.getInstance().setAcceptCookie(true)
        web.addJavascriptInterface(Bridge(), "AerolithApp")
        web.setBackgroundColor(getColor(R.color.ink))

        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest): Boolean {
                val u = r.url
                if (u.scheme == "https" && u.authority == store.address) return false
                if (u.scheme == "https" || u.scheme == "http") startActivity(Intent(Intent.ACTION_VIEW, u))
                return true
            }

            override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) {
                val cert = e.certificate?.x509Certificate
                if (cert != null && store.pin.isNotEmpty() && Net.fingerprint(cert).equals(store.pin, ignoreCase = true)) {
                    h.proceed()
                } else {
                    h.cancel()
                    if (e.url?.startsWith(store.baseUrl) == true) show(getString(R.string.cert_changed))
                }
            }

            override fun onReceivedError(v: WebView, r: WebResourceRequest, e: WebResourceError) {
                if (r.isForMainFrame) show(getString(R.string.load_failed, e.description))
            }

            override fun onPageStarted(v: WebView, url: String, f: Bitmap?) { bar.visibility = View.VISIBLE; banner.visibility = View.GONE }
            override fun onPageFinished(v: WebView, url: String) {
                bar.visibility = View.GONE
                if (url.startsWith(store.baseUrl)) v.evaluateJavascript(HOOK, null)
            }
        }
        web.webChromeClient = object : android.webkit.WebChromeClient() {
            override fun onProgressChanged(v: WebView, p: Int) { bar.progress = p }
        }
        web.setDownloadListener { url, _, disposition, mime, _ -> download(url, disposition, mime) }
        web.loadUrl(store.baseUrl + "/")
    }

    private fun show(msg: String) { banner.text = msg; banner.visibility = View.VISIBLE }

    /** Downloads the panel starts (the monthly report) need the signed-in session and the pinned certificate. */
    private fun download(url: String, disposition: String?, mime: String?) {
        if (!url.startsWith(store.baseUrl)) return
        val cookie = CookieManager.getInstance().getCookie(url)
        thread {
            try {
                val c = Net.open(store.baseUrl, store.pin, url.removePrefix(store.baseUrl), "", cookie)
                c.setRequestProperty("Accept", "*/*")
                if (c.responseCode !in 200..299) throw IllegalStateException("HTTP ${c.responseCode}")
                val name = URLUtil.guessFileName(url, disposition, mime)
                val bytes = c.inputStream.use { it.readNBytes(64_000_000) }
                c.disconnect()
                saveFile(name, mime ?: "application/octet-stream", bytes)
            } catch (e: Exception) {
                runOnUiThread { Toast.makeText(this, getString(R.string.download_failed, e.message ?: ""), Toast.LENGTH_LONG).show() }
            }
        }
    }

    private fun saveFile(name: String, mime: String, bytes: ByteArray) {
        val safe = name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifEmpty { "aerolith.bin" }
        val v = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, safe)
            put(MediaStore.Downloads.MIME_TYPE, mime)
        }
        val uri: Uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v)
            ?: throw IllegalStateException("could not create the file")
        contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
        runOnUiThread { Toast.makeText(this, getString(R.string.downloaded, safe), Toast.LENGTH_LONG).show() }
    }

    /** The panel saves exports through a blob link; Android cannot download those, so they come through here. */
    private inner class Bridge {
        @JavascriptInterface
        fun save(name: String, mime: String, base64: String) {
            thread {
                try { saveFile(name, mime.ifEmpty { "application/octet-stream" }, Base64.decode(base64, Base64.DEFAULT)) }
                catch (e: Exception) {
                    runOnUiThread { Toast.makeText(this@WebActivity, getString(R.string.download_failed, e.message ?: ""), Toast.LENGTH_LONG).show() }
                }
            }
        }
    }

    override fun onCreateOptionsMenu(m: Menu): Boolean { menuInflater.inflate(R.menu.web, m); return true }

    override fun onOptionsItemSelected(i: MenuItem): Boolean = when (i.itemId) {
        R.id.reload -> { web.reload(); true }
        R.id.settings -> { startActivity(Intent(this, SetupActivity::class.java)); true }
        else -> super.onOptionsItemSelected(i)
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (::web.isInitialized && web.canGoBack()) web.goBack() else super.onBackPressed()
    }

    override fun onResume() {
        super.onResume()
        // Coming back from the settings screen: load whatever server is saved now.
        if (::web.isInitialized && web.url != null && !web.url!!.startsWith(store.baseUrl)) web.loadUrl(store.baseUrl + "/")
    }

    override fun onDestroy() {
        if (::web.isInitialized) { (web.parent as? android.view.ViewGroup)?.removeView(web); web.destroy() }
        super.onDestroy()
    }

    companion object {
        private const val HOOK = """
            (function(){
              if (window.__aerolithHook) return; window.__aerolithHook = true;
              var orig = HTMLAnchorElement.prototype.click;
              HTMLAnchorElement.prototype.click = function(){
                var a = this;
                if (a.download && a.href && a.href.indexOf('blob:') === 0) {
                  fetch(a.href).then(function(r){ return r.blob(); }).then(function(b){
                    var fr = new FileReader();
                    fr.onload = function(){ AerolithApp.save(a.download, b.type || '', String(fr.result).split(',')[1] || ''); };
                    fr.readAsDataURL(b);
                  });
                  return;
                }
                return orig.apply(this, arguments);
              };
            })();
        """
    }
}
