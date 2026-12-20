package dev.aerolith.app

import java.net.URL
import java.security.MessageDigest
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** Result of looking at a server before the user trusts it. */
data class Probe(val version: String?, val pin: String?, val systemTrusted: Boolean)

object Net {
    private const val TIMEOUT_MS = 8000

    fun fingerprint(cert: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString(":") { "%02X".format(it) }

    /** `192.168.1.10:8053`, `https://nas.local:8053/` and `nas.local` (port 8053) all become host:port. */
    fun parseAddress(raw: String): String? {
        var s = raw.trim().removePrefix("https://").substringBefore('/')
        if (s.isEmpty() || s.contains(' ') || s.startsWith("http://")) return null
        if (!s.contains(':') || (s.startsWith("[") && s.endsWith("]"))) s += ":8053"
        val port = s.substringAfterLast(':').toIntOrNull() ?: return null
        val host = s.substringBeforeLast(':')
        if (host.isEmpty() || port !in 1..65535) return null
        return "$host:$port"
    }

    private fun systemManager(): X509TrustManager {
        val f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        f.init(null as KeyStore?)
        return f.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    /** Accepts only the pinned leaf certificate; with no pin, Android's normal rules apply. */
    private class Pinned(private val pin: String) : X509TrustManager {
        private val system = systemManager()
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = system.checkClientTrusted(chain, authType)
        override fun getAcceptedIssuers(): Array<X509Certificate> = system.acceptedIssuers
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            if (pin.isEmpty()) return system.checkServerTrusted(chain, authType)
            if (chain.isEmpty() || !fingerprint(chain[0]).equals(pin, ignoreCase = true)) {
                throw CertificateException("certificate does not match the one you trusted")
            }
        }
    }

    fun factory(pin: String): SSLSocketFactory {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(Pinned(pin)), null)
        return ctx.socketFactory
    }

    /** A pinned certificate is matched exactly, so the name in it (often just an IP) does not matter. */
    private fun verifier(pin: String): HostnameVerifier =
        if (pin.isEmpty()) HttpsURLConnection.getDefaultHostnameVerifier() else HostnameVerifier { _, _ -> true }

    fun open(base: String, pin: String, path: String, token: String = "", cookie: String? = null): HttpsURLConnection {
        val c = URL(base + path).openConnection() as HttpsURLConnection
        c.sslSocketFactory = factory(pin)
        c.hostnameVerifier = verifier(pin)
        c.connectTimeout = TIMEOUT_MS
        c.readTimeout = TIMEOUT_MS
        c.instanceFollowRedirects = false
        c.setRequestProperty("Accept", "application/json")
        if (token.isNotEmpty()) c.setRequestProperty("Authorization", "Bearer $token")
        if (cookie != null) c.setRequestProperty("Cookie", cookie)
        return c
    }

    /** GET returning the status and body (body capped at 2 MB). */
    fun get(store: Store, path: String): Pair<Int, String> {
        val c = open(store.baseUrl, store.pin, path, store.token)
        try {
            val code = c.responseCode
            val stream = if (code in 200..299) c.inputStream else c.errorStream
            val body = stream?.use { it.readNBytes(2_000_000).decodeToString() } ?: ""
            return code to body
        } finally {
            c.disconnect()
        }
    }

    /**
     * Look at a server without sending any credentials: first with Android's own rules, then (if that fails
     * on the certificate) with a capture that only reads the certificate and asks the public /health page.
     */
    fun probe(address: String): Probe {
        val base = "https://$address"
        try {
            val c = open(base, "", "/api/v1/health")
            val body = c.inputStream.use { it.readNBytes(100_000).decodeToString() }
            c.disconnect()
            return Probe(versionOf(body), null, true)
        } catch (e: javax.net.ssl.SSLException) {
            // fall through to the pin flow
        }
        var leaf: X509Certificate? = null
        val capture = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) { leaf = chain.firstOrNull() }
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(capture), null)
        val c = URL("$base/api/v1/health").openConnection() as HttpsURLConnection
        c.sslSocketFactory = ctx.socketFactory
        c.hostnameVerifier = HostnameVerifier { _, _ -> true }
        c.connectTimeout = TIMEOUT_MS
        c.readTimeout = TIMEOUT_MS
        val body = try { c.inputStream.use { it.readNBytes(100_000).decodeToString() } } finally { c.disconnect() }
        val cert = leaf ?: throw CertificateException("the server sent no certificate")
        return Probe(versionOf(body), fingerprint(cert), false)
    }

    private fun versionOf(body: String): String? =
        try { org.json.JSONObject(body).takeIf { it.has("version") }?.getString("version") } catch (_: Exception) { null }
}
