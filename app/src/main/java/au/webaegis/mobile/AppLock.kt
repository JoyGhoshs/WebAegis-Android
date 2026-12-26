package au.webaegis.mobile

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

class AppLock(context: Context) {
    private val prefs = context.getSharedPreferences("lock", Context.MODE_PRIVATE)

    companion object {
        const val MIN_LENGTH = 6
        private const val ITERATIONS = 120_000
        private const val MAX_ATTEMPTS = 5
        private const val PENALTY_MS = 30_000L
        private var failures = 0
        private var blockedUntil = 0L
    }

    val isConfigured: Boolean
        get() = prefs.contains("hash")

    fun create(password: String) {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        prefs.edit()
            .putString("salt", encode(salt))
            .putString("hash", encode(derive(password, salt)))
            .apply()
    }

    fun waitSeconds(): Long = ((blockedUntil - SystemClock.elapsedRealtime() + 999) / 1000).coerceAtLeast(0)

    fun verify(password: String): Boolean {
        if (waitSeconds() > 0) return false
        val salt = decode(prefs.getString("salt", null) ?: return false)
        val expected = decode(prefs.getString("hash", null) ?: return false)
        val matches = MessageDigest.isEqual(expected, derive(password, salt))
        if (matches) {
            failures = 0
        } else if (++failures >= MAX_ATTEMPTS) {
            failures = 0
            blockedUntil = SystemClock.elapsedRealtime() + PENALTY_MS
        }
        return matches
    }

    private fun derive(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    private fun encode(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun decode(text: String) = Base64.decode(text, Base64.NO_WRAP)
}
