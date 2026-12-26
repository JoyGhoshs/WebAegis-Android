package au.webaegis.mobile

import android.content.Context
import android.util.Base64
import java.security.SecureRandom

class Secrets(context: Context) {
    private val prefs = context.getSharedPreferences("secrets", Context.MODE_PRIVATE)

    val uiUser = "operator"
    val uiPassword = load("ui_password")
    val kaliToken = load("kali_token")

    private fun load(key: String): String {
        prefs.getString(key, null)?.let { return it }
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        val value = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        prefs.edit().putString(key, value).apply()
        return value
    }
}
