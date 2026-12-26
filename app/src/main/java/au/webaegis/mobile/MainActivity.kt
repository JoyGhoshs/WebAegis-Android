package au.webaegis.mobile

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.view.WindowManager
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.CookieManager
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import org.json.JSONObject
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private companion object {
        const val PICK_UPLOAD = 1
        const val SAVE_DOWNLOAD = 3
        const val RELOCK_MS = 5 * 60_000L
        var unlocked = false
        var leftAt = 0L
    }

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var frame: FrameLayout
    private lateinit var web: WebView
    private lateinit var loading: LoadingScreen
    private var password: View? = null
    private var signedIn = false
    private var signingIn = false
    private var visible = false
    private var upload: ValueCallback<Array<Uri>>? = null
    private var download: String? = null
    private var export: ByteArray? = null

    private val refresh = object : Runnable {
        override fun run() {
            update()
            if (visible) handler.postDelayed(this, 400)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        loading = LoadingScreen(this) { startHarness(false) }
        web = createWebView()
        frame = FrameLayout(this).apply {
            addView(web)
            addView(loading.root)
        }
        setContentView(frame)
        requestBatteryExemption()
        val debuggable = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        startHarness(debuggable && intent.getBooleanExtra(HarnessService.EXTRA_SMOKE, false))
    }

    override fun onResume() {
        super.onResume()
        visible = true
        if (unlocked && leftAt > 0 && SystemClock.elapsedRealtime() - leftAt > RELOCK_MS) lock()
        leftAt = 0
        handler.post(refresh)
    }

    override fun onPause() {
        visible = false
        leftAt = SystemClock.elapsedRealtime()
        handler.removeCallbacks(refresh)
        super.onPause()
    }

    override fun onDestroy() {
        web.destroy()
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (web.visibility != View.VISIBLE) {
            moveTaskToBack(true)
            return
        }
        web.evaluateJavascript("window.appBack ? window.appBack() : false") { handled ->
            if (handled != "true") moveTaskToBack(true)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data?.takeIf { resultCode == RESULT_OK }
        when (requestCode) {
            PICK_UPLOAD -> {
                upload?.onReceiveValue(uri?.let { arrayOf(it) })
                upload = null
            }
            SAVE_DOWNLOAD -> {
                val source = download
                val content = export
                download = null
                export = null
                if (uri != null && content != null) save(uri) { it.write(content) }
                if (uri != null && source != null) save(uri) { fetch(source, it) }
            }
        }
    }

    private fun update() {
        refreshScreen()
        window.navigationBarColor = if (web.visibility == View.VISIBLE) Palette.surface else Palette.background
    }

    private fun refreshScreen() {
        val stage = HarnessService.stage
        if (stage == Stage.PREPARING || stage == Stage.UNPACKING) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        if (stage != Stage.READY) {
            if (signedIn && stage != Stage.TOOLS && stage != Stage.ENGINE) signedIn = false
            if (!signedIn) {
                showPassword(false)
                web.visibility = View.INVISIBLE
                loading.root.visibility = View.VISIBLE
                loading.show(stage, HarnessService.progress, HarnessService.error)
            }
            return
        }
        if (!unlocked) {
            loading.root.visibility = View.GONE
            web.visibility = View.INVISIBLE
            showPassword(true)
            return
        }
        showPassword(false)
        if (signedIn) {
            loading.root.visibility = View.GONE
            web.visibility = View.VISIBLE
        } else {
            loading.root.visibility = View.VISIBLE
            loading.show(stage, 0, "")
            signIn()
        }
    }

    private fun showPassword(show: Boolean) {
        val current = password
        if (show && current == null) {
            password = PasswordScreen(this, AppLock(this)) {
                unlocked = true
                getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(frame.windowToken, 0)
                update()
            }.root.also { frame.addView(it) }
        } else if (!show && current != null) {
            frame.removeView(current)
            password = null
        }
    }

    private fun lock() {
        unlocked = false
        web.visibility = View.INVISIBLE
    }

    private fun signIn() {
        if (signingIn) return
        signingIn = true
        val secrets = Secrets(this)
        thread {
            val cookie = runCatching {
                val connection = URL("${HarnessService.BASE_URL}/api/auth/login").openConnection() as HttpURLConnection
                connection.requestMethod = "POST"
                connection.doOutput = true
                connection.setRequestProperty("content-type", "application/json")
                val body = JSONObject().put("username", secrets.uiUser).put("password", secrets.uiPassword)
                connection.outputStream.use { it.write(body.toString().toByteArray()) }
                try {
                    connection.getHeaderField("set-cookie").takeIf { connection.responseCode == 200 }
                } finally {
                    connection.disconnect()
                }
            }.getOrNull()
            handler.post {
                signingIn = false
                if (cookie != null) {
                    CookieManager.getInstance().setCookie(HarnessService.BASE_URL, cookie)
                    web.loadUrl("${HarnessService.BASE_URL}/")
                    signedIn = true
                    update()
                }
            }
        }
    }

    private fun startHarness(smoke: Boolean) {
        signedIn = false
        startForegroundService(
            Intent(this, HarnessService::class.java).putExtra(HarnessService.EXTRA_SMOKE, smoke)
        )
    }

    private fun save(target: Uri, write: (OutputStream) -> Unit) {
        Toast.makeText(this, "Saving file", Toast.LENGTH_SHORT).show()
        thread {
            val saved = runCatching { contentResolver.openOutputStream(target)!!.use(write) }.isSuccess
            handler.post {
                Toast.makeText(this, if (saved) "File saved" else "Saving failed", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun fetch(source: String, output: OutputStream) {
        val connection = URL(source).openConnection() as HttpURLConnection
        connection.setRequestProperty("cookie", CookieManager.getInstance().getCookie(HarnessService.BASE_URL))
        try {
            check(connection.responseCode == 200)
            connection.inputStream.use { it.copyTo(output) }
        } finally {
            connection.disconnect()
        }
    }

    private fun pickTarget(name: String, type: String) {
        startActivityForResult(
            Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(type)
                .putExtra(Intent.EXTRA_TITLE, name),
            SAVE_DOWNLOAD
        )
    }

    private inner class Bridge {
        @JavascriptInterface
        fun saveFile(name: String, type: String, content: String) {
            val bytes = Base64.decode(content, Base64.DEFAULT)
            handler.post {
                if (!isLocal(Uri.parse(web.url.orEmpty()))) return@post
                download = null
                export = bytes
                pickTarget(name, type)
            }
        }
    }

    private fun isLocal(url: Uri) = url.host == "127.0.0.1" && url.port == 7788

    @SuppressLint("SetJavaScriptEnabled")
    private fun createWebView() = WebView(this).apply {
        visibility = View.INVISIBLE
        setBackgroundColor(Palette.background)
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.allowFileAccess = false
        settings.textZoom = 100
        overScrollMode = View.OVER_SCROLL_NEVER
        clearCache(true)
        addJavascriptInterface(Bridge(), "WebAegisApp")

        webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                view: WebView,
                callback: ValueCallback<Array<Uri>>,
                params: FileChooserParams,
            ): Boolean {
                upload?.onReceiveValue(null)
                upload = callback
                return runCatching { startActivityForResult(params.createIntent(), PICK_UPLOAD) }.isSuccess
            }
        }

        webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val url = request.url
                if (url.scheme == "webaegis") {
                    if (url.host == "device") DeviceMode(this@MainActivity).choose()
                    if (url.host == "lock") {
                        lock()
                        update()
                    }
                    return true
                }
                if (isLocal(url)) {
                    if (url.path == "/login" || url.path == "/logout") {
                        signedIn = false
                        if (url.path == "/logout") lock()
                        update()
                        return true
                    }
                    return false
                }
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, url)) }
                return true
            }
        }

        setDownloadListener { url, _, disposition, type, _ ->
            if (!isLocal(Uri.parse(url))) return@setDownloadListener
            export = null
            download = url
            pickTarget(URLUtil.guessFileName(url, disposition, type), type ?: "application/octet-stream")
        }
    }

    @SuppressLint("BatteryLife")
    private fun requestBatteryExemption() {
        val power = getSystemService(PowerManager::class.java)
        if (power.isIgnoringBatteryOptimizations(packageName)) return
        runCatching {
            startActivity(
                Intent(
                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:$packageName")
                )
            )
        }
    }
}
