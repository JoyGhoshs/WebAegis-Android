package au.webaegis.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

enum class Stage { IDLE, PREPARING, UNPACKING, TOOLS, ENGINE, READY, FAILED, STOPPED }

class HarnessService : Service() {
    companion object {
        const val ACTION_STOP = "au.webaegis.mobile.STOP"
        const val EXTRA_SMOKE = "smoke"
        const val BASE_URL = "http://127.0.0.1:7788"
        private const val TOOLS_URL = "http://127.0.0.1:9099/health"
        private const val TAG = "WebAegis"
        private const val LIMIT = 200
        private val lines = ArrayDeque<String>()

        @Volatile
        var stage = Stage.IDLE
            private set

        @Volatile
        var progress = 0
            private set

        @Volatile
        var error = ""
            private set

        @Volatile
        private var running = false

        private fun append(line: String) {
            Log.i(TAG, line)
            synchronized(lines) {
                lines.addLast(line)
                while (lines.size > LIMIT) lines.removeFirst()
            }
        }

        private fun recent(): String = synchronized(lines) { lines.takeLast(6).joinToString("\n") }
    }

    private var process: Process? = null
    private var wakeLock: PowerManager.WakeLock? = null

    @Volatile
    private var stopping = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopping = true
            stage = Stage.STOPPED
            process?.destroy()
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(1, notification())
        if (!running) {
            running = true
            stopping = false
            stage = Stage.PREPARING
            progress = 0
            error = ""
            synchronized(lines) { lines.clear() }
            launch(intent?.getBooleanExtra(EXTRA_SMOKE, false) == true)
        }
        return START_NOT_STICKY
    }

    private fun launch(smoke: Boolean) {
        wakeLock = getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "webaegis:harness")
            .apply { acquire() }
        thread(name = "harness") {
            try {
                val installer = RootfsInstaller(this, ::append) {
                    stage = Stage.UNPACKING
                    progress = it
                }
                installer.install()
                stage = Stage.TOOLS
                val secrets = Secrets(this)
                val script = if (smoke) "/opt/webaegis/check.sh" else "/opt/webaegis/start.sh"
                val environment = mapOf(
                    "KALI_TOKEN" to secrets.kaliToken,
                    "WEBAEGIS_UI_USER" to secrets.uiUser,
                    "WEBAEGIS_UI_PASSWORD" to secrets.uiPassword,
                    "NODE_OPTIONS" to "--import /opt/webaegis/android/browser-mode.mjs",
                )
                val started = Proot(this, installer.rootfs).start(listOf("/bin/bash", script), environment)
                process = started
                if (!smoke) watch(started, secrets.kaliToken)
                File(filesDir, "harness.log").bufferedWriter().use { writer ->
                    started.inputStream.bufferedReader().forEachLine { line ->
                        append(line)
                        writer.appendLine(line)
                        writer.flush()
                    }
                }
                val code = started.waitFor()
                append("Process exited with code $code")
                if (!stopping) {
                    error = recent()
                    stage = Stage.FAILED
                }
            } catch (failure: Exception) {
                append("Failed: ${failure.message}")
                if (!stopping) {
                    error = failure.message.orEmpty()
                    stage = Stage.FAILED
                }
            } finally {
                running = false
                process = null
                stopSelf()
            }
        }
    }

    private fun watch(target: Process, token: String) {
        thread(name = "health") {
            while (target.isAlive && !stopping) {
                val tools = reachable(TOOLS_URL, token)
                val engine = reachable("$BASE_URL/api/health", null)
                if (!target.isAlive || stopping) break
                stage = when {
                    engine && tools -> Stage.READY
                    tools -> Stage.ENGINE
                    else -> Stage.TOOLS
                }
                Thread.sleep(if (stage == Stage.READY) 5000 else 700)
            }
        }
    }

    private fun reachable(address: String, token: String?): Boolean = runCatching {
        val connection = URL(address).openConnection() as HttpURLConnection
        connection.connectTimeout = 2000
        connection.readTimeout = 4000
        token?.let { connection.setRequestProperty("X-WebAegis-Token", it) }
        try {
            connection.responseCode == 200
        } finally {
            connection.disconnect()
        }
    }.getOrDefault(false)

    override fun onDestroy() {
        stopping = true
        process?.destroy()
        wakeLock?.takeIf { it.isHeld }?.release()
        super.onDestroy()
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel("harness", "Engine", NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, HarnessService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, "harness")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("WebAegis is running")
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Stop", stop).build())
            .setOngoing(true)
            .build()
    }
}
