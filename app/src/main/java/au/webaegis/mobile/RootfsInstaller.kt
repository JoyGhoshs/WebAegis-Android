package au.webaegis.mobile

import android.content.Context
import android.net.ConnectivityManager
import java.io.File
import kotlin.concurrent.thread

class RootfsInstaller(
    private val context: Context,
    private val log: (String) -> Unit,
    private val onProgress: (Int) -> Unit,
) {
    val rootfs = File(context.filesDir, "rootfs")
    private val staging = File(context.filesDir, "rootfs.tmp")
    private val previous = File(context.filesDir, "rootfs.old")
    private val marker = File(context.filesDir, "rootfs.version")
    private val dataPath = "opt/webaegis/harness/data"
    private val remoteFonts = Regex("[ \\t]*<link[^>]*fonts\\.(googleapis|gstatic)\\.com[^>]*>\\r?\\n?")

    fun isInstalled() = File(rootfs, "opt/webaegis/start.sh").isFile

    fun install() {
        val version = context.assets.open("system/rootfs.version").bufferedReader().use { it.readText().trim() }
        val installed = isInstalled()
        if (installed && marker.isFile && marker.readText() == version) {
            configure()
            return
        }
        val size = context.assets.openFd("system/rootfs.bin").use { it.length }
        log("Unpacking ${size / 1048576} MB")
        onProgress(0)
        remove(staging)
        remove(previous)
        check(staging.mkdirs()) { "Cannot create ${staging.absolutePath}" }
        extract(size)
        if (installed) {
            val oldData = File(rootfs, dataPath)
            val newData = File(staging, dataPath)
            if (oldData.isDirectory) {
                remove(newData)
                check(oldData.renameTo(newData)) { "Cannot preserve saved data" }
            }
            check(rootfs.renameTo(previous)) { "Cannot replace the old system" }
        } else {
            remove(rootfs)
        }
        check(staging.renameTo(rootfs)) { "Cannot activate the new system" }
        remove(previous)
        marker.writeText(version)
        configure()
        log("System ready")
    }

    private fun extract(size: Long) {
        val process = ProcessBuilder(
            "/system/bin/tar", "-x", "-z", "-o", "-f", "-", "-C", staging.absolutePath, "--exclude=dev/*"
        ).redirectErrorStream(true).start()
        val output = StringBuilder()
        val drain = thread {
            process.inputStream.bufferedReader().forEachLine {
                if (output.length < 4000) output.appendLine(it)
            }
        }
        val total = size.coerceAtLeast(1)
        var done = 0L
        val buffer = ByteArray(1 shl 16)
        runCatching {
            context.assets.open("system/rootfs.bin").use { input ->
                process.outputStream.use { sink ->
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        sink.write(buffer, 0, count)
                        done += count
                        onProgress((done * 1000 / total).toInt())
                    }
                }
            }
        }
        val code = process.waitFor()
        drain.join()
        check(code == 0) { "Unpacking failed ($code): ${output.toString().takeLast(600)}" }
    }

    private fun configure() {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val servers = manager.getLinkProperties(manager.activeNetwork)
            ?.dnsServers
            ?.mapNotNull { it.hostAddress }
            ?.filterNot { it.contains('%') }
            .orEmpty()
        val resolvers = (servers + listOf("1.1.1.1", "8.8.8.8")).distinct()
        write("etc/resolv.conf", resolvers.joinToString("") { "nameserver $it\n" })
        write("etc/hosts", "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n")
        write("etc/apt/apt.conf.d/99android", "APT::Sandbox::User \"root\";\n")
        File(rootfs, "tmp").mkdirs()
        applyMobileInterface()
        write("opt/webaegis/check.sh", context.assets.open("system/check.sh").bufferedReader().use { it.readText() })
        for (name in listOf("browser-mode.mjs", "device-test.mjs")) {
            write("opt/webaegis/android/$name", context.assets.open("system/$name").bufferedReader().use { it.readText() })
        }
    }

    private fun applyMobileInterface() {
        val public = "opt/webaegis/harness/public"
        for (stale in listOf("m", "fonts.css", "mobile.css", "mobile.js")) remove(File(rootfs, "$public/$stale"))
        for (name in context.assets.list("ui").orEmpty()) {
            val content = context.assets.open("ui/$name").bufferedReader().use { it.readText() }
            write(if (name == "index.html") "$public/$name" else "$public/m/$name", content)
        }
        val login = File(rootfs, "$public/login.html").readText()
        val updated = login.replace(remoteFonts, "")
        if (updated != login) write("$public/login.html", updated)
    }

    private fun write(path: String, content: String) {
        val file = File(rootfs, path)
        file.parentFile?.mkdirs()
        run("/system/bin/rm", "-f", file.absolutePath)
        file.writeText(content)
    }

    private fun remove(target: File) {
        run("/system/bin/rm", "-rf", target.absolutePath)
    }

    private fun run(vararg command: String) {
        val process = ProcessBuilder(*command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        val code = process.waitFor()
        check(code == 0) { "${command.first()} failed ($code): ${output.takeLast(600)}" }
    }
}
