package au.webaegis.mobile

import android.content.Context
import java.io.File

class Proot(private val context: Context, private val rootfs: File) {
    fun start(command: List<String>, environment: Map<String, String>): Process {
        val native = context.applicationInfo.nativeLibraryDir
        val tmp = File(context.cacheDir, "proot").apply { mkdirs() }
        val shm = File(rootfs, "tmp/shm").apply { mkdirs() }
        val arguments = mutableListOf(
            "$native/libproot.so",
            "--kill-on-exit",
            "--link2symlink",
            "--sysvipc",
            "-L",
            "-0",
            "-r", rootfs.absolutePath,
            "-b", "/dev",
            "-b", "/proc",
            "-b", "/sys",
            "-b", "/dev/urandom:/dev/random",
            "-b", "/proc/self/fd:/dev/fd",
            "-b", "${shm.absolutePath}:/dev/shm",
        )
        fakeProcFiles().forEach { (source, target) ->
            arguments += listOf("-b", "${source.absolutePath}:$target")
        }
        arguments += listOf("-w", "/root")
        arguments += command

        val builder = ProcessBuilder(arguments).redirectErrorStream(true)
        builder.environment().apply {
            clear()
            put("PROOT_TMP_DIR", tmp.absolutePath)
            put("PROOT_LOADER", "$native/libproot_loader.so")
            put("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            put("HOME", "/root")
            put("TMPDIR", "/tmp")
            put("LANG", "C.UTF-8")
            put("TERM", "dumb")
            putAll(environment)
        }
        return builder.start()
    }

    private fun fakeProcFiles(): List<Pair<File, String>> {
        val contents = mapOf(
            "stat" to "cpu  0 0 0 0 0 0 0 0 0 0\n" +
                (0 until Runtime.getRuntime().availableProcessors()).joinToString("") { "cpu$it 0 0 0 0 0 0 0 0 0 0\n" } +
                "btime 0\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n",
            "loadavg" to "0.00 0.00 0.00 1/1 1\n",
            "uptime" to "1.00 1.00\n",
            "version" to "Linux version 6.1.0 (webaegis) #1 SMP PREEMPT\n",
        )
        val directory = File(context.filesDir, "proc").apply { mkdirs() }
        return contents.mapNotNull { (name, content) ->
            val readable = runCatching { File("/proc/$name").readText() }.isSuccess
            if (readable) null else File(directory, name).also { it.writeText(content) } to "/proc/$name"
        }
    }
}
