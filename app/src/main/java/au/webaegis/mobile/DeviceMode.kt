package au.webaegis.mobile

import android.app.Activity
import android.app.AlertDialog
import android.widget.Toast
import org.json.JSONObject
import java.io.File

class DeviceMode(private val activity: Activity) {
    private val file = File(activity.filesDir, "rootfs/opt/webaegis/harness/data/android-device.json")
    private val values = listOf("desktop", "mobile")

    private fun current(): String = runCatching {
        JSONObject(file.readText()).getString("device")
    }.getOrDefault("desktop")

    fun choose() {
        val labels = arrayOf("Desktop browser (1366 x 850)", "Mobile browser (412 x 915, touch)")
        AlertDialog.Builder(activity)
            .setTitle("Scan target as")
            .setSingleChoiceItems(labels, values.indexOf(current()).coerceAtLeast(0)) { dialog, index ->
                save(values[index])
                dialog.dismiss()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun save(value: String) {
        val saved = runCatching {
            file.parentFile?.mkdirs()
            file.writeText(JSONObject().put("device", value).toString())
        }.isSuccess
        val message = if (saved) "New scans will browse as $value" else "Could not save the setting"
        Toast.makeText(activity, message, Toast.LENGTH_SHORT).show()
    }
}
