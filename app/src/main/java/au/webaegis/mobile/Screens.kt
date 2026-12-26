package au.webaegis.mobile

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView

object Palette {
    val background = Color.parseColor("#F7F5EE")
    val surface = Color.parseColor("#FFFFFF")
    val line = Color.parseColor("#DDD6C6")
    val border = Color.parseColor("#BDB39E")
    val text = Color.parseColor("#1B1A17")
    val muted = Color.parseColor("#6A6354")
    val primary = Color.parseColor("#1F5245")
    val onPrimary = Color.parseColor("#FFFFFF")
    val error = Color.parseColor("#A3242C")
    val success = Color.parseColor("#1F6B45")
}

private const val FILL = LinearLayout.LayoutParams.MATCH_PARENT
private const val WRAP = LinearLayout.LayoutParams.WRAP_CONTENT

private fun Context.dp(value: Int) = (value * resources.displayMetrics.density).toInt()

private fun rounded(context: Context, color: Int, radius: Int, stroke: Int? = null, width: Int = 1) = GradientDrawable().apply {
    setColor(color)
    cornerRadius = context.dp(radius).toFloat()
    if (stroke != null) setStroke(context.dp(width), stroke)
}

private fun plex(context: Context, bold: Boolean = false) =
    context.resources.getFont(if (bold) R.font.plex_semibold else R.font.plex_regular)

private fun label(context: Context, value: String, size: Float, color: Int, bold: Boolean = false) =
    TextView(context).apply {
        text = value
        textSize = size
        setTextColor(color)
        typeface = plex(context, bold)
    }

private fun action(context: Context, value: String, onClick: () -> Unit) = Button(context).apply {
    text = value
    isAllCaps = false
    typeface = plex(context, true)
    textSize = 15f
    stateListAnimator = null
    setTextColor(Palette.onPrimary)
    background = RippleDrawable(ColorStateList.valueOf(Palette.muted), rounded(context, Palette.primary, 5), null)
    setOnClickListener { onClick() }
}

private fun LinearLayout.add(view: View, top: Int = 0, width: Int = FILL, height: Int = WRAP) {
    addView(view, LinearLayout.LayoutParams(width, height).apply { topMargin = context.dp(top) })
}

private class SecretField(context: Context, title: String) {
    val input = EditText(context).apply {
        textSize = 16f
        setTextColor(Palette.text)
        isSingleLine = true
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        typeface = plex(context)
        background = null
        contentDescription = title
        setPadding(context.dp(14), 0, context.dp(4), 0)
    }
    private val reveal = ImageButton(context).apply {
        background = RippleDrawable(ColorStateList.valueOf(Palette.line), null, null)
        setOnClickListener { toggle() }
    }
    private val box = LinearLayout(context).apply {
        gravity = Gravity.CENTER_VERTICAL
        addView(input, LinearLayout.LayoutParams(0, FILL, 1f))
        addView(reveal, LinearLayout.LayoutParams(context.dp(48), FILL))
    }
    val root = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        add(label(context, title, 13f, Palette.text, true))
        add(box, 6, height = context.dp(50))
    }

    init {
        outline(false)
        icon(false)
        input.setOnFocusChangeListener { _, focused -> outline(focused) }
    }

    private fun outline(focused: Boolean) {
        val context = box.context
        box.background = if (focused) {
            rounded(context, Palette.surface, 5, Palette.primary, 2)
        } else {
            rounded(context, Palette.surface, 5, Palette.border)
        }
    }

    private fun icon(shown: Boolean) {
        reveal.setImageResource(if (shown) R.drawable.ic_eye_off else R.drawable.ic_eye)
        reveal.contentDescription = if (shown) "Hide password" else "Show password"
    }

    private fun toggle() {
        val show = input.transformationMethod != null
        val position = input.selectionEnd
        input.transformationMethod = if (show) null else PasswordTransformationMethod.getInstance()
        input.setSelection(position.coerceIn(0, input.text.length))
        icon(show)
    }
}

abstract class Screen(context: Context) {
    protected val column = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(context.dp(24), context.dp(32), context.dp(24), context.dp(48))
    }

    val root: ScrollView = ScrollView(context).apply {
        isFillViewport = true
        setBackgroundColor(Palette.background)
        val holder = LinearLayout(context).apply {
            gravity = Gravity.CENTER
            val width = minOf(resources.displayMetrics.widthPixels, context.dp(440))
            addView(column, LinearLayout.LayoutParams(width, FILL))
        }
        addView(holder)
    }

    protected fun header(title: String, subtitle: String): TextView {
        val context = column.context
        val mark = ImageView(context).apply { setImageResource(R.drawable.ic_shield) }
        column.add(mark, width = context.dp(48), height = context.dp(48))
        column.add(label(context, title, 22f, Palette.text, true), 20)
        val caption = label(context, subtitle, 14f, Palette.muted)
        column.add(caption, 4)
        return caption
    }
}

class LoadingScreen(context: Context, onRetry: () -> Unit) : Screen(context) {
    private val names = listOf("System", "Kali tools", "Engine", "Workspace")
    private val caption = header("WebAegis", "Starting the assessment environment")
    private val bar = ProgressBar(context, null, android.R.attr.progressBarStyleHorizontal).apply {
        max = 1000
        progressTintList = ColorStateList.valueOf(Palette.primary)
        progressBackgroundTintList = ColorStateList.valueOf(Palette.border)
        indeterminateTintList = ColorStateList.valueOf(Palette.primary)
    }
    private val states = names.map { label(context, "", 13f, Palette.muted) }
    private val table = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(context, Palette.surface, 6, Palette.line)
        names.forEachIndexed { index, name ->
            if (index > 0) add(View(context).apply { setBackgroundColor(Palette.line) }, height = context.dp(1))
            val row = LinearLayout(context).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(context.dp(14), 0, context.dp(14), 0)
                addView(label(context, name, 14f, Palette.text), LinearLayout.LayoutParams(0, WRAP, 1f))
                addView(states[index])
            }
            add(row, height = context.dp(44))
        }
    }
    private val problem = label(context, "", 13f, Palette.error).apply { visibility = View.GONE }
    private val retry = action(context, "Try again", onRetry).apply { visibility = View.GONE }

    init {
        column.add(bar, 24)
        column.add(table, 16)
        column.add(problem, 16)
        column.add(retry, 16, height = context.dp(48))
    }

    fun show(stage: Stage, progress: Int, error: String) {
        val failed = stage == Stage.FAILED || stage == Stage.STOPPED
        val current = when (stage) {
            Stage.UNPACKING -> 0
            Stage.TOOLS -> 1
            Stage.ENGINE -> 2
            Stage.READY -> 3
            else -> -1
        }
        states.forEachIndexed { index, state ->
            val done = current > index
            val active = current == index
            state.text = when {
                done -> "Ready"
                active && index == 0 && progress > 0 -> "${progress / 10}%"
                active -> "Starting"
                else -> "Pending"
            }
            state.setTextColor(if (done) Palette.success else if (active) Palette.text else Palette.muted)
            state.typeface = plex(state.context, done || active)
        }
        table.visibility = if (failed) View.GONE else View.VISIBLE
        bar.visibility = table.visibility
        val determinate = stage == Stage.UNPACKING && progress > 0
        bar.isIndeterminate = !determinate && stage != Stage.READY
        if (!bar.isIndeterminate) bar.progress = if (stage == Stage.READY) 1000 else progress
        caption.text = when (stage) {
            Stage.UNPACKING -> "First launch: installing the bundled system"
            Stage.FAILED -> "Startup failed"
            Stage.STOPPED -> "Engine stopped"
            else -> "Starting the assessment environment"
        }
        problem.text = error
        problem.visibility = if (failed && error.isNotBlank()) View.VISIBLE else View.GONE
        retry.visibility = if (failed) View.VISIBLE else View.GONE
    }
}

class PasswordScreen(context: Context, private val lock: AppLock, private val onUnlocked: () -> Unit) : Screen(context) {
    private val creating = !lock.isConfigured
    private val first = SecretField(context, if (creating) "New password" else "Password")
    private val second = if (creating) SecretField(context, "Confirm password") else null
    private val problem = label(context, "", 13f, Palette.error).apply { visibility = View.GONE }

    init {
        header(
            if (creating) "Set application password" else "Unlock WebAegis",
            if (creating) {
                "Minimum ${AppLock.MIN_LENGTH} characters. The password cannot be recovered."
            } else {
                "Enter the application password to continue."
            }
        )
        column.add(first.root, 28)
        second?.let { column.add(it.root, 16) }
        column.add(problem, 10)
        (second ?: first).input.apply {
            imeOptions = EditorInfo.IME_ACTION_DONE
            setOnEditorActionListener { _, _, _ ->
                submit()
                true
            }
        }
        column.add(action(context, if (creating) "Set password" else "Unlock") { submit() }, 20, height = context.dp(50))
    }

    private fun report(message: String) {
        problem.text = message
        problem.visibility = View.VISIBLE
    }

    private fun submit() {
        val password = first.input.text.toString()
        if (creating) {
            when {
                password.length < AppLock.MIN_LENGTH -> report("Use at least ${AppLock.MIN_LENGTH} characters")
                password != second?.input?.text.toString() -> report("Passwords do not match")
                else -> {
                    lock.create(password)
                    onUnlocked()
                }
            }
            return
        }
        if (lock.verify(password)) {
            onUnlocked()
            return
        }
        first.input.text.clear()
        val wait = lock.waitSeconds()
        report(if (wait > 0) "Too many attempts. Wait $wait seconds." else "Incorrect password")
    }
}
