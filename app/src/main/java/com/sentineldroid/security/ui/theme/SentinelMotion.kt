package com.sentineldroid.security.ui.theme

import android.app.ActivityManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.delay
import kotlin.math.abs
import kotlin.math.roundToInt
import kotlin.math.roundToLong
import kotlin.math.sign
import kotlin.math.sqrt

/**
 * Runtime capability, lifecycle, and accessibility state for Calm Precision Liquid Glass.
 *
 * - API-Tiered Glass: real-time GPU RenderEffect blur is restricted to Android 12+ (API 31+)
 *   on normal-RAM devices outside Battery Saver. Android 10–11 (API 29–30), low-RAM, and
 *   power-save devices automatically fall back to zero-jank smoked glass + 1px specular rim.
 * - Battery & Lifecycle Hygiene: all ambient loops pause when backgrounded or screen off,
 *   or when reduced-motion / battery-saver is active.
 */
@Immutable
data class SentinelMotionEnv(
    val reducedMotion: Boolean = false,
    val isLowRam: Boolean = false,
    val isPowerSave: Boolean = false,
    val isForeground: Boolean = true,
    val sdkInt: Int = Build.VERSION.SDK_INT
) {
    val allowGpuBlur: Boolean
        get() = sdkInt >= Build.VERSION_CODES.S && !isLowRam && !isPowerSave

    val allowAmbientMotion: Boolean
        get() = isForeground && !reducedMotion && !isPowerSave
}

val LocalSentinelMotionEnv = staticCompositionLocalOf { SentinelMotionEnv() }

/**
 * Centralized single source of truth for SentinelDroid "Calm Precision Liquid Glass" physics.
 * No magic timing or spring constants should live inside individual screens.
 */
object SentinelMotion {
    // Hard interactive cap: never exceed 420ms for any user-driven transition
    const val DURATION_MAX_INTERACTIVE_MS = 420

    // Accessibility reduced-motion cross-fade replacement
    const val DURATION_REDUCED_FADE_MS = 120

    // Micro & tactile transitions
    const val DURATION_TACTILE_MS = 120

    // Popovers / menus (~30% faster exit than entrance)
    const val DURATION_POPOVER_ENTER_MS = 200
    const val DURATION_POPOVER_EXIT_MS = 140

    // Tabs, cards, accordions (~30% faster exit than entrance)
    const val DURATION_SNAPPY_ENTER_MS = 220
    const val DURATION_SNAPPY_EXIT_MS = 154

    // Sheets & modal glass panels (~30% faster exit than entrance)
    const val DURATION_SHEET_ENTER_MS = 300
    const val DURATION_SHEET_EXIT_MS = 210

    // Signature one-shot diagonal specular light sweep & blocked-domain hairline settle
    const val DURATION_HERO_SWEEP_MS = 400
    const val DURATION_BLOCK_SETTLE_MS = 420

    // Staggered IOC / threat reveal tokens (30ms step, capped at 180ms total)
    const val STAGGER_STEP_MS = 30
    const val STAGGER_MAX_DELAY_MS = 180
    const val DURATION_STAGGER_ITEM_MS = 200

    // Ambient active protection breathing ring (slow 3.5s cycle, max 0.05 alpha delta)
    const val HERO_BREATH_CYCLE_MS = 3500
    const val HERO_BREATH_MIN_ALPHA = 0.12f
    const val HERO_BREATH_MAX_ALPHA = 0.17f
    const val HERO_BREATH_MAX_ALPHA_DELTA = 0.05f

    // Specular rim optical bounds (1px hairline: alpha 0.12 -> 0.35)
    const val RIM_ALPHA_MIN = 0.12f
    const val RIM_ALPHA_MAX = 0.35f

    // Tactile scale & popover geometry tokens
    const val PRESS_SCALE_HERO = 0.96f
    const val PRESS_SCALE_CONTROL = 0.97f
    const val POPOVER_INITIAL_SCALE = 0.94f
    val POPOVER_OFFSET_DP: Dp = 6.dp

    // Apple HIG-grade fast-out velvety settle: cubic-bezier(0.22, 1, 0.36, 1)
    val VelvetEnterEasing = CubicBezierEasing(0.22f, 1.0f, 0.36f, 1.0f)

    // Crisp non-lingering exit acceleration
    val CrispExitEasing = CubicBezierEasing(0.40f, 0.0f, 1.0f, 1.0f)

    /**
     * Tactile spring (~100–140ms feel, critical damping = zero overshoot).
     * Used for press compression, chips, switches, and quick toggles.
     */
    fun <T> tactileSpring(): SpringSpec<T> = spring(
        dampingRatio = Spring.DampingRatioNoBouncy,
        stiffness = 1550f
    )

    /**
     * Snappy spring (~200–240ms feel, minimal settle, velocity-preserving).
     * Used for floating dock pill morphs, segmented lens, and chevron rotations.
     */
    fun <T> snappySpring(): SpringSpec<T> = spring(
        dampingRatio = 0.94f,
        stiffness = 760f
    )

    /**
     * Snappy IntOffset spring with 1px visibility threshold for zero-jitter LazyColumn item placement.
     */
    fun snappyIntOffsetSpring(): SpringSpec<IntOffset> = spring(
        dampingRatio = 0.94f,
        stiffness = 760f,
        visibilityThreshold = IntOffset.VisibilityThreshold
    )

    /**
     * Fluid spring (~280–360ms feel, smooth velvety deceleration).
     * Used for Liquid Glass sheets, hero shield morphs, and Risk Score arcs.
     */
    fun <T> fluidSpring(): SpringSpec<T> = spring(
        dampingRatio = 0.88f,
        stiffness = 390f
    )

    fun staggerDelayMs(index: Int): Int =
        (index.coerceAtLeast(0) * STAGGER_STEP_MS).coerceAtMost(STAGGER_MAX_DELAY_MS)

    /**
     * Rubber-band overscroll resistance for Liquid Glass sheets when dragged upward past rest.
     */
    fun rubberBandOffset(overscrollPx: Float, maxPullPx: Float = 72f): Float {
        if (overscrollPx == 0f) return 0f
        val s = sign(overscrollPx)
        val damped = sqrt(abs(overscrollPx) * 5.5f).coerceAtMost(maxPullPx)
        return s * damped
    }

    /**
     * Velocity-projected sheet dismissal check (Apple HIG-style momentum projection).
     * Dismisses when downward fling exceeds threshold or projected position passes dismiss ratio.
     */
    fun shouldDismissSheet(
        dragOffsetPx: Float,
        velocityPxPerSec: Float,
        sheetHeightPx: Float,
        projectionSeconds: Float = 0.16f,
        dismissFraction: Float = 0.32f,
        flingVelocityPxPerSec: Float = 920f
    ): Boolean {
        if (sheetHeightPx <= 0f) return velocityPxPerSec > flingVelocityPxPerSec
        if (velocityPxPerSec > flingVelocityPxPerSec && dragOffsetPx > 0f) return true
        if (velocityPxPerSec < -320f) return false
        val projectedOffset = dragOffsetPx + velocityPxPerSec * projectionSeconds
        return projectedOffset > sheetHeightPx * dismissFraction
    }

    fun tabTransition(forward: Boolean, reducedMotion: Boolean): ContentTransform {
        if (reducedMotion) {
            return fadeIn(tween(DURATION_REDUCED_FADE_MS)) togetherWith
                fadeOut(tween(DURATION_REDUCED_FADE_MS))
        }
        val enter = fadeIn(
            animationSpec = tween(DURATION_SNAPPY_ENTER_MS, easing = VelvetEnterEasing)
        ) + slideInHorizontally(
            animationSpec = tween(DURATION_SNAPPY_ENTER_MS, easing = VelvetEnterEasing)
        ) { fullWidth -> if (forward) fullWidth / 24 else -fullWidth / 24 }

        val exit = fadeOut(
            animationSpec = tween(DURATION_SNAPPY_EXIT_MS, easing = CrispExitEasing)
        ) + slideOutHorizontally(
            animationSpec = tween(DURATION_SNAPPY_EXIT_MS, easing = CrispExitEasing)
        ) { fullWidth -> if (forward) -fullWidth / 30 else fullWidth / 30 }

        return enter togetherWith exit
    }

    fun sectionExpandEnter(reducedMotion: Boolean): EnterTransition {
        if (reducedMotion) {
            return fadeIn(tween(DURATION_REDUCED_FADE_MS))
        }
        return fadeIn(
            animationSpec = tween(DURATION_SNAPPY_ENTER_MS, easing = VelvetEnterEasing)
        ) + expandVertically(
            animationSpec = tween(DURATION_SNAPPY_ENTER_MS, easing = VelvetEnterEasing),
            expandFrom = Alignment.Top
        )
    }

    fun sectionExpandExit(reducedMotion: Boolean): ExitTransition {
        if (reducedMotion) {
            return fadeOut(tween(DURATION_REDUCED_FADE_MS))
        }
        return fadeOut(
            animationSpec = tween(DURATION_SNAPPY_EXIT_MS, easing = CrispExitEasing)
        ) + shrinkVertically(
            animationSpec = tween(DURATION_SNAPPY_EXIT_MS, easing = CrispExitEasing),
            shrinkTowards = Alignment.Top
        )
    }

    fun popoverEnter(
        reducedMotion: Boolean,
        offsetPx: Int,
        origin: TransformOrigin = TransformOrigin(1f, 0f)
    ): EnterTransition {
        if (reducedMotion) {
            return fadeIn(tween(DURATION_REDUCED_FADE_MS))
        }
        return fadeIn(
            animationSpec = tween(DURATION_POPOVER_ENTER_MS, easing = VelvetEnterEasing)
        ) + scaleIn(
            initialScale = POPOVER_INITIAL_SCALE,
            transformOrigin = origin,
            animationSpec = tween(DURATION_POPOVER_ENTER_MS, easing = VelvetEnterEasing)
        ) + slideInVertically(
            animationSpec = tween(DURATION_POPOVER_ENTER_MS, easing = VelvetEnterEasing)
        ) { -offsetPx }
    }

    fun popoverExit(
        reducedMotion: Boolean,
        offsetPx: Int,
        origin: TransformOrigin = TransformOrigin(1f, 0f)
    ): ExitTransition {
        if (reducedMotion) {
            return fadeOut(tween(DURATION_REDUCED_FADE_MS))
        }
        return fadeOut(
            animationSpec = tween(DURATION_POPOVER_EXIT_MS, easing = CrispExitEasing)
        ) + scaleOut(
            targetScale = POPOVER_INITIAL_SCALE,
            transformOrigin = origin,
            animationSpec = tween(DURATION_POPOVER_EXIT_MS, easing = CrispExitEasing)
        ) + slideOutVertically(
            animationSpec = tween(DURATION_POPOVER_EXIT_MS, easing = CrispExitEasing)
        ) { -offsetPx }
    }
}

/**
 * Subtle Android Haptic Feedback paired with key security & navigation transitions.
 * Safely handles API 29 (Android 10) fallbacks for CONFIRM / REJECT constants introduced in API 30.
 */
object SentinelHaptics {
    fun tick(view: View) {
        view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
    }

    fun confirm(view: View) {
        val constant = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            HapticFeedbackConstants.CONFIRM
        } else {
            HapticFeedbackConstants.CONTEXT_CLICK
        }
        view.performHapticFeedback(constant)
    }

    fun reject(view: View) {
        val constant = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            HapticFeedbackConstants.REJECT
        } else {
            HapticFeedbackConstants.LONG_PRESS
        }
        view.performHapticFeedback(constant)
    }
}

@Composable
fun rememberSentinelMotionEnv(): SentinelMotionEnv {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    fun readReducedMotion(): Boolean = runCatching {
        val scale = Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1f
        )
        scale <= 0.05f
    }.getOrDefault(false)

    fun readPowerSave(): Boolean = runCatching {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        pm?.isPowerSaveMode == true
    }.getOrDefault(false)

    fun readScreenInteractive(): Boolean = runCatching {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        pm?.isInteractive != false
    }.getOrDefault(true)

    val isLowRam = remember(context) {
        runCatching {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            am?.isLowRamDevice == true
        }.getOrDefault(false)
    }

    var reducedMotion by remember { mutableStateOf(readReducedMotion()) }
    var isPowerSave by remember { mutableStateOf(readPowerSave()) }
    var isScreenOn by remember { mutableStateOf(readScreenInteractive()) }
    var isForeground by remember {
        mutableStateOf(
            lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        )
    }

    DisposableEffect(context, lifecycleOwner) {
        val lifecycleObserver = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START, Lifecycle.Event.ON_RESUME -> {
                    isForeground = true
                    isScreenOn = readScreenInteractive()
                    reducedMotion = readReducedMotion()
                    isPowerSave = readPowerSave()
                }
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> {
                    if (!lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                        isForeground = false
                    }
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(lifecycleObserver)

        val settingsObserver = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reducedMotion = readReducedMotion()
            }
        }
        val registeredSettings = runCatching {
            context.contentResolver.registerContentObserver(
                Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE),
                false,
                settingsObserver
            )
            true
        }.getOrDefault(false)

        val powerReceiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> isScreenOn = false
                    Intent.ACTION_SCREEN_ON -> isScreenOn = true
                    else -> isPowerSave = readPowerSave()
                }
            }
        }
        val registeredPower = runCatching {
            val filter = IntentFilter().apply {
                addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }
            ContextCompat.registerReceiver(
                context,
                powerReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            true
        }.getOrDefault(false)

        onDispose {
            lifecycleOwner.lifecycle.removeObserver(lifecycleObserver)
            if (registeredSettings) {
                runCatching { context.contentResolver.unregisterContentObserver(settingsObserver) }
            }
            if (registeredPower) {
                runCatching { context.unregisterReceiver(powerReceiver) }
            }
        }
    }

    return SentinelMotionEnv(
        reducedMotion = reducedMotion,
        isLowRam = isLowRam,
        isPowerSave = isPowerSave,
        isForeground = isForeground && isScreenOn
    )
}

/**
 * Pure GPU-composited tactile press compression (zero layout pass, zero overshoot).
 */
@Composable
fun Modifier.tactileScale(
    pressed: Boolean,
    enabled: Boolean = true,
    pressedScale: Float = SentinelMotion.PRESS_SCALE_CONTROL
): Modifier {
    val env = LocalSentinelMotionEnv.current
    val target = if (pressed && enabled && !env.reducedMotion) pressedScale else 1f
    val scale by animateFloatAsState(
        targetValue = target,
        animationSpec = SentinelMotion.tactileSpring(),
        label = "tactile_press_scale"
    )
    return this.graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

/**
 * Staggered GPU reveal for IOC threat findings & remediation rows (30ms step, capped at 180ms).
 * Automatically degrades to a clean 120ms opacity fade when reduced-motion is enabled.
 */
@Composable
fun StaggeredReveal(
    index: Int,
    modifier: Modifier = Modifier,
    triggerKey: Any? = Unit,
    content: @Composable () -> Unit
) {
    val env = LocalSentinelMotionEnv.current
    val density = LocalDensity.current
    val travelPx = with(density) { 6.dp.toPx() }
    val progress = remember(triggerKey) { Animatable(0f) }

    LaunchedEffect(triggerKey, env.reducedMotion) {
        if (env.reducedMotion) {
            progress.animateTo(
                targetValue = 1f,
                animationSpec = tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
            )
        } else {
            val waitMs = SentinelMotion.staggerDelayMs(index)
            if (waitMs > 0) delay(waitMs.toLong())
            progress.animateTo(
                targetValue = 1f,
                animationSpec = tween(
                    durationMillis = SentinelMotion.DURATION_STAGGER_ITEM_MS,
                    easing = SentinelMotion.VelvetEnterEasing
                )
            )
        }
    }

    Box(
        modifier = modifier.graphicsLayer {
            alpha = progress.value
            translationY = if (env.reducedMotion) 0f else (1f - progress.value) * travelPx
        }
    ) {
        content()
    }
}

/**
 * Smoothly interpolated non-jittering tabular integer display (`tnum`).
 */
@Composable
fun AnimatedTabularCounter(
    targetValue: Long,
    style: TextStyle,
    color: Color,
    modifier: Modifier = Modifier,
    prefix: String = "",
    suffix: String = "",
    monospace: Boolean = true,
    fontWeight: FontWeight? = null,
    animateFromZeroOnKey: Any? = null
) {
    val env = LocalSentinelMotionEnv.current
    val anim = remember(animateFromZeroOnKey) {
        Animatable(if (animateFromZeroOnKey != null) 0f else targetValue.toFloat())
    }

    LaunchedEffect(targetValue, animateFromZeroOnKey, env.reducedMotion) {
        val targetF = targetValue.toFloat()
        if (anim.value == targetF) return@LaunchedEffect
        if (env.reducedMotion) {
            anim.snapTo(targetF)
        } else {
            anim.animateTo(
                targetValue = targetF,
                animationSpec = tween(
                    durationMillis = 260,
                    easing = SentinelMotion.VelvetEnterEasing
                )
            )
        }
    }

    val displayVal = anim.value.roundToLong()
    Text(
        text = "$prefix$displayVal$suffix",
        style = style.copy(fontFeatureSettings = "tnum"),
        fontFamily = if (monospace) FontFamily.Monospace else style.fontFamily,
        fontWeight = fontWeight ?: style.fontWeight,
        color = color,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier
    )
}

/**
 * Convenience overload for Int counters (scores, rule counts).
 */
@Composable
fun AnimatedTabularInt(
    targetValue: Int,
    style: TextStyle,
    color: Color,
    modifier: Modifier = Modifier,
    prefix: String = "",
    suffix: String = "",
    monospace: Boolean = false,
    fontWeight: FontWeight? = null,
    animateFromZeroOnKey: Any? = null
) {
    val env = LocalSentinelMotionEnv.current
    val anim = remember(animateFromZeroOnKey) {
        Animatable(if (animateFromZeroOnKey != null) 0f else targetValue.toFloat())
    }

    LaunchedEffect(targetValue, animateFromZeroOnKey, env.reducedMotion) {
        val targetF = targetValue.toFloat()
        if (anim.value == targetF) return@LaunchedEffect
        if (env.reducedMotion) {
            anim.snapTo(targetF)
        } else {
            anim.animateTo(
                targetValue = targetF,
                animationSpec = SentinelMotion.fluidSpring()
            )
        }
    }

    Text(
        text = "$prefix${anim.value.roundToInt()}$suffix",
        style = style.copy(fontFeatureSettings = "tnum"),
        fontFamily = if (monospace) FontFamily.Monospace else style.fontFamily,
        fontWeight = fontWeight ?: style.fontWeight,
        color = color,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier
    )
}
