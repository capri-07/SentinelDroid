package com.sentineldroid.security.ui.theme

import android.os.Build
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Ambient dark carbon backdrop with slowly drifting emerald/blue radial light orbs
 * so Liquid Glass surfaces feel alive and refractive across Android 10+.
 */
@Composable
fun LiquidGlassBackdrop(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val transition = rememberInfiniteTransition(label = "liquid_orbs")
    val driftX by transition.animateFloat(
        initialValue = -0.06f,
        targetValue = 0.06f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 9000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_drift_x"
    )
    val driftY by transition.animateFloat(
        initialValue = -0.04f,
        targetValue = 0.05f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 12000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_drift_y"
    )
    val pulse by transition.animateFloat(
        initialValue = 0.92f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 7000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_pulse"
    )

    val blurModifier = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        Modifier.blur(radius = 28.dp)
    } else {
        Modifier
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(SentinelColors.BgCanvas)
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .then(blurModifier)
        ) {
            val w = size.width
            val h = size.height

            val c1 = Offset(w * (0.14f + driftX), h * (0.12f + driftY))
            val r1 = w * 0.72f * pulse
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbEmerald, Color.Transparent),
                    center = c1,
                    radius = r1
                ),
                radius = r1,
                center = c1
            )

            val c2 = Offset(w * (0.88f - driftX), h * (0.42f - driftY))
            val r2 = w * 0.68f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbBlue, Color.Transparent),
                    center = c2,
                    radius = r2
                ),
                radius = r2,
                center = c2
            )

            val c3 = Offset(w * (0.48f + driftY), h * (0.90f - driftX))
            val r3 = w * 0.66f * pulse
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbCyan, Color.Transparent),
                    center = c3,
                    radius = r3
                ),
                radius = r3,
                center = c3
            )
        }

        content()
    }
}

/**
 * Multi-layer frosted Liquid Glass surface with vertical translucent depth
 * and a diagonal specular rim highlight. Keeps text inside razor sharp.
 */
fun Modifier.liquidGlassSurface(
    shape: Shape = RoundedCornerShape(20.dp),
    accentTint: Color = Color.Transparent,
    topAlpha: Float = 0.14f,
    bottomAlpha: Float = 0.05f,
    rimWidth: Dp = 1.dp,
    strongRim: Boolean = false
): Modifier {
    val fillBrush = Brush.verticalGradient(
        colors = listOf(
            SentinelColors.GlassHighlight.copy(alpha = topAlpha),
            SentinelColors.GlassNavFill.copy(alpha = 0.62f),
            SentinelColors.GlassHighlight.copy(alpha = bottomAlpha)
        )
    )
    val rimColors = if (strongRim) {
        listOf(
            SentinelColors.GlassRimBright,
            accentTint.copy(alpha = 0.36f),
            SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimBright.copy(alpha = 0.28f)
        )
    } else {
        listOf(
            SentinelColors.GlassRimMid,
            accentTint.copy(alpha = 0.22f),
            SentinelColors.GlassRimSoft
        )
    }
    return this
        .clip(shape)
        .background(brush = fillBrush, shape = shape)
        .border(
            width = rimWidth,
            brush = Brush.linearGradient(colors = rimColors),
            shape = shape
        )
}

/**
 * Subtle diagonal specular sheen sweeping periodically across a glass surface.
 */
fun Modifier.glassShimmer(
    active: Boolean = true,
    durationMs: Int = 4600,
    intensity: Float = 0.09f
): Modifier = composed {
    if (!active) return@composed this
    val transition = rememberInfiniteTransition(label = "glass_shimmer")
    val progress by transition.animateFloat(
        initialValue = -0.6f,
        targetValue = 1.6f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = durationMs, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "shimmer_x"
    )
    drawWithContent {
        drawContent()
        val startX = size.width * progress
        val band = size.width * 0.42f
        val shimmerBrush = Brush.linearGradient(
            colors = listOf(
                Color.Transparent,
                SentinelColors.GlassHighlight.copy(alpha = intensity),
                Color.Transparent
            ),
            start = Offset(startX - band, 0f),
            end = Offset(startX, size.height)
        )
        drawRect(brush = shimmerBrush)
    }
}

/**
 * Pulsing radar/sonar status indicator dot for active protection telemetry.
 */
@Composable
fun PulseStatusDot(
    active: Boolean,
    color: Color,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "status_pulse")
    val ringScale by transition.animateFloat(
        initialValue = 1f,
        targetValue = 2.6f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ring_scale"
    )
    val ringAlpha by transition.animateFloat(
        initialValue = 0.55f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ring_alpha"
    )
    Canvas(modifier = modifier) {
        val baseRadius = size.minDimension * 0.28f
        if (active) {
            drawCircle(
                color = color.copy(alpha = ringAlpha),
                radius = baseRadius * ringScale,
                center = center
            )
        }
        drawCircle(
            color = color,
            radius = baseRadius,
            center = center
        )
    }
}

/**
 * Horizontal glowing laser sweep overlay shown while scanning APK/ZIP archives.
 */
@Composable
fun LaserScanOverlay(
    color: Color,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "laser_scan")
    val yFrac by transition.animateFloat(
        initialValue = 0.08f,
        targetValue = 0.92f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "laser_y"
    )
    Canvas(modifier = modifier.fillMaxSize()) {
        val y = size.height * yFrac
        val glowBrush = Brush.verticalGradient(
            colors = listOf(
                Color.Transparent,
                color.copy(alpha = 0.26f),
                Color.Transparent
            ),
            startY = (y - 24.dp.toPx()).coerceAtLeast(0f),
            endY = (y + 24.dp.toPx()).coerceAtMost(size.height)
        )
        drawRect(brush = glowBrush)
        drawLine(
            color = color.copy(alpha = 0.90f),
            start = Offset(0f, y),
            end = Offset(size.width, y),
            strokeWidth = 2.dp.toPx()
        )
    }
}
