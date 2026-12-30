package com.sentineldroid.security.ui.theme

import android.os.Build
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Multi-orb refractive Liquid Glass backdrop with reactive protection aura
 * and top caustic horizon glow across Android 10+.
 */
@Composable
fun LiquidGlassBackdrop(
    modifier: Modifier = Modifier,
    armed: Boolean = true,
    content: @Composable BoxScope.() -> Unit
) {
    val transition = rememberInfiniteTransition(label = "liquid_orbs")
    val driftX by transition.animateFloat(
        initialValue = -0.07f,
        targetValue = 0.07f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 9500, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_drift_x"
    )
    val driftY by transition.animateFloat(
        initialValue = -0.05f,
        targetValue = 0.06f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 12500, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_drift_y"
    )
    val pulse by transition.animateFloat(
        initialValue = 0.90f,
        targetValue = 1.10f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 7400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_pulse"
    )

    val primaryOrbColor by animateColorAsState(
        targetValue = if (armed) SentinelColors.OrbEmerald else SentinelColors.OrbAmber,
        animationSpec = tween(durationMillis = 650),
        label = "primary_orb_tint"
    )

    val blurModifier = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        Modifier.blur(radius = 30.dp)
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

            // Top caustic specular horizon glow
            val cTop = Offset(w * 0.50f, -h * 0.06f)
            val rTop = w * 0.85f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbIndigo, Color.Transparent),
                    center = cTop,
                    radius = rTop
                ),
                radius = rTop,
                center = cTop
            )

            val c1 = Offset(w * (0.14f + driftX), h * (0.13f + driftY))
            val r1 = w * 0.76f * pulse
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(primaryOrbColor, Color.Transparent),
                    center = c1,
                    radius = r1
                ),
                radius = r1,
                center = c1
            )

            val c2 = Offset(w * (0.88f - driftX), h * (0.44f - driftY))
            val r2 = w * 0.72f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbBlue, Color.Transparent),
                    center = c2,
                    radius = r2
                ),
                radius = r2,
                center = c2
            )

            val c3 = Offset(w * (0.46f + driftY), h * (0.88f - driftX))
            val r3 = w * 0.70f * pulse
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
 * Multi-layer frosted Liquid Glass surface with translucent depth, subtle bottom refraction,
 * top Fresnel specular catchlight, and a dual-corner refractive rim border.
 */
fun Modifier.liquidGlassSurface(
    shape: Shape = RoundedCornerShape(22.dp),
    accentTint: Color = Color.Transparent,
    topAlpha: Float = 0.17f,
    bottomAlpha: Float = 0.06f,
    rimWidth: Dp = 1.dp,
    strongRim: Boolean = false
): Modifier {
    val bottomTint = if (accentTint != Color.Transparent) {
        accentTint.copy(alpha = 0.10f)
    } else {
        SentinelColors.GlassHighlight.copy(alpha = bottomAlpha)
    }
    val fillBrush = Brush.verticalGradient(
        colors = listOf(
            SentinelColors.GlassHighlight.copy(alpha = topAlpha),
            SentinelColors.GlassFillCore,
            SentinelColors.GlassFillDeep,
            bottomTint
        )
    )
    val rimColors = if (strongRim) {
        listOf(
            SentinelColors.GlassRimBright,
            accentTint.copy(alpha = 0.44f),
            SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimMid
        )
    } else {
        listOf(
            SentinelColors.GlassRimMid,
            accentTint.copy(alpha = 0.24f),
            SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimMid.copy(alpha = 0.18f)
        )
    }
    return this
        .clip(shape)
        .background(brush = fillBrush, shape = shape)
        .drawWithContent {
            drawContent()
            // Top inner Fresnel specular crest for curved optical glass thickness
            val inset = 18.dp.toPx().coerceAtMost(size.width * 0.25f)
            if (size.width > inset * 2f) {
                val fresnelBrush = Brush.horizontalGradient(
                    colors = listOf(
                        Color.Transparent,
                        if (strongRim) SentinelColors.GlassFresnel else SentinelColors.GlassRimMid,
                        Color.Transparent
                    ),
                    startX = inset,
                    endX = size.width - inset
                )
                drawLine(
                    brush = fresnelBrush,
                    start = Offset(inset, 1.dp.toPx()),
                    end = Offset(size.width - inset, 1.dp.toPx()),
                    strokeWidth = 1.dp.toPx()
                )
            }
        }
        .border(
            width = rimWidth,
            brush = Brush.linearGradient(colors = rimColors),
            shape = shape
        )
}

/**
 * Standard frosted Liquid Glass container card used across all 5 tabs.
 */
@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    accentTint: Color = SentinelColors.SignalBlue,
    strongRim: Boolean = false,
    shape: Shape = RoundedCornerShape(22.dp),
    contentPadding: PaddingValues = PaddingValues(16.dp),
    verticalArrangement: Arrangement.Vertical = Arrangement.spacedBy(8.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = shape,
                accentTint = accentTint,
                topAlpha = if (strongRim) 0.18f else 0.13f,
                bottomAlpha = 0.05f,
                strongRim = strongRim
            )
            .padding(contentPadding),
        verticalArrangement = verticalArrangement,
        content = content
    )
}

/**
 * Compact frosted Liquid Glass capsule badge for telemetry tags, QTYPEs, and status indicators.
 */
@Composable
fun LiquidGlassPill(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
    monospace: Boolean = true
) {
    val pillShape = RoundedCornerShape(50)
    Box(
        modifier = modifier
            .clip(pillShape)
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        color.copy(alpha = 0.22f),
                        color.copy(alpha = 0.10f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        color.copy(alpha = 0.50f),
                        SentinelColors.GlassRimSoft
                    )
                ),
                shape = pillShape
            )
            .padding(horizontal = 9.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.SansSerif,
            color = color,
            maxLines = 1
        )
    }
}

/**
 * Precision aircraft-instrument Liquid Glass radial security gauge.
 */
@Composable
fun SecurityRingGauge(
    score: Int,
    color: Color,
    modifier: Modifier = Modifier
) {
    val sweep by animateFloatAsState(
        targetValue = (score.coerceIn(0, 100) / 100f) * 260f,
        animationSpec = tween(durationMillis = 620, easing = FastOutSlowInEasing),
        label = "ring_gauge_sweep"
    )
    Box(
        modifier = modifier,
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokePx = 8.dp.toPx()
            val inset = strokePx / 2f + 3.dp.toPx()
            val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)

            // Outer subtle specular rim
            drawCircle(
                color = SentinelColors.GlassRimSoft,
                radius = size.minDimension / 2f - 1.dp.toPx(),
                style = Stroke(width = 1.dp.toPx())
            )

            // Track arc
            drawArc(
                color = SentinelColors.GlassRimSoft,
                startAngle = 140f,
                sweepAngle = 260f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokePx, cap = StrokeCap.Round)
            )

            // Active glow halo arc
            if (sweep > 1f) {
                drawArc(
                    color = color.copy(alpha = 0.24f),
                    startAngle = 140f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx * 1.75f, cap = StrokeCap.Round)
                )
                drawArc(
                    brush = Brush.sweepGradient(
                        colors = listOf(
                            color.copy(alpha = 0.78f),
                            color,
                            SentinelColors.GlassHighlight.copy(alpha = 0.85f),
                            color
                        )
                    ),
                    startAngle = 140f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx, cap = StrokeCap.Round)
                )
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$score",
                style = MaterialTheme.typography.displayLarge,
                color = SentinelColors.TextPrimary
            )
            Text(
                text = "/ 100",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.TextSecondary
            )
        }
    }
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
                color.copy(alpha = 0.28f),
                Color.Transparent
            ),
            startY = (y - 26.dp.toPx()).coerceAtLeast(0f),
            endY = (y + 26.dp.toPx()).coerceAtMost(size.height)
        )
        drawRect(brush = glowBrush)
        drawLine(
            color = color.copy(alpha = 0.92f),
            start = Offset(0f, y),
            end = Offset(size.width, y),
            strokeWidth = 2.dp.toPx()
        )
    }
}
