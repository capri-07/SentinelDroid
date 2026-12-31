package com.sentineldroid.security.ui.theme

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.MutableTransitionState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupProperties
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsLogEntry
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin

data class LiquidDockTab(
    val index: Int,
    val label: String,
    val icon: ImageVector,
    val showLiveDot: Boolean = false
)

/**
 * Calm Precision Liquid Glass backdrop with API-tiered GPU blur and lifecycle-paused ambient orbs.
 *
 * - Android 12+ (API 31+) normal power/RAM: subtle RenderEffect blur over smoked aurora orbs.
 * - Android 10–11 (API 29–30), Low-RAM, or Battery Saver: zero-jank translucent gradient wash
 *   with zero offscreen blur passes.
 * - Automatically pauses all infinite transitions when app backgrounds or reduced-motion is on.
 */
@Composable
fun LiquidGlassBackdrop(
    modifier: Modifier = Modifier,
    armed: Boolean = true,
    aiActive: Boolean = false,
    content: @Composable BoxScope.() -> Unit
) {
    val motionEnv = LocalSentinelMotionEnv.current

    val driftX: Float
    val driftY: Float
    val pulse: Float
    if (motionEnv.allowAmbientMotion) {
        val transition = rememberInfiniteTransition(label = "calm_liquid_orbs")
        val dx by transition.animateFloat(
            initialValue = -0.045f,
            targetValue = 0.045f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 12_000, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "orb_drift_x"
        )
        val dy by transition.animateFloat(
            initialValue = -0.035f,
            targetValue = 0.035f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 15_000, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "orb_drift_y"
        )
        val p by transition.animateFloat(
            initialValue = 0.96f,
            targetValue = 1.04f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 9_000, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "orb_pulse"
        )
        driftX = dx
        driftY = dy
        pulse = p
    } else {
        driftX = 0f
        driftY = 0f
        pulse = 1f
    }

    val colorDuration = if (motionEnv.reducedMotion) {
        SentinelMotion.DURATION_REDUCED_FADE_MS
    } else {
        SentinelMotion.DURATION_MAX_INTERACTIVE_MS
    }

    val primaryOrbColor by animateColorAsState(
        targetValue = when {
            aiActive -> SentinelColors.OrbViolet
            armed -> SentinelColors.OrbEmerald
            else -> SentinelColors.OrbAmber
        },
        animationSpec = tween(durationMillis = colorDuration, easing = SentinelMotion.VelvetEnterEasing),
        label = "primary_orb_tint"
    )
    val secondaryOrbColor by animateColorAsState(
        targetValue = if (aiActive) SentinelColors.OrbCyan else SentinelColors.OrbBlue,
        animationSpec = tween(durationMillis = colorDuration, easing = SentinelMotion.VelvetEnterEasing),
        label = "secondary_orb_tint"
    )

    val blurModifier = if (motionEnv.allowGpuBlur) {
        Modifier.blur(radius = 32.dp)
    } else {
        Modifier
    }
    // Attenuate raw radial wash slightly on Tier-1 non-blurred fallback for ultra-clean smoked contrast
    val orbGain = if (motionEnv.allowGpuBlur) 0.88f else 0.62f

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

            val cTop = Offset(w * (0.50f + driftX * 0.4f), -h * 0.05f)
            val rTop = w * 0.90f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        SentinelColors.OrbIndigo.copy(alpha = SentinelColors.OrbIndigo.alpha * orbGain),
                        Color.Transparent
                    ),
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
                    colors = listOf(
                        primaryOrbColor.copy(alpha = primaryOrbColor.alpha * orbGain),
                        Color.Transparent
                    ),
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
                    colors = listOf(
                        secondaryOrbColor.copy(alpha = secondaryOrbColor.alpha * orbGain),
                        Color.Transparent
                    ),
                    center = c2,
                    radius = r2
                ),
                radius = r2,
                center = c2
            )

            val c3 = Offset(w * (0.50f + driftY), h * (0.91f - driftX))
            val r3 = w * 0.74f * pulse
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        SentinelColors.OrbCyan.copy(alpha = SentinelColors.OrbCyan.alpha * orbGain),
                        Color.Transparent
                    ),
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
 * Calm Precision Liquid Glass surface modifier:
 * - Smoked/frosted translucent glass fill (automatically tuned for Android 10–11 fallback tier)
 * - Razor-thin 1px-grade specular rim highlight strictly within alpha 0.12 -> 0.35
 * - Crisp top Fresnel refraction crest
 */
@Composable
fun Modifier.liquidGlassSurface(
    shape: Shape = RoundedCornerShape(22.dp),
    accentTint: Color = Color.Transparent,
    topAlpha: Float = 0.15f,
    bottomAlpha: Float = 0.05f,
    rimWidth: Dp = 1.dp,
    strongRim: Boolean = false
): Modifier {
    val motionEnv = LocalSentinelMotionEnv.current
    val coreFill = if (motionEnv.allowGpuBlur) {
        SentinelColors.GlassFillCore
    } else {
        Color(0xC60B131F)
    }
    val deepFill = if (motionEnv.allowGpuBlur) {
        SentinelColors.GlassFillDeep
    } else {
        Color(0xE0070C15)
    }
    val bottomTint = if (accentTint != Color.Transparent) {
        accentTint.copy(alpha = if (strongRim) 0.11f else 0.07f)
    } else {
        SentinelColors.GlassHighlight.copy(alpha = bottomAlpha)
    }
    val fillBrush = Brush.verticalGradient(
        colors = listOf(
            SentinelColors.GlassHighlight.copy(alpha = topAlpha.coerceAtMost(0.22f)),
            coreFill,
            deepFill,
            bottomTint
        )
    )

    // Razor-thin specular rim strictly bounded to alpha 0.12 -> 0.35
    val rimColors = if (strongRim) {
        listOf(
            SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX), // 0.35f
            SentinelColors.GlassPrismaticCyan.copy(alpha = 0.25f),
            if (accentTint != Color.Transparent) {
                accentTint.copy(alpha = 0.32f)
            } else {
                SentinelColors.GlassHighlight.copy(alpha = 0.22f)
            },
            SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN), // 0.12f
            SentinelColors.GlassHighlight.copy(alpha = 0.20f)
        )
    } else {
        listOf(
            SentinelColors.GlassHighlight.copy(alpha = 0.24f),
            SentinelColors.GlassPrismaticCyan.copy(alpha = 0.16f),
            if (accentTint != Color.Transparent) {
                accentTint.copy(alpha = 0.22f)
            } else {
                SentinelColors.GlassHighlight.copy(alpha = 0.14f)
            },
            SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN), // 0.12f
            SentinelColors.GlassHighlight.copy(alpha = 0.16f)
        )
    }

    return this
        .clip(shape)
        .background(brush = fillBrush, shape = shape)
        .drawWithContent {
            drawContent()
            val inset = 18.dp.toPx().coerceAtMost(size.width * 0.24f)
            if (size.width > inset * 2f) {
                val topCrest = Brush.horizontalGradient(
                    colors = listOf(
                        Color.Transparent,
                        SentinelColors.GlassHighlight.copy(alpha = if (strongRim) 0.32f else 0.18f),
                        SentinelColors.GlassPrismaticCyan.copy(alpha = if (strongRim) 0.26f else 0.14f),
                        Color.Transparent
                    ),
                    startX = inset,
                    endX = size.width - inset
                )
                drawLine(
                    brush = topCrest,
                    start = Offset(inset, 0.75.dp.toPx()),
                    end = Offset(size.width - inset, 0.75.dp.toPx()),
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
 * One-shot diagonal specular light sweep across a Liquid Glass surface upon state activation.
 * Interruptible (rapid toggles retarget cleanly) and zero draw cost at rest.
 */
@Composable
fun Modifier.singleSpecularSweep(
    triggerKey: Any?,
    activeGate: Boolean = true,
    tint: Color = SentinelColors.GlassPrismaticCyan
): Modifier {
    val motionEnv = LocalSentinelMotionEnv.current
    val sweep = remember { Animatable(2f) }
    var hasMounted by remember { mutableStateOf(false) }

    LaunchedEffect(triggerKey, activeGate) {
        if (!hasMounted) {
            hasMounted = true
            return@LaunchedEffect
        }
        if (activeGate && !motionEnv.reducedMotion) {
            sweep.snapTo(-0.45f)
            sweep.animateTo(
                targetValue = 1.45f,
                animationSpec = tween(
                    durationMillis = SentinelMotion.DURATION_HERO_SWEEP_MS,
                    easing = SentinelMotion.VelvetEnterEasing
                )
            )
        } else {
            sweep.snapTo(2f)
        }
    }

    return this.drawWithContent {
        drawContent()
        val p = sweep.value
        if (p in -0.45f..1.45f) {
            val leadX = size.width * p
            val bandW = size.width * 0.34f
            val sweepBrush = Brush.linearGradient(
                colors = listOf(
                    Color.Transparent,
                    tint.copy(alpha = 0.12f),
                    SentinelColors.GlassHighlight.copy(alpha = 0.24f),
                    Color.Transparent
                ),
                start = Offset(leadX - bandW, 0f),
                end = Offset(leadX + bandW * 0.35f, size.height)
            )
            drawRect(brush = sweepBrush)
        }
    }
}

/**
 * Subtle traveling specular highlight strictly along the 1px rounded-rect glass border.
 * Replaces loud spinners during AI Reasoning or active deep analysis.
 */
@Composable
fun Modifier.travelingBorderSheen(
    active: Boolean,
    cornerRadius: Dp = 22.dp,
    primaryColor: Color = SentinelColors.SignalCyan,
    secondaryColor: Color = SentinelColors.SignalViolet
): Modifier {
    if (!active) return this
    val motionEnv = LocalSentinelMotionEnv.current
    val angleDeg: Float
    if (motionEnv.allowAmbientMotion) {
        val transition = rememberInfiniteTransition(label = "border_specular_sheen")
        val animAngle by transition.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2400, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "border_sheen_deg"
        )
        angleDeg = animAngle
    } else {
        angleDeg = 35f
    }

    return this.drawWithContent {
        drawContent()
        val rad = Math.toRadians(angleDeg.toDouble())
        val halfDiag = (size.width + size.height) * 0.45f
        val dx = (cos(rad) * halfDiag).toFloat()
        val dy = (sin(rad) * halfDiag).toFloat()
        val strokePx = 1.1.dp.toPx()
        val halfStroke = strokePx * 0.5f
        val cr = CornerRadius(cornerRadius.toPx(), cornerRadius.toPx())

        val sheenBrush = Brush.linearGradient(
            colors = listOf(
                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN),
                primaryColor.copy(alpha = 0.28f),
                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                secondaryColor.copy(alpha = 0.32f),
                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN)
            ),
            start = Offset(center.x - dx, center.y - dy),
            end = Offset(center.x + dx, center.y + dy)
        )
        drawRoundRect(
            brush = sheenBrush,
            topLeft = Offset(halfStroke, halfStroke),
            size = Size(
                (size.width - strokePx).coerceAtLeast(0f),
                (size.height - strokePx).coerceAtLeast(0f)
            ),
            cornerRadius = cr,
            style = Stroke(width = strokePx)
        )
    }
}

/**
 * Brief muted amber-crimson hairline accent on newly blocked domains that gracefully
 * settles into calm glass neutrality (never flashing).
 */
@Composable
fun Modifier.settledThreatRim(
    triggerOnNewBlock: Boolean,
    entryKey: Any,
    cornerRadius: Dp = 16.dp,
    accent: Color = SentinelColors.SignalRed
): Modifier {
    if (!triggerOnNewBlock) return this
    val motionEnv = LocalSentinelMotionEnv.current
    val glow = remember(entryKey) { Animatable(1f) }

    LaunchedEffect(entryKey) {
        val duration = if (motionEnv.reducedMotion) {
            SentinelMotion.DURATION_REDUCED_FADE_MS
        } else {
            SentinelMotion.DURATION_BLOCK_SETTLE_MS
        }
        glow.animateTo(
            targetValue = 0f,
            animationSpec = tween(
                durationMillis = duration,
                easing = SentinelMotion.VelvetEnterEasing
            )
        )
    }

    return this.drawWithContent {
        drawContent()
        val g = glow.value
        if (g > 0.01f) {
            val strokePx = 1.dp.toPx()
            val cr = CornerRadius(cornerRadius.toPx(), cornerRadius.toPx())
            drawRoundRect(
                color = accent.copy(alpha = SentinelMotion.RIM_ALPHA_MAX * g),
                topLeft = Offset(strokePx * 0.5f, strokePx * 0.5f),
                size = Size(
                    (size.width - strokePx).coerceAtLeast(0f),
                    (size.height - strokePx).coerceAtLeast(0f)
                ),
                cornerRadius = cr,
                style = Stroke(width = strokePx)
            )
        }
    }
}

/**
 * Origin-anchored Liquid Glass Popover menu (emerges from trigger origin with scale 0.94 -> 1.0
 * and 6dp vertical offset; exits 30% faster).
 */
@Composable
fun LiquidGlassPopoverMenu(
    expanded: Boolean,
    onDismissRequest: () -> Unit,
    accentTint: Color = SentinelColors.SignalCyan,
    origin: TransformOrigin = TransformOrigin(1f, 0f),
    content: @Composable ColumnScope.() -> Unit
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val density = LocalDensity.current
    val transitionState = remember { MutableTransitionState(false) }
    transitionState.targetState = expanded

    if (transitionState.currentState || transitionState.targetState) {
        val offsetPx = with(density) { SentinelMotion.POPOVER_OFFSET_DP.roundToPx() }
        val popupYOffset = with(density) { 42.dp.roundToPx() }
        Popup(
            alignment = Alignment.TopEnd,
            offset = IntOffset(0, popupYOffset),
            onDismissRequest = onDismissRequest,
            properties = PopupProperties(focusable = true)
        ) {
            AnimatedVisibility(
                visibleState = transitionState,
                enter = SentinelMotion.popoverEnter(motionEnv.reducedMotion, offsetPx, origin),
                exit = SentinelMotion.popoverExit(motionEnv.reducedMotion, offsetPx, origin)
            ) {
                Column(
                    modifier = Modifier
                        .widthIn(min = 210.dp, max = 260.dp)
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(18.dp),
                            accentTint = accentTint,
                            topAlpha = 0.20f,
                            bottomAlpha = 0.08f,
                            strongRim = true
                        )
                        .padding(vertical = 6.dp, horizontal = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                    content = content
                )
            }
        }
    }
}

@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    accentTint: Color = SentinelColors.SignalBlue,
    strongRim: Boolean = false,
    shape: Shape = RoundedCornerShape(22.dp),
    contentPadding: PaddingValues = PaddingValues(14.dp),
    verticalArrangement: Arrangement.Vertical = Arrangement.spacedBy(8.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = shape,
                accentTint = accentTint,
                topAlpha = if (strongRim) 0.19f else 0.14f,
                bottomAlpha = 0.05f,
                strongRim = strongRim
            )
            .padding(contentPadding),
        verticalArrangement = verticalArrangement,
        content = content
    )
}

/**
 * Pure GPU-composited sliding Liquid Glass segmented control (zero layout thrashing).
 */
@Composable
fun LiquidGlassSegmentedBar(
    items: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalEmerald
) {
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    val barShape = RoundedCornerShape(20.dp)

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(44.dp)
            .liquidGlassSurface(
                shape = barShape,
                accentTint = accent,
                topAlpha = 0.15f,
                bottomAlpha = 0.04f,
                strongRim = false
            )
            .padding(3.dp)
    ) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val count = items.size.coerceAtLeast(1)
            val segWidth = maxWidth / count
            val segWidthPx = constraints.maxWidth.toFloat() / count
            val clampedTarget = selectedIndex.coerceIn(0, count - 1).toFloat()

            val animatedIdx by animateFloatAsState(
                targetValue = clampedTarget,
                animationSpec = if (motionEnv.reducedMotion) {
                    tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
                } else {
                    SentinelMotion.snappySpring()
                },
                label = "segment_lens_idx"
            )
            val inFlight = abs(animatedIdx - clampedTarget).coerceIn(0f, 1f)
            val lensShape = RoundedCornerShape(16.dp)

            Box(
                modifier = Modifier
                    .width(segWidth)
                    .fillMaxHeight()
                    .graphicsLayer {
                        translationX = animatedIdx * segWidthPx
                        scaleX = 1f + inFlight * 0.04f
                    }
                    .clip(lensShape)
                    .background(
                        Brush.verticalGradient(
                            colors = listOf(
                                accent.copy(alpha = 0.30f),
                                accent.copy(alpha = 0.14f)
                            )
                        )
                    )
                    .border(
                        width = 1.dp,
                        brush = Brush.linearGradient(
                            colors = listOf(
                                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                                accent.copy(alpha = 0.34f),
                                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN)
                            )
                        ),
                        shape = lensShape
                    )
            )
            Row(modifier = Modifier.fillMaxSize()) {
                items.forEachIndexed { idx, title ->
                    val isSelected = idx == selectedIndex
                    val interaction = remember { MutableInteractionSource() }
                    val pressed by interaction.collectIsPressedAsState()
                    val textColor by animateColorAsState(
                        targetValue = if (isSelected) SentinelColors.TextPrimary else SentinelColors.TextSecondary,
                        animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
                        label = "seg_text_color_$idx"
                    )
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .tactileScale(pressed = pressed, pressedScale = SentinelMotion.PRESS_SCALE_CONTROL)
                            .clickable(
                                interactionSource = interaction,
                                indication = null,
                                onClick = {
                                    if (idx != selectedIndex) {
                                        SentinelHaptics.tick(view)
                                        onSelect(idx)
                                    }
                                }
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                            color = textColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

/**
 * Collapsible Liquid Glass accordion with snappy chevron physics and 30% faster exit collapse.
 */
@Composable
fun LiquidGlassAccordion(
    title: String,
    subtitle: String,
    expanded: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
    accentTint: Color = SentinelColors.SignalCyan,
    badgeText: String? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    val arrowRot by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = if (motionEnv.reducedMotion) {
            tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
        } else {
            SentinelMotion.snappySpring()
        },
        label = "accordion_arrow"
    )
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()

    LiquidGlassCard(
        modifier = modifier.fillMaxWidth(),
        accentTint = accentTint,
        strongRim = expanded,
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 42.dp)
                .tactileScale(pressed = pressed, pressedScale = 0.985f)
                .clickable(
                    interactionSource = interaction,
                    indication = null,
                    onClick = {
                        SentinelHaptics.tick(view)
                        onToggle()
                    }
                ),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = SentinelColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            if (badgeText != null) {
                LiquidGlassPill(text = badgeText, color = accentTint)
                Spacer(Modifier.width(6.dp))
            }
            Icon(
                imageVector = Icons.Rounded.ExpandMore,
                contentDescription = if (expanded) "Thu gọn" else "Mở rộng",
                tint = SentinelColors.TextSecondary,
                modifier = Modifier
                    .size(20.dp)
                    .graphicsLayer { rotationZ = arrowRot }
            )
        }
        AnimatedVisibility(
            visible = expanded,
            enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
            exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                content()
            }
        }
    }
}

@Composable
fun LiquidGlassButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalEmerald,
    contentColor: Color = SentinelColors.OnSignalEmerald,
    enabled: Boolean = true,
    shape: Shape = RoundedCornerShape(16.dp),
    content: @Composable RowScope.() -> Unit
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val animatedAccent by animateColorAsState(
        targetValue = if (enabled) accent else accent.copy(alpha = 0.35f),
        animationSpec = tween(
            durationMillis = if (motionEnv.reducedMotion) {
                SentinelMotion.DURATION_REDUCED_FADE_MS
            } else {
                SentinelMotion.DURATION_SNAPPY_ENTER_MS
            },
            easing = SentinelMotion.VelvetEnterEasing
        ),
        label = "glass_btn_accent"
    )
    Row(
        modifier = modifier
            .tactileScale(
                pressed = pressed,
                enabled = enabled,
                pressedScale = SentinelMotion.PRESS_SCALE_HERO
            )
            .heightIn(min = 46.dp)
            .clip(shape)
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        animatedAccent.copy(alpha = 0.94f),
                        animatedAccent.copy(alpha = 0.82f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                        animatedAccent.copy(alpha = 0.28f)
                    )
                ),
                shape = shape
            )
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                enabled = enabled,
                onClick = onClick
            )
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        CompositionLocalProvider(LocalContentColor provides contentColor) {
            content()
        }
    }
}

@Composable
fun LiquidGlassTonalButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalBlue,
    enabled: Boolean = true,
    shape: Shape = RoundedCornerShape(15.dp),
    content: @Composable RowScope.() -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    Row(
        modifier = modifier
            .tactileScale(
                pressed = pressed,
                enabled = enabled,
                pressedScale = SentinelMotion.PRESS_SCALE_HERO
            )
            .graphicsLayer { alpha = if (enabled) 1f else 0.5f }
            .heightIn(min = 42.dp)
            .liquidGlassSurface(
                shape = shape,
                accentTint = accent,
                topAlpha = 0.16f,
                bottomAlpha = 0.05f,
                strongRim = false
            )
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                enabled = enabled,
                onClick = onClick
            )
            .padding(horizontal = 12.dp, vertical = 9.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
        content = content
    )
}

@Composable
fun LiquidGlassChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalEmerald,
    leadingIcon: ImageVector? = null
) {
    val view = LocalView.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val chipShape = RoundedCornerShape(50)

    val fgColor by animateColorAsState(
        targetValue = if (selected) accent else SentinelColors.TextSecondary,
        animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
        label = "chip_fg"
    )
    val topFill by animateColorAsState(
        targetValue = if (selected) accent.copy(alpha = 0.28f) else SentinelColors.GlassHighlight.copy(alpha = 0.09f),
        animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
        label = "chip_top_fill"
    )
    val bottomFill by animateColorAsState(
        targetValue = if (selected) accent.copy(alpha = 0.13f) else SentinelColors.GlassInputFill,
        animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
        label = "chip_bottom_fill"
    )
    val borderBrush = if (selected) {
        Brush.linearGradient(
            colors = listOf(
                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                accent.copy(alpha = 0.35f),
                accent.copy(alpha = SentinelMotion.RIM_ALPHA_MIN)
            )
        )
    } else {
        Brush.linearGradient(
            colors = listOf(
                SentinelColors.GlassHighlight.copy(alpha = 0.20f),
                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN)
            )
        )
    }

    Row(
        modifier = modifier
            .tactileScale(pressed = pressed, pressedScale = SentinelMotion.PRESS_SCALE_HERO)
            .heightIn(min = 34.dp)
            .clip(chipShape)
            .background(
                brush = Brush.verticalGradient(colors = listOf(topFill, bottomFill)),
                shape = chipShape
            )
            .border(width = 1.dp, brush = borderBrush, shape = chipShape)
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                onClick = {
                    SentinelHaptics.tick(view)
                    onClick()
                }
            )
            .padding(horizontal = 11.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        if (leadingIcon != null) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = fgColor,
                modifier = Modifier.size(14.dp)
            )
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = fgColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Floating Liquid Glass Navigation Capsule Dock with GPU-projected shared morphing pill indicator.
 */
@Composable
fun LiquidGlassDock(
    tabs: List<LiquidDockTab>,
    selectedIndex: Int,
    armed: Boolean,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    val dockShape = RoundedCornerShape(28.dp)
    val accent by animateColorAsState(
        targetValue = if (armed) SentinelColors.SignalEmerald else SentinelColors.SignalBlue,
        animationSpec = tween(SentinelMotion.DURATION_SNAPPY_ENTER_MS, easing = SentinelMotion.VelvetEnterEasing),
        label = "dock_accent"
    )

    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 6.dp)
            .height(62.dp)
            .clip(dockShape)
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        SentinelColors.GlassHighlight.copy(alpha = 0.18f),
                        SentinelColors.GlassDockCore,
                        SentinelColors.GlassDockDeep
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                        SentinelColors.GlassPrismaticCyan.copy(alpha = 0.24f),
                        accent.copy(alpha = 0.30f),
                        SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN),
                        SentinelColors.GlassHighlight.copy(alpha = 0.20f)
                    )
                ),
                shape = dockShape
            )
            .padding(4.dp)
    ) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val count = tabs.size.coerceAtLeast(1)
            val tabWidth = maxWidth / count
            val tabWidthPx = constraints.maxWidth.toFloat() / count
            val clampedTarget = selectedIndex.coerceIn(0, count - 1).toFloat()

            val animatedIdx by animateFloatAsState(
                targetValue = clampedTarget,
                animationSpec = if (motionEnv.reducedMotion) {
                    tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
                } else {
                    SentinelMotion.snappySpring()
                },
                label = "dock_liquid_lens_idx"
            )
            // Subtle liquid pill stretch while gliding between destinations, zero layout pass
            val inFlight = abs(animatedIdx - clampedTarget).coerceIn(0f, 1f)
            val lensShape = RoundedCornerShape(22.dp)

            Box(
                modifier = Modifier
                    .width(tabWidth)
                    .fillMaxHeight()
                    .graphicsLayer {
                        translationX = animatedIdx * tabWidthPx
                        scaleX = 1f + inFlight * 0.06f
                        scaleY = 1f - inFlight * 0.03f
                    }
                    .padding(2.dp)
                    .clip(lensShape)
                    .background(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                SentinelColors.GlassHighlight.copy(alpha = 0.20f),
                                accent.copy(alpha = 0.18f),
                                accent.copy(alpha = 0.08f)
                            )
                        )
                    )
                    .border(
                        width = 1.dp,
                        brush = Brush.linearGradient(
                            colors = listOf(
                                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                                accent.copy(alpha = 0.34f),
                                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN)
                            )
                        ),
                        shape = lensShape
                    )
            )

            Row(modifier = Modifier.fillMaxSize()) {
                tabs.forEach { tab ->
                    val isSelected = selectedIndex == tab.index
                    val interaction = remember { MutableInteractionSource() }
                    val pressed by interaction.collectIsPressedAsState()

                    val iconScale by animateFloatAsState(
                        targetValue = when {
                            pressed && !motionEnv.reducedMotion -> 0.94f
                            isSelected && !motionEnv.reducedMotion -> 1.07f
                            else -> 1.0f
                        },
                        animationSpec = SentinelMotion.tactileSpring(),
                        label = "dock_icon_scale_${tab.index}"
                    )
                    val tint by animateColorAsState(
                        targetValue = if (isSelected) accent else SentinelColors.TextSecondary,
                        animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
                        label = "dock_tint_${tab.index}"
                    )

                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clickable(
                                interactionSource = interaction,
                                indication = null,
                                onClick = {
                                    if (selectedIndex != tab.index) {
                                        SentinelHaptics.tick(view)
                                        onSelect(tab.index)
                                    }
                                }
                            ),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Box(contentAlignment = Alignment.TopEnd) {
                            Icon(
                                imageVector = tab.icon,
                                contentDescription = tab.label,
                                tint = tint,
                                modifier = Modifier
                                    .size(20.dp)
                                    .graphicsLayer {
                                        scaleX = iconScale
                                        scaleY = iconScale
                                    }
                            )
                            if (tab.showLiveDot) {
                                Box(
                                    modifier = Modifier
                                        .offset(x = 4.dp, y = (-2).dp)
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(SentinelColors.SignalEmerald)
                                        .border(1.dp, SentinelColors.BgCanvas, CircleShape)
                                )
                            }
                        }
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = tab.label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                            color = tint,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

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
                        color.copy(alpha = 0.09f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        color.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                        SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MIN)
                    )
                ),
                shape = pillShape
            )
            .padding(horizontal = 8.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
            fontWeight = FontWeight.SemiBold,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.SansSerif,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun GlassMetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = RoundedCornerShape(15.dp),
                accentTint = accent,
                topAlpha = 0.14f,
                bottomAlpha = 0.04f,
                strongRim = false
            )
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(1.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium.copy(fontFeatureSettings = "tnum"),
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Animated tabular-nums KPI tile for live DNS query & blocked counters without digit jitter.
 */
@Composable
fun GlassMetricCounterTile(
    label: String,
    count: Long,
    accent: Color,
    modifier: Modifier = Modifier,
    suffix: String = ""
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = RoundedCornerShape(15.dp),
                accentTint = accent,
                topAlpha = 0.14f,
                bottomAlpha = 0.04f,
                strongRim = false
            )
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(1.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        AnimatedTabularCounter(
            targetValue = count,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = accent,
            suffix = suffix
        )
    }
}

@Composable
fun LiquidGlassSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit
) {
    val view = LocalView.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val subColor by animateColorAsState(
        targetValue = if (checked) accent else SentinelColors.TextSecondary,
        animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
        label = "switch_row_sub"
    )

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 46.dp)
            .tactileScale(pressed = pressed, pressedScale = 0.99f)
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = {
                    SentinelHaptics.tick(view)
                    onCheckedChange(!checked)
                }
            )
            .padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = SentinelColors.TextPrimary
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelMedium,
                color = subColor,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(SentinelSpacing.sm))
        Switch(
            checked = checked,
            onCheckedChange = {
                SentinelHaptics.tick(view)
                onCheckedChange(it)
            },
            colors = sentinelSwitchColors(accent)
        )
    }
}

/**
 * Hero Security Ring Gauge with spring-driven sweep, tabular non-jittering digits,
 * and ultra-subtle 3.5s ambient breathing ring (max 0.05 alpha delta) when active.
 */
@Composable
fun SecurityRingGauge(
    score: Int,
    color: Color,
    modifier: Modifier = Modifier,
    activeBreathing: Boolean = false
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val sweep by animateFloatAsState(
        targetValue = (score.coerceIn(0, 100) / 100f) * 260f,
        animationSpec = if (motionEnv.reducedMotion) {
            tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
        } else {
            SentinelMotion.fluidSpring()
        },
        label = "ring_gauge_sweep"
    )
    val animatedColor by animateColorAsState(
        targetValue = color,
        animationSpec = tween(
            durationMillis = if (motionEnv.reducedMotion) {
                SentinelMotion.DURATION_REDUCED_FADE_MS
            } else {
                SentinelMotion.DURATION_SNAPPY_ENTER_MS
            },
            easing = SentinelMotion.VelvetEnterEasing
        ),
        label = "ring_gauge_color"
    )

    // Ultra-subtle ambient breathing ring (max 0.05 alpha delta, slow 3.5s full cycle = 1.75s half-cycle)
    val breathAlpha: Float = if (activeBreathing && motionEnv.allowAmbientMotion) {
        val transition = rememberInfiniteTransition(label = "hero_ambient_breath")
        val a by transition.animateFloat(
            initialValue = SentinelMotion.HERO_BREATH_MIN_ALPHA,
            targetValue = SentinelMotion.HERO_BREATH_MAX_ALPHA,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = SentinelMotion.HERO_BREATH_CYCLE_MS / 2,
                    easing = FastOutSlowInEasing
                ),
                repeatMode = RepeatMode.Reverse
            ),
            label = "hero_breath_alpha"
        )
        a
    } else if (activeBreathing) {
        SentinelMotion.HERO_BREATH_MIN_ALPHA
    } else {
        0f
    }

    Box(
        modifier = modifier,
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokePx = 7.dp.toPx()
            val inset = strokePx / 2f + 6.dp.toPx()
            val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)
            val outerR = size.minDimension / 2f - 1.dp.toPx()

            if (breathAlpha > 0f) {
                drawCircle(
                    color = animatedColor.copy(alpha = breathAlpha),
                    radius = outerR,
                    center = center,
                    style = Stroke(width = 1.2.dp.toPx())
                )
            }

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(animatedColor.copy(alpha = 0.12f), Color.Transparent),
                    center = center,
                    radius = outerR * 0.84f
                ),
                radius = outerR * 0.84f,
                center = center
            )

            val tickCount = 24
            for (i in 0..tickCount) {
                val deg = 140f + (260f * i / tickCount)
                val rad = Math.toRadians(deg.toDouble())
                val lit = (260f * i / tickCount) <= sweep
                val innerTick = outerR - 3.dp.toPx()
                drawLine(
                    color = if (lit) animatedColor.copy(alpha = 0.78f) else SentinelColors.GlassRimSoft,
                    start = Offset(
                        center.x + (innerTick * cos(rad)).toFloat(),
                        center.y + (innerTick * sin(rad)).toFloat()
                    ),
                    end = Offset(
                        center.x + (outerR * cos(rad)).toFloat(),
                        center.y + (outerR * sin(rad)).toFloat()
                    ),
                    strokeWidth = if (i % 8 == 0) 1.4.dp.toPx() else 1.dp.toPx(),
                    cap = StrokeCap.Round
                )
            }

            drawArc(
                color = SentinelColors.GlassRimSoft,
                startAngle = 140f,
                sweepAngle = 260f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokePx, cap = StrokeCap.Round)
            )

            if (sweep > 1f) {
                drawArc(
                    color = animatedColor.copy(alpha = 0.22f),
                    startAngle = 140f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx * 1.6f, cap = StrokeCap.Round)
                )
                drawArc(
                    brush = Brush.sweepGradient(
                        colors = listOf(
                            animatedColor.copy(alpha = 0.82f),
                            animatedColor,
                            SentinelColors.GlassHighlight.copy(alpha = 0.88f),
                            animatedColor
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
            AnimatedTabularInt(
                targetValue = score.coerceIn(0, 100),
                style = MaterialTheme.typography.displayLarge,
                color = SentinelColors.TextPrimary
            )
            Text(
                text = "/100",
                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.TextSecondary
            )
        }
    }
}

/**
 * Spring-driven APK Scanner Risk Score Arc animated from 0 -> riskScore on scan completion.
 */
@Composable
fun ScannerRiskArcGauge(
    riskScore: Int,
    color: Color,
    scanKey: String,
    modifier: Modifier = Modifier
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val arcAnim = remember(scanKey) { Animatable(0f) }

    LaunchedEffect(scanKey, riskScore, motionEnv.reducedMotion) {
        val target = riskScore.coerceIn(0, 100).toFloat()
        if (motionEnv.reducedMotion) {
            arcAnim.snapTo(target)
        } else {
            arcAnim.animateTo(
                targetValue = target,
                animationSpec = SentinelMotion.fluidSpring()
            )
        }
    }

    val sweep = (arcAnim.value / 100f) * 240f

    Box(
        modifier = modifier,
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokePx = 5.5.dp.toPx()
            val inset = strokePx / 2f + 3.dp.toPx()
            val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)

            drawArc(
                color = SentinelColors.GlassRimSoft,
                startAngle = 150f,
                sweepAngle = 240f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokePx, cap = StrokeCap.Round)
            )
            if (sweep > 0.5f) {
                drawArc(
                    color = color.copy(alpha = 0.22f),
                    startAngle = 150f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx * 1.55f, cap = StrokeCap.Round)
                )
                drawArc(
                    color = color,
                    startAngle = 150f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx, cap = StrokeCap.Round)
                )
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            AnimatedTabularInt(
                targetValue = riskScore.coerceIn(0, 100),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                monospace = true,
                color = color,
                animateFromZeroOnKey = scanKey
            )
            Text(
                text = "RỦI RO",
                style = MaterialTheme.typography.labelMedium,
                color = SentinelColors.TextSecondary
            )
        }
    }
}

@Composable
fun LiveTrafficVisualizer(
    logs: List<DnsLogEntry>,
    modifier: Modifier = Modifier
) {
    val samples = remember(logs) { logs.take(30).reversed() }
    Canvas(modifier = modifier) {
        val barCount = 30
        val gap = 3.dp.toPx()
        val barWidth = ((size.width - gap * (barCount - 1)) / barCount).coerceAtLeast(2f)
        val radius = CornerRadius(3.dp.toPx(), 3.dp.toPx())

        for (i in 0 until barCount) {
            val left = i * (barWidth + gap)
            val entry = samples.getOrNull(i - (barCount - samples.size).coerceAtLeast(0))
            if (entry == null) {
                val h = size.height * 0.22f
                drawRoundRect(
                    color = SentinelColors.GlassRimSoft,
                    topLeft = Offset(left, size.height - h),
                    size = Size(barWidth, h),
                    cornerRadius = radius
                )
            } else {
                val color = when {
                    entry.blocked && (entry.category == BlockCategory.AD || entry.category == BlockCategory.TRACKER) -> SentinelColors.SignalAmber
                    entry.blocked -> SentinelColors.SignalRed
                    entry.dnssec -> SentinelColors.SignalCyan
                    else -> SentinelColors.SignalEmerald
                }
                val heightFrac = when {
                    entry.blocked && entry.category == BlockCategory.THREAT -> 0.96f
                    entry.blocked -> 0.78f
                    entry.latencyMs > 80L -> 0.64f
                    else -> 0.48f
                }
                val h = size.height * heightFrac
                drawRoundRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(color, color.copy(alpha = 0.35f)),
                        startY = size.height - h,
                        endY = size.height
                    ),
                    topLeft = Offset(left, size.height - h),
                    size = Size(barWidth, h),
                    cornerRadius = radius
                )
            }
        }
    }
}

/**
 * Calm status indicator dot with slow 3.5s subtle ambient halo (auto-paused in background).
 */
@Composable
fun PulseStatusDot(
    active: Boolean,
    color: Color,
    modifier: Modifier = Modifier
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val haloScale: Float
    val haloAlpha: Float
    if (active && motionEnv.allowAmbientMotion) {
        val transition = rememberInfiniteTransition(label = "calm_status_dot")
        val s by transition.animateFloat(
            initialValue = 1.05f,
            targetValue = 1.75f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = SentinelMotion.HERO_BREATH_CYCLE_MS / 2,
                    easing = FastOutSlowInEasing
                ),
                repeatMode = RepeatMode.Reverse
            ),
            label = "dot_halo_scale"
        )
        val a by transition.animateFloat(
            initialValue = 0.24f,
            targetValue = 0.06f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = SentinelMotion.HERO_BREATH_CYCLE_MS / 2,
                    easing = FastOutSlowInEasing
                ),
                repeatMode = RepeatMode.Reverse
            ),
            label = "dot_halo_alpha"
        )
        haloScale = s
        haloAlpha = a
    } else {
        haloScale = 1.35f
        haloAlpha = if (active) 0.16f else 0f
    }

    Canvas(modifier = modifier) {
        val baseRadius = size.minDimension * 0.28f
        if (active && haloAlpha > 0f) {
            drawCircle(
                color = color.copy(alpha = haloAlpha),
                radius = baseRadius * haloScale,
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
 * Calm glacial blue-violet refractive scanline sweep over the APK dropzone during analysis.
 */
@Composable
fun RefractiveScanOverlay(
    modifier: Modifier = Modifier,
    primaryColor: Color = SentinelColors.SignalCyan,
    secondaryColor: Color = SentinelColors.SignalViolet
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val yFrac: Float = if (motionEnv.allowAmbientMotion) {
        val transition = rememberInfiniteTransition(label = "refractive_scanline")
        val y by transition.animateFloat(
            initialValue = 0.10f,
            targetValue = 0.90f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1650, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "refractive_y"
        )
        y
    } else {
        0.50f
    }

    Canvas(modifier = modifier.fillMaxSize()) {
        val y = size.height * yFrac
        val bandPx = 28.dp.toPx()
        val prismBrush = Brush.verticalGradient(
            colors = listOf(
                Color.Transparent,
                secondaryColor.copy(alpha = 0.10f),
                primaryColor.copy(alpha = 0.20f),
                Color.Transparent
            ),
            startY = (y - bandPx).coerceAtLeast(0f),
            endY = (y + bandPx).coerceAtMost(size.height)
        )
        drawRect(brush = prismBrush)

        val lineBrush = Brush.horizontalGradient(
            colors = listOf(
                Color.Transparent,
                primaryColor.copy(alpha = 0.32f),
                SentinelColors.GlassHighlight.copy(alpha = SentinelMotion.RIM_ALPHA_MAX),
                secondaryColor.copy(alpha = 0.32f),
                Color.Transparent
            )
        )
        drawLine(
            brush = lineBrush,
            start = Offset(0f, y),
            end = Offset(size.width, y),
            strokeWidth = 1.1.dp.toPx()
        )
    }
}

@Composable
fun LaserScanOverlay(
    color: Color,
    modifier: Modifier = Modifier
) {
    RefractiveScanOverlay(
        modifier = modifier,
        primaryColor = color,
        secondaryColor = SentinelColors.SignalViolet
    )
}

@Composable
fun glassTextFieldColors(accent: Color = SentinelColors.SignalEmerald) =
    OutlinedTextFieldDefaults.colors(
        focusedContainerColor = SentinelColors.GlassInputFill,
        unfocusedContainerColor = SentinelColors.GlassInputFill,
        focusedBorderColor = accent.copy(alpha = 0.72f),
        unfocusedBorderColor = SentinelColors.GlassHighlight.copy(alpha = 0.18f),
        focusedTextColor = SentinelColors.TextPrimary,
        unfocusedTextColor = SentinelColors.TextPrimary,
        focusedLabelColor = accent,
        unfocusedLabelColor = SentinelColors.TextSecondary,
        focusedPlaceholderColor = SentinelColors.TextSecondary,
        unfocusedPlaceholderColor = SentinelColors.TextSecondary
    )

@Composable
fun sentinelSwitchColors(accent: Color = SentinelColors.SignalEmerald) = SwitchDefaults.colors(
    checkedThumbColor = SentinelColors.BgCanvas,
    checkedTrackColor = accent,
    uncheckedThumbColor = SentinelColors.TextSecondary,
    uncheckedTrackColor = SentinelColors.GlassInputFill,
    uncheckedBorderColor = SentinelColors.GlassHighlight.copy(alpha = 0.22f)
)

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.LOW -> SentinelColors.SignalEmerald
    RiskLevel.MEDIUM -> SentinelColors.SignalBlue
    RiskLevel.HIGH -> SentinelColors.SignalAmber
    RiskLevel.CRITICAL -> SentinelColors.SignalRed
}
