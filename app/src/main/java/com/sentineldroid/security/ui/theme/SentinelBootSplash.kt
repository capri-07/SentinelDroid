package com.sentineldroid.security.ui.theme

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/**
 * Animated cybersecurity diagnostic boot splash played once on cold app launch.
 * Pure Jetpack Compose Canvas + LiquidGlassBackdrop (zero extra dependencies).
 */
@Composable
fun SentinelBootSplash(
    visible: Boolean,
    onFinished: () -> Unit
) {
    val stages = remember {
        listOf(
            "[INIT] Khởi động nhân VPN Dual-Stack & DoH...",
            "[INIT] Nạp Threat Feed, AdBlock & SNTL Bloom DB...",
            "[INIT] Kết nối AI Security Agent 2.0...",
            "[READY] Hệ thống Liquid Glass v11.0 sẵn sàng."
        )
    }
    var stageIdx by remember { mutableIntStateOf(0) }
    var targetProgress by remember { mutableStateOf(0.08f) }

    val progress by animateFloatAsState(
        targetValue = targetProgress,
        animationSpec = tween(durationMillis = 340, easing = FastOutSlowInEasing),
        label = "boot_progress"
    )

    val infinite = rememberInfiniteTransition(label = "boot_rings")
    val outerAngle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "outer_ring"
    )
    val innerAngle by infinite.animateFloat(
        initialValue = 360f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1600, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "inner_ring"
    )
    val shieldPulse by infinite.animateFloat(
        initialValue = 0.90f,
        targetValue = 1.06f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 900, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "shield_pulse"
    )

    LaunchedEffect(visible) {
        if (!visible) return@LaunchedEffect
        stageIdx = 0
        targetProgress = 0.28f
        delay(320)
        stageIdx = 1
        targetProgress = 0.60f
        delay(340)
        stageIdx = 2
        targetProgress = 0.88f
        delay(340)
        stageIdx = 3
        targetProgress = 1.0f
        delay(360)
        onFinished()
    }

    AnimatedVisibility(
        visible = visible,
        exit = fadeOut(animationSpec = tween(320)) + scaleOut(
            targetScale = 1.06f,
            animationSpec = tween(320, easing = FastOutSlowInEasing)
        )
    ) {
        LiquidGlassBackdrop(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = SentinelSpacing.xl),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Box(
                    modifier = Modifier.size(132.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val outerStroke = 3.dp.toPx()
                        val innerStroke = 2.dp.toPx()
                        val insetOuter = outerStroke * 2
                        val insetInner = 16.dp.toPx()

                        drawCircle(
                            color = SentinelColors.GlassRimSoft,
                            radius = (size.minDimension - insetOuter * 2) / 2f,
                            center = center,
                            style = Stroke(width = 1.dp.toPx())
                        )

                        drawArc(
                            color = SentinelColors.SignalEmerald,
                            startAngle = outerAngle,
                            sweepAngle = 110f,
                            useCenter = false,
                            topLeft = Offset(insetOuter, insetOuter),
                            size = Size(size.width - insetOuter * 2, size.height - insetOuter * 2),
                            style = Stroke(width = outerStroke, cap = StrokeCap.Round)
                        )

                        drawArc(
                            color = SentinelColors.SignalBlue,
                            startAngle = innerAngle,
                            sweepAngle = 90f,
                            useCenter = false,
                            topLeft = Offset(insetInner, insetInner),
                            size = Size(size.width - insetInner * 2, size.height - insetInner * 2),
                            style = Stroke(width = innerStroke, cap = StrokeCap.Round)
                        )
                    }

                    Box(
                        modifier = Modifier
                            .size((64f * shieldPulse).dp)
                            .liquidGlassSurface(
                                shape = MaterialTheme.shapes.large,
                                accentTint = SentinelColors.SignalEmerald,
                                topAlpha = 0.22f,
                                bottomAlpha = 0.08f,
                                strongRim = true
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = "SentinelDroid",
                            tint = SentinelColors.SignalEmerald,
                            modifier = Modifier.size(30.dp)
                        )
                    }
                }

                Spacer(Modifier.height(SentinelSpacing.xl))

                Text(
                    text = "SENTINELDROID",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextPrimary
                )

                Spacer(Modifier.height(SentinelSpacing.xs))

                Text(
                    text = stages[stageIdx],
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = if (stageIdx == 3) SentinelColors.SignalEmerald else SentinelColors.TextSecondary
                )

                Spacer(Modifier.height(SentinelSpacing.lg))

                Box(
                    modifier = Modifier
                        .width(220.dp)
                        .height(4.dp)
                        .clip(MaterialTheme.shapes.extraSmall)
                        .background(SentinelColors.SurfaceElevated)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(progress)
                            .height(4.dp)
                            .clip(MaterialTheme.shapes.extraSmall)
                            .background(SentinelColors.SignalEmerald)
                    )
                }
            }
        }
    }
}
