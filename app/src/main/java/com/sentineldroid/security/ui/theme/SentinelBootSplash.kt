package com.sentineldroid.security.ui.theme

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.BuildConfig
import kotlinx.coroutines.delay

/**
 * Calm Precision Liquid Glass boot splash (~0.85s) — no spinning radar clichés,
 * GPU-scaled progress fill, and instant reduced-motion bypass.
 */
@Composable
fun SentinelBootSplash(
    visible: Boolean,
    onFinished: () -> Unit
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val stages = remember {
        listOf(
            "[INIT] Nhân VPN Dual-Stack, Keep-Alive DoH & DNSSEC...",
            "[INIT] Nạp Threat Feed, Granular AdBlock & Bloom O(k)...",
            "[INIT] Khởi chạy AI Security Agent 3.0 (MITRE v15)...",
            "[READY] Liquid Glass 3.0 v${BuildConfig.VERSION_NAME} sẵn sàng bảo vệ."
        )
    }
    var stageIdx by remember { mutableIntStateOf(0) }
    var targetProgress by remember { mutableFloatStateOf(0.12f) }

    val progress by animateFloatAsState(
        targetValue = targetProgress,
        animationSpec = if (motionEnv.reducedMotion) {
            tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
        } else {
            SentinelMotion.fluidSpring()
        },
        label = "boot_progress"
    )

    LaunchedEffect(visible, motionEnv.reducedMotion) {
        if (!visible) return@LaunchedEffect
        if (motionEnv.reducedMotion) {
            stageIdx = 3
            targetProgress = 1.0f
            delay(180)
            onFinished()
            return@LaunchedEffect
        }
        stageIdx = 0
        targetProgress = 0.30f
        delay(200)
        stageIdx = 1
        targetProgress = 0.62f
        delay(210)
        stageIdx = 2
        targetProgress = 0.90f
        delay(210)
        stageIdx = 3
        targetProgress = 1.0f
        delay(220)
        onFinished()
    }

    val exitDuration = if (motionEnv.reducedMotion) {
        SentinelMotion.DURATION_REDUCED_FADE_MS
    } else {
        SentinelMotion.DURATION_SHEET_EXIT_MS
    }

    AnimatedVisibility(
        visible = visible,
        exit = fadeOut(animationSpec = tween(exitDuration, easing = SentinelMotion.CrispExitEasing)) +
            if (motionEnv.reducedMotion) {
                scaleOut(targetScale = 1.0f, animationSpec = tween(exitDuration))
            } else {
                scaleOut(
                    targetScale = 1.03f,
                    animationSpec = tween(exitDuration, easing = SentinelMotion.CrispExitEasing)
                )
            }
    ) {
        LiquidGlassBackdrop(modifier = Modifier.fillMaxSize(), armed = true) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = SentinelSpacing.xl),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Box(
                    modifier = Modifier
                        .size(132.dp)
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(66.dp),
                            accentTint = SentinelColors.SignalEmerald,
                            topAlpha = 0.20f,
                            strongRim = true
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize().padding(10.dp)) {
                        val arcStroke = 2.5.dp.toPx()
                        val inset = arcStroke * 2
                        drawCircle(
                            color = SentinelColors.GlassRimSoft,
                            radius = (size.minDimension - inset * 2) / 2f,
                            center = center,
                            style = Stroke(width = 1.dp.toPx())
                        )
                        drawArc(
                            brush = Brush.sweepGradient(
                                colors = listOf(
                                    SentinelColors.SignalEmerald.copy(alpha = 0.5f),
                                    SentinelColors.SignalCyan,
                                    SentinelColors.SignalEmerald
                                )
                            ),
                            startAngle = -90f,
                            sweepAngle = (progress.coerceIn(0f, 1f) * 360f),
                            useCenter = false,
                            topLeft = Offset(inset, inset),
                            size = Size(size.width - inset * 2, size.height - inset * 2),
                            style = Stroke(width = arcStroke, cap = StrokeCap.Round)
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = SentinelColors.SignalEmerald,
                        modifier = Modifier
                            .size(44.dp)
                            .graphicsLayer {
                                val s = 0.96f + 0.04f * progress.coerceIn(0f, 1f)
                                scaleX = s
                                scaleY = s
                            }
                    )
                }

                Spacer(Modifier.height(SentinelSpacing.xl))
                Text(
                    text = "SENTINELDROID",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextPrimary
                )
                Spacer(Modifier.height(6.dp))
                LiquidGlassPill(
                    text = "LIQUID GLASS 3.0 • v${BuildConfig.VERSION_NAME}",
                    color = SentinelColors.SignalCyan
                )
                Spacer(Modifier.height(SentinelSpacing.xl))

                // Pure GPU scaleX progress bar (zero layout width re-measurement per frame)
                Box(
                    modifier = Modifier
                        .fillMaxWidth(0.76f)
                        .height(5.dp)
                        .clip(RoundedCornerShape(50))
                        .background(SentinelColors.GlassRimSoft)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .graphicsLayer {
                                scaleX = progress.coerceIn(0f, 1f)
                                transformOrigin = TransformOrigin(0f, 0.5f)
                            }
                            .background(
                                Brush.horizontalGradient(
                                    colors = listOf(
                                        SentinelColors.SignalEmerald,
                                        SentinelColors.SignalCyan,
                                        SentinelColors.SignalViolet
                                    )
                                )
                            )
                    )
                }

                Spacer(Modifier.height(SentinelSpacing.md))
                Text(
                    text = stages[stageIdx],
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
            }
        }
    }
}
