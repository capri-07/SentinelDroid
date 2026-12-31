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
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/**
 * Optical Liquid Glass 3.0 boot splash played once on cold app launch (~1.1s).
 */
@Composable
fun SentinelBootSplash(
    visible: Boolean,
    onFinished: () -> Unit
) {
    val stages = remember {
        listOf(
            "[INIT] Nhân VPN Dual-Stack, Keep-Alive DoH & DNSSEC...",
            "[INIT] Nạp Threat Feed, Granular AdBlock & Bloom O(k)...",
            "[INIT] Khởi chạy AI Security Agent 3.0 (MITRE v15)...",
            "[READY] Liquid Glass 3.0 v12.1 sẵn sàng bảo vệ."
        )
    }
    var stageIdx by remember { mutableIntStateOf(0) }
    var targetProgress by remember { mutableStateOf(0.10f) }

    val progress by animateFloatAsState(
        targetValue = targetProgress,
        animationSpec = tween(durationMillis = 280, easing = FastOutSlowInEasing),
        label = "boot_progress"
    )

    val infinite = rememberInfiniteTransition(label = "boot_rings")
    val outerAngle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2100, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "outer_ring"
    )
    val innerAngle by infinite.animateFloat(
        initialValue = 360f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1500, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "inner_ring"
    )
    val shieldPulse by infinite.animateFloat(
        initialValue = 0.92f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 860, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "shield_pulse"
    )

    LaunchedEffect(visible) {
        if (!visible) return@LaunchedEffect
        stageIdx = 0
        targetProgress = 0.30f
        delay(240)
        stageIdx = 1
        targetProgress = 0.62f
        delay(260)
        stageIdx = 2
        targetProgress = 0.90f
        delay(260)
        stageIdx = 3
        targetProgress = 1.0f
        delay(280)
        onFinished()
    }

    AnimatedVisibility(
        visible = visible,
        exit = fadeOut(animationSpec = tween(280)) + scaleOut(
            targetScale = 1.05f,
            animationSpec = tween(280, easing = FastOutSlowInEasing)
        )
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
                        .size(140.dp)
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(70.dp),
                            accentTint = SentinelColors.SignalEmerald,
                            topAlpha = 0.22f,
                            strongRim = true
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize().padding(8.dp)) {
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
                            sweepAngle = 115f,
                            useCenter = false,
                            topLeft = Offset(insetOuter, insetOuter),
                            size = Size(size.width - insetOuter * 2, size.height - insetOuter * 2),
                            style = Stroke(width = outerStroke, cap = StrokeCap.Round)
                        )
                        drawArc(
                            color = SentinelColors.SignalCyan,
                            startAngle = innerAngle,
                            sweepAngle = 145f,
                            useCenter = false,
                            topLeft = Offset(insetInner, insetInner),
                            size = Size(size.width - insetInner * 2, size.height - insetInner * 2),
                            style = Stroke(width = innerStroke, cap = StrokeCap.Round)
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = SentinelColors.SignalEmerald,
                        modifier = Modifier
                            .size(46.dp)
                            .graphicsLayer {
                                scaleX = shieldPulse
                                scaleY = shieldPulse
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
                    text = "LIQUID GLASS 3.0 • v12.1",
                    color = SentinelColors.SignalCyan
                )
                Spacer(Modifier.height(SentinelSpacing.xl))

                Box(
                    modifier = Modifier
                        .fillMaxWidth(0.76f)
                        .height(6.dp)
                        .clip(RoundedCornerShape(50))
                        .background(SentinelColors.GlassRimSoft)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(progress.coerceIn(0f, 1f))
                            .height(6.dp)
                            .clip(RoundedCornerShape(50))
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
