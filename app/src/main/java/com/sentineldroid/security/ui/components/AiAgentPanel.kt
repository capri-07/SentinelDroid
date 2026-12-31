package com.sentineldroid.security.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.OpenInFull
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.util.VelocityTracker
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentActionType
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AgentStepState
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.LocalSentinelMotionEnv
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelHaptics
import com.sentineldroid.security.ui.theme.SentinelMotion
import com.sentineldroid.security.ui.theme.StaggeredReveal
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.riskColor
import com.sentineldroid.security.ui.theme.travelingBorderSheen
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AiAgentPanel(
    report: AgentReport?,
    steps: List<AgentStep>,
    isRunning: Boolean,
    chatHistory: List<AiChatTurn>,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onClearChat: () -> Unit,
    buttonLabel: String,
    onRun: () -> Unit,
    onAction: (AgentAction) -> Unit
) {
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    var questionText by rememberSaveable { mutableStateOf("") }
    var showReasoningSheet by rememberSaveable { mutableStateOf(false) }

    val activeReasoning = isRunning || isAskingAi
    val fadeDur = if (motionEnv.reducedMotion) {
        SentinelMotion.DURATION_REDUCED_FADE_MS
    } else {
        SentinelMotion.DURATION_SNAPPY_ENTER_MS
    }
    val exitDur = if (motionEnv.reducedMotion) {
        SentinelMotion.DURATION_REDUCED_FADE_MS
    } else {
        SentinelMotion.DURATION_SNAPPY_EXIT_MS
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .liquidGlassSurface(
                shape = RoundedCornerShape(22.dp),
                accentTint = if (activeReasoning) SentinelColors.SignalCyan else SentinelColors.SignalViolet,
                topAlpha = 0.17f,
                bottomAlpha = 0.06f,
                strongRim = true
            )
            .travelingBorderSheen(
                active = activeReasoning,
                cornerRadius = 22.dp,
                primaryColor = SentinelColors.SignalCyan,
                secondaryColor = SentinelColors.SignalViolet
            )
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Header + Engine Status Pill
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp),
                modifier = Modifier.weight(1f)
            ) {
                if (activeReasoning) {
                    PulseStatusDot(
                        active = true,
                        color = SentinelColors.SignalCyan,
                        modifier = Modifier.size(15.dp)
                    )
                } else {
                    Icon(
                        imageVector = Icons.Rounded.AutoAwesome,
                        contentDescription = null,
                        tint = SentinelColors.SignalViolet,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Text(
                    text = "AI Security Agent",
                    style = MaterialTheme.typography.titleMedium,
                    color = SentinelColors.TextPrimary
                )
            }
            if (report != null) {
                LiquidGlassPill(text = report.engineMode, color = SentinelColors.SignalCyan)
            } else {
                LiquidGlassPill(text = "ONLINE/OFFLINE", color = SentinelColors.SignalViolet)
            }
        }

        LiquidGlassTonalButton(
            onClick = {
                SentinelHaptics.tick(view)
                onRun()
            },
            enabled = !isRunning,
            accent = if (isRunning) SentinelColors.SignalCyan else SentinelColors.SignalViolet,
            modifier = Modifier.fillMaxWidth()
        ) {
            if (isRunning) {
                PulseStatusDot(
                    active = true,
                    color = SentinelColors.SignalCyan,
                    modifier = Modifier.size(14.dp)
                )
            } else {
                Icon(
                    Icons.Rounded.AutoAwesome,
                    contentDescription = null,
                    tint = SentinelColors.SignalViolet,
                    modifier = Modifier.size(17.dp)
                )
            }
            Spacer(Modifier.width(7.dp))
            Text(
                text = if (isRunning) "Đang suy luận rủi ro đa tầng..." else buttonLabel,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = SentinelColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        // Smooth opacity fade-in for live reasoning telemetry steps (zero sudden layout jumps)
        AnimatedVisibility(
            visible = isRunning && steps.isNotEmpty(),
            enter = fadeIn(tween(fadeDur, easing = SentinelMotion.VelvetEnterEasing)),
            exit = fadeOut(tween(exitDur, easing = SentinelMotion.CrispExitEasing))
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                steps.forEachIndexed { idx, step ->
                    val dotColor = when (step.state) {
                        AgentStepState.DONE -> SentinelColors.SignalEmerald
                        AgentStepState.WARN -> SentinelColors.SignalAmber
                        AgentStepState.RUNNING -> SentinelColors.SignalCyan
                        AgentStepState.PENDING -> SentinelColors.DividerHairline
                    }
                    StaggeredReveal(index = idx, triggerKey = step.id) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Box(Modifier.size(6.dp).clip(CircleShape).background(dotColor))
                            Text(
                                text = "${step.title}: ${step.detail}",
                                style = MaterialTheme.typography.labelMedium,
                                color = if (step.state == AgentStepState.RUNNING) SentinelColors.TextPrimary else SentinelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }

        // Smoothly faded-in Verdict + Trigger for Velocity-Projected Liquid Glass Reasoning Sheet
        AnimatedVisibility(
            visible = report != null && !isRunning,
            enter = fadeIn(tween(fadeDur, easing = SentinelMotion.VelvetEnterEasing)),
            exit = fadeOut(tween(exitDur, easing = SentinelMotion.CrispExitEasing))
        ) {
            val activeReport = report
            if (activeReport != null) {
                val verdictColor = riskColor(activeReport.threatLevel)
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    HorizontalDivider(color = SentinelColors.GlassRimSoft)
                    StaggeredReveal(index = 0, triggerKey = activeReport.timestamp) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = activeReport.headline,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = verdictColor,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = activeReport.timestamp,
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                    StaggeredReveal(index = 1, triggerKey = activeReport.timestamp) {
                        Text(
                            text = activeReport.summary,
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentinelColors.TextPrimary
                        )
                    }

                    if (activeReport.actions.isNotEmpty()) {
                        StaggeredReveal(index = 2, triggerKey = activeReport.timestamp) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                activeReport.actions.take(4).forEach { action ->
                                    val isHarden = action.type == AgentActionType.AUTO_HARDEN_ALL
                                    LiquidGlassChip(
                                        label = action.label,
                                        selected = isHarden,
                                        onClick = {
                                            SentinelHaptics.confirm(view)
                                            onAction(action)
                                        },
                                        accent = if (isHarden) SentinelColors.SignalEmerald else SentinelColors.SignalCyan,
                                        leadingIcon = if (isHarden) Icons.Rounded.Shield else null
                                    )
                                }
                            }
                        }
                    }

                    if (activeReport.playbook.isNotEmpty() ||
                        activeReport.mitreTechniques.isNotEmpty() ||
                        activeReport.correlations.isNotEmpty()
                    ) {
                        StaggeredReveal(index = 3, triggerKey = activeReport.timestamp) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable {
                                        SentinelHaptics.tick(view)
                                        showReasoningSheet = true
                                    }
                                    .padding(vertical = 4.dp, horizontal = 2.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Mở bảng suy luận Playbook (${activeReport.playbook.size}) & MITRE (${activeReport.mitreTechniques.size})",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = SentinelColors.SignalCyan
                                )
                                Icon(
                                    imageVector = Icons.Rounded.OpenInFull,
                                    contentDescription = "Mở bảng suy luận kính",
                                    tint = SentinelColors.SignalCyan,
                                    modifier = Modifier.size(15.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        // Clean single-row AI Q&A bar
        HorizontalDivider(color = SentinelColors.GlassRimSoft)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = questionText,
                onValueChange = { questionText = it },
                placeholder = { Text("Hỏi nhanh AI về OTP, app, DNS, APK...", style = MaterialTheme.typography.bodyMedium) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                colors = glassTextFieldColors(SentinelColors.SignalViolet),
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = {
                    if (questionText.isNotBlank()) {
                        SentinelHaptics.tick(view)
                        val q = questionText
                        questionText = ""
                        onAskAiQuestion(q)
                    }
                },
                enabled = !isAskingAi && questionText.isNotBlank(),
                modifier = Modifier
                    .size(46.dp)
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(15.dp),
                        accentTint = if (isAskingAi) SentinelColors.SignalCyan else SentinelColors.SignalViolet,
                        strongRim = true
                    )
                    .travelingBorderSheen(
                        active = isAskingAi,
                        cornerRadius = 15.dp
                    )
            ) {
                if (isAskingAi) {
                    PulseStatusDot(
                        active = true,
                        color = SentinelColors.SignalCyan,
                        modifier = Modifier.size(14.dp)
                    )
                } else {
                    Icon(
                        Icons.AutoMirrored.Rounded.Send,
                        contentDescription = "Gửi câu hỏi",
                        tint = SentinelColors.SignalViolet,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

        if (chatHistory.isEmpty()) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("Kiểm tra nguy cơ lộ OTP?", "Rủi ro cao nhất trên máy?").forEach { quick ->
                    LiquidGlassChip(
                        label = quick,
                        selected = false,
                        onClick = { onAskAiQuestion(quick) },
                        accent = SentinelColors.SignalViolet
                    )
                }
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Trả lời gần nhất (${chatHistory.size})", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                IconButton(
                    onClick = {
                        SentinelHaptics.tick(view)
                        onClearChat()
                    },
                    modifier = Modifier.size(28.dp)
                ) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Xóa hội thoại", tint = SentinelColors.TextSecondary, modifier = Modifier.size(15.dp))
                }
            }
            chatHistory.takeLast(3).forEachIndexed { idx, turn ->
                StaggeredReveal(index = idx, triggerKey = "${turn.timestamp}_${turn.question}") {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .liquidGlassSurface(
                                shape = RoundedCornerShape(15.dp),
                                accentTint = SentinelColors.SignalEmerald,
                                topAlpha = 0.13f,
                                bottomAlpha = 0.04f,
                                strongRim = false
                            )
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            text = turn.question,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = SentinelColors.SignalViolet
                        )
                        Text(
                            text = turn.answer,
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = "${turn.engine} • ${turn.timestamp}",
                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }
            }
        }
    }

    if (showReasoningSheet && report != null) {
        AiReasoningGlassSheet(
            report = report,
            isRunning = activeReasoning,
            onAction = { action ->
                SentinelHaptics.confirm(view)
                onAction(action)
                showReasoningSheet = false
            },
            onDismiss = { showReasoningSheet = false }
        )
    }
}

/**
 * Liquid Glass Bottom Sheet for AI Risk Reasoning breakdown:
 * - Velocity-projected drag-to-dismiss (100% interruptible mid-flight)
 * - Rubber-band overscroll resistance when pulled upward past resting anchor
 * - Staggered opacity/transform reveal (30ms step, capped at 180ms)
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AiReasoningGlassSheet(
    report: AgentReport,
    isRunning: Boolean,
    onAction: (AgentAction) -> Unit,
    onDismiss: () -> Unit
) {
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    val density = LocalDensity.current
    val scope = rememberCoroutineScope()

    val initialSlidePx = with(density) { 360.dp.toPx() }
    var sheetHeightPx by remember { mutableFloatStateOf(initialSlidePx) }
    // dragOffsetY == 0f at resting open state; > 0f drags downward; < 0f rubber-bands upward
    val dragOffsetY = remember { Animatable(if (motionEnv.reducedMotion) 0f else initialSlidePx) }
    val backdropAlpha = remember { Animatable(0f) }

    LaunchedEffect(Unit) {
        launch {
            backdropAlpha.animateTo(
                targetValue = 1f,
                animationSpec = tween(
                    durationMillis = if (motionEnv.reducedMotion) {
                        SentinelMotion.DURATION_REDUCED_FADE_MS
                    } else {
                        SentinelMotion.DURATION_SHEET_ENTER_MS
                    },
                    easing = SentinelMotion.VelvetEnterEasing
                )
            )
        }
        if (!motionEnv.reducedMotion) {
            dragOffsetY.animateTo(
                targetValue = 0f,
                animationSpec = SentinelMotion.fluidSpring()
            )
        }
    }

    fun animateDismiss() {
        scope.launch {
            SentinelHaptics.tick(view)
            val exitDur = if (motionEnv.reducedMotion) {
                SentinelMotion.DURATION_REDUCED_FADE_MS
            } else {
                SentinelMotion.DURATION_SHEET_EXIT_MS
            }
            launch {
                backdropAlpha.animateTo(
                    targetValue = 0f,
                    animationSpec = tween(exitDur, easing = SentinelMotion.CrispExitEasing)
                )
            }
            if (!motionEnv.reducedMotion) {
                dragOffsetY.animateTo(
                    targetValue = sheetHeightPx.coerceAtLeast(initialSlidePx),
                    animationSpec = tween(exitDur, easing = SentinelMotion.CrispExitEasing)
                )
            }
            onDismiss()
        }
    }

    val verdictColor = riskColor(report.threatLevel)
    val sheetShape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp)

    Dialog(
        onDismissRequest = { animateDismiss() },
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = true,
            usePlatformDefaultWidth = false
        )
    ) {
        val dismissProgress = (dragOffsetY.value.coerceAtLeast(0f) / sheetHeightPx.coerceAtLeast(1f))
            .coerceIn(0f, 1f)
        val scrimAlpha = (0.62f * backdropAlpha.value * (1f - dismissProgress * 0.75f)).coerceIn(0f, 0.62f)

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = scrimAlpha))
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = { animateDismiss() }
                ),
            contentAlignment = Alignment.BottomCenter
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 600.dp)
                    .onSizeChanged { sz ->
                        if (sz.height > 0) sheetHeightPx = sz.height.toFloat()
                    }
                    .graphicsLayer {
                        val raw = dragOffsetY.value
                        translationY = if (raw >= 0f) {
                            raw
                        } else {
                            SentinelMotion.rubberBandOffset(raw)
                        }
                        alpha = backdropAlpha.value
                    }
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = {}
                    )
                    .liquidGlassSurface(
                        shape = sheetShape,
                        accentTint = verdictColor,
                        topAlpha = 0.21f,
                        bottomAlpha = 0.08f,
                        strongRim = true
                    )
                    .travelingBorderSheen(
                        active = isRunning,
                        cornerRadius = 28.dp
                    )
                    .navigationBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // Drag Handle + Header Zone (supports 1:1 finger tracking, rubber-band overscroll & velocity projection)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .pointerInput(sheetHeightPx) {
                            val velocityTracker = VelocityTracker()
                            var cumulativeDragY = 0f
                            detectVerticalDragGestures(
                                onDragStart = {
                                    velocityTracker.resetTracking()
                                    cumulativeDragY = dragOffsetY.value
                                    scope.launch { dragOffsetY.stop() }
                                },
                                onVerticalDrag = { change, dragAmount ->
                                    change.consume()
                                    cumulativeDragY += dragAmount
                                    velocityTracker.addPosition(change.uptimeMillis, Offset(0f, cumulativeDragY))
                                    scope.launch {
                                        dragOffsetY.snapTo(dragOffsetY.value + dragAmount)
                                    }
                                },
                                onDragEnd = {
                                    val vy = velocityTracker.calculateVelocity().y
                                    val shouldClose = SentinelMotion.shouldDismissSheet(
                                        dragOffsetPx = dragOffsetY.value,
                                        velocityPxPerSec = vy,
                                        sheetHeightPx = sheetHeightPx
                                    )
                                    if (shouldClose) {
                                        animateDismiss()
                                    } else {
                                        scope.launch {
                                            dragOffsetY.animateTo(
                                                targetValue = 0f,
                                                animationSpec = SentinelMotion.fluidSpring(),
                                                initialVelocity = vy
                                            )
                                        }
                                    }
                                },
                                onDragCancel = {
                                    scope.launch {
                                        dragOffsetY.animateTo(
                                            targetValue = 0f,
                                            animationSpec = SentinelMotion.fluidSpring()
                                        )
                                    }
                                }
                            )
                        },
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .width(40.dp)
                            .height(4.dp)
                            .clip(CircleShape)
                            .background(SentinelColors.GlassHighlight.copy(alpha = 0.32f))
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = "Phân tích Suy luận Rủi ro AI",
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary
                            )
                            Text(
                                text = "${report.engineMode} • ${report.timestamp}",
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                        LiquidGlassPill(text = report.threatLevel.label, color = verdictColor)
                        Spacer(Modifier.width(6.dp))
                        IconButton(onClick = { animateDismiss() }, modifier = Modifier.size(32.dp)) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = "Đóng",
                                tint = SentinelColors.TextSecondary,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                    Text(
                        text = report.headline,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = verdictColor,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                // Scrollable staggered breakdown (MITRE v15, P0-P2 Playbook, Correlations)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (report.mitreTechniques.isNotEmpty()) {
                        StaggeredReveal(index = 0, triggerKey = report.timestamp) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(
                                    text = "MITRE ATT&CK Mobile v15",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = SentinelColors.SignalCyan
                                )
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    report.mitreTechniques.forEach { tag ->
                                        LiquidGlassPill(text = tag, color = SentinelColors.SignalAmber)
                                    }
                                }
                            }
                        }
                    }

                    if (report.playbook.isNotEmpty()) {
                        Text(
                            text = "Playbook Khắc phục Ưu tiên",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.SignalCyan
                        )
                        report.playbook.forEachIndexed { idx, item ->
                            val pColor = when (item.priority) {
                                "P0" -> SentinelColors.SignalRed
                                "P1" -> SentinelColors.SignalAmber
                                else -> SentinelColors.SignalEmerald
                            }
                            StaggeredReveal(index = idx + 1, triggerKey = report.timestamp) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .liquidGlassSurface(
                                            shape = RoundedCornerShape(15.dp),
                                            accentTint = pColor,
                                            topAlpha = 0.13f,
                                            bottomAlpha = 0.04f,
                                            strongRim = false
                                        )
                                        .padding(10.dp),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.Top
                                ) {
                                    LiquidGlassPill(text = item.priority, color = pColor)
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            text = item.title,
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            color = SentinelColors.TextPrimary
                                        )
                                        Text(
                                            text = item.detail,
                                            style = MaterialTheme.typography.labelMedium,
                                            color = SentinelColors.TextSecondary
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (report.correlations.isNotEmpty()) {
                        StaggeredReveal(index = 4, triggerKey = report.timestamp) {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = "Tương quan đa tầng",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = SentinelColors.SignalViolet
                                )
                                report.correlations.forEach { line ->
                                    Text(
                                        text = "• $line",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = SentinelColors.TextSecondary
                                    )
                                }
                            }
                        }
                    }

                    if (report.actions.isNotEmpty()) {
                        StaggeredReveal(index = 5, triggerKey = report.timestamp) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                report.actions.forEach { action ->
                                    val isHarden = action.type == AgentActionType.AUTO_HARDEN_ALL
                                    LiquidGlassChip(
                                        label = action.label,
                                        selected = isHarden,
                                        onClick = { onAction(action) },
                                        accent = if (isHarden) SentinelColors.SignalEmerald else SentinelColors.SignalCyan,
                                        leadingIcon = if (isHarden) Icons.Rounded.Shield else null
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
