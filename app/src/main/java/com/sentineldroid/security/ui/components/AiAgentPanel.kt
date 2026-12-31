package com.sentineldroid.security.ui.components

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentActionType
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AgentStepState
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.glassShimmer
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.riskColor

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
    var questionText by rememberSaveable { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .liquidGlassSurface(
                shape = RoundedCornerShape(26.dp),
                accentTint = SentinelColors.SignalViolet,
                topAlpha = 0.20f,
                bottomAlpha = 0.07f,
                strongRim = true
            )
            .glassShimmer(active = isRunning || isAskingAi, durationMs = 2000, intensity = 0.14f)
            .animateContentSize(animationSpec = tween(durationMillis = 260))
            .padding(SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.AutoAwesome,
                    contentDescription = null,
                    tint = SentinelColors.SignalViolet,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = "AI SECURITY AGENT 3.0",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = SentinelColors.SignalViolet,
                    fontFamily = FontFamily.Monospace
                )
            }
            if (report != null) {
                LiquidGlassPill(text = report.engineMode, color = SentinelColors.SignalCyan)
            }
        }

        LiquidGlassTonalButton(
            onClick = onRun,
            enabled = !isRunning,
            accent = SentinelColors.SignalViolet,
            modifier = Modifier.fillMaxWidth()
        ) {
            if (isRunning) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = SentinelColors.SignalViolet
                )
            } else {
                Icon(
                    Icons.Rounded.AutoAwesome,
                    contentDescription = null,
                    tint = SentinelColors.SignalViolet,
                    modifier = Modifier.size(18.dp)
                )
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (isRunning) "Agent đang đối chiếu 14 lớp & MITRE v15..." else buttonLabel,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = SentinelColors.TextPrimary
            )
        }

        if (steps.isNotEmpty() && (isRunning || report != null)) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                steps.forEach { step ->
                    val dotColor = when (step.state) {
                        AgentStepState.DONE -> SentinelColors.SignalEmerald
                        AgentStepState.WARN -> SentinelColors.SignalAmber
                        AgentStepState.RUNNING -> SentinelColors.SignalCyan
                        AgentStepState.PENDING -> SentinelColors.DividerHairline
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(dotColor)
                        )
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

        if (report != null) {
            val verdictColor = riskColor(report.threatLevel)
            HorizontalDivider(color = SentinelColors.GlassRimSoft)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = report.headline,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = verdictColor,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = report.timestamp,
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
            }

            if (report.mitreTechniques.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    report.mitreTechniques.forEach { tag ->
                        LiquidGlassPill(text = tag, color = SentinelColors.SignalAmber)
                    }
                }
            }

            Text(
                text = report.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextPrimary
            )

            // Prioritized Security Playbook (P0 / P1 / P2)
            if (report.playbook.isNotEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(16.dp),
                            accentTint = SentinelColors.SignalCyan,
                            topAlpha = 0.11f,
                            bottomAlpha = 0.04f,
                            strongRim = false
                        )
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "KẾ HOẠCH KHẮC PHỤC (PLAYBOOK)",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalCyan
                    )
                    report.playbook.forEach { item ->
                        val pColor = when (item.priority) {
                            "P0" -> SentinelColors.SignalRed
                            "P1" -> SentinelColors.SignalAmber
                            else -> SentinelColors.SignalEmerald
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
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
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    report.correlations.forEach { line ->
                        Text(
                            text = "• $line",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }
            }

            if (report.actions.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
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

        // Interactive Multi-Turn AI Security Q&A Bar
        HorizontalDivider(color = SentinelColors.GlassRimSoft)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Hỏi đáp AI Chuyên gia (Online Gemini / Offline 3.0)",
                style = MaterialTheme.typography.labelMedium,
                color = SentinelColors.TextSecondary,
                modifier = Modifier.weight(1f)
            )
            if (chatHistory.isNotEmpty()) {
                IconButton(onClick = onClearChat, modifier = Modifier.size(32.dp)) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteOutline,
                        contentDescription = "Xóa lịch sử hỏi đáp",
                        tint = SentinelColors.TextSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(
                "Kiểm tra nguy cơ lộ OTP ngân hàng?",
                "Tối ưu DoH & chặn quảng cáo?",
                "Rủi ro cao nhất trên máy?"
            ).forEach { quickPrompt ->
                LiquidGlassChip(
                    label = quickPrompt,
                    selected = false,
                    onClick = {
                        questionText = ""
                        onAskAiQuestion(quickPrompt)
                    },
                    accent = SentinelColors.SignalViolet
                )
            }
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
        ) {
            OutlinedTextField(
                value = questionText,
                onValueChange = { questionText = it },
                placeholder = { Text("Hỏi tên app, tên miền DNS, file APK, pin...", style = MaterialTheme.typography.bodyMedium) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                colors = glassTextFieldColors(SentinelColors.SignalViolet),
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = {
                    if (questionText.isNotBlank()) {
                        val q = questionText
                        questionText = ""
                        onAskAiQuestion(q)
                    }
                },
                enabled = !isAskingAi && questionText.isNotBlank(),
                modifier = Modifier
                    .size(48.dp)
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(16.dp),
                        accentTint = SentinelColors.SignalViolet,
                        strongRim = true
                    )
            ) {
                if (isAskingAi) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = SentinelColors.SignalViolet)
                } else {
                    Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Gửi câu hỏi cho AI", tint = SentinelColors.SignalViolet, modifier = Modifier.size(18.dp))
                }
            }
        }

        if (chatHistory.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                chatHistory.takeLast(4).forEach { turn ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .liquidGlassSurface(
                                shape = RoundedCornerShape(18.dp),
                                accentTint = SentinelColors.SignalEmerald,
                                topAlpha = 0.14f,
                                bottomAlpha = 0.05f,
                                strongRim = false
                            )
                            .padding(SentinelSpacing.md),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "Bạn: ${turn.question}",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = SentinelColors.SignalViolet
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = turn.engine,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.SignalEmerald
                            )
                            Text(
                                text = turn.timestamp,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                        Text(
                            text = turn.answer,
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentinelColors.TextPrimary
                        )
                    }
                }
            }
        }
    }
}
