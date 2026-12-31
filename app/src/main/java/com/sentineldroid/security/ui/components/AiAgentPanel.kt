package com.sentineldroid.security.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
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
    var showDetails by rememberSaveable { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .liquidGlassSurface(
                shape = RoundedCornerShape(22.dp),
                accentTint = SentinelColors.SignalViolet,
                topAlpha = 0.18f,
                bottomAlpha = 0.06f,
                strongRim = true
            )
            .glassShimmer(active = isRunning || isAskingAi, durationMs = 2000, intensity = 0.12f)
            .animateContentSize(animationSpec = tween(durationMillis = 240))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Header + Compact Trigger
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
                Icon(
                    imageVector = Icons.Rounded.AutoAwesome,
                    contentDescription = null,
                    tint = SentinelColors.SignalViolet,
                    modifier = Modifier.size(18.dp)
                )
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
            onClick = onRun,
            enabled = !isRunning,
            accent = SentinelColors.SignalViolet,
            modifier = Modifier.fillMaxWidth()
        ) {
            if (isRunning) {
                CircularProgressIndicator(
                    modifier = Modifier.size(15.dp),
                    strokeWidth = 2.dp,
                    color = SentinelColors.SignalViolet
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
                text = if (isRunning) "Đang phân tích bảo mật đa tầng..." else buttonLabel,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = SentinelColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        // Show live steps only while running
        if (isRunning && steps.isNotEmpty()) {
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

        // Concise Verdict + Collapsible Playbook / MITRE / Correlations
        if (report != null && !isRunning) {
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
                Spacer(Modifier.width(6.dp))
                Text(
                    text = report.timestamp,
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
            }
            Text(
                text = report.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextPrimary
            )

            // Primary 1-tap actions
            if (report.actions.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    report.actions.take(4).forEach { action ->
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

            // Expandable technical details (Playbook + MITRE + Correlations)
            if (report.playbook.isNotEmpty() || report.mitreTechniques.isNotEmpty() || report.correlations.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showDetails = !showDetails }
                        .padding(vertical = 2.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (showDetails) "Thu gọn phân tích kỹ thuật" else "Xem Playbook (${report.playbook.size}) & MITRE (${report.mitreTechniques.size})",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = SentinelColors.SignalCyan
                    )
                    Icon(
                        imageVector = if (showDetails) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        tint = SentinelColors.SignalCyan,
                        modifier = Modifier.size(18.dp)
                    )
                }

                AnimatedVisibility(visible = showDetails) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
                        if (report.playbook.isNotEmpty()) {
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
                                        Text(item.title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = SentinelColors.TextPrimary)
                                        Text(item.detail, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                                    }
                                }
                            }
                        }
                        if (report.correlations.isNotEmpty()) {
                            report.correlations.forEach { line ->
                                Text("• $line", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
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
                        accentTint = SentinelColors.SignalViolet,
                        strongRim = true
                    )
            ) {
                if (isAskingAi) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = SentinelColors.SignalViolet)
                } else {
                    Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Gửi câu hỏi", tint = SentinelColors.SignalViolet, modifier = Modifier.size(18.dp))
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
                IconButton(onClick = onClearChat, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Xóa hội thoại", tint = SentinelColors.TextSecondary, modifier = Modifier.size(15.dp))
                }
            }
            chatHistory.takeLast(3).forEach { turn ->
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
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary
                    )
                }
            }
        }
    }
}
