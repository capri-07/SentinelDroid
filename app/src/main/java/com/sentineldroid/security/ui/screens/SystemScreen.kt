package com.sentineldroid.security.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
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
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.ai.SentinelAiAgent
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.ui.components.AppUpdateSection
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SystemScreen(
    report: PostureReport,
    prefs: SentinelPrefs,
    onRefresh: () -> Unit
) {
    var apiKey by remember { mutableStateOf(prefs.virusTotalApiKey) }
    var showKey by remember { mutableStateOf(false) }
    var savedMsg by remember { mutableStateOf(false) }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        // 14-Layer Device Posture Checklist
        item(key = "sys_posture") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (report.score >= 80) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                strongRim = true
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Hệ thống & Tư thế bảo mật", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                        Text(
                            text = "Điểm tư thế ${report.checks.size} lớp: ${report.score}/100",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalEmerald
                        )
                    }
                    IconButton(onClick = onRefresh, modifier = Modifier.size(44.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Kiểm tra lại", tint = SentinelColors.SignalEmerald)
                    }
                }

                report.checks.forEachIndexed { idx, item ->
                    if (idx > 0) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                    }
                    val color = if (item.passed) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = if (item.passed) Icons.Rounded.Check else Icons.Rounded.WarningAmber,
                            contentDescription = if (item.passed) "Đạt" else "Cảnh báo",
                            tint = color,
                            modifier = Modifier.size(18.dp).padding(top = 2.dp)
                        )
                        Spacer(Modifier.width(SentinelSpacing.sm))
                        Column(Modifier.weight(1f)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = SentinelColors.TextPrimary, modifier = Modifier.weight(1f))
                                Spacer(Modifier.width(6.dp))
                                Text(item.status, style = MaterialTheme.typography.labelMedium, color = color, fontFamily = FontFamily.Monospace)
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(item.detail, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                        }
                    }
                }
            }
        }

        // Gemini AI Security Agent 3.0 Configuration + Live Key Tester
        item(key = "sys_gemini") {
            GeminiConfigCard(prefs = prefs)
        }

        // VirusTotal Configuration
        item(key = "sys_vt") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald
            ) {
                Text("CẤU HÌNH VIRUSTOTAL API", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)
                Text(
                    text = "Chỉ gửi chuỗi băm SHA-256 lên VirusTotal, không tải file APK gốc. Key chỉ lưu cục bộ trên thiết bị.",
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.TextSecondary
                )
                OutlinedTextField(
                    value = apiKey,
                    onValueChange = {
                        apiKey = it
                        savedMsg = false
                    },
                    label = { Text("VirusTotal API Key (tùy chọn)", style = MaterialTheme.typography.labelMedium) },
                    singleLine = true,
                    visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showKey = !showKey }) {
                            Icon(
                                imageVector = if (showKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showKey) "Ẩn API Key" else "Hiện API Key",
                                tint = SentinelColors.TextSecondary
                            )
                        }
                    },
                    shape = RoundedCornerShape(16.dp),
                    colors = glassTextFieldColors(SentinelColors.SignalEmerald),
                    modifier = Modifier.fillMaxWidth()
                )
                LiquidGlassButton(
                    onClick = {
                        prefs.virusTotalApiKey = apiKey
                        savedMsg = true
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Lưu VirusTotal Key", color = SentinelColors.OnSignalEmerald, fontWeight = FontWeight.SemiBold)
                }
                if (savedMsg) {
                    Text("Đã lưu khóa VirusTotal cục bộ.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
                }
            }
        }

        // Remote IOC JSON URL Configuration
        item(key = "sys_ioc") {
            RemoteIocConfigCard(prefs = prefs)
        }

        // GitHub Releases OTA Updater
        item(key = "sys_updater") {
            AppUpdateSection()
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeminiConfigCard(prefs: SentinelPrefs) {
    val scope = rememberCoroutineScope()
    var geminiKey by remember { mutableStateOf(prefs.geminiApiKey) }
    var selectedModel by remember { mutableStateOf(prefs.geminiModel) }
    var thinkingLevel by remember { mutableStateOf(prefs.geminiThinkingLevel) }
    var showGeminiKey by remember { mutableStateOf(false) }
    var savedGemini by remember { mutableStateOf(false) }
    var isTestingKey by remember { mutableStateOf(false) }
    var testResult by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

    LiquidGlassCard(
        modifier = Modifier.fillMaxWidth(),
        accentTint = SentinelColors.SignalViolet
    ) {
        Text("CẤU HÌNH GEMINI AI AGENT 3.0", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalViolet)
        Text(
            text = "Để trống vẫn chạy Offline Expert 3.0 + MITRE v15 cục bộ. Khi nhập key, tự động fallback 3 tầng model nếu bị giới hạn.",
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary
        )
        Text("Mô hình AI:", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            SentinelPrefs.GEMINI_MODELS.forEach { (modelId, label) ->
                LiquidGlassChip(
                    label = label,
                    selected = selectedModel == modelId,
                    onClick = {
                        selectedModel = modelId
                        prefs.geminiModel = modelId
                    },
                    accent = SentinelColors.SignalViolet
                )
            }
        }
        Text("Mức độ suy luận (Thinking Budget):", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf("low" to "Nhanh (low)", "medium" to "Cân bằng (medium)", "high" to "Chuyên sâu (high)").forEach { (level, label) ->
                LiquidGlassChip(
                    label = label,
                    selected = thinkingLevel == level,
                    onClick = {
                        thinkingLevel = level
                        prefs.geminiThinkingLevel = level
                    },
                    accent = SentinelColors.SignalCyan
                )
            }
        }
        OutlinedTextField(
            value = geminiKey,
            onValueChange = {
                geminiKey = it
                savedGemini = false
                testResult = null
            },
            label = { Text("Gemini API Key (tùy chọn)", style = MaterialTheme.typography.labelMedium) },
            singleLine = true,
            visualTransformation = if (showGeminiKey) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { showGeminiKey = !showGeminiKey }) {
                    Icon(
                        imageVector = if (showGeminiKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = if (showGeminiKey) "Ẩn Gemini API Key" else "Hiện Gemini API Key",
                        tint = SentinelColors.TextSecondary
                    )
                }
            },
            shape = RoundedCornerShape(16.dp),
            colors = glassTextFieldColors(SentinelColors.SignalViolet),
            modifier = Modifier.fillMaxWidth()
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
        ) {
            LiquidGlassButton(
                onClick = {
                    prefs.geminiApiKey = geminiKey
                    prefs.geminiModel = selectedModel
                    prefs.geminiThinkingLevel = thinkingLevel
                    savedGemini = true
                },
                accent = SentinelColors.SignalViolet,
                contentColor = SentinelColors.BgCanvas,
                modifier = Modifier.weight(1f)
            ) {
                Text("Lưu cấu hình AI", color = SentinelColors.BgCanvas, fontWeight = FontWeight.SemiBold)
            }
            LiquidGlassTonalButton(
                onClick = {
                    prefs.geminiApiKey = geminiKey
                    prefs.geminiModel = selectedModel
                    isTestingKey = true
                    testResult = null
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            SentinelAiAgent.testApiKey(geminiKey, selectedModel)
                        }
                        testResult = res
                        isTestingKey = false
                    }
                },
                enabled = !isTestingKey && geminiKey.isNotBlank(),
                accent = SentinelColors.SignalCyan
            ) {
                if (isTestingKey) {
                    CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.SignalCyan)
                } else {
                    Icon(Icons.Rounded.AutoAwesome, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                }
                Spacer(Modifier.width(5.dp))
                Text(if (isTestingKey) "Đang thử" else "Test Key", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
            }
        }
        if (savedGemini) {
            Text("Đã lưu cấu hình Gemini AI ($selectedModel).", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
        testResult?.let { (ok, msg) ->
            Text(
                text = msg,
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = if (ok) SentinelColors.SignalEmerald else SentinelColors.SignalRed
            )
        }
    }
}

@Composable
private fun RemoteIocConfigCard(prefs: SentinelPrefs) {
    var iocUrl by remember { mutableStateOf(prefs.iocRulesUrl) }
    var savedIoc by remember { mutableStateOf(false) }

    LiquidGlassCard(
        modifier = Modifier.fillMaxWidth(),
        accentTint = SentinelColors.SignalCyan
    ) {
        Text("NGUỒN LUẬT REMOTE IOC JSON", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalCyan)
        OutlinedTextField(
            value = iocUrl,
            onValueChange = {
                iocUrl = it
                savedIoc = false
            },
            label = { Text("HTTPS URL file ioc_rules.json", style = MaterialTheme.typography.labelMedium) },
            singleLine = true,
            shape = RoundedCornerShape(16.dp),
            colors = glassTextFieldColors(SentinelColors.SignalCyan),
            modifier = Modifier.fillMaxWidth()
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
        ) {
            LiquidGlassButton(
                onClick = {
                    prefs.iocRulesUrl = iocUrl
                    savedIoc = true
                },
                accent = SentinelColors.SignalCyan,
                contentColor = SentinelColors.BgCanvas,
                modifier = Modifier.weight(1f)
            ) {
                Text("Lưu nguồn IOC", color = SentinelColors.BgCanvas, fontWeight = FontWeight.SemiBold)
            }
            LiquidGlassTonalButton(
                onClick = {
                    iocUrl = SentinelPrefs.DEFAULT_IOC_RULES_URL
                    prefs.iocRulesUrl = SentinelPrefs.DEFAULT_IOC_RULES_URL
                    savedIoc = true
                }
            ) {
                Text("Mặc định", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
            }
        }
        if (savedIoc) {
            Text("Đã lưu URL nguồn IOC.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
    }
}
