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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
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
import com.sentineldroid.security.posture.PostureCheckItem
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.ui.components.AppUpdateSection
import com.sentineldroid.security.ui.theme.LiquidGlassAccordion
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassSegmentedBar
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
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
    // 0 = Tư thế máy, 1 = Cài đặt & Cập nhật
    var section by rememberSaveable { mutableIntStateOf(0) }
    var showPassedChecks by rememberSaveable { mutableStateOf(false) }

    var openGemini by rememberSaveable { mutableStateOf(true) }
    var openVt by rememberSaveable { mutableStateOf(false) }
    var openIoc by rememberSaveable { mutableStateOf(false) }

    val failedChecks = remember(report) { report.checks.filter { !it.passed } }
    val passedChecks = remember(report) { report.checks.filter { it.passed } }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item(key = "sys_header") {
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
                    Column(Modifier.weight(1f)) {
                        Text("Hệ thống", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                        Text(
                            text = "Tư thế ${report.score}/100 • ${failedChecks.size} cảnh báo / ${report.checks.size} mục",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                        )
                    }
                    IconButton(onClick = onRefresh, modifier = Modifier.size(40.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Kiểm tra lại", tint = SentinelColors.SignalEmerald)
                    }
                }
            }
        }

        item(key = "sys_segment") {
            LiquidGlassSegmentedBar(
                items = listOf("Tư thế máy (${report.score})", "Cài đặt & Cập nhật"),
                selectedIndex = section,
                onSelect = { section = it },
                accent = if (section == 0) SentinelColors.SignalEmerald else SentinelColors.SignalViolet
            )
        }

        if (section == 0) {
            // Issues first so user sees actionable warnings immediately
            if (failedChecks.isNotEmpty()) {
                item(key = "sys_failed") {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = SentinelColors.SignalAmber,
                        strongRim = true
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Cần lưu ý", style = MaterialTheme.typography.titleMedium, color = SentinelColors.SignalAmber)
                            LiquidGlassPill("${failedChecks.size} MỤC", SentinelColors.SignalAmber)
                        }
                        failedChecks.forEachIndexed { idx, item ->
                            if (idx > 0) HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            PostureRow(item = item)
                        }
                    }
                }
            } else {
                item(key = "sys_all_good") {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = SentinelColors.SignalEmerald
                    ) {
                        Text(
                            text = "Tuyệt vời! Thiết bị đạt toàn bộ ${report.checks.size}/${report.checks.size} tiêu chuẩn bảo mật.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentinelColors.SignalEmerald
                        )
                    }
                }
            }

            // Passed checks neatly tucked into an accordion
            if (passedChecks.isNotEmpty()) {
                item(key = "sys_passed") {
                    LiquidGlassAccordion(
                        title = "Các mục đã đạt chuẩn",
                        subtitle = "${passedChecks.size}/${report.checks.size} lớp bảo vệ an toàn",
                        expanded = showPassedChecks || failedChecks.isEmpty(),
                        onToggle = { showPassedChecks = !showPassedChecks },
                        accentTint = SentinelColors.SignalEmerald,
                        badgeText = "${passedChecks.size}"
                    ) {
                        passedChecks.forEachIndexed { idx, item ->
                            if (idx > 0) HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            PostureRow(item = item)
                        }
                    }
                }
            }
        } else {
            // Settings & OTA Update Section (Clean accordions)
            item(key = "sys_updater") {
                AppUpdateSection()
            }
            item(key = "sys_gemini") {
                GeminiConfigAccordion(
                    prefs = prefs,
                    expanded = openGemini,
                    onToggle = { openGemini = !openGemini }
                )
            }
            item(key = "sys_vt") {
                VirusTotalAccordion(
                    prefs = prefs,
                    expanded = openVt,
                    onToggle = { openVt = !openVt }
                )
            }
            item(key = "sys_ioc") {
                RemoteIocAccordion(
                    prefs = prefs,
                    expanded = openIoc,
                    onToggle = { openIoc = !openIoc }
                )
            }
        }
    }
}

@Composable
private fun PostureRow(item: PostureCheckItem) {
    val color = if (item.passed) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.Top
    ) {
        Icon(
            imageVector = if (item.passed) Icons.Rounded.Check else Icons.Rounded.WarningAmber,
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(17.dp).padding(top = 2.dp)
        )
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = SentinelColors.TextPrimary, modifier = Modifier.weight(1f))
                Spacer(Modifier.width(6.dp))
                Text(item.status, style = MaterialTheme.typography.labelMedium, color = color, fontFamily = FontFamily.Monospace)
            }
            Spacer(Modifier.height(1.dp))
            Text(item.detail, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeminiConfigAccordion(
    prefs: SentinelPrefs,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var geminiKey by remember { mutableStateOf(prefs.geminiApiKey) }
    var selectedModel by remember { mutableStateOf(prefs.geminiModel) }
    var thinkingLevel by remember { mutableStateOf(prefs.geminiThinkingLevel) }
    var showGeminiKey by remember { mutableStateOf(false) }
    var savedGemini by remember { mutableStateOf(false) }
    var isTestingKey by remember { mutableStateOf(false) }
    var testResult by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

    LiquidGlassAccordion(
        title = "Gemini AI Agent 3.0",
        subtitle = if (geminiKey.isBlank()) "Đang chạy Offline Expert 3.0 (không cần key)" else "Online • $selectedModel ($thinkingLevel)",
        expanded = expanded,
        onToggle = onToggle,
        accentTint = SentinelColors.SignalViolet
    ) {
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
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("low" to "Nhanh", "medium" to "Cân bằng", "high" to "Sâu").forEach { (level, label) ->
                LiquidGlassChip(
                    label = label,
                    selected = thinkingLevel == level,
                    onClick = {
                        thinkingLevel = level
                        prefs.geminiThinkingLevel = level
                    },
                    accent = SentinelColors.SignalCyan,
                    modifier = Modifier.weight(1f)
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
                        contentDescription = null,
                        tint = SentinelColors.TextSecondary
                    )
                }
            },
            shape = RoundedCornerShape(15.dp),
            colors = glassTextFieldColors(SentinelColors.SignalViolet),
            modifier = Modifier.fillMaxWidth()
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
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
                Text("Lưu cấu hình", fontWeight = FontWeight.SemiBold)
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
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SentinelColors.SignalCyan)
                } else {
                    Icon(Icons.Rounded.AutoAwesome, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                }
                Spacer(Modifier.width(5.dp))
                Text(if (isTestingKey) "Đang thử" else "Test Key", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
            }
        }
        if (savedGemini) {
            Text("Đã lưu cấu hình AI.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
        testResult?.let { (ok, msg) ->
            Text(msg, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = if (ok) SentinelColors.SignalEmerald else SentinelColors.SignalRed)
        }
    }
}

@Composable
private fun VirusTotalAccordion(
    prefs: SentinelPrefs,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    var apiKey by remember { mutableStateOf(prefs.virusTotalApiKey) }
    var showKey by remember { mutableStateOf(false) }
    var savedMsg by remember { mutableStateOf(false) }

    LiquidGlassAccordion(
        title = "VirusTotal API",
        subtitle = if (apiKey.isBlank()) "Chưa nhập key (chỉ gửi mã băm SHA-256)" else "Đã cấu hình key cục bộ",
        expanded = expanded,
        onToggle = onToggle,
        accentTint = SentinelColors.SignalEmerald
    ) {
        OutlinedTextField(
            value = apiKey,
            onValueChange = {
                apiKey = it
                savedMsg = false
            },
            label = { Text("VirusTotal API Key", style = MaterialTheme.typography.labelMedium) },
            singleLine = true,
            visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { showKey = !showKey }) {
                    Icon(
                        imageVector = if (showKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = null,
                        tint = SentinelColors.TextSecondary
                    )
                }
            },
            shape = RoundedCornerShape(15.dp),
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
            Text("Lưu VirusTotal Key", fontWeight = FontWeight.SemiBold)
        }
        if (savedMsg) {
            Text("Đã lưu khóa VirusTotal.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
    }
}

@Composable
private fun RemoteIocAccordion(
    prefs: SentinelPrefs,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    var iocUrl by remember { mutableStateOf(prefs.iocRulesUrl) }
    var savedIoc by remember { mutableStateOf(false) }

    LiquidGlassAccordion(
        title = "Nguồn luật Remote IOC",
        subtitle = "Đồng bộ file ioc_rules.json từ GitHub",
        expanded = expanded,
        onToggle = onToggle,
        accentTint = SentinelColors.SignalCyan
    ) {
        OutlinedTextField(
            value = iocUrl,
            onValueChange = {
                iocUrl = it
                savedIoc = false
            },
            label = { Text("HTTPS URL file ioc_rules.json", style = MaterialTheme.typography.labelMedium) },
            singleLine = true,
            shape = RoundedCornerShape(15.dp),
            colors = glassTextFieldColors(SentinelColors.SignalCyan),
            modifier = Modifier.fillMaxWidth()
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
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
                Text("Lưu URL", fontWeight = FontWeight.SemiBold)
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
            Text("Đã lưu nguồn IOC.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
    }
}
