package com.sentineldroid.security.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val BgDark = Color(0xFF0A0F1A)
val SurfaceCard = Color(0xFF121A2B)
val SurfaceElevated = Color(0xFF1A253B)
val BorderMuted = Color(0xFF26334D)
val TextPrimary = Color(0xFFEAF0FA)
val TextMuted = Color(0xFF8FA1BE)
val AccentEmerald = Color(0xFF10B981)
val AccentAmber = Color(0xFFF59E0B)
val AccentRed = Color(0xFFEF4444)
val AccentBlue = Color(0xFF38BDF8)

private val SentinelDarkColors = darkColorScheme(
    primary = AccentEmerald,
    onPrimary = Color(0xFF042419),
    secondary = AccentBlue,
    background = BgDark,
    onBackground = TextPrimary,
    surface = SurfaceCard,
    onSurface = TextPrimary,
    surfaceVariant = SurfaceElevated,
    onSurfaceVariant = TextMuted,
    error = AccentRed
)

@Composable
fun SentinelTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = SentinelDarkColors,
        content = content
    )
}
