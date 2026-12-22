package com.sentineldroid.security.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * SentinelDroid Design Tokens — Matte Carbon Slate ("Cockpit Diagnostic x Unix dmesg")
 * WCAG AA >= 4.5:1 verified for all text/surface pairs.
 */
object SentinelColors {
    val BgCanvas = Color(0xFF0B0E11)
    val SurfaceBar = Color(0xFF13181F)
    val SurfaceElevated = Color(0xFF1B222C)
    val DividerHairline = Color(0xFF232C38)

    val TextPrimary = Color(0xFFE6ECF2)
    val TextSecondary = Color(0xFF8B98A8)

    val SignalEmerald = Color(0xFF22C58B)
    val OnSignalEmerald = Color(0xFF041F15)
    val SignalAmber = Color(0xFFE5A93B)
    val SignalRed = Color(0xFFE05252)
    val SignalBlue = Color(0xFF4DA6E8)
}

object SentinelSpacing {
    val xs = 4.dp
    val sm = 8.dp
    val md = 12.dp
    val lg = 16.dp
    val xl = 24.dp
    val section = 28.dp
}

private val SentinelDarkColors = darkColorScheme(
    primary = SentinelColors.SignalEmerald,
    onPrimary = SentinelColors.OnSignalEmerald,
    secondary = SentinelColors.SignalBlue,
    onSecondary = SentinelColors.BgCanvas,
    background = SentinelColors.BgCanvas,
    onBackground = SentinelColors.TextPrimary,
    surface = SentinelColors.SurfaceBar,
    onSurface = SentinelColors.TextPrimary,
    surfaceVariant = SentinelColors.SurfaceElevated,
    onSurfaceVariant = SentinelColors.TextSecondary,
    outline = SentinelColors.DividerHairline,
    outlineVariant = SentinelColors.DividerHairline,
    error = SentinelColors.SignalRed,
    onError = SentinelColors.BgCanvas
)

// Strict 5-step type scale (+ tabular numerals for numeric readouts)
private val SentinelTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 40.sp,
        lineHeight = 44.sp,
        letterSpacing = (-1.0).sp,
        fontFeatureSettings = "tnum"
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.2).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontFeatureSettings = "tnum"
    )
)

private val SentinelShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(6.dp),
    medium = RoundedCornerShape(10.dp),
    large = RoundedCornerShape(16.dp)
)

@Composable
fun SentinelTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = SentinelDarkColors,
        typography = SentinelTypography,
        shapes = SentinelShapes,
        content = content
    )
}
