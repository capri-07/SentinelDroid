package com.sentineldroid.security.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * SentinelDroid Liquid Glass 3.0 Design Tokens (Android 10–14)
 * Obsidian Deep Glass canvas + Optical Specular Refraction + WCAG AA >= 4.5:1 contrast.
 */
object SentinelColors {
    val BgCanvas = Color(0xFF04070D)
    val SurfaceBar = Color(0xFF0E1520)
    val SurfaceElevated = Color(0xFF162030)
    val DividerHairline = Color(0xFF202C3D)

    val TextPrimary = Color(0xFFF0F5FA)
    val TextSecondary = Color(0xFF98A7BC)

    // Semantic precision signals
    val SignalEmerald = Color(0xFF24D697)
    val OnSignalEmerald = Color(0xFF031F15)
    val SignalCyan = Color(0xFF38BDF8)
    val SignalBlue = Color(0xFF54A8FF)
    val SignalViolet = Color(0xFF9B87F5)
    val SignalAmber = Color(0xFFF2B441)
    val SignalRed = Color(0xFFF25C66)

    // Optical Liquid Glass 3.0 material layers
    val GlassHighlight = Color(0xFFFFFFFF)
    val GlassPrismaticCyan = Color(0xFF9CE8FF)
    val GlassFillTop = Color(0x36FFFFFF)
    val GlassFillCore = Color(0xA60C1420)
    val GlassFillDeep = Color(0xCC070D16)
    val GlassDockCore = Color(0xC80B131F)
    val GlassDockDeep = Color(0xE2070C15)
    val GlassInputFill = Color(0x880B131E)
    val GlassRimBright = Color(0x96FFFFFF)
    val GlassRimPrismatic = Color(0x669CE8FF)
    val GlassRimMid = Color(0x47FFFFFF)
    val GlassRimSoft = Color(0x1CFFFFFF)
    val GlassFresnel = Color(0x70FFFFFF)

    // Refractive ambient aurora mesh orbs (visible through frosted panels)
    val OrbEmerald = Color(0x5224D697)
    val OrbCyan = Color(0x4438BDF8)
    val OrbBlue = Color(0x4754A8FF)
    val OrbViolet = Color(0x3D9B87F5)
    val OrbAmber = Color(0x44F2B441)
    val OrbIndigo = Color(0x346366F1)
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
    tertiary = SentinelColors.SignalViolet,
    onTertiary = SentinelColors.BgCanvas,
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

private val SentinelTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 38.sp,
        lineHeight = 42.sp,
        letterSpacing = (-1.0).sp,
        fontFeatureSettings = "tnum"
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.25).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 21.sp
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
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp)
)

@Composable
fun SentinelTheme(content: @Composable () -> Unit) {
    val motionEnv = rememberSentinelMotionEnv()
    CompositionLocalProvider(LocalSentinelMotionEnv provides motionEnv) {
        MaterialTheme(
            colorScheme = SentinelDarkColors,
            typography = SentinelTypography,
            shapes = SentinelShapes,
            content = content
        )
    }
}
