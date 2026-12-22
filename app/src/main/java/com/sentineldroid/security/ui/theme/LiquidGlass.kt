package com.sentineldroid.security.ui.theme

import android.os.Build
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Ambient dark carbon backdrop with subtle emerald/blue radial light orbs
 * so Liquid Glass surfaces have depth and color to refract across Android 10+.
 */
@Composable
fun LiquidGlassBackdrop(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val blurModifier = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        Modifier.blur(radius = 28.dp)
    } else {
        Modifier
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(SentinelColors.BgCanvas)
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .then(blurModifier)
        ) {
            val w = size.width
            val h = size.height

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbEmerald, Color.Transparent),
                    center = Offset(w * 0.14f, h * 0.12f),
                    radius = w * 0.72f
                ),
                radius = w * 0.72f,
                center = Offset(w * 0.14f, h * 0.12f)
            )

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbBlue, Color.Transparent),
                    center = Offset(w * 0.88f, h * 0.42f),
                    radius = w * 0.68f
                ),
                radius = w * 0.68f,
                center = Offset(w * 0.88f, h * 0.42f)
            )

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbCyan, Color.Transparent),
                    center = Offset(w * 0.48f, h * 0.90f),
                    radius = w * 0.66f
                ),
                radius = w * 0.66f,
                center = Offset(w * 0.48f, h * 0.90f)
            )
        }

        content()
    }
}

/**
 * Multi-layer frosted Liquid Glass surface with vertical translucent depth
 * and a diagonal specular rim highlight. Keeps text inside razor sharp.
 */
fun Modifier.liquidGlassSurface(
    shape: Shape = RoundedCornerShape(20.dp),
    accentTint: Color = Color.Transparent,
    topAlpha: Float = 0.14f,
    bottomAlpha: Float = 0.05f,
    rimWidth: Dp = 1.dp,
    strongRim: Boolean = false
): Modifier {
    val fillBrush = Brush.verticalGradient(
        colors = listOf(
            SentinelColors.GlassHighlight.copy(alpha = topAlpha),
            SentinelColors.GlassNavFill.copy(alpha = 0.62f),
            SentinelColors.GlassHighlight.copy(alpha = bottomAlpha)
        )
    )
    val rimColors = if (strongRim) {
        listOf(
            SentinelColors.GlassRimBright,
            accentTint.copy(alpha = 0.36f),
            SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimBright.copy(alpha = 0.28f)
        )
    } else {
        listOf(
            SentinelColors.GlassRimMid,
            accentTint.copy(alpha = 0.22f),
            SentinelColors.GlassRimSoft
        )
    }
    return this
        .clip(shape)
        .background(brush = fillBrush, shape = shape)
        .border(
            width = rimWidth,
            brush = Brush.linearGradient(colors = rimColors),
            shape = shape
        )
}
