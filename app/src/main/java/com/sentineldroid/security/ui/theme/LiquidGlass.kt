package com.sentineldroid.security.ui.theme

import android.os.Build
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsLogEntry
import kotlin.math.cos
import kotlin.math.sin

data class LiquidDockTab(
    val index: Int,
    val label: String,
    val icon: ImageVector,
    val showLiveDot: Boolean = false
)

/**
 * Multi-orb refractive Liquid Glass 3.0 backdrop with reactive protection/AI aura.
 */
@Composable
fun LiquidGlassBackdrop(
    modifier: Modifier = Modifier,
    armed: Boolean = true,
    aiActive: Boolean = false,
    content: @Composable BoxScope.() -> Unit
) {
    val transition = rememberInfiniteTransition(label = "liquid_orbs_v3")
    val driftX by transition.animateFloat(
        initialValue = -0.07f,
        targetValue = 0.07f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 11_000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_drift_x"
    )
    val driftY by transition.animateFloat(
        initialValue = -0.05f,
        targetValue = 0.05f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 14_000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_drift_y"
    )
    val pulse by transition.animateFloat(
        initialValue = 0.93f,
        targetValue = 1.09f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 8_000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "orb_pulse"
    )

    val primaryOrbColor by animateColorAsState(
        targetValue = when {
            aiActive -> SentinelColors.OrbViolet
            armed -> SentinelColors.OrbEmerald
            else -> SentinelColors.OrbAmber
        },
        animationSpec = tween(durationMillis = 650),
        label = "primary_orb_tint"
    )
    val secondaryOrbColor by animateColorAsState(
        targetValue = if (aiActive) SentinelColors.OrbCyan else SentinelColors.OrbBlue,
        animationSpec = tween(durationMillis = 650),
        label = "secondary_orb_tint"
    )

    val blurModifier = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        Modifier.blur(radius = 34.dp)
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

            val cTop = Offset(w * (0.50f + driftX * 0.4f), -h * 0.05f)
            val rTop = w * 0.90f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbIndigo, Color.Transparent),
                    center = cTop,
                    radius = rTop
                ),
                radius = rTop,
                center = cTop
            )

            val c1 = Offset(w * (0.14f + driftX), h * (0.13f + driftY))
            val r1 = w * 0.76f * pulse
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(primaryOrbColor, Color.Transparent),
                    center = c1,
                    radius = r1
                ),
                radius = r1,
                center = c1
            )

            val c2 = Offset(w * (0.88f - driftX), h * (0.44f - driftY))
            val r2 = w * 0.72f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(secondaryOrbColor, Color.Transparent),
                    center = c2,
                    radius = r2
                ),
                radius = r2,
                center = c2
            )

            val c3 = Offset(w * (0.50f + driftY), h * (0.91f - driftX))
            val r3 = w * 0.74f * pulse
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(SentinelColors.OrbCyan, Color.Transparent),
                    center = c3,
                    radius = r3
                ),
                radius = r3,
                center = c3
            )
        }

        content()
    }
}

/**
 * Optical Liquid Glass 3.0 surface modifier with translucent fill, prismatic rim & Fresnel crests.
 */
fun Modifier.liquidGlassSurface(
    shape: Shape = RoundedCornerShape(22.dp),
    accentTint: Color = Color.Transparent,
    topAlpha: Float = 0.18f,
    bottomAlpha: Float = 0.06f,
    rimWidth: Dp = 1.1.dp,
    strongRim: Boolean = false
): Modifier {
    val bottomTint = if (accentTint != Color.Transparent) {
        accentTint.copy(alpha = if (strongRim) 0.12f else 0.08f)
    } else {
        SentinelColors.GlassHighlight.copy(alpha = bottomAlpha)
    }
    val fillBrush = Brush.verticalGradient(
        colors = listOf(
            SentinelColors.GlassHighlight.copy(alpha = topAlpha),
            SentinelColors.GlassFillCore,
            SentinelColors.GlassFillDeep,
            bottomTint
        )
    )
    val rimColors = if (strongRim) {
        listOf(
            SentinelColors.GlassRimBright,
            SentinelColors.GlassRimPrismatic,
            if (accentTint != Color.Transparent) accentTint.copy(alpha = 0.48f) else SentinelColors.GlassRimMid,
            SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimMid
        )
    } else {
        listOf(
            SentinelColors.GlassRimMid,
            SentinelColors.GlassRimPrismatic.copy(alpha = 0.25f),
            if (accentTint != Color.Transparent) accentTint.copy(alpha = 0.26f) else SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimSoft,
            SentinelColors.GlassRimMid.copy(alpha = 0.20f)
        )
    }
    return this
        .clip(shape)
        .background(brush = fillBrush, shape = shape)
        .drawWithContent {
            drawContent()
            val inset = 18.dp.toPx().coerceAtMost(size.width * 0.24f)
            if (size.width > inset * 2f) {
                val topCrest = Brush.horizontalGradient(
                    colors = listOf(
                        Color.Transparent,
                        if (strongRim) SentinelColors.GlassFresnel else SentinelColors.GlassRimMid,
                        SentinelColors.GlassPrismaticCyan.copy(alpha = if (strongRim) 0.38f else 0.20f),
                        Color.Transparent
                    ),
                    startX = inset,
                    endX = size.width - inset
                )
                drawLine(
                    brush = topCrest,
                    start = Offset(inset, 1.dp.toPx()),
                    end = Offset(size.width - inset, 1.dp.toPx()),
                    strokeWidth = 1.1.dp.toPx()
                )
            }
        }
        .border(
            width = rimWidth,
            brush = Brush.linearGradient(colors = rimColors),
            shape = shape
        )
}

@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    accentTint: Color = SentinelColors.SignalBlue,
    strongRim: Boolean = false,
    shape: Shape = RoundedCornerShape(22.dp),
    contentPadding: PaddingValues = PaddingValues(14.dp),
    verticalArrangement: Arrangement.Vertical = Arrangement.spacedBy(8.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = shape,
                accentTint = accentTint,
                topAlpha = if (strongRim) 0.20f else 0.14f,
                bottomAlpha = 0.05f,
                strongRim = strongRim
            )
            .padding(contentPadding),
        verticalArrangement = verticalArrangement,
        content = content
    )
}

/**
 * Sliding Liquid Glass segmented control for switching sub-sections in one tap without long scrolling.
 */
@Composable
fun LiquidGlassSegmentedBar(
    items: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalEmerald
) {
    val barShape = RoundedCornerShape(20.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(44.dp)
            .liquidGlassSurface(
                shape = barShape,
                accentTint = accent,
                topAlpha = 0.15f,
                bottomAlpha = 0.04f,
                strongRim = false
            )
            .padding(3.dp)
    ) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val count = items.size.coerceAtLeast(1)
            val segWidth = maxWidth / count
            val pillOffset by animateDpAsState(
                targetValue = segWidth * selectedIndex.coerceIn(0, count - 1),
                animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow),
                label = "segment_lens_x"
            )
            val lensShape = RoundedCornerShape(16.dp)
            Box(
                modifier = Modifier
                    .offset(x = pillOffset)
                    .width(segWidth)
                    .fillMaxHeight()
                    .clip(lensShape)
                    .background(
                        Brush.verticalGradient(
                            colors = listOf(
                                accent.copy(alpha = 0.34f),
                                accent.copy(alpha = 0.16f)
                            )
                        )
                    )
                    .border(
                        width = 1.dp,
                        brush = Brush.linearGradient(
                            colors = listOf(
                                SentinelColors.GlassRimBright,
                                accent.copy(alpha = 0.55f),
                                SentinelColors.GlassRimSoft
                            )
                        ),
                        shape = lensShape
                    )
            )
            Row(modifier = Modifier.fillMaxSize()) {
                items.forEachIndexed { idx, title ->
                    val isSelected = idx == selectedIndex
                    val interaction = remember { MutableInteractionSource() }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clickable(
                                interactionSource = interaction,
                                indication = null,
                                onClick = { onSelect(idx) }
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                            color = if (isSelected) SentinelColors.TextPrimary else SentinelColors.TextSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

/**
 * Collapsible Liquid Glass accordion card keeping complex sections compact until expanded.
 */
@Composable
fun LiquidGlassAccordion(
    title: String,
    subtitle: String,
    expanded: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
    accentTint: Color = SentinelColors.SignalCyan,
    badgeText: String? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val arrowRot by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = tween(220),
        label = "accordion_arrow"
    )
    LiquidGlassCard(
        modifier = modifier.fillMaxWidth(),
        accentTint = accentTint,
        strongRim = expanded,
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 42.dp)
                .clickable(onClick = onToggle),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = SentinelColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            if (badgeText != null) {
                LiquidGlassPill(text = badgeText, color = accentTint)
                Spacer(Modifier.width(6.dp))
            }
            Icon(
                imageVector = Icons.Rounded.ExpandMore,
                contentDescription = if (expanded) "Thu gọn" else "Mở rộng",
                tint = SentinelColors.TextSecondary,
                modifier = Modifier
                    .size(20.dp)
                    .graphicsLayer { rotationZ = arrowRot }
            )
        }
        AnimatedVisibility(visible = expanded) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                content()
            }
        }
    }
}

@Composable
fun LiquidGlassButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalEmerald,
    contentColor: Color = SentinelColors.OnSignalEmerald,
    enabled: Boolean = true,
    shape: Shape = RoundedCornerShape(16.dp),
    content: @Composable RowScope.() -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.97f else 1.0f,
        animationSpec = spring(dampingRatio = 0.65f, stiffness = 500f),
        label = "glass_btn_scale"
    )
    val effectiveAccent = if (enabled) accent else accent.copy(alpha = 0.35f)
    Row(
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .heightIn(min = 46.dp)
            .clip(shape)
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        effectiveAccent.copy(alpha = 0.96f),
                        effectiveAccent.copy(alpha = 0.84f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        SentinelColors.GlassHighlight.copy(alpha = 0.65f),
                        effectiveAccent.copy(alpha = 0.35f)
                    )
                ),
                shape = shape
            )
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                enabled = enabled,
                onClick = onClick
            )
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        CompositionLocalProvider(LocalContentColor provides contentColor) {
            content()
        }
    }
}

@Composable
fun LiquidGlassTonalButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalBlue,
    enabled: Boolean = true,
    shape: Shape = RoundedCornerShape(15.dp),
    content: @Composable RowScope.() -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.97f else 1.0f,
        animationSpec = spring(dampingRatio = 0.65f, stiffness = 500f),
        label = "glass_tonal_btn_scale"
    )
    Row(
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
                alpha = if (enabled) 1f else 0.5f
            }
            .heightIn(min = 42.dp)
            .liquidGlassSurface(
                shape = shape,
                accentTint = accent,
                topAlpha = 0.16f,
                bottomAlpha = 0.05f,
                strongRim = false
            )
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                enabled = enabled,
                onClick = onClick
            )
            .padding(horizontal = 12.dp, vertical = 9.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
        content = content
    )
}

@Composable
fun LiquidGlassChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accent: Color = SentinelColors.SignalEmerald,
    leadingIcon: ImageVector? = null
) {
    val chipShape = RoundedCornerShape(50)
    val bgBrush = if (selected) {
        Brush.verticalGradient(
            colors = listOf(
                accent.copy(alpha = 0.30f),
                accent.copy(alpha = 0.14f)
            )
        )
    } else {
        Brush.verticalGradient(
            colors = listOf(
                SentinelColors.GlassHighlight.copy(alpha = 0.10f),
                SentinelColors.GlassInputFill
            )
        )
    }
    val borderBrush = if (selected) {
        Brush.linearGradient(
            colors = listOf(
                SentinelColors.GlassRimBright,
                accent.copy(alpha = 0.72f),
                accent.copy(alpha = 0.25f)
            )
        )
    } else {
        Brush.linearGradient(
            colors = listOf(
                SentinelColors.GlassRimMid.copy(alpha = 0.50f),
                SentinelColors.GlassRimSoft
            )
        )
    }
    Row(
        modifier = modifier
            .heightIn(min = 34.dp)
            .clip(chipShape)
            .background(brush = bgBrush, shape = chipShape)
            .border(width = 1.dp, brush = borderBrush, shape = chipShape)
            .clickable(onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        if (leadingIcon != null) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = if (selected) accent else SentinelColors.TextSecondary,
                modifier = Modifier.size(14.dp)
            )
        }
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) accent else SentinelColors.TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Compact Floating Liquid Glass 3.0 Navigation Capsule Dock with sliding liquid lens.
 */
@Composable
fun LiquidGlassDock(
    tabs: List<LiquidDockTab>,
    selectedIndex: Int,
    armed: Boolean,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val dockShape = RoundedCornerShape(28.dp)
    val accent = if (armed) SentinelColors.SignalEmerald else SentinelColors.SignalBlue

    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 6.dp)
            .height(62.dp)
            .clip(dockShape)
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        SentinelColors.GlassHighlight.copy(alpha = 0.22f),
                        SentinelColors.GlassDockCore,
                        SentinelColors.GlassDockDeep
                    )
                )
            )
            .border(
                width = 1.15.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        SentinelColors.GlassRimBright,
                        SentinelColors.GlassRimPrismatic,
                        accent.copy(alpha = 0.44f),
                        SentinelColors.GlassRimSoft,
                        SentinelColors.GlassRimMid
                    )
                ),
                shape = dockShape
            )
            .padding(4.dp)
    ) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val count = tabs.size.coerceAtLeast(1)
            val tabWidth = maxWidth / count
            val lensOffset by animateDpAsState(
                targetValue = tabWidth * selectedIndex.coerceIn(0, count - 1),
                animationSpec = spring(
                    dampingRatio = 0.74f,
                    stiffness = Spring.StiffnessMediumLow
                ),
                label = "dock_liquid_lens_x"
            )

            val lensShape = RoundedCornerShape(22.dp)
            Box(
                modifier = Modifier
                    .offset(x = lensOffset)
                    .width(tabWidth)
                    .fillMaxHeight()
                    .padding(2.dp)
                    .clip(lensShape)
                    .background(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                SentinelColors.GlassHighlight.copy(alpha = 0.24f),
                                accent.copy(alpha = 0.20f),
                                accent.copy(alpha = 0.08f)
                            )
                        )
                    )
                    .border(
                        width = 1.dp,
                        brush = Brush.linearGradient(
                            colors = listOf(
                                SentinelColors.GlassRimBright,
                                accent.copy(alpha = 0.55f),
                                SentinelColors.GlassRimSoft
                            )
                        ),
                        shape = lensShape
                    )
            )

            Row(modifier = Modifier.fillMaxSize()) {
                tabs.forEach { tab ->
                    val isSelected = selectedIndex == tab.index
                    val iconScale by animateFloatAsState(
                        targetValue = if (isSelected) 1.12f else 1.0f,
                        animationSpec = spring(dampingRatio = 0.58f, stiffness = 420f),
                        label = "dock_icon_scale_${tab.index}"
                    )
                    val tint by animateColorAsState(
                        targetValue = if (isSelected) accent else SentinelColors.TextSecondary,
                        animationSpec = tween(200),
                        label = "dock_tint_${tab.index}"
                    )
                    val interaction = remember { MutableInteractionSource() }
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clickable(
                                interactionSource = interaction,
                                indication = null,
                                onClick = { onSelect(tab.index) }
                            ),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Box(contentAlignment = Alignment.TopEnd) {
                            Icon(
                                imageVector = tab.icon,
                                contentDescription = tab.label,
                                tint = tint,
                                modifier = Modifier
                                    .size(20.dp)
                                    .graphicsLayer {
                                        scaleX = iconScale
                                        scaleY = iconScale
                                    }
                            )
                            if (tab.showLiveDot) {
                                Box(
                                    modifier = Modifier
                                        .offset(x = 4.dp, y = (-2).dp)
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(SentinelColors.SignalEmerald)
                                        .border(1.dp, SentinelColors.BgCanvas, CircleShape)
                                )
                            }
                        }
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = tab.label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                            color = tint,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun LiquidGlassPill(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
    monospace: Boolean = true
) {
    val pillShape = RoundedCornerShape(50)
    Box(
        modifier = modifier
            .clip(pillShape)
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        color.copy(alpha = 0.24f),
                        color.copy(alpha = 0.10f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        color.copy(alpha = 0.54f),
                        SentinelColors.GlassRimSoft
                    )
                ),
                shape = pillShape
            )
            .padding(horizontal = 8.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.SansSerif,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun GlassMetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = RoundedCornerShape(15.dp),
                accentTint = accent,
                topAlpha = 0.14f,
                bottomAlpha = 0.04f,
                strongRim = false
            )
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(1.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun LiquidGlassSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 46.dp)
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = SentinelColors.TextPrimary
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelMedium,
                color = if (checked) accent else SentinelColors.TextSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(SentinelSpacing.sm))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = sentinelSwitchColors(accent)
        )
    }
}

@Composable
fun SecurityRingGauge(
    score: Int,
    color: Color,
    modifier: Modifier = Modifier
) {
    val sweep by animateFloatAsState(
        targetValue = (score.coerceIn(0, 100) / 100f) * 260f,
        animationSpec = tween(durationMillis = 640, easing = FastOutSlowInEasing),
        label = "ring_gauge_sweep"
    )
    Box(
        modifier = modifier,
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokePx = 7.5.dp.toPx()
            val inset = strokePx / 2f + 6.dp.toPx()
            val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)
            val outerR = size.minDimension / 2f - 1.dp.toPx()

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(color.copy(alpha = 0.14f), Color.Transparent),
                    center = center,
                    radius = outerR * 0.85f
                ),
                radius = outerR * 0.85f,
                center = center
            )

            val tickCount = 24
            for (i in 0..tickCount) {
                val deg = 140f + (260f * i / tickCount)
                val rad = Math.toRadians(deg.toDouble())
                val lit = (260f * i / tickCount) <= sweep
                val innerTick = outerR - 3.dp.toPx()
                drawLine(
                    color = if (lit) color.copy(alpha = 0.82f) else SentinelColors.GlassRimSoft,
                    start = Offset(
                        center.x + (innerTick * cos(rad)).toFloat(),
                        center.y + (innerTick * sin(rad)).toFloat()
                    ),
                    end = Offset(
                        center.x + (outerR * cos(rad)).toFloat(),
                        center.y + (outerR * sin(rad)).toFloat()
                    ),
                    strokeWidth = if (i % 8 == 0) 1.5.dp.toPx() else 1.dp.toPx(),
                    cap = StrokeCap.Round
                )
            }

            drawArc(
                color = SentinelColors.GlassRimSoft,
                startAngle = 140f,
                sweepAngle = 260f,
                useCenter = false,
                topLeft = Offset(inset, inset),
                size = arcSize,
                style = Stroke(width = strokePx, cap = StrokeCap.Round)
            )

            if (sweep > 1f) {
                drawArc(
                    color = color.copy(alpha = 0.25f),
                    startAngle = 140f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx * 1.75f, cap = StrokeCap.Round)
                )
                drawArc(
                    brush = Brush.sweepGradient(
                        colors = listOf(
                            color.copy(alpha = 0.80f),
                            color,
                            SentinelColors.GlassHighlight.copy(alpha = 0.90f),
                            color
                        )
                    ),
                    startAngle = 140f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = strokePx, cap = StrokeCap.Round)
                )
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$score",
                style = MaterialTheme.typography.displayLarge,
                color = SentinelColors.TextPrimary
            )
            Text(
                text = "/100",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.TextSecondary
            )
        }
    }
}

@Composable
fun LiveTrafficVisualizer(
    logs: List<DnsLogEntry>,
    modifier: Modifier = Modifier
) {
    val samples = remember(logs) { logs.take(30).reversed() }
    Canvas(modifier = modifier) {
        val barCount = 30
        val gap = 3.dp.toPx()
        val barWidth = ((size.width - gap * (barCount - 1)) / barCount).coerceAtLeast(2f)
        val radius = CornerRadius(3.dp.toPx(), 3.dp.toPx())

        for (i in 0 until barCount) {
            val left = i * (barWidth + gap)
            val entry = samples.getOrNull(i - (barCount - samples.size).coerceAtLeast(0))
            if (entry == null) {
                val h = size.height * 0.22f
                drawRoundRect(
                    color = SentinelColors.GlassRimSoft,
                    topLeft = Offset(left, size.height - h),
                    size = Size(barWidth, h),
                    cornerRadius = radius
                )
            } else {
                val color = when {
                    entry.blocked && (entry.category == BlockCategory.AD || entry.category == BlockCategory.TRACKER) -> SentinelColors.SignalAmber
                    entry.blocked -> SentinelColors.SignalRed
                    entry.dnssec -> SentinelColors.SignalCyan
                    else -> SentinelColors.SignalEmerald
                }
                val heightFrac = when {
                    entry.blocked && entry.category == BlockCategory.THREAT -> 0.96f
                    entry.blocked -> 0.78f
                    entry.latencyMs > 80L -> 0.64f
                    else -> 0.48f
                }
                val h = size.height * heightFrac
                drawRoundRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(color, color.copy(alpha = 0.35f)),
                        startY = size.height - h,
                        endY = size.height
                    ),
                    topLeft = Offset(left, size.height - h),
                    size = Size(barWidth, h),
                    cornerRadius = radius
                )
            }
        }
    }
}

fun Modifier.glassShimmer(
    active: Boolean = true,
    durationMs: Int = 4600,
    intensity: Float = 0.10f
): Modifier = composed {
    if (!active) return@composed this
    val transition = rememberInfiniteTransition(label = "glass_shimmer")
    val progress by transition.animateFloat(
        initialValue = -0.6f,
        targetValue = 1.6f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = durationMs, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "shimmer_x"
    )
    drawWithContent {
        drawContent()
        val startX = size.width * progress
        val band = size.width * 0.40f
        val shimmerBrush = Brush.linearGradient(
            colors = listOf(
                Color.Transparent,
                SentinelColors.GlassHighlight.copy(alpha = intensity),
                Color.Transparent
            ),
            start = Offset(startX - band, 0f),
            end = Offset(startX, size.height)
        )
        drawRect(brush = shimmerBrush)
    }
}

@Composable
fun PulseStatusDot(
    active: Boolean,
    color: Color,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "status_pulse")
    val ringScale by transition.animateFloat(
        initialValue = 1f,
        targetValue = 2.6f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ring_scale"
    )
    val ringAlpha by transition.animateFloat(
        initialValue = 0.58f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "ring_alpha"
    )
    Canvas(modifier = modifier) {
        val baseRadius = size.minDimension * 0.28f
        if (active) {
            drawCircle(
                color = color.copy(alpha = ringAlpha),
                radius = baseRadius * ringScale,
                center = center
            )
        }
        drawCircle(
            color = color,
            radius = baseRadius,
            center = center
        )
    }
}

@Composable
fun LaserScanOverlay(
    color: Color,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "laser_scan")
    val yFrac by transition.animateFloat(
        initialValue = 0.08f,
        targetValue = 0.92f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "laser_y"
    )
    Canvas(modifier = modifier.fillMaxSize()) {
        val y = size.height * yFrac
        val glowBrush = Brush.verticalGradient(
            colors = listOf(
                Color.Transparent,
                color.copy(alpha = 0.30f),
                Color.Transparent
            ),
            startY = (y - 24.dp.toPx()).coerceAtLeast(0f),
            endY = (y + 24.dp.toPx()).coerceAtMost(size.height)
        )
        drawRect(brush = glowBrush)
        drawLine(
            color = color.copy(alpha = 0.94f),
            start = Offset(0f, y),
            end = Offset(size.width, y),
            strokeWidth = 2.dp.toPx()
        )
    }
}

@Composable
fun glassTextFieldColors(accent: Color = SentinelColors.SignalEmerald) =
    OutlinedTextFieldDefaults.colors(
        focusedContainerColor = SentinelColors.GlassInputFill,
        unfocusedContainerColor = SentinelColors.GlassInputFill,
        focusedBorderColor = accent,
        unfocusedBorderColor = SentinelColors.GlassRimMid,
        focusedTextColor = SentinelColors.TextPrimary,
        unfocusedTextColor = SentinelColors.TextPrimary,
        focusedLabelColor = accent,
        unfocusedLabelColor = SentinelColors.TextSecondary,
        focusedPlaceholderColor = SentinelColors.TextSecondary,
        unfocusedPlaceholderColor = SentinelColors.TextSecondary
    )

@Composable
fun sentinelSwitchColors(accent: Color = SentinelColors.SignalEmerald) = SwitchDefaults.colors(
    checkedThumbColor = SentinelColors.BgCanvas,
    checkedTrackColor = accent,
    uncheckedThumbColor = SentinelColors.TextSecondary,
    uncheckedTrackColor = SentinelColors.GlassInputFill,
    uncheckedBorderColor = SentinelColors.GlassRimMid
)

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.LOW -> SentinelColors.SignalEmerald
    RiskLevel.MEDIUM -> SentinelColors.SignalBlue
    RiskLevel.HIGH -> SentinelColors.SignalAmber
    RiskLevel.CRITICAL -> SentinelColors.SignalRed
}
