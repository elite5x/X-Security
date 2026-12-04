package org.xsecurity.scanner.ui

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 24.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(cornerRadius)

    // 1. Işık Kırılması (Specular Edge): Sol üstte parlak, sağ altta sönük
    val specularBorder = Brush.linearGradient(
        colors = listOf(
            Color.White.copy(alpha = 0.35f), // Üst-sol ışık vurması
            Color.White.copy(alpha = 0.08f), // Orta geçiş
            Color.White.copy(alpha = 0.02f), // Alt-sağ gölge
            Color.White.copy(alpha = 0.15f)  // Alt kenar yansıması
        ),
        start = Offset(0f, 0f),
        end = Offset(Float.POSITIVE_INFINITY, Float.POSITIVE_INFINITY)
    )

    // 2. Cam Gövde Dolgusu (Linear tarzı derin koyu cam)
    val glassFill = Brush.verticalGradient(
        colors = listOf(
            Color(0xFF1A1D24).copy(alpha = 0.65f),
            Color(0xFF0F1115).copy(alpha = 0.80f)
        )
    )

    Box(
        modifier = modifier
            .clip(shape)
            // Donanım Hızlandırmalı GPU Katmanı (Android 12+ Blur desteği)
            .graphicsLayer {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    // Arka plan içeriği için Backdrop / Blur efekti
                    // Not: Tam arka plan bulanıklığı için Haze kütüphanesi veya AGSL Shader kullanılır
                }
            }
            .background(brush = glassFill)
            .border(width = 0.8.dp, brush = specularBorder, shape = shape)
            .padding(20.dp)
    ) {
        Column(content = content)
    }
}
