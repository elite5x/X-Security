package org.xsecurity.scanner.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Analytics
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex
import org.xsecurity.scanner.R
import org.xsecurity.scanner.ui.LiquidGlassCard

@Composable
fun MainNavigationBar(
    onOtaClick: () -> Unit,
    onAvClick: () -> Unit,
    onAiClick: () -> Unit,
    onLogCatClick: () -> Unit,
    onStoreClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(bottom = 32.dp),
        contentAlignment = Alignment.BottomCenter
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(80.dp)
                .padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            // 1. OTA MERKEZİ
            NavButton(
                icon = Icons.Default.Refresh,
                label = "OTA",
                onClick = onOtaClick
            )

            // 2. ANTIVİRÜS SEKMESİ
            NavButton(
                icon = Icons.Default.Lock,
                label = "AV",
                onClick = onAvClick
            )

            // 3. AL LOGOSU (Merkez - Yuvarlak)
            Box(
                modifier = Modifier
                    .zIndex(1f)
                    .offset(y = (-20).dp)
                    .size(68.dp)
                    .clip(CircleShape)
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = onAiClick
                    )
                    .background(
                        brush = Brush.verticalGradient(
                            colors = listOf(Color(0xFF8B5CF6), Color(0xFF6D28D9)) // Mor tonları AI için
                        )
                    )
                    .padding(4.dp),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    painter = painterResource(id = R.drawable.ic_launcher_foreground),
                    contentDescription = "AI Hub",
                    modifier = Modifier.fillMaxSize(),
                    tint = Color.White
                )
            }

            // 4. LOGCAT MERKEZİ
            NavButton(
                icon = Icons.Default.Analytics,
                label = "LogCat",
                onClick = onLogCatClick
            )

            // 5. LLM STORE (Market)
            NavButton(
                icon = Icons.Default.CloudDownload,
                label = "Store",
                onClick = onStoreClick
            )
        }
    }
}

@Composable
private fun NavButton(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onClick
            )
    ) {
        Icon(
            imageVector = icon,
            contentDescription = label,
            modifier = Modifier.size(28.dp),
            tint = Color.White.copy(alpha = 0.8f)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = Color.White.copy(alpha = 0.6f)
        )
    }
}
