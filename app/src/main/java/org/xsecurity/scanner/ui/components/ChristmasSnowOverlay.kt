package org.xsecurity.scanner.ui.components

import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import kotlin.random.Random

data class Snowflake(
    var x: Float,
    var y: Float,
    var radius: Float,
    var speed: Float,
    var opacity: Float
)

@Composable
fun ChristmasSnowOverlay() {
    val snowflakes = remember {
        mutableStateListOf<Snowflake>().apply {
            repeat(50) {
                add(createRandomSnowflake(initialY = Random.nextFloat() * 2000f))
            }
        }
    }

    val infiniteTransition = rememberInfiniteTransition(label = "snowfall")
    val animationProgress by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(1000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "tick"
    )

    LaunchedEffect(animationProgress) {
        snowflakes.forEach { flake ->
            flake.y += flake.speed
            // Rastgele yatay salınım
            flake.x += Math.sin((flake.y / 100f).toDouble()).toFloat() * 1f
            
            if (flake.y > 2500f) {
                // Ekrandan çıkan kar tanesini tekrar tepeye taşı
                flake.y = -20f
                flake.x = Random.nextFloat() * 1500f
            }
        }
    }

    Canvas(modifier = Modifier.fillMaxSize()) {
        snowflakes.forEach { flake ->
            drawCircle(
                color = Color.White.copy(alpha = flake.opacity),
                radius = flake.radius,
                center = Offset(flake.x, flake.y)
            )
        }
    }
}

private fun createRandomSnowflake(initialY: Float = -20f): Snowflake {
    return Snowflake(
        x = Random.nextFloat() * 1500f,
        y = initialY,
        radius = Random.nextFloat() * 4f + 2f,
        speed = Random.nextFloat() * 3f + 2f,
        opacity = Random.nextFloat() * 0.5f + 0.3f
    )
}
