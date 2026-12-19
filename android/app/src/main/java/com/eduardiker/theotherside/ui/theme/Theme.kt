package com.eduardiker.theotherside.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// Señales de estado industriales (sin morados ni bordes neón)
val SignalOk = Color(0xFF047857)
val SignalOkContainer = Color(0xFFECFDF5)
val SignalWarn = Color(0xFFB45309)
val SignalWarnContainer = Color(0xFFFFFBEB)
val SignalFault = Color(0xFFB91C1C)
val SignalFaultContainer = Color(0xFFFEF2F2)

private val LightColors = lightColorScheme(
    primary = Color(0xFF1D4ED8),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFEFF6FF),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF475569),
    onSecondary = Color.White,
    background = Color(0xFFF4F6F9),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEDF0F5),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFDCE2EC)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF3B82F6),
    onPrimary = Color.White,
    primaryContainer = Color(0xFF1E3A5F),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    background = Color(0xFF101419),
    onBackground = Color(0xFFEDF2F7),
    surface = Color(0xFF171C23),
    onSurface = Color(0xFFEDF2F7),
    surfaceVariant = Color(0xFF1F2630),
    onSurfaceVariant = Color(0xFFA8B5C8),
    outline = Color(0xFF2A3340)
)

@Composable
fun TheOtherSideTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
