package com.lirege.perehod.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import com.lirege.perehod.ThemeMode

private val LightColors = lightColorScheme(
    primary = Color(0xFF2F62B0),
    onPrimary = Color.White,
    secondary = Color(0xFF4E6484),
    onSecondary = Color.White,
    background = Color(0xFFF8FAFD),
    surface = Color(0xFFF8FAFD),
    onBackground = Color(0xFF161C24),
    onSurface = Color(0xFF161C24),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF9DC2FF),
    onPrimary = Color(0xFF0A2B5A),
    secondary = Color(0xFFB8C8E0),
    onSecondary = Color(0xFF1E2B3D),
    background = Color(0xFF111417),
    surface = Color(0xFF111417),
    onBackground = Color(0xFFE3E6EA),
    onSurface = Color(0xFFE3E6EA),
)

@Composable
fun PerehodTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = when (mode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        content = content,
    )
}
