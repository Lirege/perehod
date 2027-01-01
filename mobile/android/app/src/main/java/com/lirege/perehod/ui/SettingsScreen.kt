package com.lirege.perehod.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import com.lirege.perehod.AppUiState
import com.lirege.perehod.BuildConfig
import com.lirege.perehod.PerAppMode
import com.lirege.perehod.ThemeMode

@Composable
fun SettingsScreen(
    state: AppUiState,
    onTheme: (ThemeMode) -> Unit,
    onPerAppMode: (PerAppMode) -> Unit,
    onTogglePackage: (String, Boolean) -> Unit,
) {
    val uriHandler = LocalUriHandler.current

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text("Настройки", style = MaterialTheme.typography.headlineMedium)
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text("Тема", style = MaterialTheme.typography.titleMedium)
                    ThemeMode.values().forEach { mode ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onTheme(mode) },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = state.themeMode == mode, onClick = { onTheme(mode) })
                            Text(themeLabel(mode))
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("Раздельный туннель (per-app)", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Какие приложения охватывает VPN. Внутри туннеля действуют те же маршруты: " +
                            "выбранные сервисы и свои сайты — через резерв, остальное — напрямую. " +
                            "Настройка применяется при следующем запуске защиты. " +
                            "Список приложений ограничен приложениями с иконкой на рабочем столе.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    PerAppMode.values().forEach { mode ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onPerAppMode(mode) },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = state.perAppMode == mode, onClick = { onPerAppMode(mode) })
                            Text(perAppLabel(mode))
                        }
                    }
                }
            }
        }

        if (state.perAppMode != PerAppMode.OFF) {
            item {
                Text(
                    text = "Приложения (выбрано: ${state.perAppPackages.size})",
                    style = MaterialTheme.typography.titleMedium,
                )
            }
            if (!state.appsLoaded) {
                item {
                    Text(
                        text = "Загрузка списка приложений…",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else if (state.installedApps.isEmpty()) {
                item {
                    Text(
                        text = "Не удалось получить список приложений.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                items(state.installedApps, key = { it.packageName }) { app ->
                    val checked = app.packageName in state.perAppPackages
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onTogglePackage(app.packageName, !checked) },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { onTogglePackage(app.packageName, it) },
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.label, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                text = app.packageName,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("О приложении", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Perehod для Android ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        text = "Ядро perehod-mobile-core: ${state.coreVersion}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Лицензия: GNU GPL v3. Исходный код открыт в репозитории Lirege/perehod " +
                            "(каталог mobile/android).",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Используется библиотека libbox из sing-box v1.14.11 (GNU GPL v3 с дополнительным " +
                            "условием). Проект не связан с SagerNet; название «sing-box» не используется как имя " +
                            "приложения. Исходники движка: SagerNet/sing-box, тег v1.14.11.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Приложение не собирает телеметрию и не передаёт данные третьим лицам. " +
                            "Секреты подписки хранятся только в зашифрованном хранилище Android и не пишутся в логи.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    TextButton(
                        onClick = {
                            runCatching { uriHandler.openUri("https://github.com/Lirege/perehod") }
                        },
                    ) {
                        Text("Открыть исходный код")
                    }
                }
            }
        }

        item {
            Text(
                text = "Подсказка: если Android ограничивает работу приложения в фоне, разрешите ему работу " +
                    "без оптимизации батареи в системных настройках.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun themeLabel(mode: ThemeMode): String = when (mode) {
    ThemeMode.SYSTEM -> "Системная"
    ThemeMode.LIGHT -> "Светлая"
    ThemeMode.DARK -> "Тёмная"
}

private fun perAppLabel(mode: PerAppMode): String = when (mode) {
    PerAppMode.OFF -> "Выкл (VPN для всех приложений)"
    PerAppMode.INCLUDE -> "Только выбранные приложения"
    PerAppMode.EXCLUDE -> "Кроме выбранных приложений"
}
