package com.lirege.perehod.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.lirege.perehod.AppUiState
import com.lirege.perehod.BuildConfig
import com.lirege.perehod.VpnStatus

@Composable
fun HomeScreen(
    state: AppUiState,
    vpnStatus: VpnStatus,
    onToggle: () -> Unit,
    onOpenSubscription: () -> Unit,
) {
    val scrollState = rememberScrollState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(20.dp),
    ) {
        Text(
            text = "Perehod",
            style = MaterialTheme.typography.headlineLarge,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = "Мобильная защита доступа · версия ${BuildConfig.VERSION_NAME}",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Spacer(Modifier.height(20.dp))

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(20.dp)) {
                val running = vpnStatus is VpnStatus.Running
                val starting = vpnStatus is VpnStatus.Starting
                val failed = vpnStatus as? VpnStatus.Failed
                val statusTitle = when {
                    running -> "Защита включена"
                    starting -> "Запуск защиты…"
                    failed != null -> "Защита не запущена"
                    else -> "Защита выключена"
                }
                val statusText = when {
                    running -> "Выбранные сервисы и свои сайты идут через резерв. Остальной трафик — напрямую."
                    starting -> "Поднимаем туннель и применяем маршруты."
                    failed != null -> failed.message
                    else -> "Интернет идёт напрямую, обход не активен."
                }
                val dotColor = when {
                    running -> Color(0xFF2E7D32)
                    failed != null -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.outline
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(14.dp)
                            .background(dotColor, CircleShape),
                    )
                    Spacer(Modifier.size(10.dp))
                    Text(
                        text = statusTitle,
                        style = MaterialTheme.typography.titleLarge,
                    )
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = onToggle,
                    enabled = !starting,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(56.dp),
                    colors = if (running) {
                        ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        )
                    } else {
                        ButtonDefaults.buttonColors()
                    },
                ) {
                    Text(
                        text = when {
                            starting -> "Запуск…"
                            running -> "Выключить защиту"
                            else -> "Включить защиту"
                        },
                        style = MaterialTheme.typography.titleMedium,
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        val subscription = state.subscription
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text("Подписка", style = MaterialTheme.typography.titleMedium)
                if (subscription == null) {
                    Text(
                        text = "Подписка не импортирована",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    TextButton(onClick = onOpenSubscription) {
                        Text("Перейти к импорту")
                    }
                } else {
                    Text(
                        text = subscription.displayName,
                        style = MaterialTheme.typography.titleSmall,
                    )
                    Text(
                        text = "Серверов: ${subscription.serversCount} · источник: ${subscription.maskedSource}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val server = subscription.servers.firstOrNull { it.tag == state.selectedServerTag }
                        ?: subscription.servers.firstOrNull()
                    if (server != null) {
                        Text(
                            text = "Сервер: ${server.name.ifBlank { server.tag }} (${server.protocol}/${server.transport})",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Честно о защите", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "Защита доступа: обход блокировок. Это не VPN-анонимность: обычный трафик идёт напрямую.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = "Через резерв (вашу подписку) идут только выбранные сервисы и свои сайты. " +
                        "Если защита остановится или VPN-разрешение будет отозвано, интернет продолжит работать напрямую.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "Приложение не собирает телеметрию и не показывает рекламу.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        Text(
            text = "Ядро perehod-mobile-core: ${state.coreVersion}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
