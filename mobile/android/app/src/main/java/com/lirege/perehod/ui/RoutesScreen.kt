package com.lirege.perehod.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lirege.perehod.AppUiState

@Composable
fun RoutesScreen(
    state: AppUiState,
    onToggleService: (String, Boolean) -> Unit,
    onAddDomain: (String) -> Boolean,
    onRemoveDomain: (String) -> Unit,
    onSelectServer: (String) -> Unit,
) {
    var newDomain by rememberSaveable { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Маршруты", style = MaterialTheme.typography.headlineMedium)
                Text(
                    text = "Отмеченные сервисы и свои сайты идут через резерв (подписку). " +
                        "Остальной трафик — напрямую (fail-open). Изменения применяются при следующем запуске защиты.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item {
            Text("Сервисы через резерв", style = MaterialTheme.typography.titleMedium)
        }

        items(state.services, key = { it.service.id }) { toggle ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(toggle.service.title, style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = toggle.service.domains.joinToString(", "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = toggle.enabled,
                    onCheckedChange = { enabled -> onToggleService(toggle.service.id, enabled) },
                )
            }
        }

        item {
            Column {
                Text("Свои сайты", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = newDomain,
                        onValueChange = { newDomain = it.take(300) },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        label = { Text("example.com") },
                    )
                    Button(
                        onClick = { if (onAddDomain(newDomain)) newDomain = "" },
                        enabled = newDomain.isNotBlank(),
                    ) {
                        Text("Добавить")
                    }
                }
            }
        }

        if (state.customDomains.isEmpty()) {
            item {
                Text(
                    text = "Своих сайтов пока нет.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            items(state.customDomains, key = { it }) { domain ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = domain,
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    IconButton(onClick = { onRemoveDomain(domain) }) {
                        Icon(Icons.Default.Delete, contentDescription = "Удалить $domain")
                    }
                }
            }
        }

        item {
            Spacer(Modifier.height(4.dp))
            Text("Сервер из подписки", style = MaterialTheme.typography.titleMedium)
        }

        val servers = state.subscription?.servers.orEmpty()
        if (servers.isEmpty()) {
            item {
                Text(
                    text = "Сначала импортируйте подписку во вкладке «Подписка».",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            items(servers, key = { it.tag }) { server ->
                val selected = server.tag == (state.selectedServerTag ?: servers.first().tag)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onSelectServer(server.tag) }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = selected,
                        onClick = { onSelectServer(server.tag) },
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = server.name.ifBlank { "${server.protocol} ${server.tag}" },
                            style = MaterialTheme.typography.bodyLarge,
                        )
                        Text(
                            text = "${server.protocol} · ${server.transport} · ${server.security} · ${server.tag}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        item {
            Text(
                text = "Выбранный сервер становится основным в селекторе «proxy» при сборке конфига " +
                    "(при следующем запуске защиты).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
