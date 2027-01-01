package com.lirege.perehod.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lirege.perehod.AppUiState
import com.lirege.perehod.SubscriptionInfo
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun SubscriptionScreen(
    state: AppUiState,
    onImport: (String) -> Unit,
    onRefresh: () -> Unit,
    onDelete: () -> Unit,
) {
    var input by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(state.importOkNonce) {
        if (state.importOkNonce > 0) input = ""
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Подписка", style = MaterialTheme.typography.headlineMedium)
                Text(
                    text = "Импорт ключа incy://crypt1/… или HTTPS-ссылки подписки. " +
                        "Ключ и серверы хранятся в зашифрованном хранилище Android (Keystore) " +
                        "и не попадают в логи или бэкап.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it.take(20000) },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Ключ incy://… или ссылка https://…") },
                maxLines = 6,
                enabled = !state.busy,
            )
        }

        item {
            Button(
                onClick = { onImport(input) },
                enabled = !state.busy && input.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (state.busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                } else {
                    Text("Импортировать")
                }
            }
        }

        val subscription = state.subscription
        if (subscription == null) {
            item {
                Text(
                    text = "Подписка ещё не импортирована. Ключ INCY или ссылку на подписку можно получить у провайдера.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        } else {
            item {
                SubscriptionCard(
                    subscription = subscription,
                    busy = state.busy,
                    onRefresh = onRefresh,
                    onDelete = onDelete,
                )
            }
        }
    }
}

@Composable
private fun SubscriptionCard(
    subscription: SubscriptionInfo,
    busy: Boolean,
    onRefresh: () -> Unit,
    onDelete: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text("Текущая подписка", style = MaterialTheme.typography.titleMedium)
            Text(subscription.displayName, style = MaterialTheme.typography.titleSmall)
            Text(
                text = "Источник: ${subscription.maskedSource}",
                style = MaterialTheme.typography.bodySmall,
            )
            Text(
                text = "Тип: ${sourceKindLabel(subscription.sourceKind)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val skipped = if (subscription.skippedCount > 0) " · пропущено серверов: ${subscription.skippedCount}" else ""
            Text(
                text = "Серверов: ${subscription.serversCount}$skipped",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            subscription.updatedAt?.let { updated ->
                Text(
                    text = "Обновлено: $updated",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            subscription.userinfo?.let { info ->
                val total = if (info.total > 0) formatBytes(info.total) else "без лимита"
                val used = formatBytes(info.upload + info.download)
                val expire = formatExpire(info.expire)
                val expireText = if (expire != null) " · до $expire" else ""
                Text(
                    text = "Трафик: $used из $total$expireText",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Секреты подписки (UUID, пароли, ключи) не отображаются и не пишутся в логи.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(4.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onRefresh, enabled = !busy) {
                    Text("Обновить")
                }
                OutlinedButton(
                    onClick = onDelete,
                    enabled = !busy,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text("Удалить")
                }
            }
        }
    }
}

private fun sourceKindLabel(kind: String): String = when (kind) {
    "crypt1" -> "ключ incy (локальное декодирование)"
    "subscription_url" -> "ссылка подписки"
    "links" -> "набор ссылок"
    "sing_box_json" -> "JSON sing-box"
    else -> kind.ifBlank { "неизвестно" }
}

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 Б"
    val units = arrayOf("Б", "КБ", "МБ", "ГБ", "ТБ")
    var value = bytes.toDouble()
    var index = 0
    while (value >= 1024.0 && index < units.lastIndex) {
        value /= 1024.0
        index++
    }
    return if (index == 0) {
        "$bytes ${units[index]}"
    } else {
        String.format(Locale.getDefault(), "%.1f %s", value, units[index])
    }
}

private fun formatExpire(expire: Long?): String? {
    if (expire == null || expire <= 0L) return null
    return try {
        SimpleDateFormat("dd.MM.yyyy", Locale.getDefault()).format(Date(expire * 1000L))
    } catch (e: Exception) {
        null
    }
}
