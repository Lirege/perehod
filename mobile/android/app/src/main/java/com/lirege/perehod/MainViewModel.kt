package com.lirege.perehod

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class AppUiState(
    val subscription: SubscriptionInfo? = null,
    val services: List<ServiceToggle> = emptyList(),
    val customDomains: List<String> = emptyList(),
    val selectedServerTag: String? = null,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val perAppMode: PerAppMode = PerAppMode.OFF,
    val perAppPackages: Set<String> = emptySet(),
    val installedApps: List<AppEntry> = emptyList(),
    val appsLoaded: Boolean = false,
    val busy: Boolean = false,
    val importOkNonce: Int = 0,
    val message: String? = null,
    val coreVersion: String = "…",
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val context = application.applicationContext
    private val repository = SubscriptionRepository(context)
    private val settings = SettingsStore(context)

    private val _uiState = MutableStateFlow(initialState())
    val uiState: StateFlow<AppUiState> = _uiState.asStateFlow()
    val vpnStatus: StateFlow<VpnStatus> = VpnState.status

    init {
        viewModelScope.launch {
            val apps = withContext(Dispatchers.IO) {
                try {
                    loadLaunchableApps()
                } catch (e: Throwable) {
                    emptyList()
                }
            }
            _uiState.update { it.copy(installedApps = apps, appsLoaded = true) }
        }
    }

    private fun initialState(): AppUiState {
        val subscription = try {
            repository.loadSubscriptionInfo()
        } catch (e: Throwable) {
            null
        }
        val coreVersion = try {
            NativeCore.version()
        } catch (e: Throwable) {
            "недоступно"
        }
        val servers = subscription?.servers.orEmpty()
        val selectedTag = settings.selectedServerTag
            ?.takeIf { tag -> servers.any { it.tag == tag } }
            ?: servers.firstOrNull()?.tag
        return AppUiState(
            subscription = subscription,
            services = ServiceCatalog.services.map { ServiceToggle(it, it.id in settings.enabledServiceIds()) },
            customDomains = settings.customDomains,
            selectedServerTag = selectedTag,
            themeMode = settings.themeMode,
            perAppMode = settings.perAppMode,
            perAppPackages = settings.perAppPackages,
            coreVersion = coreVersion,
        )
    }

    fun importSubscription(input: String) {
        if (_uiState.value.busy) return
        _uiState.update { it.copy(busy = true) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    repository.importSubscription(input)
                } catch (e: Throwable) {
                    Result.failure(UserFacingException("Не удалось импортировать подписку"))
                }
            }
            result.fold(
                onSuccess = { info ->
                    _uiState.update { state ->
                        state.copy(
                            busy = false,
                            subscription = info,
                            selectedServerTag = info.servers.firstOrNull()?.tag,
                            importOkNonce = state.importOkNonce + 1,
                            message = "Подписка импортирована: серверов ${info.serversCount}",
                        )
                    }
                },
                onFailure = { error ->
                    _uiState.update {
                        it.copy(busy = false, message = error.message ?: "Не удалось импортировать подписку")
                    }
                },
            )
        }
    }

    fun refreshSubscription() {
        if (_uiState.value.busy) return
        _uiState.update { it.copy(busy = true) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    repository.refreshSubscription()
                } catch (e: Throwable) {
                    Result.failure(UserFacingException("Не удалось обновить подписку"))
                }
            }
            result.fold(
                onSuccess = { info ->
                    _uiState.update { state ->
                        val tag = state.selectedServerTag
                            ?.takeIf { candidate -> info.servers.any { it.tag == candidate } }
                            ?: info.servers.firstOrNull()?.tag
                        state.copy(
                            busy = false,
                            subscription = info,
                            selectedServerTag = tag,
                            message = "Подписка обновлена: серверов ${info.serversCount}",
                        )
                    }
                },
                onFailure = { error ->
                    _uiState.update {
                        it.copy(busy = false, message = error.message ?: "Не удалось обновить подписку")
                    }
                },
            )
        }
    }

    fun deleteSubscription() {
        val status = VpnState.status.value
        if (status is VpnStatus.Running || status is VpnStatus.Starting) {
            try {
                PerehodVpnService.stop(context)
            } catch (e: Exception) {
                // сервис уже остановлен
            }
        }
        val deleted = try {
            repository.deleteSubscription()
        } catch (e: Throwable) {
            false
        }
        if (deleted) {
            _uiState.update {
                it.copy(
                    subscription = null,
                    selectedServerTag = null,
                    message = "Подписка удалена",
                )
            }
        } else {
            showMessage("Не удалось удалить подписку")
        }
    }

    fun toggleService(id: String, enabled: Boolean) {
        settings.setServiceEnabled(id, enabled)
        _uiState.update { state ->
            state.copy(
                services = state.services.map {
                    if (it.service.id == id) it.copy(enabled = enabled) else it
                },
            )
        }
    }

    fun addCustomDomain(raw: String): Boolean {
        val normalized = DomainRules.normalize(raw)
        if (normalized == null) {
            showMessage("Укажите домен вида example.com (можно вставить ссылку https://…)")
            return false
        }
        val current = _uiState.value.customDomains
        if (current.contains(normalized)) {
            showMessage("Домен $normalized уже добавлен")
            return false
        }
        if (current.size >= 200) {
            showMessage("Достигнут лимит: не больше 200 своих доменов")
            return false
        }
        val updated = current + normalized
        settings.customDomains = updated
        _uiState.update { it.copy(customDomains = updated) }
        return true
    }

    fun removeCustomDomain(domain: String) {
        val updated = _uiState.value.customDomains.filterNot { it == domain }
        settings.customDomains = updated
        _uiState.update { it.copy(customDomains = updated) }
    }

    fun selectServer(tag: String) {
        val servers = _uiState.value.subscription?.servers.orEmpty()
        if (servers.none { it.tag == tag }) return
        settings.selectedServerTag = tag
        _uiState.update { it.copy(selectedServerTag = tag) }
    }

    fun setTheme(mode: ThemeMode) {
        settings.themeMode = mode
        _uiState.update { it.copy(themeMode = mode) }
    }

    fun setPerAppMode(mode: PerAppMode) {
        settings.perAppMode = mode
        _uiState.update { it.copy(perAppMode = mode) }
    }

    fun setPackageSelected(packageName: String, selected: Boolean) {
        settings.setPackageSelected(packageName, selected)
        _uiState.update { it.copy(perAppPackages = settings.perAppPackages) }
    }

    fun showMessage(message: String) {
        _uiState.update { it.copy(message = message) }
    }

    fun clearMessage() {
        _uiState.update { it.copy(message = null) }
    }

    private fun loadLaunchableApps(): List<AppEntry> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val activities = pm.queryIntentActivities(intent, 0)
        val seen = HashSet<String>()
        val result = ArrayList<AppEntry>()
        for (info in activities) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (pkg == context.packageName) continue
            if (!seen.add(pkg)) continue
            val label = try {
                info.loadLabel(pm).toString()
            } catch (e: Exception) {
                pkg
            }
            result.add(AppEntry(label = label.ifBlank { pkg }, packageName = pkg))
        }
        return result.sortedBy { it.label.lowercase() }
    }
}
